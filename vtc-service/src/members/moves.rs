//! Which DID a member goes by now, given one they went by before.
//!
//! A join request, and the vetting statements it was admitted on, name the DIDs
//! of their day and are never rewritten: they are the evidence as it was given.
//! A member who has since moved to a new key (`acl/swap-key`,
//! `vtc/members/rotate`) is found from them through the record kept here, one
//! row per DID a member left, written in the batch that moves the member row
//! ([`super::storage::move_member`]).
//!
//! A purge erases the member's rows with the rest of what is held on them
//! ([`forget`]).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use crate::audit_index::DidMove;
use crate::server::AppState;

/// `member-moved:<old did>` in the `members` keyspace, apart from the
/// `members:` rows.
const PREFIX: &str = "member-moved:";

/// Where the member who went by a DID went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Move {
    to: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    at: SystemTime,
}

fn key(did: &str) -> Vec<u8> {
    format!("{PREFIX}{did}").into_bytes()
}

/// Put the move of `old` to `new` into the batch that moves the member row.
pub(super) async fn record(
    ks: &KeyspaceHandle,
    batch: &mut Batch,
    old: &str,
    new: &str,
) -> Result<(), AppError> {
    let mut moves: Vec<Move> = match ks.get_raw(key(old)).await? {
        Some(raw) => {
            let moves = serde_json::from_slice(&raw)?;
            batch.require_unchanged(key(old), raw);
            moves
        }
        None => {
            batch.require_absent(key(old));
            Vec::new()
        }
    };
    moves.push(Move {
        to: new.to_string(),
        at: SystemTime::now(),
    });
    batch.insert(key(old), &moves)?;
    Ok(())
}

/// A move the audit log has within this time of one recorded here is the same
/// one, or lost to it: a key swap is audited before it is carried out.
const SAME_MOVE: Duration = Duration::from_secs(60);

/// Every move on record.
#[derive(Default)]
pub(crate) struct Moves {
    made: HashMap<String, Vec<Move>>,
    /// Each DID an entry had before → the one that entry has now
    /// (`crate::acl::moves`): moves without a time, those of an entry without a
    /// member record among them.
    now: HashMap<String, String>,
}

impl Moves {
    /// What is recorded here and beside the entries, and what the audit log
    /// alone has (`audited`, from [`crate::audit_index::member_history`]): the
    /// moves made before they were recorded elsewhere.
    pub(crate) async fn read(state: &AppState, audited: &[DidMove]) -> Result<Self, AppError> {
        let mut out = Self {
            made: Self::recorded(&state.members_ks).await?,
            now: crate::acl::moves::earlier_and_now(&state.acl_ks)
                .await?
                .into_iter()
                .collect(),
        };
        out.add(audited);
        Ok(out)
    }

    /// What is recorded here alone, for a reader that has the members store and
    /// nothing else.
    pub(crate) async fn of_members(ks: &KeyspaceHandle) -> Result<Self, AppError> {
        Ok(Self {
            made: Self::recorded(ks).await?,
            now: HashMap::new(),
        })
    }

    async fn recorded(ks: &KeyspaceHandle) -> Result<HashMap<String, Vec<Move>>, AppError> {
        let mut out = HashMap::new();
        for (k, raw) in ks.prefix_iter_raw(PREFIX.as_bytes().to_vec()).await? {
            let did = String::from_utf8_lossy(&k[PREFIX.len()..]).into_owned();
            match serde_json::from_slice(&raw) {
                Ok(moves) => {
                    out.insert(did, moves);
                }
                Err(e) => tracing::warn!(error = %e, "unreadable record of a member's move"),
            }
        }
        Ok(out)
    }

    fn add(&mut self, audited: &[DidMove]) {
        let near = |a: SystemTime, b: SystemTime| {
            a.duration_since(b).unwrap_or_else(|e| e.duration()) <= SAME_MOVE
        };
        let missing: Vec<&DidMove> = audited
            .iter()
            .filter(|m| {
                let recorded = self.made.get(&m.from).into_iter().flatten();
                !recorded.into_iter().any(|r| near(r.at, m.at))
            })
            .collect();
        for m in missing {
            let moves = self.made.entry(m.from.clone()).or_default();
            moves.push(Move {
                to: m.to.clone(),
                at: m.at,
            });
            moves.sort_by_key(|m| m.at);
        }
    }

    /// Every DID the member who went by `did` at `at` may have gone by since,
    /// `did` first and the others in the order they are reached.
    ///
    /// Every move from a DID after its member took it is followed, not one of
    /// them alone: a key swap is in the audit log before it is carried out, so
    /// one that then failed is there beside the one that was made.
    pub(crate) fn since(&self, did: &str, at: SystemTime) -> Vec<String> {
        let mut names = vec![(did, at)];
        let mut next = 0;
        while let Some(&(name, at)) = names.get(next) {
            next += 1;
            let made = self.made.get(name).into_iter().flatten();
            let made = made.filter(|m| m.at >= at).map(|m| (m.to.as_str(), m.at));
            let now = self.now.get(name).map(|n| (n.as_str(), at));
            for (to, at) in made.chain(now) {
                if !names.iter().any(|(n, _)| *n == to) {
                    names.push((to, at));
                }
            }
        }
        names.into_iter().map(|(n, _)| n.to_string()).collect()
    }

    /// The DID the member who went by `did` at `at` goes by now: of
    /// [`Self::since`], the one that is a member's (`members`); `did` itself
    /// when none is.
    pub(crate) fn now(&self, did: &str, at: SystemTime, members: &HashSet<String>) -> String {
        if let Some(now) = self.now.get(did).filter(|n| members.contains(*n)) {
            return now.clone();
        }
        self.since(did, at)
            .into_iter()
            .rev()
            .find(|n| members.contains(n))
            .unwrap_or_else(|| did.to_string())
    }
}

/// Erase every move that leads to `did`: a purge keeps no trace of the member.
pub(crate) async fn forget(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    let mut names = HashSet::from([did.to_string()]);
    let mut rows = Moves::recorded(ks).await?;
    loop {
        let earlier: Vec<String> = rows
            .iter()
            .filter(|(_, moves)| moves.iter().any(|m| names.contains(&m.to)))
            .map(|(from, _)| from.clone())
            .collect();
        if earlier.is_empty() {
            return Ok(());
        }
        for from in earlier {
            let moves = rows.remove(&from).unwrap_or_default();
            let kept: Vec<Move> = moves
                .into_iter()
                .filter(|m| !names.contains(&m.to))
                .collect();
            if kept.is_empty() {
                ks.remove(key(&from)).await?;
            } else {
                ks.insert(key(&from), &kept).await?;
                rows.insert(from.clone(), kept);
            }
            names.insert(from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn moves(rows: &[(&str, &str, u64)]) -> Moves {
        let mut out: HashMap<String, Vec<Move>> = HashMap::new();
        for (from, to, at) in rows {
            out.entry(from.to_string()).or_default().push(Move {
                to: to.to_string(),
                at: t(*at),
            });
        }
        Moves {
            made: out,
            now: HashMap::new(),
        }
    }

    fn members(dids: &[&str]) -> HashSet<String> {
        dids.iter().map(|d| d.to_string()).collect()
    }

    #[test]
    fn a_member_is_followed_from_the_moment_they_went_by_the_did() {
        let m = moves(&[("a", "b", 10), ("b", "c", 20), ("d", "z", 40)]);
        assert_eq!(m.since("a", t(5)), ["a", "b", "c"]);
        assert_eq!(m.since("a", t(15)), ["a"], "not a move made before");
        assert_eq!(m.now("a", t(5), &members(&["c", "z"])), "c");
        assert_eq!(m.now("b", t(15), &members(&["c", "z"])), "c");
        assert_eq!(m.now("nobody", t(1), &members(&["c"])), "nobody");
    }

    /// A swap that failed after it was audited hides the one that was made.
    #[test]
    fn every_move_on_record_is_followed() {
        let m = moves(&[("a", "failed", 10), ("a", "b", 11), ("b", "c", 20)]);
        assert_eq!(m.since("a", t(5)), ["a", "failed", "b", "c"]);
        assert_eq!(m.now("a", t(5), &members(&["c"])), "c");
        assert_eq!(m.now("a", t(5), &members(&["a"])), "a", "none was made");
    }

    #[test]
    fn a_move_recorded_only_beside_the_entry_is_followed() {
        let mut m = moves(&[("a", "b", 10)]);
        m.now.insert("b".into(), "c".into());
        assert_eq!(m.since("a", t(5)), ["a", "b", "c"]);
        assert_eq!(m.now("b", t(50), &members(&["c"])), "c");
    }

    #[test]
    fn moves_in_a_circle_end() {
        let m = moves(&[("a", "b", 10), ("b", "a", 10)]);
        assert_eq!(m.now("a", t(10), &members(&["a"])), "a");
    }

    #[test]
    fn a_move_only_the_audit_log_has_is_followed_and_one_it_repeats_is_not() {
        let audited = |from: &str, to: &str, at| DidMove {
            from: from.into(),
            to: to.into(),
            at: t(at),
        };
        let mut m = moves(&[("b", "c", 1000)]);
        m.add(&[
            audited("a", "b", 100),
            // Audited, then lost to the move that was carried out.
            audited("b", "x", 999),
            audited("b", "c", 1000),
        ]);
        assert_eq!(m.since("a", t(50)), ["a", "b", "c"]);
        assert_eq!(m.since("x", t(50)), ["x"]);
    }
}
