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
pub(crate) struct Moves(HashMap<String, Vec<Move>>);

impl Moves {
    /// What is recorded here, and what the audit log alone has (`audited`, from
    /// [`crate::audit_index::member_history`]): the moves made before they were
    /// recorded here, and those of an entry without a member record.
    pub(crate) async fn read(ks: &KeyspaceHandle, audited: &[DidMove]) -> Result<Self, AppError> {
        let mut out = Self::recorded(ks).await?;
        out.add(audited);
        Ok(out)
    }

    async fn recorded(ks: &KeyspaceHandle) -> Result<Self, AppError> {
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
        Ok(Self(out))
    }

    fn add(&mut self, audited: &[DidMove]) {
        let near = |a: SystemTime, b: SystemTime| {
            a.duration_since(b).unwrap_or_else(|e| e.duration()) <= SAME_MOVE
        };
        let missing: Vec<&DidMove> = audited
            .iter()
            .filter(|m| {
                let recorded = self.0.get(&m.from).into_iter().flatten();
                !recorded.into_iter().any(|r| near(r.at, m.at))
            })
            .collect();
        for m in missing {
            let moves = self.0.entry(m.from.clone()).or_default();
            moves.push(Move {
                to: m.to.clone(),
                at: m.at,
            });
            moves.sort_by_key(|m| m.at);
        }
    }

    /// Every DID the member who went by `did` at `at` has gone by since, `did`
    /// first and the one they go by now last.
    ///
    /// Only a move made after `at` is followed: whoever goes by the DID after
    /// its member left it is somebody else.
    pub(crate) fn since(&self, did: &str, at: SystemTime) -> Vec<String> {
        let mut names = vec![did.to_string()];
        let (mut now, mut at) = (did, at);
        // Each move is followed at most once, so moves in a circle end too.
        let mut followed = HashSet::new();
        while let Some((i, m)) = self.0.get(now).and_then(|moves| {
            moves
                .iter()
                .enumerate()
                .find(|(i, m)| m.at >= at && !followed.contains(&(now, *i)))
        }) {
            followed.insert((now, i));
            (now, at) = (&m.to, m.at);
            names.push(now.to_string());
        }
        names
    }

    /// The DID the member who went by `did` at `at` goes by now.
    pub(crate) fn now(&self, did: &str, at: SystemTime) -> String {
        self.since(did, at).pop().unwrap_or_else(|| did.to_string())
    }
}

/// Erase every move that leads to `did`: a purge keeps no trace of the member.
pub(crate) async fn forget(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    let mut names = HashSet::from([did.to_string()]);
    let mut rows = Moves::recorded(ks).await?.0;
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
        Moves(out)
    }

    #[test]
    fn a_member_is_followed_from_the_moment_they_went_by_the_did() {
        let m = moves(&[("a", "b", 10), ("b", "c", 20), ("a", "z", 40)]);
        assert_eq!(m.since("a", t(5)), ["a", "b", "c"]);
        // Someone else, who went by `a` after the first had left it.
        assert_eq!(m.now("a", t(30)), "z");
        assert_eq!(m.now("a", t(50)), "a");
        assert_eq!(m.now("b", t(15)), "c");
        assert_eq!(m.now("nobody", t(1)), "nobody");
    }

    #[test]
    fn moves_in_a_circle_end() {
        let m = moves(&[("a", "b", 10), ("b", "a", 10)]);
        assert_eq!(m.now("a", t(10)), "a");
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
        assert_eq!(m.now("x", t(50)), "x");
    }
}
