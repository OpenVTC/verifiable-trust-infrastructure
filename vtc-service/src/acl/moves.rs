//! When an ACL entry last moved to a new key, and the DIDs it had before.
//!
//! An entry moves at most [`MOVES_PER_INTERVAL`] times in any
//! [`MOVE_INTERVAL_SECS`]. A request that names a DID the entry had before is
//! told the entry's DID now ([`moved_to`]), and is not applied to it: the
//! approvals a request carries are for the DID it names, and that DID can get
//! an entry of its own.
//!
//! Kept beside the entry in the ACL keyspace, so a backup carries them:
//!
//! - `moved-at:<did>`: when the entry last moved, in Unix seconds, newest first
//!   and no more than the interval allows. An entry without the row has never
//!   moved.
//! - `moved-from:<did>`: the DIDs the entry had before, oldest first.
//! - `moved-to:<earlier did>`: the DID that entry has now.
//!
//! All are written in the batch that moves the entry and removed in the batch
//! that removes it. With them goes
//!
//! - `move-pending:<earlier did>`: a move whose other parts, the member record
//!   among them, are not done yet ([`Pending`]).
//!
//! A DID an entry moved away from holds no other entry while that one is there
//! ([`check_free`]), so a request that names it never meets another one.

use vta_sdk::protocols::auth::epoch_to_rfc3339;
use vti_common::store::{Batch, KeyspaceHandle};

use crate::auth::session::now_epoch;
use crate::error::AppError;

/// The time over which the moves of one entry are counted.
const MOVE_INTERVAL_SECS: u64 = 600;

/// How often one entry may move in any [`MOVE_INTERVAL_SECS`]: an identity that
/// is set up and then upgraded moves twice in a row.
const MOVES_PER_INTERVAL: usize = 2;

/// How many earlier DIDs an entry keeps; the oldest goes first, and is then a
/// DID like any other.
const EARLIER_DIDS_KEPT: usize = 64;

fn at_key(did: &str) -> String {
    format!("moved-at:{did}")
}

fn from_key(did: &str) -> String {
    format!("moved-from:{did}")
}

fn to_key(earlier: &str) -> String {
    format!("moved-to:{earlier}")
}

const PENDING_PREFIX: &str = "move-pending:";

fn pending_key(old: &str) -> String {
    format!("{PENDING_PREFIX}{old}")
}

/// A move of an entry whose other parts are not known to be done. The entry is
/// moved in one batch; the member record, the directory card, the grants the
/// member made and the audit row of a rotation are in other stores and follow
/// it. Written with the move, removed once they are done ([`settle`]), so what
/// a crash interrupted is found and completed (`super::move_finish`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Pending {
    pub to: String,
    /// Unix seconds.
    pub at: u64,
}

/// Every move not settled, by the DID it left.
pub(crate) async fn pending(ks: &KeyspaceHandle) -> Result<Vec<(String, Pending)>, AppError> {
    let mut out = Vec::new();
    for (k, raw) in ks
        .prefix_iter_raw(PENDING_PREFIX.as_bytes().to_vec())
        .await?
    {
        let old = String::from_utf8_lossy(&k[PENDING_PREFIX.len()..]).into_owned();
        match serde_json::from_slice(&raw) {
            Ok(p) => out.push((old, p)),
            Err(e) => tracing::warn!(error = %e, "unreadable record of an unfinished move"),
        }
    }
    Ok(out)
}

/// Every part of the move of `old`'s entry to `new` is done.
pub(crate) async fn settle(ks: &KeyspaceHandle, old: &str, new: &str) -> Result<(), AppError> {
    let Some(raw) = ks.get_raw(pending_key(old)).await? else {
        return Ok(());
    };
    // A later move from `old` is not this one.
    if serde_json::from_slice::<Pending>(&raw)?.to == new {
        let mut batch = Batch::new();
        batch
            .require_unchanged(pending_key(old), raw)
            .remove(pending_key(old));
        ks.apply_batch(batch).await?;
    }
    Ok(())
}

/// Every DID an entry had before, with the DID that entry has now.
pub(crate) async fn earlier_and_now(
    ks: &KeyspaceHandle,
) -> Result<Vec<(String, String)>, AppError> {
    let prefix = to_key("");
    let mut out = Vec::new();
    for (k, raw) in ks.prefix_iter_raw(prefix.as_bytes().to_vec()).await? {
        let earlier = String::from_utf8_lossy(&k[prefix.len()..]).into_owned();
        match serde_json::from_slice(&raw) {
            Ok(now) => out.push((earlier, now)),
            Err(e) => tracing::warn!(error = %e, "unreadable record of an entry's move"),
        }
    }
    Ok(out)
}

/// Refuse a move of `did`'s entry at `now` when its last moves, at `times`
/// (newest first), are as many as the interval allows. By distance, so a clock
/// that was set back holds an entry no longer.
fn check(did: &str, times: &[u64], now: u64) -> Result<(), AppError> {
    let recent = |at: &&u64| now.abs_diff(**at) < MOVE_INTERVAL_SECS;
    if times.iter().filter(recent).count() < MOVES_PER_INTERVAL {
        return Ok(());
    }
    let last = times.first().copied().unwrap_or(now);
    let free = times
        .get(MOVES_PER_INTERVAL - 1)
        .copied()
        .unwrap_or(last)
        .saturating_add(MOVE_INTERVAL_SECS);
    Err(AppError::Conflict(format!(
        "{did}'s entry last moved to a new key at {}; it can move again from {}. Nothing was moved",
        epoch_to_rfc3339(last),
        epoch_to_rfc3339(free),
    )))
}

/// Refuse while `did`'s entry has moved too often to move again.
pub(super) async fn check_interval(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    let times: Vec<u64> = ks.get(at_key(did)).await?.unwrap_or_default();
    check(did, &times, now_epoch())
}

/// The DIDs `did`'s entry had before that lead to it, oldest first.
async fn earlier_dids(ks: &KeyspaceHandle, did: &str) -> Result<Vec<String>, AppError> {
    let mut earlier = Vec::new();
    for e in ks
        .get::<Vec<String>>(from_key(did))
        .await?
        .unwrap_or_default()
    {
        if ks.get::<String>(to_key(&e)).await?.as_deref() == Some(did) {
            earlier.push(e);
        }
    }
    Ok(earlier)
}

/// Refuse while an entry that was `did`'s is at another DID.
async fn check_free(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    match moved_to(ks, did).await? {
        Some(_) => Err(AppError::Conflict(format!(
            "the entry that was {did}'s has moved to a new key, and {did} can hold no other entry \
             while that one is there: remove it first (a removal that names {did} is told its \
             DID), or have it move back. Nothing was written"
        ))),
        None => Ok(()),
    }
}

/// Refuse a move of `old`'s entry onto `new` while another entry that was
/// `new`'s is at another DID. Back to a DID it had, an entry may move.
pub(crate) async fn check_target(
    ks: &KeyspaceHandle,
    old: &str,
    new: &str,
) -> Result<(), AppError> {
    if ks.get::<String>(to_key(new)).await?.as_deref() == Some(old) {
        return Ok(());
    }
    check_free(ks, new).await
}

/// Let `batch` write an entry at `did` (`exists`: one is there already) only
/// where one may be made, and only while no entry moves away from it meanwhile.
pub(super) async fn entry_into_batch(
    ks: &KeyspaceHandle,
    batch: &mut Batch,
    did: &str,
    exists: bool,
) -> Result<(), AppError> {
    match ks.get_raw(to_key(did)).await? {
        Some(raw) => {
            if !exists {
                check_free(ks, did).await?;
            }
            batch.require_unchanged(to_key(did), raw);
        }
        None => {
            batch.require_absent(to_key(did));
        }
    }
    Ok(())
}

/// Add the record of a move from `old` to `new` to the batch that makes it,
/// which then applies only while the last moves are still those checked here.
pub(super) async fn move_into_batch(
    ks: &KeyspaceHandle,
    batch: &mut Batch,
    old: &str,
    new: &str,
) -> Result<(), AppError> {
    let now = now_epoch();
    let mut times: Vec<u64> = match ks.get_raw(at_key(old)).await? {
        Some(raw) => {
            let times = serde_json::from_slice(&raw)?;
            batch.require_unchanged(at_key(old), raw);
            times
        }
        None => {
            batch.require_absent(at_key(old));
            Vec::new()
        }
    };
    check(old, &times, now)?;
    times.insert(0, now);
    times.truncate(MOVES_PER_INTERVAL);

    let mut earlier = earlier_dids(ks, old).await?;
    check_target(ks, old, new).await?;
    earlier.retain(|e| e != new);
    earlier.push(old.to_string());
    let excess = earlier.len().saturating_sub(EARLIER_DIDS_KEPT);
    for e in earlier.drain(..excess) {
        batch.remove(to_key(&e));
    }
    for e in &earlier {
        batch.insert(to_key(e), &new)?;
    }
    batch.remove(to_key(new));
    batch.remove(at_key(old));
    batch.remove(from_key(old));
    batch.insert(at_key(new), &times)?;
    batch.insert(from_key(new), &earlier)?;
    let pending = Pending {
        to: new.to_string(),
        at: now,
    };
    batch.insert(pending_key(old), &pending)?;
    Ok(())
}

/// Add the removal of what is kept about the moves of `did`'s entry to the
/// batch that removes the entry.
pub(super) async fn removal_into_batch(
    ks: &KeyspaceHandle,
    batch: &mut Batch,
    did: &str,
) -> Result<(), AppError> {
    // What cannot be read does not keep an entry from being removed.
    for e in earlier_dids(ks, did).await.unwrap_or_default() {
        batch.remove(to_key(&e));
    }
    batch.remove(at_key(did));
    batch.remove(from_key(did));
    Ok(())
}

/// The DID the entry that was `did`'s has now.
pub(crate) async fn moved_to(ks: &KeyspaceHandle, did: &str) -> Result<Option<String>, AppError> {
    let Some(now) = ks.get::<String>(to_key(did)).await? else {
        return Ok(None);
    };
    let there = ks
        .get_raw(super::storage::acl_key(&now).as_bytes())
        .await?
        .is_some();
    Ok(there.then_some(now))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_moves_in_any_interval() {
        let now = 1_766_900_000;
        let ok = |times: &[u64]| check("did:key:zA", times, now).is_ok();
        assert!(ok(&[]));
        assert!(ok(&[now]));
        assert!(!ok(&[now, now]));
        assert!(!ok(&[now, now - 599]));
        assert!(ok(&[now, now - 600]));
        // A clock that was set back holds an entry no longer.
        assert!(ok(&[now + 86_400, now + 86_000]));
        // A time a little ahead counts.
        assert!(!ok(&[now + 60, now + 30]));
        // Free again from the older of the two.
        let refused = check("did:key:zA", &[now - 10, now - 100], now)
            .unwrap_err()
            .to_string();
        assert!(refused.contains(&epoch_to_rfc3339(now + 500)), "{refused}");
    }

    /// The oldest of many earlier DIDs is dropped with its row.
    #[tokio::test]
    async fn an_entry_keeps_a_bounded_number_of_earlier_dids() {
        let ks = crate::test_support::TestVtc::builder()
            .build()
            .await
            .state
            .acl_ks
            .clone();
        let did = |n: usize| format!("did:key:z{n}");
        for n in 0..=EARLIER_DIDS_KEPT {
            let mut batch = Batch::new();
            move_into_batch(&ks, &mut batch, &did(n), &did(n + 1))
                .await
                .unwrap();
            assert!(ks.apply_batch(batch).await.unwrap().is_applied());
            ks.insert(at_key(&did(n + 1)), &vec![1u64, 1])
                .await
                .unwrap();
        }
        let last = did(EARLIER_DIDS_KEPT + 1);
        assert_eq!(
            earlier_dids(&ks, &last).await.unwrap().len(),
            EARLIER_DIDS_KEPT
        );
        assert_eq!(ks.get::<String>(to_key(&did(0))).await.unwrap(), None);
        assert_eq!(ks.get::<String>(to_key(&did(1))).await.unwrap(), Some(last));
    }
}
