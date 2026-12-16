//! Background pruning of expired idempotency records.
//!
//! Called from the storage thread's interval loop. The records
//! (`vti_common::idempotency`) are read-through-expiry — a stale one is already
//! treated as absent at lookup time, so nothing incorrect is served between
//! sweeps. This exists purely to reclaim the space, which without it grows with
//! every keyed request forever.
//!
//! Deliberately **not** audited, unlike the ACL and consent sweepers. Those
//! remove a *grant* — the expiry is a security event an operator may need to
//! reconstruct. An idempotency record is retry bookkeeping; a row per expiry
//! would bury the audit log in noise carrying no security meaning.

use tracing::{debug, info, warn};

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// Delete every record past its `expires_at`.
///
/// An unreadable row is deleted rather than skipped. A record whose shape no
/// longer parses can never be served — `get` deserialises before it can filter
/// — so leaving it in place keeps a row that is permanently dead weight *and*
/// permanently blocks its key, because a claim on that key reads it, fails to
/// decode, and surfaces as a store error.
///
/// Through the records' expiry index, in bounded pages — never one read of
/// every record, each of which holds a whole response, and which over vsock
/// is one frame that stops fitting (#2626).
pub async fn sweep_expired(idempotency_ks: &KeyspaceHandle) -> Result<(), AppError> {
    let count =
        vti_common::idempotency::sweep_expired(idempotency_ks, affinidi_time::now()).await?;
    if count.unreadable > 0 {
        debug!(
            unreadable = count.unreadable,
            "idempotency sweeper: removed unreadable records"
        );
    }
    if count.purged > 0 || count.unreadable > 0 {
        info!(
            pruned = count.purged,
            unreadable = count.unreadable,
            "idempotency sweeper pruned records"
        );
    }
    Ok(())
}

/// Sweep, logging rather than propagating a failure.
///
/// The interval loop must not stop because one pass failed: the records expire
/// on read regardless, so a missed sweep costs space and nothing else.
pub async fn sweep_expired_logged(idempotency_ks: &KeyspaceHandle) {
    if let Err(e) = sweep_expired(idempotency_ks).await {
        warn!(error = %e, "idempotency sweep failed; retrying next tick");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};
    use vti_common::config::StoreConfig;
    use vti_common::idempotency::{CacheEntry, EntryState, IdempotencyClass};
    use vti_common::store::Store;

    /// The prefix `vti_common::idempotency`'s records are stored under.
    const RECORD_PREFIX: &str = "idem:";

    fn temp_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("store")
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace("idempotency-sweeper-test").expect("ks");
        (ks, dir)
    }

    const HOUR: Duration = Duration::from_secs(3600);

    /// A record expiring `expires_in` from now, or that long ago when
    /// `expired`.
    fn entry(key: &str, expires_in: Duration, expired: bool) -> CacheEntry {
        let now = affinidi_time::now();
        let expires_at: SystemTime = if expired {
            now - expires_in
        } else {
            now + expires_in
        };
        CacheEntry {
            state: EntryState::Completed,
            idempotency_key: key.into(),
            request_hash: [7u8; 32],
            response_status: 200,
            response_headers: vec![],
            response_body: b"{}".to_vec(),
            class: IdempotencyClass::NonDestructive,
            created_at: now,
            expires_at,
        }
    }

    #[tokio::test]
    async fn expired_records_go_and_live_ones_stay() {
        let (ks, _d) = temp_ks();
        ks.insert(
            format!("{RECORD_PREFIX}aa:live").into_bytes(),
            &entry("live", HOUR, false),
        )
        .await
        .expect("insert");
        ks.insert(
            format!("{RECORD_PREFIX}aa:dead").into_bytes(),
            &entry("dead", HOUR, true),
        )
        .await
        .expect("insert");

        sweep_expired(&ks).await.expect("sweep");

        let remaining = ks.prefix_iter_raw(RECORD_PREFIX).await.expect("iter");
        assert_eq!(remaining.len(), 1, "only the live record should survive");
        let survivor: CacheEntry = serde_json::from_slice(&remaining[0].1).expect("decode");
        assert_eq!(survivor.idempotency_key, "live");
    }

    /// An undecodable row blocks its key forever if left in place — a claim on
    /// it reads, fails to decode, and errors out. Removing it frees the key.
    #[tokio::test]
    async fn unreadable_records_are_removed_rather_than_skipped() {
        let (ks, _d) = temp_ks();
        ks.insert_raw(
            format!("{RECORD_PREFIX}aa:junk").into_bytes(),
            b"not a cache entry".to_vec(),
        )
        .await
        .expect("insert");

        sweep_expired(&ks).await.expect("sweep");

        assert!(
            ks.prefix_iter_raw(RECORD_PREFIX)
                .await
                .expect("iter")
                .is_empty()
        );
    }

    /// The sweep must not walk rows that are not its own.
    #[tokio::test]
    async fn records_outside_the_prefix_are_untouched() {
        let (ks, _d) = temp_ks();
        ks.insert_raw(b"other:row".to_vec(), b"keep me".to_vec())
            .await
            .expect("insert");

        sweep_expired(&ks).await.expect("sweep");

        assert_eq!(
            ks.get_raw(b"other:row".to_vec()).await.expect("get"),
            Some(b"keep me".to_vec())
        );
    }

    #[tokio::test]
    async fn an_empty_keyspace_sweeps_cleanly() {
        let (ks, _d) = temp_ks();
        sweep_expired(&ks).await.expect("sweep");
    }
}
