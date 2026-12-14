//! Key purposes (VTI-KEY-021): what the VTA minted each key for.
//!
//! Every path that creates a key record states its [`KeyPurpose`] —
//! [`crate::save_key_record`] and [`crate::derive_and_store_did_key`] take one,
//! and the `keys/create` / `keys/import` paths write
//! [`KeyPurpose::FreeStanding`]. A caller never chooses it.
//!
//! # Records written before purposes existed
//!
//! They carry none. [`backfill_purposes`] runs at boot and writes the purpose
//! a record's stored id settles ([`KeyPurpose::inferred_from_key_id`]):
//!
//! - a DID URL (`did:…#…`) other than a `did:key`'s own is a key of that DID's
//!   document — a verification method, or update authority for
//!   `#pre-rotation-<n>`. Sound because only the VTA's own DID paths write such
//!   an id; `keys/create`, `keys/import` and `keys/rename` refuse one;
//! - any other id is a caller's free-standing key;
//! - a `did:key`'s own `did:key:<mb>#<mb>` is left unmarked: it was minted both
//!   as an administrator's credential and as an integration's identity, and
//!   neither reading makes it another DID's key, which is all the guards ask.
//!
//! Writing the inferred purpose matters because the id does not survive a
//! `keys/rename`; the recorded purpose does. Until a record is backfilled,
//! [`KeyRecord::effective_purpose`] reads the same inference, so the guards
//! never see a gap.
//!
//! What the backfill cannot recover: a DID's key renamed to a free-standing
//! name **before** the upgrade looks free-standing from its id alone.

use vta_sdk::keys::{KeyPurpose, KeyRecord};
use vti_common::error::AppError;
use vti_common::store::{Batch, BatchOutcome, KeyspaceHandle, ScanOpts};

use crate::store_key;

/// Records one page of the backfill reads.
const PAGE: usize = 512;

/// What [`backfill_purposes`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PurposeBackfill {
    /// Records that carried no purpose.
    pub unmarked: usize,
    /// Of those, records given the purpose their id settles.
    pub marked: usize,
}

/// Give every key record written before purposes existed the purpose its
/// stored id settles (module docs). Idempotent: a record that already carries a
/// purpose is never rewritten, and each write is conditional on the record
/// being unchanged since it was read, so a record a request rewrote meanwhile
/// is left for the next boot.
pub async fn backfill_purposes(keys_ks: &KeyspaceHandle) -> Result<PurposeBackfill, AppError> {
    let mut report = PurposeBackfill::default();
    let mut pages = keys_ks.scan_pager(ScanOpts::new(store_key(""), PAGE));
    loop {
        let pairs = pages.next_page().await?;
        if pairs.is_empty() {
            break;
        }
        for (raw_key, raw) in pairs {
            let Ok(mut record) = serde_json::from_slice::<KeyRecord>(&raw) else {
                continue;
            };
            if record.purpose.is_some() {
                continue;
            }
            report.unmarked += 1;
            let Some(purpose) = KeyPurpose::inferred_from_key_id(&record.key_id) else {
                continue;
            };
            record.purpose = Some(purpose);
            let key = String::from_utf8_lossy(&raw_key).into_owned();
            let mut batch = Batch::new();
            batch.require_unchanged(key.clone(), raw);
            batch.insert(key, &record)?;
            if matches!(keys_ks.apply_batch(batch).await?, BatchOutcome::Applied) {
                report.marked += 1;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::keys::{KeyOrigin, KeyStatus, KeyType};

    fn legacy(key_id: &str) -> KeyRecord {
        let now = chrono::Utc::now();
        KeyRecord {
            owner: None,
            owner_handle: None,
            key_id: key_id.into(),
            derivation_path: "m/26'/2'/0'/0'".into(),
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: "z6MkUnused".into(),
            label: None,
            context_id: Some("ctx".into()),
            seed_id: None,
            exportable: None,
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: std::time::SystemTime::from(now),
            updated_at: std::time::SystemTime::from(now),
        }
    }

    async fn stored(ks: &KeyspaceHandle, key_id: &str) -> Option<KeyPurpose> {
        ks.get::<KeyRecord>(store_key(key_id))
            .await
            .unwrap()
            .unwrap()
            .purpose
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vti_key_021_legacy_records_are_given_the_purpose_their_id_settles() {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(vta_keyspaces::KEYS).unwrap();
        let ids = [
            "did:webvh:QmScid:example.com#key-0",
            "did:webvh:QmScid:example.com#pre-rotation-0",
            "did:key:z6MkSelf#z6MkSelf",
            "my-signing-key",
            "a1b2/named",
        ];
        for id in ids {
            ks.insert(store_key(id), &legacy(id)).await.unwrap();
        }
        // A record that already states its purpose is never rewritten, even
        // where its id would say otherwise (a DID's key renamed after the mark).
        let mut renamed = legacy("renamed-registry-key");
        renamed.purpose = Some(KeyPurpose::DidVerificationMethod);
        ks.insert(store_key("renamed-registry-key"), &renamed)
            .await
            .unwrap();

        let report = backfill_purposes(&ks).await.unwrap();
        assert_eq!(
            report,
            PurposeBackfill {
                unmarked: 5,
                marked: 4
            }
        );
        assert_eq!(
            stored(&ks, ids[0]).await,
            Some(KeyPurpose::DidVerificationMethod)
        );
        assert_eq!(stored(&ks, ids[1]).await, Some(KeyPurpose::DidUpdate));
        assert_eq!(
            stored(&ks, ids[2]).await,
            None,
            "a did:key's own key stays open"
        );
        assert_eq!(stored(&ks, ids[3]).await, Some(KeyPurpose::FreeStanding));
        assert_eq!(stored(&ks, ids[4]).await, Some(KeyPurpose::FreeStanding));
        assert_eq!(
            stored(&ks, "renamed-registry-key").await,
            Some(KeyPurpose::DidVerificationMethod)
        );

        // Idempotent: a second run finds only the open did:key record.
        let again = backfill_purposes(&ks).await.unwrap();
        assert_eq!(
            again,
            PurposeBackfill {
                unmarked: 1,
                marked: 0
            }
        );
    }
}
