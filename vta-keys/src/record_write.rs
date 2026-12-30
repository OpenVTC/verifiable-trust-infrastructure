//! The ways a key record is written.
//!
//! A key record's id is a verification-method id, and it says which key signs
//! as that method and whose it is. So a record is written in one of two ways:
//!
//! - **A new record** is stored only where none is
//!   ([`insert_new_key_record`]), decided by the store in the same step. A
//!   record already there is an error, whatever it holds.
//! - **A record that is there** changes only through a function named for the
//!   change, which checks that the record is the one the caller means — the
//!   same key, in the same context — and writes only over the row it read:
//!   [`amend_key_record`], [`move_key_record`], [`replace_rotated_key`].
//!
//! A refusal is [`AppError::Conflict`] and nothing is written.

use vta_sdk::keys::{KeyRecord, KeyStatus};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use crate::store_key;

/// How often a change is tried again when the row changed under it.
const ATTEMPTS: usize = 4;

/// Whose record a change is meant for: the key it holds and its context.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    pub context_id: Option<&'a str>,
    pub public_key: &'a str,
}

impl<'a> Expected<'a> {
    /// The key and context of `record`.
    #[must_use]
    pub fn of(record: &'a KeyRecord) -> Self {
        Self {
            context_id: record.context_id.as_deref(),
            public_key: &record.public_key,
        }
    }

    fn matches(&self, record: &KeyRecord) -> bool {
        record.context_id.as_deref() == self.context_id && record.public_key == self.public_key
    }
}

/// Store `record`, which must be new.
///
/// # Errors
/// [`AppError::Conflict`] when a record is already stored under its id.
pub async fn insert_new_key_record(
    keys_ks: &KeyspaceHandle,
    record: &KeyRecord,
) -> Result<(), AppError> {
    if keys_ks
        .insert_if_absent(store_key(&record.key_id), record)
        .await?
    {
        Ok(())
    } else {
        Err(AppError::Conflict(format!(
            "a key is already recorded as `{}`; it is left as it is",
            record.key_id
        )))
    }
}

/// What a failed `save_*_key_record` of this crate says, as an [`AppError`]:
/// a record already there stays an [`AppError::Conflict`].
#[must_use]
pub fn save_error(error: Box<dyn std::error::Error>) -> AppError {
    match error.downcast::<AppError>() {
        Ok(e) => *e,
        Err(e) => AppError::Internal(e.to_string()),
    }
}

/// The record stored as `key_id` and its row, if it is the one expected.
async fn read_expected(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    expected: Expected<'_>,
) -> Result<Option<(Vec<u8>, KeyRecord)>, AppError> {
    let Some(raw) = keys_ks.get_raw(store_key(key_id)).await? else {
        return Ok(None);
    };
    let record: KeyRecord = serde_json::from_slice(&raw)?;
    if record.key_id != key_id || !expected.matches(&record) {
        return Err(AppError::Conflict(format!(
            "the record stored as `{key_id}` is for another key or context; it is left as it is"
        )));
    }
    Ok(Some((raw.to_vec(), record)))
}

/// Make `target` a write of `batch` under its own id: where nothing is stored,
/// or over a record of the same key in the same context.
async fn stage_target(
    keys_ks: &KeyspaceHandle,
    batch: &mut Batch,
    target: &KeyRecord,
) -> Result<(), AppError> {
    match read_expected(keys_ks, &target.key_id, Expected::of(target)).await? {
        Some((raw, _)) => batch.require_unchanged(store_key(&target.key_id), raw),
        None => batch.require_absent(store_key(&target.key_id)),
    };
    batch.insert(store_key(&target.key_id), target)?;
    Ok(())
}

fn changed(key_id: &str) -> AppError {
    AppError::Conflict(format!(
        "the record stored as `{key_id}` changed while it was being written; try again"
    ))
}

/// Change what a stored record says of its key — its status, label or
/// exportability — never which key it is or whose.
///
/// Returns the record as written.
///
/// # Errors
/// [`AppError::NotFound`] when there is no such record, [`AppError::Conflict`]
/// when it is not the one `expected`.
pub async fn amend_key_record(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    expected: Expected<'_>,
    change: impl Fn(&mut KeyRecord),
) -> Result<KeyRecord, AppError> {
    for _ in 0..ATTEMPTS {
        let (raw, stored) = read_expected(keys_ks, key_id, expected)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("key {key_id} not found")))?;
        let mut record = stored.clone();
        change(&mut record);
        if record.key_id != stored.key_id
            || !expected.matches(&record)
            || record.key_type != stored.key_type
            || record.derivation_path != stored.derivation_path
            || record.seed_id != stored.seed_id
            || record.origin != stored.origin
            || record.owner != stored.owner
            || record.owner_handle != stored.owner_handle
        {
            return Err(AppError::Internal(format!(
                "a change to `{key_id}` would make it another key's record"
            )));
        }
        let mut batch = Batch::new();
        batch.require_unchanged(store_key(key_id), raw);
        batch.insert(store_key(key_id), &record)?;
        if keys_ks.apply_batch(batch).await?.is_applied() {
            return Ok(record);
        }
    }
    Err(changed(key_id))
}

/// Store the record held as `from` under `to` instead, changed by `change`.
///
/// `to` must be free, or hold the same key in the same context (a move cut
/// short by a version that wrote the two rows separately). Returns `false`
/// when nothing is stored as `from`.
///
/// # Errors
/// [`AppError::Conflict`] when either row is another key's or context's.
pub async fn move_key_record(
    keys_ks: &KeyspaceHandle,
    from: &str,
    to: &str,
    expected: Expected<'_>,
    change: impl Fn(&mut KeyRecord),
) -> Result<bool, AppError> {
    for _ in 0..ATTEMPTS {
        let Some((raw, stored)) = read_expected(keys_ks, from, expected).await? else {
            return Ok(false);
        };
        let mut record = stored;
        change(&mut record);
        record.key_id = to.to_string();
        if !expected.matches(&record) {
            return Err(AppError::Internal(format!(
                "moving `{from}` would make it another key's record"
            )));
        }
        let mut batch = Batch::new();
        batch.require_unchanged(store_key(from), raw);
        stage_target(keys_ks, &mut batch, &record).await?;
        batch.remove(store_key(from));
        if keys_ks.apply_batch(batch).await?.is_applied() {
            return Ok(true);
        }
    }
    Err(changed(from))
}

/// Install `successor` as the key of a verification method whose key was
/// rotated, in one write with what that retires.
///
/// `replaced` is the record the rotation read for the method, `None` where it
/// had none. The record there now must still hold that key in that context, and
/// the successor must stay in the context: a rotation gives a method a new key,
/// never a new owner. It is kept, revoked, as `retired_id`; `staging_id`, the
/// successor's inert copy, is removed where one is named.
///
/// # Errors
/// [`AppError::Conflict`] when the method's record, or the one stored as
/// `retired_id`, is another key's or context's.
pub async fn replace_rotated_key(
    keys_ks: &KeyspaceHandle,
    replaced: Option<Expected<'_>>,
    retired_id: Option<&str>,
    successor: &KeyRecord,
    staging_id: Option<&str>,
) -> Result<(), AppError> {
    let vm_id = successor.key_id.as_str();
    if replaced.is_some_and(|r| r.context_id != successor.context_id.as_deref()) {
        return Err(AppError::Conflict(format!(
            "the key that replaces `{vm_id}` is in another context"
        )));
    }
    for _ in 0..ATTEMPTS {
        let mut batch = Batch::new();
        let current = match replaced {
            Some(expected) => read_expected(keys_ks, vm_id, expected).await?,
            None => None,
        };
        match current {
            Some((raw, record)) => {
                batch.require_unchanged(store_key(vm_id), raw);
                if let Some(retired_id) = retired_id {
                    let mut retired = record;
                    retired.key_id = retired_id.to_string();
                    retired.status = KeyStatus::Revoked;
                    retired.updated_at = successor.updated_at;
                    stage_target(keys_ks, &mut batch, &retired).await?;
                }
            }
            None => {
                batch.require_absent(store_key(vm_id));
            }
        }
        batch.insert(store_key(vm_id), successor)?;
        if let Some(staging_id) = staging_id {
            batch.remove(store_key(staging_id));
        }
        if keys_ks.apply_batch(batch).await?.is_applied() {
            return Ok(());
        }
        if replaced.is_none() {
            break;
        }
    }
    Err(changed(vm_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::keys::{KeyOrigin, KeyType};
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    fn open() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().into(),
        })
        .expect("store");
        let ks = store.keyspace("keys").expect("keyspace");
        (dir, ks)
    }

    const ID: &str = "did:webvh:Qm:example.com#key-0";

    async fn saved(ks: &KeyspaceHandle, id: &str, public: &str, context: &str) -> KeyRecord {
        crate::save_key_record(
            ks,
            id,
            "m/26'/2'/0'/0'",
            KeyType::Ed25519,
            public,
            id,
            Some(context),
            Some(0),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .expect("saved");
        at(ks, id).await.expect("stored")
    }

    async fn at(ks: &KeyspaceHandle, id: &str) -> Option<KeyRecord> {
        ks.get(store_key(id)).await.expect("read")
    }

    fn json(record: &KeyRecord) -> serde_json::Value {
        serde_json::to_value(record).expect("json")
    }

    #[tokio::test]
    async fn a_record_is_saved_once_and_never_over_another() {
        let (_d, ks) = open();
        let first = saved(&ks, ID, "zFirst", "a").await;
        for (public, context) in [("zOther", "b"), ("zOther", "a"), ("zFirst", "a")] {
            let err = crate::save_key_record(
                &ks,
                ID,
                "m/0'",
                KeyType::Ed25519,
                public,
                "l",
                Some(context),
                None,
                vta_sdk::keys::KeyPurpose::DidVerificationMethod,
            )
            .await
            .expect_err("a record is there");
            assert!(matches!(
                err.downcast_ref::<AppError>(),
                Some(AppError::Conflict(_))
            ));
        }
        assert_eq!(json(&at(&ks, ID).await.unwrap()), json(&first));
    }

    #[tokio::test]
    async fn of_many_saving_one_id_at_once_one_does() {
        let (_d, ks) = open();
        let base = saved(&ks, "x", "zX", "a").await;
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..16 {
            let (ks, mut record) = (ks.clone(), base.clone());
            record.key_id = ID.into();
            record.public_key = format!("z{i}");
            tasks.spawn(async move { insert_new_key_record(&ks, &record).await.is_ok() });
        }
        let stored = tasks.join_all().await.into_iter().filter(|ok| *ok).count();
        assert_eq!(stored, 1);
    }

    #[tokio::test]
    async fn a_record_is_amended_only_for_its_key_and_context() {
        let (_d, ks) = open();
        let record = saved(&ks, ID, "zKey", "a").await;
        let revoke = |r: &mut KeyRecord| r.status = KeyStatus::Revoked;
        for (context_id, public_key) in [(Some("b"), "zKey"), (Some("a"), "zNo"), (None, "zKey")] {
            let expected = Expected {
                context_id,
                public_key,
            };
            let err = amend_key_record(&ks, ID, expected, revoke).await;
            assert!(matches!(err, Err(AppError::Conflict(_))));
        }
        for change in [
            (|r| r.public_key = "zNo".into()) as fn(&mut KeyRecord),
            |r| r.context_id = Some("b".into()),
            |r| r.key_id = "other".into(),
            |r| r.derivation_path = "m/1'".into(),
            |r| r.origin = KeyOrigin::Imported,
        ] {
            let err = amend_key_record(&ks, ID, Expected::of(&record), change).await;
            assert!(matches!(err, Err(AppError::Internal(_))));
        }
        assert_eq!(json(&at(&ks, ID).await.unwrap()), json(&record));

        amend_key_record(&ks, ID, Expected::of(&record), revoke)
            .await
            .expect("amended");
        assert_eq!(at(&ks, ID).await.unwrap().status, KeyStatus::Revoked);
        let missing = amend_key_record(&ks, "none", Expected::of(&record), revoke).await;
        assert!(matches!(missing, Err(AppError::NotFound(_))));
    }

    #[tokio::test]
    async fn a_record_moves_only_to_a_free_id_or_its_own() {
        let (_d, ks) = open();
        let next = saved(&ks, "d#next", "zNext", "a").await;
        saved(&ks, ID, "zOther", "a").await;
        let err = move_key_record(&ks, "d#next", ID, Expected::of(&next), |_| {}).await;
        assert!(matches!(err, Err(AppError::Conflict(_))));
        assert!(at(&ks, "d#next").await.is_some());

        assert!(
            move_key_record(&ks, "d#next", "d#s", Expected::of(&next), |_| {})
                .await
                .unwrap()
        );
        assert!(at(&ks, "d#next").await.is_none());
        assert_eq!(at(&ks, "d#s").await.unwrap().key_id, "d#s");
        assert!(
            !move_key_record(&ks, "d#next", "d#s", Expected::of(&next), |_| {})
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn a_rotation_replaces_the_key_it_read_and_no_other() {
        let (_d, ks) = open();
        let old = saved(&ks, ID, "zOld", "a").await;
        let staged = saved(&ks, "staged", "zNew", "a").await;
        let mut successor = staged.clone();
        successor.key_id = ID.into();
        let retired = format!("{ID}@1-Qm");

        // The method's record is no longer the one the rotation read.
        for (context_id, public_key) in [(Some("b"), "zOld"), (Some("a"), "zNo")] {
            let expected = Expected {
                context_id,
                public_key,
            };
            let err = replace_rotated_key(
                &ks,
                Some(expected),
                Some(&retired),
                &successor,
                Some("staged"),
            )
            .await;
            assert!(matches!(err, Err(AppError::Conflict(_))));
        }
        // It had none, and one is there now.
        let err = replace_rotated_key(&ks, None, None, &successor, Some("staged")).await;
        assert!(matches!(err, Err(AppError::Conflict(_))));
        // The successor is another context's.
        let mut foreign = successor.clone();
        foreign.context_id = Some("b".into());
        let err = replace_rotated_key(
            &ks,
            Some(Expected::of(&old)),
            Some(&retired),
            &foreign,
            Some("staged"),
        )
        .await;
        assert!(matches!(err, Err(AppError::Conflict(_))));
        assert_eq!(json(&at(&ks, ID).await.unwrap()), json(&old));
        assert!(at(&ks, "staged").await.is_some());

        replace_rotated_key(
            &ks,
            Some(Expected::of(&old)),
            Some(&retired),
            &successor,
            Some("staged"),
        )
        .await
        .expect("replaced");
        assert_eq!(at(&ks, ID).await.unwrap().public_key, "zNew");
        let kept = at(&ks, &retired).await.expect("kept");
        assert_eq!(kept.public_key, "zOld");
        assert_eq!(kept.status, KeyStatus::Revoked);
        assert!(at(&ks, "staged").await.is_none());
    }
}
