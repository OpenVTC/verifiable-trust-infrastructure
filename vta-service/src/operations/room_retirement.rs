//! A room's retirement, as its key holder keeps it (`rooms/owner/retire/0.1`, VTI-VTA-021,
//! VTI-KEY-064).
//!
//! The **retirement record** is written before anything is signed (item 3) and kept for as
//! long as anyone may ask about the room (*Repeats*). From the moment it exists, every other
//! `rooms/owner/*` act for the room is refused ([`is_retiring`], read by
//! `trust_tasks::room_owner::require_owner_room_scope`), so no credential postdates the final
//! list. It holds no key — only the room, when it was retired, the final list, the
//! deactivating entry, and how far the retirement got, so a retirement that stopped part way
//! resumes from it without signing anything twice:
//!
//! 1. recorded — `list`, `deactivation` absent, `keys_retired` false;
//! 2. the final list signed and kept (`list`), then delivered;
//! 3. the deactivating entry signed and kept (`deactivation`), then published;
//! 4. the room's keys retired (`keys_retired`) — only after 2 and 3 are kept (item 8).
//!
//! The record lives in `room_groups` beside the room's list, which is backed up and encrypted
//! like the group secrets; nothing here removes it (`room_groups::forget` takes only member
//! rows).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// Prefix of a room's retirement record in `room_groups`: `room-retired/<roomId>`.
const PREFIX: &str = "room-retired/";

fn key(room_id: &str) -> String {
    format!("{PREFIX}{room_id}")
}

/// How the room's identifier was deactivated, as answered (`Deactivation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeptDeactivation {
    /// The identifier's DID method, such as `webvh`.
    pub method: String,
    /// The deactivating `did.jsonl` line, signed once.
    pub log_entry: Option<String>,
    /// No hosting service publishes the log for this VTA.
    pub serverless: bool,
    /// The hosting service accepted the deactivation. Always false when `serverless`.
    pub published: bool,
}

/// A room's retirement record. No key, and never the request's `reason`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Retirement {
    pub room_id: String,
    /// When the retirement was recorded (item 3), RFC 3339: the same on every answer.
    pub retired_at: String,
    /// The signing key as the request named it.
    pub signing_key_id: String,
    /// The signing key's record as stored: what is retired at the end.
    pub signing_key_record: String,
    /// The trust context of the signing key, if it has one: what a repeat's caller must
    /// still reach to be answered — the key itself is gone by then.
    pub key_context: Option<String>,
    /// The owner persona whose `admin` grant the deliveries present.
    pub persona: String,
    /// The final list, exactly as signed.
    #[serde(default)]
    pub list: Option<Value>,
    #[serde(default)]
    pub deactivation: Option<KeptDeactivation>,
    /// Every key this VTA held for the room is retired.
    #[serde(default)]
    pub keys_retired: bool,
}

impl Retirement {
    /// Every step is kept: the retirement is done, and a repeat answers from the record.
    pub fn complete(&self) -> bool {
        self.list.is_some() && self.deactivation.is_some() && self.keys_retired
    }
}

/// The retirement record of `room_id`, if there is one.
pub async fn get(groups: &KeyspaceHandle, room_id: &str) -> Result<Option<Retirement>, AppError> {
    groups.get(key(room_id)).await
}

/// Whether `room_id` is being retired or is retired here: every other act for it is refused
/// (`rooms/owner/retire/0.1` item 3). A row that does not read counts as retiring — the
/// refusal fails closed.
pub async fn is_retiring(groups: &KeyspaceHandle, room_id: &str) -> Result<bool, AppError> {
    Ok(groups.get_raw(key(room_id)).await?.is_some())
}

/// Keep `record` durably, replacing the one held.
pub async fn keep(groups: &KeyspaceHandle, record: &Retirement) -> Result<(), AppError> {
    groups.insert(key(&record.room_id), record).await?;
    groups.persist().await
}

/// Every retirement whose deactivation a hosting service has not yet accepted: what the
/// retry owner (`trust_tasks::room_list_delivery`) publishes again. A row that does not read
/// is skipped and kept.
pub async fn unpublished(groups: &KeyspaceHandle) -> Result<Vec<Retirement>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in groups.prefix_iter_raw(PREFIX).await? {
        if let Ok(r) = serde_json::from_slice::<Retirement>(&raw)
            && r.deactivation
                .as_ref()
                .is_some_and(|d| !d.serverless && !d.published)
        {
            out.push(r);
        }
    }
    Ok(out)
}

/// Record that the hosting service accepted `room_id`'s deactivation.
pub async fn mark_published(groups: &KeyspaceHandle, room_id: &str) -> Result<(), AppError> {
    if let Some(mut r) = get(groups, room_id).await?
        && let Some(d) = r.deactivation.as_mut()
        && !d.published
    {
        d.published = true;
        keep(groups, &r).await?;
    }
    Ok(())
}

/// The lock one retirement of `room_id` runs under in this process, so two requests never
/// interleave their steps.
pub async fn lock(room_id: &str) -> OwnedMutexGuard<()> {
    static LOCKS: LazyLock<Mutex<HashMap<String, Weak<AsyncMutex<()>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let lock = {
        let mut locks = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
        match locks.get(room_id).and_then(Weak::upgrade) {
            Some(l) => l,
            None => {
                if locks.len() >= 1024 {
                    locks.retain(|_, w| w.strong_count() > 0);
                }
                let l = Arc::new(AsyncMutex::new(()));
                locks.insert(room_id.to_string(), Arc::downgrade(&l));
                l
            }
        }
    };
    lock.lock_owned().await
}

/// Retire every key this VTA holds for the room (`rooms/owner/retire/0.1` item 8): the
/// signing key named, and — for a `did:webvh` it holds — the identifier's every
/// verification-method, pre-rotation and ML-KEM key record (each leaving the tombstone
/// [`key_custody::delete_key_record`](crate::operations::key_custody::delete_key_record)
/// writes) and the derivation path of every key that ever authorized its log. Called only
/// after the final list and the deactivation are kept, so nothing needs a key again; a key
/// a seed derives is destroyed by refusing ever to derive it again (VTI-KEY-125). The
/// identifier's record and log stay: withdrawing them is an administrator's act
/// (VTI-VTA-021). Idempotent.
pub async fn retire_keys(
    keys_ks: &KeyspaceHandle,
    #[cfg_attr(not(feature = "webvh"), allow(unused_variables))] webvh_ks: &KeyspaceHandle,
    room_id: &str,
    signing_key_record: &str,
) -> Result<(), AppError> {
    use crate::operations::key_custody::delete_key_record;
    delete_key_record(keys_ks, signing_key_record).await?;
    #[cfg(feature = "webvh")]
    if let Some(record) = crate::webvh_store::get_did(webvh_ks, room_id).await? {
        for i in 0..record.next_fragment_id.clamp(2, 1024) {
            delete_key_record(keys_ks, &format!("{room_id}#key-{i}")).await?;
        }
        for i in 0..std::cmp::max(record.pre_rotation_count, 32) {
            let id = format!("{room_id}#pre-rotation-{i}");
            if keys_ks
                .get_raw(crate::keys::store_key(&id))
                .await?
                .is_some()
            {
                delete_key_record(keys_ks, &id).await?;
            }
        }
        for i in 0..32 {
            let id = format!("{room_id}#mlkem1024-{i}");
            if keys_ks
                .get_raw(crate::keys::store_key(&id))
                .await?
                .is_some()
            {
                delete_key_record(keys_ks, &id).await?;
            }
        }
        use crate::operations::did_webvh::webvh_keys;
        for handle in webvh_keys::all_handles(keys_ks, &record.scid).await? {
            crate::operations::key_custody::retire_derivation_path(
                keys_ks,
                &handle.derivation_path,
                &format!("{room_id} ({})", handle.label),
                &handle.public_key,
            )
            .await?;
        }
        webvh_keys::supersede_all(keys_ks, &record.scid).await?;
    }
    Ok(())
}

/// End everything this VTA does for `room_id` on its principal's behalf
/// (`rooms/owner/retire/0.1` item 7): every watch armed on the room (its address's
/// connection closes on the watch supervisor's next pass, which this wakes), and every
/// persona's group state for it — with it the read markers, labels, pending advances and key
/// packages `room_groups::forget` takes. Collection for the room's identifier is stopped by
/// the caller, which holds the collection control. Idempotent.
pub async fn stop_acting(
    groups: &KeyspaceHandle,
    watches: &crate::operations::room_key_watch::RoomKeyWatches,
    room_id: &str,
) -> Result<(), AppError> {
    {
        let _guard = watches.lock().await;
        for w in watches.all().await? {
            if w.room_id == room_id {
                watches.forget(&w.key()).await?;
            }
        }
    }
    for member in crate::operations::room_groups::holders(groups, room_id).await? {
        crate::operations::room_groups::forget(groups, &member).await?;
    }
    Ok(())
}
