//! Owner namespaces for free-standing keys (`keys/_shared/0.2` CONVENTIONS §6,
//! VTI-B084).
//!
//! A key bound to a DID document is named by its DID URL (`did:…#…`), which is
//! unique on its own. Every other key is **free-standing**, and its name is
//! unique only within its owner's namespace: two owners may each hold a key
//! called `signing`, and neither learns that the other does. Before this, one
//! namespace spanned the whole VTA, so any caller able to create a key could
//! take a name from every other caller, and the refusal of a taken name told
//! it which names others held.
//!
//! # Storage
//!
//! An owner is identified in storage by a stable **handle**, not by its DID:
//!
//! - `owner_did:<did>` → the handle (a JSON string),
//! - `owner_handle:<handle>` → the owner's current DID.
//!
//! The VTA's own namespace has the fixed handle [`VTA_HANDLE`] and no index
//! entry; its DID is the configured `vta_did`. Every other handle is a random
//! token minted the first time an owner creates or imports a key.
//!
//! A free-standing key created under owner namespaces is stored at
//! `key:<handle>/<name>` and its record carries `owner_handle`. So when an
//! owner's DID rotates (`acl/swap-key`), [`move_owner`] moves one index entry
//! and nothing else: no key record, no imported or internal secret, and no
//! reference to a key id anywhere else in the store is rewritten.
//!
//! Records written before owner namespaces keep their bare storage ids — every
//! other store that refers to a key by id keeps working — and gain an
//! `owner_handle` from the boot-time migration. A stored free-standing record
//! with no `owner_handle` belongs to the VTA.
//!
//! # Resolution
//!
//! [`resolve`] turns `(owner handle, name)` into a storage id: the namespaced
//! slot first, then the legacy bare slot if the record there belongs to that
//! owner. It never falls back to another namespace (§6.3 item 1): a fallback
//! would let a key created later in the caller's namespace silently change
//! which key a standing request signs with.

use rand::Rng as _;
use vta_sdk::keys::KeyRecord;
use vti_common::error::AppError;
use vti_common::store::{Batch, BatchOutcome, KeyspaceHandle};

use crate::store_key;

/// The handle of the VTA's own namespace: keys no ACL subject created (setup,
/// templates, provisioning, pre-rotation) and every legacy record the
/// migration could not attribute.
pub const VTA_HANDLE: &str = "vta";

/// The handle [`resolve`] uses for an owner that has no namespace. No handle
/// is ever minted with this value (minted handles are hex), so a storage id
/// under it is absent by construction.
const NO_NAMESPACE: &str = "-";

fn did_index_key(did: &str) -> String {
    format!("owner_did:{did}")
}

fn handle_index_key(handle: &str) -> String {
    format!("owner_handle:{handle}")
}

/// Whether `key_id` names a key bound to a DID document: a DID URL with a
/// fragment. Such a key has no owner namespace (§6.1 item 1).
pub fn is_did_url(key_id: &str) -> bool {
    key_id.starts_with("did:") && key_id.contains('#')
}

/// The storage id of free-standing key `name` in namespace `handle`.
pub fn storage_id(handle: &str, name: &str) -> String {
    format!("{handle}/{name}")
}

/// The handle of the namespace `record` lives in, or `None` for a DID-bound
/// key, which has none.
pub fn record_handle(record: &KeyRecord) -> Option<&str> {
    if is_did_url(&record.key_id) {
        return None;
    }
    Some(record.owner_handle.as_deref().unwrap_or(VTA_HANDLE))
}

/// The name a client knows `record` by: its DID URL for a DID-bound key, and
/// for a free-standing key its storage id less the namespace prefix — which a
/// legacy record, stored under its bare name, never had.
pub fn wire_name(record: &KeyRecord) -> &str {
    match record_handle(record) {
        Some(handle) => record
            .key_id
            .strip_prefix(handle)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(&record.key_id),
        None => &record.key_id,
    }
}

/// The handle of `did`'s namespace, if it has one.
pub async fn handle_of(
    keys_ks: &KeyspaceHandle,
    did: &str,
    vta_did: Option<&str>,
) -> Result<Option<String>, AppError> {
    if vta_did == Some(did) {
        return Ok(Some(VTA_HANDLE.to_string()));
    }
    keys_ks.get::<String>(did_index_key(did)).await
}

/// The handle of `did`'s namespace, minting one the first time `did` owns a
/// key. Concurrent first creates agree on one handle: the index is written in
/// one conditional batch, and the loser reads the winner's.
pub async fn ensure_handle(
    keys_ks: &KeyspaceHandle,
    did: &str,
    vta_did: Option<&str>,
) -> Result<String, AppError> {
    if let Some(handle) = handle_of(keys_ks, did, vta_did).await? {
        return Ok(handle);
    }
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let handle = hex::encode(bytes);
    let mut batch = Batch::new();
    batch.require_absent(did_index_key(did));
    batch.require_absent(handle_index_key(&handle));
    batch.insert(did_index_key(did), &handle)?;
    batch.insert(handle_index_key(&handle), &did.to_string())?;
    match keys_ks.apply_batch(batch).await? {
        BatchOutcome::Applied => Ok(handle),
        BatchOutcome::Refused { .. } => handle_of(keys_ks, did, vta_did)
            .await?
            .ok_or_else(|| AppError::Conflict("could not allocate a key owner handle".into())),
    }
}

/// The current DID of the owner whose handle is `handle`.
pub async fn owner_did(
    keys_ks: &KeyspaceHandle,
    handle: &str,
    vta_did: Option<&str>,
) -> Result<Option<String>, AppError> {
    if handle == VTA_HANDLE {
        return Ok(vta_did.map(str::to_string));
    }
    keys_ks.get::<String>(handle_index_key(handle)).await
}

/// What [`move_owner`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerMove {
    /// `old_did` owned no keys; nothing to move.
    NoNamespace,
    /// The namespace now belongs to the new DID.
    Moved,
    /// The new DID already owns a namespace of its own. Two namespaces are not
    /// merged — a merge could make one name mean two keys. The old DID still
    /// stops naming its namespace (§6.2 item 3), so those keys are left with
    /// no DID that resolves to them: an operator's to review.
    TargetHasNamespace,
}

/// Move `old_did`'s key namespace to `new_did` after the owner's DID rotated
/// (§6.2 item 3). One index entry moves; no key record does. The old DID no
/// longer names the namespace afterwards, so whoever is later known by it
/// cannot act as its owner.
pub async fn move_owner(
    keys_ks: &KeyspaceHandle,
    old_did: &str,
    new_did: &str,
) -> Result<OwnerMove, AppError> {
    let Some(old_bytes) = keys_ks.get_raw(did_index_key(old_did)).await? else {
        return Ok(OwnerMove::NoNamespace);
    };
    let handle: String = serde_json::from_slice(&old_bytes)?;
    let mut batch = Batch::new();
    batch.require_unchanged(did_index_key(old_did), old_bytes.clone());
    batch.require_absent(did_index_key(new_did));
    batch.remove(did_index_key(old_did));
    batch.insert(did_index_key(new_did), &handle)?;
    batch.insert(handle_index_key(&handle), &new_did.to_string())?;
    match keys_ks.apply_batch(batch).await? {
        BatchOutcome::Applied => Ok(OwnerMove::Moved),
        BatchOutcome::Refused { check: 1 } => {
            let mut detach = Batch::new();
            detach.require_unchanged(did_index_key(old_did), old_bytes);
            detach.remove(did_index_key(old_did));
            keys_ks.apply_batch(detach).await?;
            Ok(OwnerMove::TargetHasNamespace)
        }
        // The old entry changed or vanished under us: whoever changed it
        // decided where the namespace lives.
        BatchOutcome::Refused { .. } => Ok(OwnerMove::NoNamespace),
    }
}

/// Write `handle` as the owner of the stored record at `storage_id`, unless
/// the record already names one. For the boot-time migration of records
/// written before owner namespaces; returns whether it wrote.
pub async fn adopt_legacy_record(
    keys_ks: &KeyspaceHandle,
    storage_id: &str,
    handle: &str,
) -> Result<bool, AppError> {
    let Some(raw) = keys_ks.get_raw(store_key(storage_id)).await? else {
        return Ok(false);
    };
    let mut record: KeyRecord = serde_json::from_slice(&raw)?;
    if record.owner_handle.is_some() || is_did_url(&record.key_id) {
        return Ok(false);
    }
    record.owner_handle = Some(handle.to_string());
    let mut batch = Batch::new();
    batch.require_unchanged(store_key(storage_id), raw);
    batch.insert(store_key(storage_id), &record)?;
    Ok(matches!(
        keys_ks.apply_batch(batch).await?,
        BatchOutcome::Applied
    ))
}

/// The storage id `name` resolves to in namespace `handle` (§6.3): the
/// namespaced slot if it holds a key, else the legacy bare slot if the key
/// there belongs to `handle`, else the (absent) namespaced slot. `None` as the
/// handle means the owner has no namespace, and resolves to an id that is
/// absent by construction — so "no namespace" and "no such key" reach the
/// operation alike and are answered alike.
///
/// A DID URL is not resolved here: it names its key on its own.
pub async fn resolve(
    keys_ks: &KeyspaceHandle,
    handle: Option<&str>,
    name: &str,
) -> Result<String, AppError> {
    let Some(handle) = handle else {
        return Ok(storage_id(NO_NAMESPACE, name));
    };
    let namespaced = storage_id(handle, name);
    if keys_ks.get_raw(store_key(&namespaced)).await?.is_some() {
        return Ok(namespaced);
    }
    if let Some(record) = keys_ks.get::<KeyRecord>(store_key(name)).await?
        && record_handle(&record) == Some(handle)
    {
        return Ok(name.to_string());
    }
    Ok(namespaced)
}

/// Whether `name` is taken in namespace `handle` — in its namespaced slot or,
/// for a key written before owner namespaces, in its legacy bare slot.
/// A key of the same name in another owner's namespace is not a collision.
pub async fn name_taken(
    keys_ks: &KeyspaceHandle,
    handle: &str,
    name: &str,
) -> Result<bool, AppError> {
    if keys_ks
        .get_raw(store_key(&storage_id(handle, name)))
        .await?
        .is_some()
    {
        return Ok(true);
    }
    Ok(keys_ks
        .get::<KeyRecord>(store_key(name))
        .await?
        .is_some_and(|record| record_handle(&record) == Some(handle)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(key_id: &str, handle: Option<&str>) -> KeyRecord {
        KeyRecord {
            key_id: key_id.into(),
            owner: None,
            owner_handle: handle.map(str::to_string),
            derivation_path: String::new(),
            key_type: vta_sdk::keys::KeyType::Ed25519,
            status: vta_sdk::keys::KeyStatus::Active,
            public_key: "z".into(),
            label: None,
            context_id: None,
            seed_id: None,
            exportable: None,
            origin: vta_sdk::keys::KeyOrigin::Derived,
            purpose: None,
            created_at: std::time::SystemTime::from(chrono::Utc::now()),
            updated_at: std::time::SystemTime::from(chrono::Utc::now()),
        }
    }

    #[test]
    fn a_did_url_has_no_namespace_and_keeps_its_name() {
        let r = record("did:example:a#key-0", None);
        assert_eq!(record_handle(&r), None);
        assert_eq!(wire_name(&r), "did:example:a#key-0");
    }

    #[test]
    fn a_namespaced_record_is_known_by_its_bare_name() {
        let r = record("abcd/signing", Some("abcd"));
        assert_eq!(record_handle(&r), Some("abcd"));
        assert_eq!(wire_name(&r), "signing");
    }

    #[test]
    fn a_legacy_record_keeps_its_name_and_defaults_to_the_vta() {
        let r = record("signing", None);
        assert_eq!(record_handle(&r), Some(VTA_HANDLE));
        assert_eq!(wire_name(&r), "signing");
        let derived = record("m/26'/2'/0'", Some("abcd"));
        assert_eq!(wire_name(&derived), "m/26'/2'/0'");
    }
}
