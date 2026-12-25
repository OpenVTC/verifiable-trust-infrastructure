//! Boot-time attribution of key records written before owner namespaces
//! (`keys/_shared/0.2` CONVENTIONS §6, VTI-B084).
//!
//! Before owner namespaces every free-standing key shared one namespace and
//! recorded no owner. This gives each such record an owner, once, before
//! anything is served: its creator as the audit log recorded it, and the VTA
//! where the log names none (a row pruned by retention, an actor erased, a key
//! carried in by a restore). Records keep their storage ids, so every other
//! store that refers to a key by id keeps working.
//!
//! Which owner a legacy record gets is decided in one place,
//! [`legacy_owner`]: the rest of the migration only applies its answer.
//!
//! Idempotent: a record that already names an owner is left alone, and a
//! marker set at the end stops later boots from walking the keyspace again. A
//! restore that brings back records from before owner namespaces brings back
//! a keyspace without the marker, and is attributed at its first boot.

use std::collections::HashMap;

use crate::error::AppError;
use crate::keys::KeyRecord;
use crate::store::{KeyspaceHandle, ScanOpts};

/// Set once every legacy record has an owner.
const MIGRATED_MARKER: &str = "key_owner_migrated";

/// The audit actions that name a key into existence, and the key id each one
/// records as its resource. A rename is included: the record's current id was
/// chosen by whoever renamed it, and the log keeps no link to the old id.
const NAMING_ACTIONS: &[&str] = &[
    "key.create",
    "key.create.internal",
    "key.import",
    "key.rename",
];

const PAGE: usize = 512;

/// What [`migrate_legacy_owners`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OwnerMigrationReport {
    /// Legacy free-standing records found without an owner.
    pub examined: usize,
    /// Of those, attributed to the creator the audit log names.
    pub to_creator: usize,
    /// Of those, attributed to the VTA.
    pub to_vta: usize,
    /// Whether the migration had already run, and nothing was examined.
    pub already_done: bool,
}

/// The owner a legacy free-standing record is given: the DID the audit log
/// records as having named it, where there is one, and otherwise the VTA's
/// own DID (`None` here). The user's decision for VTI-B084 (option (b)).
pub(crate) fn legacy_owner(recorded_creator: Option<&str>) -> Option<String> {
    recorded_creator
        .filter(|did| did.starts_with("did:"))
        .map(str::to_string)
}

/// The DID each key id was last named by, from the successful naming rows
/// of the audit log, in either shape the log holds. The log is read oldest
/// first, so a later row for the same id — a key re-created after a revoke
/// and purge, say — overrides an earlier one.
async fn creators_from_audit(
    audit_ks: &KeyspaceHandle,
) -> Result<HashMap<String, String>, AppError> {
    let mut creators = HashMap::new();
    let mut pages = audit_ks.scan_pager(ScanOpts::new("log:", PAGE));
    loop {
        let pairs = pages.next_page().await?;
        if pairs.is_empty() {
            break;
        }
        for (_, value) in &pairs {
            let Some(row) = crate::operations::audit::read_row(value) else {
                continue;
            };
            if row.outcome != "success" || !NAMING_ACTIONS.contains(&row.action.as_str()) {
                continue;
            }
            let Some(key_id) = row.resource else {
                continue;
            };
            if row.actor.is_empty() {
                creators.remove(&key_id);
            } else {
                creators.insert(key_id, row.actor);
            }
        }
    }
    Ok(creators)
}

/// Give every legacy free-standing key record an owner (module docs).
pub async fn migrate_legacy_owners(
    keys_ks: &KeyspaceHandle,
    audit_ks: &KeyspaceHandle,
    vta_did: Option<&str>,
) -> Result<OwnerMigrationReport, AppError> {
    if keys_ks.get_raw(MIGRATED_MARKER).await?.is_some() {
        return Ok(OwnerMigrationReport {
            already_done: true,
            ..Default::default()
        });
    }

    // The legacy records first: on a VTA with none, the audit log is not read.
    let mut legacy = Vec::new();
    let mut pages = keys_ks.scan_pager(ScanOpts::new(crate::keys::store_key(""), PAGE));
    loop {
        let pairs = pages.next_page().await?;
        if pairs.is_empty() {
            break;
        }
        for (_, value) in &pairs {
            let Ok(record) = serde_json::from_slice::<KeyRecord>(value) else {
                continue;
            };
            if record.owner_handle.is_none() && !vta_keys::owner::is_did_url(&record.key_id) {
                legacy.push(record.key_id);
            }
        }
    }

    let mut report = OwnerMigrationReport {
        examined: legacy.len(),
        ..Default::default()
    };
    if !legacy.is_empty() {
        let creators = creators_from_audit(audit_ks).await?;
        for key_id in legacy {
            let owner = legacy_owner(creators.get(&key_id).map(String::as_str))
                .filter(|did| Some(did.as_str()) != vta_did);
            let handle = match &owner {
                Some(did) => vta_keys::owner::ensure_handle(keys_ks, did, vta_did).await?,
                None => vta_keys::owner::VTA_HANDLE.to_string(),
            };
            vta_keys::owner::adopt_legacy_record(keys_ks, &key_id, &handle).await?;
            if owner.is_some() {
                report.to_creator += 1;
            } else {
                report.to_vta += 1;
            }
        }
    }

    keys_ks.insert(MIGRATED_MARKER, &true).await?;
    Ok(report)
}

/// Move `from`'s key namespace to `to` when its ACL entry moves — a key
/// rotation (`acl/swap-key`, or provision-integration's claim rotation) (CONVENTIONS §6.2 item
/// 3). Called once the entry has moved; a failure is logged and does not undo
/// the rotation, which has committed. Until it is retried by hand the keys
/// stay under `from`, which no longer authenticates.
pub async fn carry_owner_namespace(keys_ks: &KeyspaceHandle, from: &str, to: &str) {
    use vta_keys::owner::OwnerMove;
    match vta_keys::owner::move_owner(keys_ks, from, to).await {
        Ok(OwnerMove::NoNamespace) => {}
        Ok(OwnerMove::Moved) => {
            tracing::info!(from, to, "keys: owner namespace moved with the ACL entry")
        }
        Ok(OwnerMove::TargetHasNamespace) => tracing::warn!(
            security_alert = true,
            from,
            to,
            "keys: the new DID already owns a key namespace, so the old one was not merged \
             into it; the old DID no longer names it, and its keys are reachable by no owner \
             until an operator moves them"
        ),
        Err(e) => tracing::error!(
            security_alert = true,
            from,
            to,
            error = %e,
            "keys: could not move the owner namespace with the ACL entry"
        ),
    }
}
