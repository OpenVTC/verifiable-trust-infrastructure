//! Holders of record under `context-secrets-release` (VTI-CTX-035), kept in the
//! ACL keyspace beside the entries they belong to.
//!
//! A row `acl-secrets-holder:<entryId>\0<DID>` says that the entry with that
//! `entryId` took delivery of the DID's private keys. VTI-CTX-032 removes it
//! with the entry or with the entry's capability, so every write of an entry in
//! this module removes the rows of an entry that stops holding
//! [`Capability::ContextSecretsRelease`] **in the same batch** as the entry
//! write ([`withdraw_in_batch`]). There is no window, and no crash point,
//! between the two: the store applies a batch whole or not at all.
//!
//! A row is written only while the entry is exactly the bytes a release was
//! authorized against ([`mark_secrets_holder`]), so an entry removed or
//! narrowed between the authorization and the mark leaves no row behind. A row
//! that somehow outlives its entry's capability still grants nothing: every
//! release re-reads the entry and requires the capability live, and an entry
//! given the capability again starts with no rows, since the grant clears
//! them in its own batch.

use serde::{Deserialize, Serialize};

use super::{AclEntry, Capability, acl_key};
use crate::error::AppError;
use crate::store::{Batch, KeyspaceHandle};

/// The key head of a holder-of-record row.
pub const SECRETS_HOLDER_PREFIX: &str = "acl-secrets-holder:";

fn entry_prefix(entry: &str) -> String {
    format!("{SECRETS_HOLDER_PREFIX}{entry}\0")
}

fn holder_key(entry: &str, did: &str) -> String {
    format!("{}{did}", entry_prefix(entry))
}

/// One holder of record (VTI-KEY-227) of a DID's keys, recorded **by the
/// access control entry** through which it took delivery under
/// `context-secrets-release` (VTI-CTX-035): the entry's `entryId`, and its
/// subject when it did. One row per (entry, DID), added beside any other
/// holder and never in place of one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SecretsHolder {
    /// The releasing entry's `entryId`.
    pub entry: String,
    /// The entry's subject when it took delivery.
    pub subject: String,
    /// The DID whose keys were delivered.
    pub did: String,
}

impl SecretsHolder {
    /// The holder `entry` (its `entryId`), with `subject`, of `did`'s keys.
    pub fn new(
        entry: impl Into<String>,
        subject: impl Into<String>,
        did: impl Into<String>,
    ) -> Self {
        Self {
            entry: entry.into(),
            subject: subject.into(),
            did: did.into(),
        }
    }
}

/// Record `holder`, only while the row of its entry's subject is still exactly
/// `entry_bytes`: the entry the release was authorized against. `Ok(false)`
/// when the entry changed or went meanwhile; nothing is written, and the
/// release is refused. Written before the keys leave (VTI-CTX-035).
pub async fn mark_secrets_holder(
    acl: &KeyspaceHandle,
    holder: &SecretsHolder,
    entry_bytes: Vec<u8>,
) -> Result<bool, AppError> {
    let mut batch = Batch::new();
    batch.require_unchanged(acl_key(&holder.subject), entry_bytes);
    batch.insert(holder_key(&holder.entry, &holder.did), holder)?;
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(false);
    }
    crate::integrity::reseal_if_active().await?; // P0.2a
    Ok(true)
}

/// Every holder-of-record row. An unreadable row is an error, never "no
/// holder".
pub async fn list_secrets_holders(acl: &KeyspaceHandle) -> Result<Vec<SecretsHolder>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in acl.prefix_iter_raw(SECRETS_HOLDER_PREFIX).await? {
        out.push(serde_json::from_slice(&raw)?);
    }
    Ok(out)
}

/// Every holder of record of `did`. An unreadable row is an error.
pub async fn secrets_holders(
    acl: &KeyspaceHandle,
    did: &str,
) -> Result<Vec<SecretsHolder>, AppError> {
    Ok(list_secrets_holders(acl)
        .await?
        .into_iter()
        .filter(|h| h.did == did)
        .collect())
}

/// Whether `entry` is recorded as a holder of record of `did`.
pub async fn is_secrets_holder(
    acl: &KeyspaceHandle,
    did: &str,
    entry: &str,
) -> Result<bool, AppError> {
    Ok(acl.get_raw(holder_key(entry, did)).await?.is_some())
}

/// Remove every row `entry` holds, whatever the DID, returning the DIDs. The
/// backstop for a row an entry write did not remove; entry writes remove their
/// own in the same batch.
pub async fn remove_secrets_holders_of_entry(
    acl: &KeyspaceHandle,
    entry: &str,
) -> Result<Vec<String>, AppError> {
    let mut batch = Batch::new();
    let mut dids = Vec::new();
    for (key, raw) in acl.prefix_iter_raw(entry_prefix(entry)).await? {
        // An unreadable row still goes: it is this entry's by its key.
        if let Ok(h) = serde_json::from_slice::<SecretsHolder>(&raw) {
            dids.push(h.did);
        }
        batch.remove(key);
    }
    if !batch.is_empty() {
        acl.apply_batch(batch).await?;
        crate::integrity::reseal_if_active().await?;
    }
    Ok(dids)
}

fn holds(entry: Option<&AclEntry>) -> bool {
    entry.is_some_and(|e| e.capabilities.contains(&Capability::ContextSecretsRelease))
}

/// Add to `batch` the removal of every holder row VTI-CTX-032 withdraws when
/// the row of an entry goes from `previous` to `next` (`None`: absent), and
/// return the rows removed, for [`alert_withdrawn`] once the batch applies.
///
/// Rows are kept only when both sides hold the capability under one
/// `entryId` (a rotation, or a change that keeps the capability). Otherwise
/// every row of either side's `entryId` goes: the capability or the entry
/// removed, or the capability newly held, which must start with none.
/// Nothing is read when neither side holds the capability, which is every
/// write but a few.
pub(super) async fn withdraw_in_batch(
    acl: &KeyspaceHandle,
    batch: &mut Batch,
    previous: Option<&AclEntry>,
    next: Option<&AclEntry>,
) -> Result<Vec<SecretsHolder>, AppError> {
    let mut removed = Vec::new();
    if !holds(previous) && !holds(next) {
        return Ok(removed);
    }
    let id = |e: Option<&AclEntry>| e.and_then(|e| e.entry_id.clone());
    let (p, n) = (id(previous), id(next));
    if holds(previous) && holds(next) && p.is_some() && p == n {
        return Ok(removed);
    }
    let mut ids: Vec<String> = p.into_iter().chain(n).collect();
    ids.dedup();
    for entry in ids {
        for (key, raw) in acl.prefix_iter_raw(entry_prefix(&entry)).await? {
            removed.push(
                serde_json::from_slice(&raw)
                    .unwrap_or_else(|_| SecretsHolder::new(entry.clone(), "", "")),
            );
            batch.remove(key);
        }
    }
    Ok(removed)
}

/// Alert on rows an applied entry write removed: the keys released through
/// them are still out, and should be rotated (VTI-CTX-032).
pub(super) fn alert_withdrawn(removed: &[SecretsHolder]) {
    for h in removed {
        tracing::warn!(
            security_alert = true,
            entry = %h.entry,
            did = %h.did,
            "an entry that took delivery of this DID's keys under context-secrets-release \
             is gone or no longer holds the capability: its holder-of-record row is removed \
             with it; rotate the DID's keys (VTI-CTX-032)"
        );
    }
}
