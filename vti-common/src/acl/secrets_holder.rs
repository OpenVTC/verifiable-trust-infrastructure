//! Holders of record under `context-secrets-release` (VTI-CTX-035), and the
//! record of each removal of the capability (VTI-CTX-032), kept in the ACL
//! keyspace beside the entries they belong to.
//!
//! - `acl-secrets-holder:<entryId>\0<DID>`: the entry with that `entryId` took
//!   delivery of the DID's private keys.
//! - `acl-holder-gen:<entryId>`: a value [`mark_secrets_holder`] changes with
//!   every row it writes. An entry write that removes rows requires it as it
//!   read it, so a mark landing between that write's scan and its commit
//!   refuses the write, which reads again and takes the new row too.
//! - `acl-csr-removal:<id>`: a removal of the capability, written by the entry
//!   write that removes it, whatever the path (an update, a role change, a
//!   delete, a revocation, the expiry sweep, a context's deletion, a
//!   hand-off). The node moves each into its audit log and then deletes it
//!   ([`list_capability_removals`], [`clear_capability_removal`]), so the
//!   audit row cannot be skipped by a path and is not lost to a crash.
//!
//! Every write of an entry in this module adds, in **its own store batch**
//! ([`withdraw_in_batch`]): the removal of the rows of an entry that stops
//! holding [`Capability::ContextSecretsRelease`] (or of an entry newly given
//! it, which starts with none), the generation check, and the removal record.
//! The store applies a batch whole or not at all, so no crash leaves a row
//! behind a removal or a removal unrecorded.
//!
//! A row is written only while the entry is exactly the bytes a release was
//! authorized against ([`mark_secrets_holder`]). That and the generation check
//! close the race between a delivery and a removal from both sides. A row
//! never authorizes a release on its own: every release re-reads the entry and
//! requires the capability live.

use serde::{Deserialize, Serialize};

use super::{AclEntry, acl_key};
use crate::error::AppError;
use crate::store::{Batch, BatchOutcome, KeyspaceHandle};

/// How often a holder row is read again when another writer changed it.
const HOLDER_WRITE_ATTEMPTS: usize = 8;

/// The key head of a holder-of-record row.
pub const SECRETS_HOLDER_PREFIX: &str = "acl-secrets-holder:";
/// The key head of an entry's holder generation.
pub const HOLDER_GENERATION_PREFIX: &str = "acl-holder-gen:";
/// The key head of a capability removal not yet moved to the audit log.
pub const CAPABILITY_REMOVAL_PREFIX: &str = "acl-csr-removal:";

fn entry_prefix(entry: &str) -> String {
    format!("{SECRETS_HOLDER_PREFIX}{entry}\0")
}

fn holder_key(entry: &str, did: &str) -> String {
    format!("{}{did}", entry_prefix(entry))
}

fn generation_key(entry: &str) -> String {
    format!("{HOLDER_GENERATION_PREFIX}{entry}")
}

/// One holder of record (VTI-KEY-227, spec `04b-key-custody`) of a DID's keys, recorded **by the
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
    /// When this entry first took delivery of the DID's keys, in epoch
    /// seconds. Absent on a row written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_released_at: Option<u64>,
    /// What the holder last proved it had loaded; absent until it proves
    /// anything. A delivery proves nothing, and leaves this as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<ConfirmedKeys>,
}

/// The keys a holder of record last proved it holds (VTI-KEY-227): public
/// identifiers only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedKeys {
    /// The key ids it proved possession of.
    pub keys: Vec<String>,
    /// The digest of the bundle it loaded them from.
    pub bundle_digest: String,
    /// When this node checked the proof, in epoch seconds.
    pub at: u64,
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
            first_released_at: None,
            confirmed: None,
        }
    }
}

/// A removal of `context-secrets-release` from an entry (VTI-CTX-032), as the
/// entry write that made it recorded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CapabilityRemoval {
    /// The entry's `entryId`.
    pub entry: String,
    /// The entry's subject.
    pub subject: String,
    /// The context the entry held the capability for.
    pub context: Option<String>,
    /// Who granted the entry (its `createdBy`).
    pub granter: String,
    /// How it went: `removed` (the capability dropped from a live entry) or
    /// `entry-removed` (the entry itself went, or moved to another entry).
    pub how: String,
    /// The holder rows removed with it, by DID.
    pub held: Vec<String>,
    /// When, in epoch seconds.
    pub at: u64,
}

/// Record `holder`, only while the row of its entry's subject is still exactly
/// `entry_bytes`: the entry the release was authorized against. `Ok(false)`
/// when the entry changed or went meanwhile; nothing is written, and the
/// release is refused. Written before the keys leave (VTI-CTX-035). Changes
/// the entry's holder generation in the same batch.
///
/// A row already there keeps its first release and what the holder last
/// proved: a repeated delivery is neither a first one nor a proof. Read and
/// written compare-and-set, so a proof recorded meanwhile is not lost.
pub async fn mark_secrets_holder(
    acl: &KeyspaceHandle,
    holder: &SecretsHolder,
    entry_bytes: Vec<u8>,
) -> Result<bool, AppError> {
    let key = holder_key(&holder.entry, &holder.did);
    for _ in 0..HOLDER_WRITE_ATTEMPTS {
        let previous = acl.get_raw(key.clone()).await?;
        let mut row = holder.clone();
        match &previous {
            // An unreadable row is replaced: a delivery is about to happen,
            // and it must be on record whatever the old row said.
            Some(raw) => {
                if let Ok(old) = serde_json::from_slice::<SecretsHolder>(raw) {
                    row.first_released_at = old.first_released_at;
                    row.confirmed = old.confirmed;
                }
            }
            None => row.first_released_at = Some(super::now_epoch()),
        }
        let mut batch = Batch::new();
        batch.require_unchanged(acl_key(&holder.subject), entry_bytes.clone());
        match previous {
            Some(raw) => batch.require_unchanged(key.clone(), raw),
            None => batch.require_absent(key.clone()),
        };
        batch.insert(key.clone(), &row)?;
        batch.insert_raw(
            generation_key(&holder.entry),
            uuid::Uuid::new_v4().to_string().into_bytes(),
        );
        match acl.apply_batch(batch).await? {
            BatchOutcome::Applied => {
                crate::integrity::reseal_if_active().await?; // P0.2a
                return Ok(true);
            }
            // The entry itself changed: nothing is released on it.
            BatchOutcome::Refused { check: 0 } => return Ok(false),
            BatchOutcome::Refused { .. } => {}
        }
    }
    Err(AppError::Conflict(format!(
        "the holder-of-record row of entry {} kept changing; try again",
        holder.entry
    )))
}

/// Record what the holder `entry` proved it holds of `did`'s keys. The caller
/// has checked the proof. `Ok(false)`, writing nothing, when `entry` is not a
/// holder of record of `did` (its row went with the entry or the capability,
/// VTI-CTX-032): a proof never makes a holder. An older proof never replaces
/// a newer one.
pub async fn confirm_secrets_holder(
    acl: &KeyspaceHandle,
    did: &str,
    entry: &str,
    confirmed: &ConfirmedKeys,
) -> Result<bool, AppError> {
    let key = holder_key(entry, did);
    for _ in 0..HOLDER_WRITE_ATTEMPTS {
        let Some(raw) = acl.get_raw(key.clone()).await? else {
            return Ok(false);
        };
        let mut row: SecretsHolder = serde_json::from_slice(&raw)?;
        if row.confirmed.as_ref().is_some_and(|c| c.at > confirmed.at) {
            return Ok(true);
        }
        row.confirmed = Some(confirmed.clone());
        let mut batch = Batch::new();
        batch.require_unchanged(key.clone(), raw);
        batch.insert(key.clone(), &row)?;
        if acl.apply_batch(batch).await?.is_applied() {
            crate::integrity::reseal_if_active().await?;
            return Ok(true);
        }
    }
    Err(AppError::Conflict(format!(
        "the holder-of-record row of entry {entry} kept changing; try again"
    )))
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
        batch.remove(generation_key(entry));
        acl.apply_batch(batch).await?;
        crate::integrity::reseal_if_active().await?;
    }
    Ok(dids)
}

/// Every capability removal not yet moved to the audit log, with its key. An
/// unreadable row is returned as `Err` beside its key, never skipped.
pub async fn list_capability_removals(
    acl: &KeyspaceHandle,
) -> Result<Vec<(Vec<u8>, Result<CapabilityRemoval, String>)>, AppError> {
    Ok(acl
        .prefix_iter_raw(CAPABILITY_REMOVAL_PREFIX)
        .await?
        .into_iter()
        .map(|(key, raw)| {
            let read = serde_json::from_slice(&raw).map_err(|e| e.to_string());
            (key, read)
        })
        .collect())
}

/// Delete a capability removal once its audit row is written.
pub async fn clear_capability_removal(acl: &KeyspaceHandle, key: Vec<u8>) -> Result<(), AppError> {
    let mut batch = Batch::new();
    batch.remove(key);
    acl.apply_batch(batch).await?;
    crate::integrity::reseal_if_active().await
}

fn holds(entry: Option<&AclEntry>) -> bool {
    entry.is_some_and(super::holds_release_capability)
}

/// What [`withdraw_in_batch`] added to a batch.
#[derive(Debug, Default)]
pub(super) struct Withdrawal {
    /// The holder rows removed, for [`alert_withdrawn`] once the batch applies.
    pub removed: Vec<SecretsHolder>,
    /// The indices of the generation checks it added: a batch refused on one
    /// of these lost a race with a delivery, and is read and tried again.
    pub checks: std::ops::Range<usize>,
}

impl Withdrawal {
    /// Whether a batch refused on check `check` lost the race with a mark.
    pub fn lost_race(&self, check: usize) -> bool {
        self.checks.contains(&check)
    }
}

/// Add to `batch` what VTI-CTX-032 requires when the row of an entry goes from
/// `previous` to `next` (`None`: absent).
///
/// Rows are kept only when both sides hold the capability under one
/// `entryId` (a rotation, or a change that keeps the capability). Otherwise
/// every row of either side's `entryId` goes, under that entry's holder
/// generation as read: the capability or the entry removed, or the
/// capability newly held, which must start with none. Where `previous` held
/// the capability and `next` does not hold it under the same `entryId`, a
/// [`CapabilityRemoval`] is written too — whether or not the entry ever
/// released anything. Nothing is read when neither side holds the
/// capability, which is every write but a few.
pub(super) async fn withdraw_in_batch(
    acl: &KeyspaceHandle,
    batch: &mut Batch,
    previous: Option<&AclEntry>,
    next: Option<&AclEntry>,
) -> Result<Withdrawal, AppError> {
    let first = batch.checks.len();
    let mut out = Withdrawal {
        removed: Vec::new(),
        checks: first..first,
    };
    if !holds(previous) && !holds(next) {
        return Ok(out);
    }
    let id = |e: Option<&AclEntry>| e.and_then(|e| e.entry_id.clone());
    let (p, n) = (id(previous), id(next));
    if holds(previous) && holds(next) && p.is_some() && p == n {
        return Ok(out);
    }
    let mut ids: Vec<String> = p.clone().into_iter().chain(n).collect();
    ids.dedup();
    for entry in &ids {
        let generation = generation_key(entry);
        match acl.get_raw(generation.clone()).await? {
            Some(bytes) => batch.require_unchanged(generation.clone(), bytes),
            None => batch.require_absent(generation.clone()),
        };
        let mut any = false;
        for (key, raw) in acl.prefix_iter_raw(entry_prefix(entry)).await? {
            out.removed.push(
                serde_json::from_slice(&raw)
                    .unwrap_or_else(|_| SecretsHolder::new(entry.clone(), "", "")),
            );
            batch.remove(key);
            any = true;
        }
        if any {
            batch.remove(generation);
        }
    }
    out.checks = first..batch.checks.len();
    if let Some(previous) = previous.filter(|_| holds(previous)) {
        let how = if next.is_some() && id(next) == p {
            "removed"
        } else {
            "entry-removed"
        };
        let held: Vec<String> = out
            .removed
            .iter()
            .filter(|h| Some(&h.entry) == p.as_ref())
            .map(|h| h.did.clone())
            .collect();
        let removal = CapabilityRemoval {
            entry: p.clone().unwrap_or_default(),
            subject: previous.did.clone(),
            context: previous.allowed_contexts.first().cloned(),
            granter: previous.created_by.clone(),
            how: how.to_string(),
            held,
            at: super::now_epoch(),
        };
        batch.insert(
            format!("{CAPABILITY_REMOVAL_PREFIX}{}", uuid::Uuid::new_v4()),
            &removal,
        )?;
    }
    Ok(out)
}

/// Alert on rows an applied entry write removed: the keys released through
/// them are still out, and should be rotated (VTI-CTX-032).
pub(super) fn alert_withdrawn(w: &Withdrawal) {
    for h in &w.removed {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{Capability, Role};
    use crate::store::Store;

    async fn acl() -> (Store, KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&crate::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let ks = store.keyspace("acl").unwrap();
        (store, ks, dir)
    }

    fn holder_entry() -> AclEntry {
        let mut e = AclEntry::new("did:key:zHolder", Role::Initiator, "did:key:zRoot")
            .with_contexts(vec!["ctx".into()])
            .with_capabilities(vec![Capability::ContextSecretsRelease]);
        e.entry_id = Some("entry-1".into());
        e
    }

    /// A repeated delivery keeps the first release and the last proof; a proof
    /// needs a row, never goes back in time, and goes with the row.
    #[tokio::test]
    async fn a_delivery_keeps_what_the_holder_proved() {
        let (_store, ks, _dir) = acl().await;
        let entry = holder_entry();
        crate::acl::store_acl_entry(&ks, &entry).await.unwrap();
        let bytes = || async {
            crate::acl::get_acl_entry_with_bytes(&ks, &entry.did)
                .await
                .unwrap()
                .unwrap()
                .1
        };
        let did = "did:webvh:scid:example.org";
        let proof = |at| ConfirmedKeys {
            keys: vec![format!("{did}#key-1")],
            bundle_digest: format!("digest-{at}"),
            at,
        };
        assert!(
            !confirm_secrets_holder(&ks, did, "entry-1", &proof(5))
                .await
                .unwrap(),
            "a proof makes no holder"
        );

        let holder = SecretsHolder::new("entry-1", &entry.did, did);
        assert!(
            mark_secrets_holder(&ks, &holder, bytes().await)
                .await
                .unwrap()
        );
        let first = secrets_holders(&ks, did).await.unwrap().remove(0);
        assert!(first.first_released_at.is_some());
        assert_eq!(first.confirmed, None);

        assert!(
            confirm_secrets_holder(&ks, did, "entry-1", &proof(9))
                .await
                .unwrap()
        );
        assert!(
            confirm_secrets_holder(&ks, did, "entry-1", &proof(7))
                .await
                .unwrap()
        );
        assert!(
            mark_secrets_holder(&ks, &holder, bytes().await)
                .await
                .unwrap()
        );
        let row = secrets_holders(&ks, did).await.unwrap().remove(0);
        assert_eq!(row.confirmed, Some(proof(9)));
        assert_eq!(row.first_released_at, first.first_released_at);

        assert!(
            !mark_secrets_holder(&ks, &holder, b"another entry".to_vec())
                .await
                .unwrap(),
            "an entry changed since the decision takes nothing"
        );
        remove_secrets_holders_of_entry(&ks, "entry-1")
            .await
            .unwrap();
        assert!(
            !confirm_secrets_holder(&ks, did, "entry-1", &proof(10))
                .await
                .unwrap()
        );
    }

    /// A row written before the proof was recorded still reads.
    #[test]
    fn an_older_row_reads() {
        let row: SecretsHolder =
            serde_json::from_str(r#"{"entry":"e","subject":"s","did":"d"}"#).unwrap();
        assert_eq!(row, SecretsHolder::new("e", "s", "d"));
    }

    /// A delivery's mark landing between an entry write's scan and its commit
    /// refuses that write (the generation check), so the write is read again
    /// and takes the new row with it: no row outlives the removal.
    #[tokio::test]
    async fn a_mark_between_a_removals_scan_and_its_commit_refuses_the_removal() {
        let (_s, ks, _d) = acl().await;
        let entry = holder_entry();
        crate::acl::store_acl_entry(&ks, &entry).await.unwrap();
        let (_, bytes) = crate::acl::get_acl_entry_with_bytes(&ks, &entry.did)
            .await
            .unwrap()
            .unwrap();

        // The removal's batch, built (scan done) but not yet applied.
        let mut batch = Batch::new();
        batch.require_unchanged(acl_key(&entry.did), bytes.clone());
        batch.remove(acl_key(&entry.did));
        let w = withdraw_in_batch(&ks, &mut batch, Some(&entry), None)
            .await
            .unwrap();
        assert!(w.removed.is_empty());

        // The mark lands meanwhile: the entry is still exactly as read.
        let holder = SecretsHolder::new("entry-1", &entry.did, "did:webvh:x:example.org");
        assert!(mark_secrets_holder(&ks, &holder, bytes).await.unwrap());

        match ks.apply_batch(batch).await.unwrap() {
            BatchOutcome::Refused { check } => assert!(w.lost_race(check), "{check}"),
            BatchOutcome::Applied => panic!("the removal must lose the race"),
        }
        // Read again, the removal takes the row with it.
        crate::acl::delete_acl_entry(&ks, &entry.did).await.unwrap();
        assert!(list_secrets_holders(&ks).await.unwrap().is_empty());
        let removals = list_capability_removals(&ks).await.unwrap();
        assert_eq!(removals.len(), 1);
        let r = removals[0].1.as_ref().unwrap();
        assert_eq!(r.entry, "entry-1");
        assert_eq!(r.how, "entry-removed");
        assert_eq!(r.held, vec!["did:webvh:x:example.org".to_string()]);
    }

    /// A removal is recorded even for an entry that never released anything,
    /// and a rotation (same `entryId`, capability kept) records none.
    #[tokio::test]
    async fn every_removal_is_recorded_and_a_rotation_is_not_one() {
        let (_s, ks, _d) = acl().await;
        let entry = holder_entry();
        crate::acl::store_acl_entry(&ks, &entry).await.unwrap();
        let mut dropped = entry.clone();
        dropped.capabilities.clear();
        crate::acl::store_acl_entry(&ks, &dropped).await.unwrap();
        let removals = list_capability_removals(&ks).await.unwrap();
        assert_eq!(removals.len(), 1);
        assert_eq!(removals[0].1.as_ref().unwrap().how, "removed");
        clear_capability_removal(&ks, removals[0].0.clone())
            .await
            .unwrap();

        crate::acl::store_acl_entry(&ks, &entry).await.unwrap();
        let mut rotated = entry.clone();
        rotated.did = "did:key:zRotated".into();
        let (_, bytes) = crate::acl::get_acl_entry_with_bytes(&ks, &entry.did)
            .await
            .unwrap()
            .unwrap();
        crate::acl::move_acl_entry_if_unchanged(&ks, &entry.did, bytes, &rotated)
            .await
            .unwrap();
        assert!(list_capability_removals(&ks).await.unwrap().is_empty());
    }
}
