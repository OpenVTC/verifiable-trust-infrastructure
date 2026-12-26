//! Revocation records (VTI-ACL-083 – VTI-ACL-089).
//!
//! Revoking an entry used to delete it and keep nothing, so a revoked key
//! could be enrolled again — by a grant or a rotation — and the node could not tell it from a key minted a moment
//! earlier (#3248). A revocation now writes a record in the same store batch
//! that removes the entry, and every write that would give the subject an
//! entry reaching the revoked scope is refused with
//! [`AppError::SubjectRevoked`]. The record is removed only by a lift
//! ([`lift_revocation_record_if_unchanged`]), which is its own, audited
//! operation.
//!
//! # Scope
//!
//! A record bars what the revoked entry *reached* ([`Reach`]): the contexts
//! its act and approve scopes named, or everything where either was
//! unrestricted or neither named a context. Not the whole node: a caller may
//! revoke an entry only where it administers every context the entry
//! reaches, so a record of that reach binds only where the revoker already
//! had authority, and a context administrator cannot bar an identifier from
//! contexts it does not administer by enrolling and revoking it.
//!
//! # Which removals are revocations
//!
//! Only the revoke operation's (the online `acl` delete and the offline
//! `vta acl delete`). A rotation moves the grant to an identifier
//! the holder chose; an expiry, a context deletion, or a writer undoing its
//! own incomplete write withdraws nothing anyone decided to withdraw, and
//! neither does the lapse of an unrotated bootstrap entry at its `claimBy`
//! deadline (VTI-ACL-083). Those
//! keep calling [`super::delete_acl_entry_if_unchanged`] and write no record.
//!
//! # Storage
//!
//! `acl-revoked:<DID>` in the ACL keyspace, beside the entries, so every
//! backup and restore of the keyspace carries the records with them
//! (VTI-ACL-085), and every conditional write of an entry can require the
//! subject's record unchanged in the same batch.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::{AclEntry, ActScope, ApproveScope, BoundRow, acl_key};
use crate::error::AppError;
use crate::store::{Batch, KeyspaceHandle};

/// The key head of a revocation record. Deliberately not under `acl:`, so
/// every reader that iterates entries by that prefix never sees a record.
pub const REVOCATION_PREFIX: &str = "acl-revoked:";

pub(super) fn revocation_key(did: &str) -> String {
    format!("{REVOCATION_PREFIX}{did}")
}

/// Where an entry reaches, or where a record bars (VTI-ACL-084).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "contexts")]
pub enum Reach {
    /// Every context, and anything not expressed over contexts.
    All,
    /// These contexts and their subtrees. Never empty: an empty set is
    /// [`Reach::All`], because an entry that names no context holds authority
    /// that is not expressed over contexts at all.
    Contexts(BTreeSet<String>),
}

impl Reach {
    /// The reach of `entry`: `All` where its act or approve scope is
    /// unrestricted, or where neither names a context; otherwise every
    /// context the two name.
    pub fn of_entry(entry: &AclEntry) -> Reach {
        let act = entry.act_scope();
        if matches!(act, ActScope::All) || matches!(entry.approve_scope, ApproveScope::All) {
            return Reach::All;
        }
        let mut contexts: BTreeSet<String> = act.named_contexts().iter().cloned().collect();
        if let ApproveScope::Contexts(cs) = &entry.approve_scope {
            contexts.extend(cs.iter().cloned());
        }
        contexts.retain(|c| !c.is_empty());
        if contexts.is_empty() {
            Reach::All
        } else {
            Reach::Contexts(contexts)
        }
    }

    /// Whether the two share any context: either is `All`, or a context of
    /// one is the same as, an ancestor of, or a descendant of a context of
    /// the other (segment-aware).
    pub fn overlaps(&self, other: &Reach) -> bool {
        match (self, other) {
            (Reach::All, _) | (_, Reach::All) => true,
            (Reach::Contexts(a), Reach::Contexts(b)) => a.iter().any(|x| {
                b.iter()
                    .any(|y| is_ancestor_or_self(x, y) || is_ancestor_or_self(y, x))
            }),
        }
    }

    /// Whether every context of `self` lies within `other`.
    pub fn within(&self, other: &Reach) -> bool {
        match (self, other) {
            (_, Reach::All) => true,
            (Reach::All, Reach::Contexts(_)) => false,
            (Reach::Contexts(a), Reach::Contexts(b)) => a
                .iter()
                .all(|x| b.iter().any(|y| is_ancestor_or_self(y, x))),
        }
    }

    /// The union of the two: `All` absorbs; context sets are joined.
    pub fn union(&self, other: &Reach) -> Reach {
        match (self, other) {
            (Reach::All, _) | (_, Reach::All) => Reach::All,
            (Reach::Contexts(a), Reach::Contexts(b)) => {
                Reach::Contexts(a.union(b).cloned().collect())
            }
        }
    }

    /// Whether an act scope covers all of it (unrestricted act scope where it
    /// is `All`). The authority a lift needs (VTI-ACL-087).
    pub fn covered_by(&self, act: &ActScope) -> bool {
        match (self, act) {
            (_, ActScope::All) => true,
            (Reach::All, _) => false,
            (Reach::Contexts(cs), act) => cs.iter().all(|c| act.covers(c)),
        }
    }

    /// Whether an act scope reaches any part of it — what a caller must hold
    /// for a record to be disclosed to it at all.
    pub fn touched_by(&self, act: &ActScope) -> bool {
        match act {
            ActScope::None => false,
            ActScope::All => true,
            ActScope::Contexts(cs) => self.overlaps(&Reach::Contexts(cs.iter().cloned().collect())),
        }
    }
}

impl std::fmt::Display for Reach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reach::All => f.write_str("all"),
            Reach::Contexts(cs) => {
                let list: Vec<&str> = cs.iter().map(String::as_str).collect();
                write!(f, "{}", list.join(", "))
            }
        }
    }
}

fn is_ancestor_or_self(ancestor: &str, descendant: &str) -> bool {
    vta_sdk::context_path::is_ancestor_or_self(ancestor, descendant)
}

/// One revocation of the subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEvent {
    /// The revoking caller — a DID, or `cli:<channel>` for an offline writer.
    pub revoked_by: String,
    /// Unix seconds.
    pub revoked_at: u64,
    /// The reach of the entry this revocation removed.
    pub scope: Reach,
}

/// What a node keeps of a revoked subject (VTI-ACL-083).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    /// The revoked subject.
    pub subject: String,
    /// The union of every revocation's scope. Widened by a later revocation,
    /// never narrowed.
    pub scope: Reach,
    /// Every revocation folded into `scope`, oldest first.
    pub revocations: Vec<RevocationEvent>,
}

impl RevocationRecord {
    /// Whether this record refuses giving its subject `entry`, when the
    /// subject held `previous` before the write (`None` for a create or a
    /// move to the subject).
    ///
    /// A write is refused where the new entry reaches into the revoked scope,
    /// unless it stays within what the subject already held: a change that
    /// widens nothing has nothing to refuse (VTI-ACL-086 bars a widening, not
    /// an unrelated amendment of an entry the node already holds).
    pub fn bars(&self, entry: &AclEntry, previous: Option<&AclEntry>) -> bool {
        let reach = Reach::of_entry(entry);
        if !reach.overlaps(&self.scope) {
            return false;
        }
        match previous {
            None => true,
            Some(prev) => !reach.within(&Reach::of_entry(prev)),
        }
    }
}

/// The refusal of a write a record bars. Names neither the revoked scope, nor
/// the revoker, nor the time (VTI-ACL-086).
pub fn subject_revoked(did: &str) -> AppError {
    AppError::SubjectRevoked(format!(
        "{did} was revoked within the scope this write would give it, and a revocation record \
         bars it (VTI-ACL-086). Mint a new identifier; only an administrator's separate, audited \
         lift of the record clears it (VTI-ACL-087)"
    ))
}

/// The subject's revocation record, if it has one.
pub async fn get_revocation_record(
    acl: &KeyspaceHandle,
    did: &str,
) -> Result<Option<RevocationRecord>, AppError> {
    Ok(get_revocation_record_with_bytes(acl, did)
        .await?
        .map(|(r, _)| r))
}

/// The subject's revocation record with the bytes it is stored as, for a
/// conditional write bound to it.
pub async fn get_revocation_record_with_bytes(
    acl: &KeyspaceHandle,
    did: &str,
) -> Result<Option<(RevocationRecord, Vec<u8>)>, AppError> {
    match acl.get_raw(revocation_key(did)).await? {
        // An unreadable record fails closed: the error, not "no record".
        Some(bytes) => Ok(Some((serde_json::from_slice(&bytes)?, bytes))),
        None => Ok(None),
    }
}

/// Every revocation record. An unreadable row is an error, not skipped: a
/// listing an operator decides a lift from must not silently omit one.
pub async fn list_revocation_records(
    acl: &KeyspaceHandle,
) -> Result<Vec<RevocationRecord>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in acl.prefix_iter_raw(REVOCATION_PREFIX).await? {
        out.push(serde_json::from_slice(&raw)?);
    }
    Ok(out)
}

/// The record's state, as read, as a precondition on `batch`: unchanged where
/// it existed, still absent where it did not.
pub(super) fn require_record_as_read(batch: &mut Batch, did: &str, read: Option<Vec<u8>>) {
    match read {
        Some(bytes) => batch.require_unchanged(revocation_key(did), bytes),
        None => batch.require_absent(revocation_key(did)),
    };
}

/// Add to `batch` the write or widening of `did`'s revocation record for the
/// removal of `entry` by `revoked_by` (VTI-ACL-083), with the record as read
/// required unchanged (or still absent), so a revocation landing meanwhile
/// refuses the batch rather than being narrowed by it.
pub(super) async fn revocation_into_batch(
    acl: &KeyspaceHandle,
    batch: &mut Batch,
    did: &str,
    entry: &AclEntry,
    revoked_by: &str,
) -> Result<(), AppError> {
    let scope = Reach::of_entry(entry);
    let existing = get_revocation_record_with_bytes(acl, did).await?;
    let event = RevocationEvent {
        revoked_by: revoked_by.to_string(),
        revoked_at: super::now_epoch(),
        scope: scope.clone(),
    };
    let (record, read) = match existing {
        Some((mut record, bytes)) => {
            record.scope = record.scope.union(&scope);
            record.revocations.push(event);
            (record, Some(bytes))
        }
        None => (
            RevocationRecord {
                subject: did.to_string(),
                scope,
                revocations: vec![event],
            },
            None,
        ),
    };
    require_record_as_read(batch, did, read);
    batch.insert(revocation_key(did), &record)?;
    Ok(())
}

/// Revoke `did`'s entry: remove it only while it still holds exactly
/// `expected` (and `bound` is unchanged), and write or widen the subject's
/// revocation record in the same batch (VTI-ACL-083). `Ok(false)` when the
/// entry, the bound row, the record or any dependant changed meanwhile;
/// nothing is written, and the caller re-reads and retries. Nothing is removed
/// without the record.
///
/// A revocation is a departure (VTI-ACL-074): every dependant of the entry —
/// the entries and `sign-attestation` grants it wrote — is **suspended** in the
/// same batch, with the cause `revoked` (VTI-ACL-075 item 2). A caller that
/// must let the revoker state a disposition, or name an adopting entry, uses
/// [`super::depart_acl_entry_if_unchanged`] instead (VTI-ACL-076).
pub async fn revoke_acl_entry_if_unchanged(
    acl: &KeyspaceHandle,
    did: &str,
    expected: Vec<u8>,
    bound: BoundRow<'_>,
    revoked_by: &str,
) -> Result<bool, AppError> {
    let departure = super::Departure::revocation(did, expected, revoked_by);
    let departure = super::Departure { bound, ..departure };
    Ok(
        super::depart_acl_entry_if_unchanged(acl, departure, |_, _| false)
            .await?
            .is_some(),
    )
}

/// Remove `did`'s revocation record, only while it is still exactly
/// `expected` — the bytes the lift was decided on, so a record widened by a
/// revocation made meanwhile is not lifted by a decision that never saw the
/// widening (VTI-ACL-087). `Ok(false)` when it changed or went; nothing is
/// removed. Writes no entry (VTI-ACL-088).
///
/// The caller decides the lift (authority, the subject not lifting itself)
/// and records it in the audit log *before* calling this.
pub async fn lift_revocation_record_if_unchanged(
    acl: &KeyspaceHandle,
    did: &str,
    expected: Vec<u8>,
) -> Result<bool, AppError> {
    let key = revocation_key(did);
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), expected);
    batch.remove(key);
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(false);
    }
    crate::integrity::reseal_if_active().await?;
    Ok(true)
}

/// Undo a revocation this process just made, when its audit row could not be
/// written (an offline writer's `audit_or_undo`): put `entry` back and the
/// record back to `record_before` (`None`: no record), in one batch, only
/// while the entry is still absent and the record is still `record_written`.
/// `Ok(false)` when something else has changed either since; nothing is
/// written then, and the operator is told to look.
pub async fn undo_revocation(
    acl: &KeyspaceHandle,
    entry: &AclEntry,
    record_before: Option<Vec<u8>>,
    record_written: Vec<u8>,
) -> Result<bool, AppError> {
    let mut batch = Batch::new();
    batch.require_absent(acl_key(&entry.did));
    batch.require_unchanged(revocation_key(&entry.did), record_written);
    match record_before {
        Some(bytes) => batch.insert_raw(revocation_key(&entry.did), bytes),
        None => batch.remove(revocation_key(&entry.did)),
    };
    batch.insert(acl_key(&entry.did), entry)?;
    let withdrawn =
        super::secrets_holder::withdraw_in_batch(acl, &mut batch, None, Some(entry)).await?;
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(false);
    }
    super::secrets_holder::alert_withdrawn(&withdrawn);
    crate::integrity::reseal_if_active().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Role;

    fn ctxs(cs: &[&str]) -> Reach {
        Reach::Contexts(cs.iter().map(|c| c.to_string()).collect())
    }

    fn entry(role: Role, contexts: &[&str]) -> AclEntry {
        AclEntry::new("did:key:zS", role, "test")
            .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
    }

    #[test]
    fn reach_is_all_for_unrestricted_and_for_no_context() {
        assert_eq!(Reach::of_entry(&entry(Role::Admin, &[])), Reach::All);
        // Acts nowhere and approves nowhere: authority not expressed over
        // contexts, so the record bars everywhere (VTI-ACL-084).
        assert_eq!(Reach::of_entry(&entry(Role::Reader, &[])), Reach::All);
        let approver = entry(Role::Reader, &[]).with_approve_scope(ApproveScope::All);
        assert_eq!(Reach::of_entry(&approver), Reach::All);
    }

    #[test]
    fn reach_joins_act_and_approve_contexts() {
        let e = entry(Role::Admin, &["acme/eng"])
            .with_approve_scope(ApproveScope::Contexts(vec!["acme/ops".into()]));
        assert_eq!(Reach::of_entry(&e), ctxs(&["acme/eng", "acme/ops"]));
    }

    #[test]
    fn overlap_is_segment_aware_in_both_directions() {
        let eng = ctxs(&["acme/eng"]);
        assert!(eng.overlaps(&ctxs(&["acme/eng"])));
        assert!(eng.overlaps(&ctxs(&["acme/eng/team-a"])));
        assert!(eng.overlaps(&ctxs(&["acme"])));
        assert!(!eng.overlaps(&ctxs(&["acme/engineering"])));
        assert!(!eng.overlaps(&ctxs(&["acme/ops"])));
        assert!(eng.overlaps(&Reach::All));
        assert!(Reach::All.overlaps(&eng));
    }

    #[test]
    fn within_and_union() {
        assert!(ctxs(&["acme/eng/a"]).within(&ctxs(&["acme/eng"])));
        assert!(!ctxs(&["acme"]).within(&ctxs(&["acme/eng"])));
        assert!(!Reach::All.within(&ctxs(&["acme"])));
        assert!(ctxs(&["x"]).within(&Reach::All));
        assert_eq!(ctxs(&["a"]).union(&ctxs(&["b"])), ctxs(&["a", "b"]));
        assert_eq!(ctxs(&["a"]).union(&Reach::All), Reach::All);
    }

    #[test]
    fn covered_and_touched_by_an_act_scope() {
        let rec = ctxs(&["acme/eng", "acme/ops"]);
        assert!(rec.covered_by(&ActScope::All));
        assert!(rec.covered_by(&ActScope::Contexts(vec!["acme".into()])));
        assert!(!rec.covered_by(&ActScope::Contexts(vec!["acme/eng".into()])));
        assert!(rec.touched_by(&ActScope::Contexts(vec!["acme/eng".into()])));
        assert!(!rec.touched_by(&ActScope::Contexts(vec!["other".into()])));
        assert!(!Reach::All.covered_by(&ActScope::Contexts(vec!["acme".into()])));
        assert!(!rec.touched_by(&ActScope::None));
    }

    #[test]
    fn a_record_bars_a_widening_but_not_an_amendment_within_the_old_reach() {
        let record = RevocationRecord {
            subject: "did:key:zS".into(),
            scope: ctxs(&["acme/eng"]),
            revocations: vec![],
        };
        let in_eng = entry(Role::Admin, &["acme/eng"]);
        let in_ops = entry(Role::Admin, &["acme/ops"]);
        let both = entry(Role::Admin, &["acme/ops", "acme/eng"]);
        // A create or move into the revoked scope.
        assert!(record.bars(&in_eng, None));
        // Unrelated scope: allowed.
        assert!(!record.bars(&in_ops, None));
        // Widening an unrelated entry back into the revoked scope.
        assert!(record.bars(&both, Some(&in_ops)));
        // An amendment that stays within what was held is not a widening.
        assert!(!record.bars(&in_ops, Some(&in_ops)));
        // A widening to unrestricted reaches the revoked scope.
        assert!(record.bars(&entry(Role::Admin, &[]), Some(&in_ops)));
    }

    // ── storage: the record, the refusal and the lift ────────────────────

    use crate::acl::{
        CreateRefused, create_acl_entry_if_absent, get_acl_entry, get_acl_entry_with_bytes,
        move_acl_entry_if_unchanged, replace_acl_entry_if_unchanged, store_acl_entry,
    };
    use crate::config::StoreConfig;
    use crate::store::{MoveOutcome, Store};

    fn temp_store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        (store, dir)
    }

    fn admin_of(did: &str, contexts: &[&str]) -> AclEntry {
        AclEntry::new(did, Role::Admin, "did:key:zSetup")
            .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
    }

    async fn revoke(ks: &KeyspaceHandle, did: &str) {
        let (_, bytes) = get_acl_entry_with_bytes(ks, did).await.unwrap().unwrap();
        assert!(
            revoke_acl_entry_if_unchanged(ks, did, bytes, None, "did:key:zRevoker")
                .await
                .unwrap()
        );
    }

    fn is_subject_revoked<T: std::fmt::Debug>(r: Result<T, AppError>) -> bool {
        matches!(r, Err(AppError::SubjectRevoked(_)))
    }

    /// VTI-ACL-083: the entry goes and the record arrives in one write.
    #[tokio::test]
    async fn vti_acl_083_a_revocation_removes_the_entry_and_writes_the_record() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng"]))
            .await
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        assert!(get_acl_entry(&ks, "did:key:zS").await.unwrap().is_none());
        let record = get_revocation_record(&ks, "did:key:zS")
            .await
            .unwrap()
            .expect("record");
        assert_eq!(record.scope, ctxs(&["acme/eng"]));
        assert_eq!(record.revocations.len(), 1);
        assert_eq!(record.revocations[0].revoked_by, "did:key:zRevoker");
        // Records are not entries: no `acl:` listing sees them.
        assert!(crate::acl::list_acl_entries(&ks).await.unwrap().is_empty());
        assert_eq!(list_revocation_records(&ks).await.unwrap().len(), 1);
    }

    /// A revocation bound to an entry that changed since it was read removes
    /// nothing and writes no record.
    #[tokio::test]
    async fn a_stale_revocation_writes_nothing() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng"]))
            .await
            .unwrap();
        let (_, stale) = get_acl_entry_with_bytes(&ks, "did:key:zS")
            .await
            .unwrap()
            .unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng", "acme/ops"]))
            .await
            .unwrap();
        assert!(
            !revoke_acl_entry_if_unchanged(&ks, "did:key:zS", stale, None, "x")
                .await
                .unwrap()
        );
        assert!(get_acl_entry(&ks, "did:key:zS").await.unwrap().is_some());
        assert!(
            get_revocation_record(&ks, "did:key:zS")
                .await
                .unwrap()
                .is_none()
        );
    }

    /// VTI-ACL-083: a second revocation widens the record, never narrows it.
    #[tokio::test]
    async fn vti_acl_083_a_second_revocation_widens_the_record() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng"]))
            .await
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        // Enrolled again in an unrelated context — allowed — then revoked there.
        create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", &["acme/ops"]), None)
            .await
            .unwrap()
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        let record = get_revocation_record(&ks, "did:key:zS")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.scope, ctxs(&["acme/eng", "acme/ops"]));
        assert_eq!(record.revocations.len(), 2);
    }

    /// VTI-ACL-086, create: refused in the revoked scope, its ancestors and
    /// descendants, and unrestricted; allowed in an unrelated context.
    #[tokio::test]
    async fn vti_acl_086_a_create_in_the_revoked_scope_is_refused() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng"]))
            .await
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        for contexts in [&["acme/eng"][..], &["acme/eng/team-a"], &["acme"], &[]] {
            let r = create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", contexts), None).await;
            assert!(is_subject_revoked(r), "{contexts:?}");
        }
        assert!(get_acl_entry(&ks, "did:key:zS").await.unwrap().is_none());
        create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", &["acme/ops"]), None)
            .await
            .unwrap()
            .expect("an unrelated context is not barred");
    }

    /// The live-entry conflict is unchanged: a subject that holds an entry is
    /// still `Exists`, record or not.
    #[tokio::test]
    async fn a_live_entry_is_still_a_conflict_not_a_revocation() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng"]))
            .await
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/ops"]))
            .await
            .unwrap();
        assert_eq!(
            create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", &["acme/eng"]), None)
                .await
                .unwrap(),
            Err(CreateRefused::Exists)
        );
        // And a move onto it is `TargetExists`.
        store_acl_entry(&ks, &admin_of("did:key:zOld", &["acme/eng"]))
            .await
            .unwrap();
        let (_, old) = get_acl_entry_with_bytes(&ks, "did:key:zOld")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            move_acl_entry_if_unchanged(
                &ks,
                "did:key:zOld",
                old,
                &admin_of("did:key:zS", &["acme/eng"])
            )
            .await
            .unwrap(),
            MoveOutcome::TargetExists
        );
    }

    /// VTI-ACL-086, move: a rotation onto a revoked subject is
    /// refused and the source entry stays authoritative.
    #[tokio::test]
    async fn vti_acl_086_a_move_onto_a_revoked_subject_is_refused() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zRevoked", &["acme/eng"]))
            .await
            .unwrap();
        revoke(&ks, "did:key:zRevoked").await;
        store_acl_entry(&ks, &admin_of("did:key:zBootstrap", &["acme/eng"]))
            .await
            .unwrap();
        let (_, bytes) = get_acl_entry_with_bytes(&ks, "did:key:zBootstrap")
            .await
            .unwrap()
            .unwrap();
        let r = move_acl_entry_if_unchanged(
            &ks,
            "did:key:zBootstrap",
            bytes.clone(),
            &admin_of("did:key:zRevoked", &["acme/eng"]),
        )
        .await;
        assert!(is_subject_revoked(r));
        assert!(
            get_acl_entry(&ks, "did:key:zBootstrap")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            get_acl_entry(&ks, "did:key:zRevoked")
                .await
                .unwrap()
                .is_none()
        );
        // A fresh successor moves as before.
        assert_eq!(
            move_acl_entry_if_unchanged(
                &ks,
                "did:key:zBootstrap",
                bytes,
                &admin_of("did:key:zFresh", &["acme/eng"]),
            )
            .await
            .unwrap(),
            MoveOutcome::Moved
        );
    }

    /// VTI-ACL-086, update: widening an unrelated entry back into the revoked
    /// scope is refused; an amendment within its reach is not.
    #[tokio::test]
    async fn vti_acl_086_an_update_widening_into_the_revoked_scope_is_refused() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng"]))
            .await
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", &["acme/ops"]), None)
            .await
            .unwrap()
            .unwrap();
        let (_, bytes) = get_acl_entry_with_bytes(&ks, "did:key:zS")
            .await
            .unwrap()
            .unwrap();
        let widened = admin_of("did:key:zS", &["acme/ops", "acme/eng"]);
        assert!(is_subject_revoked(
            replace_acl_entry_if_unchanged(&ks, bytes.clone(), &widened, None).await
        ));
        let relabelled =
            admin_of("did:key:zS", &["acme/ops"]).with_label(Some("ops laptop".into()));
        assert!(
            replace_acl_entry_if_unchanged(&ks, bytes, &relabelled, None)
                .await
                .unwrap()
        );
    }

    /// VTI-ACL-087: the lift removes only the record it was decided on, and
    /// then the subject may be enrolled again.
    #[tokio::test]
    async fn vti_acl_087_a_lift_clears_the_bar_and_a_stale_lift_does_not() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        store_acl_entry(&ks, &admin_of("did:key:zS", &["acme/eng"]))
            .await
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        let (_, stale) = get_revocation_record_with_bytes(&ks, "did:key:zS")
            .await
            .unwrap()
            .unwrap();
        // Widened meanwhile by another revocation.
        create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", &["acme/ops"]), None)
            .await
            .unwrap()
            .unwrap();
        revoke(&ks, "did:key:zS").await;
        assert!(
            !lift_revocation_record_if_unchanged(&ks, "did:key:zS", stale)
                .await
                .unwrap()
        );
        assert!(
            get_revocation_record(&ks, "did:key:zS")
                .await
                .unwrap()
                .is_some()
        );

        let (_, current) = get_revocation_record_with_bytes(&ks, "did:key:zS")
            .await
            .unwrap()
            .unwrap();
        assert!(
            lift_revocation_record_if_unchanged(&ks, "did:key:zS", current)
                .await
                .unwrap()
        );
        assert!(
            get_revocation_record(&ks, "did:key:zS")
                .await
                .unwrap()
                .is_none()
        );
        // The lift wrote no entry (VTI-ACL-088); a grant now succeeds.
        assert!(get_acl_entry(&ks, "did:key:zS").await.unwrap().is_none());
        create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", &["acme/eng"]), None)
            .await
            .unwrap()
            .unwrap();
    }

    /// An unreadable record fails closed: the write is refused with an error,
    /// not treated as "no record".
    #[tokio::test]
    async fn an_unreadable_record_fails_closed() {
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        ks.insert_raw(revocation_key("did:key:zS"), b"{not json".to_vec())
            .await
            .unwrap();
        assert!(
            create_acl_entry_if_absent(&ks, &admin_of("did:key:zS", &["acme/ops"]), None)
                .await
                .is_err()
        );
        assert!(get_acl_entry(&ks, "did:key:zS").await.unwrap().is_none());
    }
}
