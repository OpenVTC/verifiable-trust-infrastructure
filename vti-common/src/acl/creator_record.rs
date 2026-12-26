//! A context's creator record (VTI-CTX-028, VTI-CTX-029), as a dependant of
//! the entry that created the context (VTI-ACL-074).
//!
//! # Where it is kept, and why
//!
//! `acl-ctx-creator:<context id>` in the **ACL keyspace**, beside the entries,
//! not in the contexts keyspace. A departure is one conditional batch in the
//! ACL keyspace ([`super::depart_acl_entry_if_unchanged`]), and the store
//! applies a batch to one keyspace only; kept here, a creator record is
//! transferred or suspended in the very batch that removes its creator, which
//! is what VTI-ACL-075 asks ("in the same atomic operation as the departure").
//! The holder-of-record rows of `context-secrets-release` sit here for the same
//! reason.
//!
//! The price is that a context's creation and deletion now write two
//! keyspaces. Both are ordered so that the gap between the writes never makes
//! anyone the creator who should not be:
//!
//! - **Creation** claims the context row first, then writes this record, bound
//!   to the creator's ACL row as read. A crash, or a creator changed or removed
//!   in between, leaves a context with no creator: an administrator names its
//!   primary DID, the outcome VTI-CTX-028 states for a missing record.
//! - **Deletion** removes this record first, then the context row. A crash in
//!   between leaves a context with no creator, never a record without its
//!   context.
//! - **Binding.** The record carries the context's BIP-32 `base_path`, which an
//!   index allocator never hands out twice, and is honoured only for the
//!   context stored with that path. A record left behind by anything else is
//!   for a context that no longer exists and makes no one the creator of one
//!   later created under the same id (VTI-CTX-029 item 4).
//!
//! # What makes an entry the creator
//!
//! [`CreatorRecord::makes_creator`]: the record names the entry by `entryId`
//! (so a rotation keeps it, VTI-CTX-029 item 1, and a subject removed and
//! enrolled again is a different entry, item 2), it is not suspended (item 3),
//! and it is bound to the context as stored. An entry that has departed is no
//! longer stored, so no caller can present its `entryId`: a record naming a
//! departed entry makes no one the creator even before anything rewrites it.

use serde::{Deserialize, Serialize};

use super::departure::{
    DepartureEvent, DepartureEventKind, Dependant, Suspension, SuspensionCause, event_into,
    withdraw_after,
};
use super::{AclEntry, acl_key, now_epoch};
use crate::error::AppError;
use crate::store::{Batch, KeyspaceHandle};

/// The key head of a context's creator record in the ACL keyspace.
pub const CREATOR_RECORD_PREFIX: &str = "acl-ctx-creator:";

/// The key of `context`'s creator record.
pub fn creator_record_key(context: &str) -> String {
    format!("{CREATOR_RECORD_PREFIX}{context}")
}

/// Which entry created a context under `context-create` (VTI-CTX-029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CreatorRecord {
    /// The context it was made for.
    pub context: String,
    /// That context's BIP-32 base path: the record is honoured only for the
    /// context stored with it (module docs, VTI-CTX-029 item 4).
    pub context_base_path: String,
    /// The `entryId` of the creator: the entry that created the context, or
    /// the adopting entry a transfer or re-establishment made the creator
    /// (VTI-ACL-075, VTI-ACL-077). `None` only on a suspended record migrated
    /// from a row that named its creator by DID alone and whose creator could
    /// not be shown to be a stored entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_entry: Option<String>,
    /// The creator's subject when it became the creator. A hint for display
    /// and audit; the creator is identified by [`Self::creator_entry`].
    pub creator_subject: String,
    /// Unix seconds: when the creator became the creator.
    pub recorded_at: u64,
    /// Set while suspended: its creator departed and no adopting entry took
    /// it over. A suspended record makes no entry the creator (VTI-CTX-029
    /// item 3) until it is re-established, and is withdrawn at its deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension: Option<Suspension>,
}

impl CreatorRecord {
    /// The record that `creator` created the context `context`, stored with
    /// `base_path`. Refused for an entry with no `entryId`, which nothing
    /// could later identify as the creator.
    pub fn new(context: &str, base_path: &str, creator: &AclEntry) -> Result<Self, AppError> {
        let id = creator.entry_id.clone().ok_or_else(|| {
            AppError::Forbidden(format!(
                "{} has no entry id, so it cannot be recorded as a context's creator \
                 (VTI-CTX-029)",
                creator.did
            ))
        })?;
        Ok(Self {
            context: context.to_string(),
            context_base_path: base_path.to_string(),
            creator_entry: Some(id),
            creator_subject: creator.did.clone(),
            recorded_at: now_epoch(),
            suspension: None,
        })
    }

    /// A suspended record for `context`, migrated from a row that named its
    /// creator only as `subject` and whose creator could not be shown to be a
    /// stored entry. It makes no entry the creator until an administrator
    /// re-establishes it.
    pub fn suspended_legacy(
        context: &str,
        base_path: &str,
        subject: &str,
        cause: SuspensionCause,
        now: u64,
    ) -> Self {
        Self {
            context: context.to_string(),
            context_base_path: base_path.to_string(),
            creator_entry: None,
            creator_subject: subject.to_string(),
            recorded_at: now,
            suspension: Some(Suspension {
                departed: subject.to_string(),
                departed_entry: None,
                cause,
                suspended_at: now,
                withdraw_after: withdraw_after(now, None),
            }),
        }
    }

    /// Whether this record makes `entry` the creator of the context stored
    /// with `base_path`: it names `entry` by `entryId`, is not suspended, and
    /// is bound to that context. Whether `entry` itself still stands, and
    /// still holds `context-create`, is the caller's to check.
    pub fn makes_creator(&self, entry: &AclEntry, base_path: &str) -> bool {
        self.suspension.is_none()
            && self.context_base_path == base_path
            && self.creator_entry.is_some()
            && entry.entry_id.is_some()
            && self.creator_entry == entry.entry_id
    }

    /// Whether it names `entry_id` as its creator.
    pub fn names(&self, entry_id: &str) -> bool {
        self.creator_entry.as_deref() == Some(entry_id)
    }
}

fn parse(key: &[u8], raw: &[u8]) -> Result<CreatorRecord, AppError> {
    serde_json::from_slice(raw).map_err(|e| {
        AppError::Internal(format!(
            "the creator record {} cannot be read: {e}",
            String::from_utf8_lossy(key)
        ))
    })
}

/// `context`'s creator record, with the bytes it is stored as. An unreadable
/// record is an error, never `None`.
pub async fn get_creator_record_with_bytes(
    acl: &KeyspaceHandle,
    context: &str,
) -> Result<Option<(CreatorRecord, Vec<u8>)>, AppError> {
    let key = creator_record_key(context);
    match acl.get_raw(key.clone()).await? {
        Some(raw) => Ok(Some((parse(key.as_bytes(), &raw)?, raw))),
        None => Ok(None),
    }
}

/// Every creator record, with its bytes. Fails closed: an unreadable record
/// could be anyone's, so the listing is an error rather than a partial answer.
pub async fn list_creator_records(
    acl: &KeyspaceHandle,
) -> Result<Vec<(CreatorRecord, Vec<u8>)>, AppError> {
    acl.prefix_iter_raw(CREATOR_RECORD_PREFIX)
        .await?
        .into_iter()
        .map(|(key, raw)| Ok((parse(&key, &raw)?, raw)))
        .collect()
}

/// Every creator record naming `entry_id` as its creator: the creator-record
/// dependants of that entry (VTI-ACL-074).
pub(super) async fn creator_records_of(
    acl: &KeyspaceHandle,
    entry_id: &str,
) -> Result<Vec<(CreatorRecord, Vec<u8>)>, AppError> {
    Ok(list_creator_records(acl)
        .await
        .map_err(|e| {
            AppError::Internal(format!(
                "a creator record could not be read while finding the dependants of entry \
                 {entry_id}, so the departure cannot account for every dependant and nothing \
                 was removed (VTI-ACL-075): {e}"
            ))
        })?
        .into_iter()
        .filter(|(r, _)| r.names(entry_id))
        .collect())
}

/// Write `record`, only while the creator's ACL row is still `creator_row`
/// (its subject and bytes as read when its `context-create` was checked):
/// a creator changed or removed meanwhile is recorded as nothing. Overwrites
/// any record left for an earlier context under the same id, which the
/// caller's claim of the context row shows no longer exists.
///
/// `Ok(false)`: the creator's row changed and nothing was written.
pub async fn record_context_creator_if_unchanged(
    acl: &KeyspaceHandle,
    record: &CreatorRecord,
    creator_row: (&str, Vec<u8>),
) -> Result<bool, AppError> {
    let mut batch = Batch::new();
    batch.require_unchanged(acl_key(creator_row.0), creator_row.1);
    batch.insert(creator_record_key(&record.context), record)?;
    Ok(acl.apply_batch(batch).await?.is_applied())
}

/// Write a record migrated from a legacy row, only while no record exists for
/// the context and, where it names a creator, while that creator's ACL row is
/// still as read. Its suspension, if any, is recorded as a departure event
/// (VTI-ACL-079) in the same batch.
///
/// `Ok(false)`: a record appeared or the creator's row changed meanwhile.
pub async fn record_migrated_creator_if_absent(
    acl: &KeyspaceHandle,
    record: &CreatorRecord,
    creator_row: Option<(&str, Vec<u8>)>,
    actor: &str,
) -> Result<bool, AppError> {
    let key = creator_record_key(&record.context);
    let mut batch = Batch::new();
    batch.require_absent(key.clone());
    if let Some((did, bytes)) = creator_row {
        batch.require_unchanged(acl_key(did), bytes);
    }
    batch.insert(key, record)?;
    if let Some(s) = &record.suspension {
        event_into(
            &mut batch,
            &DepartureEvent::new(
                DepartureEventKind::Suspend,
                &s.departed,
                s.departed_entry.clone(),
                Dependant::creator_record(record.context.clone()),
                None,
                Some(s.cause),
                actor,
                s.suspended_at,
            ),
        )?;
    }
    let applied = acl.apply_batch(batch).await?.is_applied();
    if applied {
        crate::integrity::reseal_if_active().await?;
    }
    Ok(applied)
}

/// Remove `context`'s creator record: the context is being deleted
/// (VTI-CTX-029 item 4). Called before the context row is removed.
pub async fn remove_creator_record(acl: &KeyspaceHandle, context: &str) -> Result<(), AppError> {
    let mut batch = Batch::new();
    batch.remove(creator_record_key(context));
    acl.apply_batch(batch).await?;
    Ok(())
}

/// Re-establish the suspended creator record stored as `expected`
/// (VTI-ACL-077): `adopter` becomes its creator and its suspension is lifted;
/// nothing else changes. Applies only while the record and the adopter's row
/// are as read, with a re-establishment event in the same batch.
///
/// The caller decides eligibility first (VTI-ACL-075 item 1). `Ok(None)`: a
/// row changed meanwhile, nothing written. `NotFound` for a record that is
/// not suspended.
pub async fn reestablish_creator_record_if_unchanged(
    acl: &KeyspaceHandle,
    expected: Vec<u8>,
    adopter: (&AclEntry, Vec<u8>),
) -> Result<Option<CreatorRecord>, AppError> {
    let mut record = parse(CREATOR_RECORD_PREFIX.as_bytes(), &expected)?;
    let (adopter, adopter_bytes) = adopter;
    let adopter_id = adopter.entry_id.clone().ok_or_else(|| {
        AppError::Forbidden(format!(
            "{} has no entry id to stand behind a dependant",
            adopter.did
        ))
    })?;
    let suspension = record.suspension.take().ok_or_else(|| {
        AppError::NotFound(format!(
            "the creator record of {} is not suspended",
            record.context
        ))
    })?;
    let now = now_epoch();
    record.creator_entry = Some(adopter_id);
    record.creator_subject = adopter.did.clone();
    record.recorded_at = now;

    let mut batch = Batch::new();
    batch.require_unchanged(creator_record_key(&record.context), expected);
    batch.require_unchanged(acl_key(&adopter.did), adopter_bytes);
    batch.insert(creator_record_key(&record.context), &record)?;
    event_into(
        &mut batch,
        &DepartureEvent::new(
            DepartureEventKind::Reestablish,
            &suspension.departed,
            suspension.departed_entry.clone(),
            Dependant::creator_record(record.context.clone()),
            Some(adopter.did.clone()),
            Some(suspension.cause),
            &adopter.did,
            now,
        ),
    )?;
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(None);
    }
    crate::integrity::reseal_if_active().await?;
    Ok(Some(record))
}

/// Withdraw every suspended creator record past its deadline (VTI-ACL-078):
/// each is removed, with a withdrawal event, in its own conditional batch. A
/// creator record has no dependants of its own. A record changed since it was
/// read is left for the next pass. Returns how many were withdrawn.
pub async fn withdraw_due_creator_records(
    acl: &KeyspaceHandle,
    now: u64,
    actor: &str,
) -> Result<usize, AppError> {
    let mut withdrawn = 0;
    for (record, bytes) in list_creator_records(acl).await? {
        let Some(s) = record.suspension.as_ref().filter(|s| s.due(now)) else {
            continue;
        };
        let key = creator_record_key(&record.context);
        let mut batch = Batch::new();
        batch.require_unchanged(key.clone(), bytes);
        batch.remove(key);
        event_into(
            &mut batch,
            &DepartureEvent::new(
                DepartureEventKind::Withdraw,
                &s.departed,
                s.departed_entry.clone(),
                Dependant::creator_record(record.context.clone()),
                None,
                Some(s.cause),
                actor,
                now,
            ),
        )?;
        if acl.apply_batch(batch).await?.is_applied() {
            withdrawn += 1;
        }
    }
    if withdrawn > 0 {
        crate::integrity::reseal_if_active().await?;
    }
    Ok(withdrawn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{
        Departure, DependantKind, Outcome, Role, acl_dependants_of, depart_acl_entry_if_unchanged,
        get_acl_entry_with_bytes, list_departure_events, new_entry_id, store_acl_entry,
    };
    use crate::config::StoreConfig;
    use crate::store::Store;

    const CREATOR: &str = "did:key:zCreator";
    const ADOPTER: &str = "did:key:zAdopter";
    const CTX: &str = "gw/agent-1";
    const BASE: &str = "m/26'/2'/1'/0'";

    fn temp_acl() -> (KeyspaceHandle, Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        let ks = store.keyspace("acl").unwrap();
        (ks, store, dir)
    }

    async fn put(ks: &KeyspaceHandle, did: &str, role: Role) -> (AclEntry, Vec<u8>) {
        store_acl_entry(ks, &AclEntry::new(did, role, "did:key:zSetup"))
            .await
            .unwrap();
        get_acl_entry_with_bytes(ks, did).await.unwrap().unwrap()
    }

    /// The creator's entry, and its creator record of [`CTX`].
    async fn created(ks: &KeyspaceHandle) -> (AclEntry, Vec<u8>) {
        let (creator, bytes) = put(ks, CREATOR, Role::Initiator).await;
        let record = CreatorRecord::new(CTX, BASE, &creator).unwrap();
        assert!(
            record_context_creator_if_unchanged(ks, &record, (CREATOR, bytes.clone()))
                .await
                .unwrap()
        );
        (creator, bytes)
    }

    async fn record(ks: &KeyspaceHandle) -> CreatorRecord {
        get_creator_record_with_bytes(ks, CTX)
            .await
            .unwrap()
            .expect("record")
            .0
    }

    async fn creator_events(ks: &KeyspaceHandle) -> Vec<DepartureEvent> {
        list_departure_events(ks)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, e)| e.unwrap())
            .filter(|e| e.dependant.kind == DependantKind::CreatorRecord)
            .collect()
    }

    /// VTI-CTX-029 items 1 – 3: the record follows the entry, not its subject;
    /// a suspended record and a record for another context instance make no
    /// one the creator.
    #[test]
    fn vti_ctx_029_the_record_names_one_entry_and_one_context() {
        let creator = AclEntry::new(CREATOR, Role::Initiator, "x");
        let record = CreatorRecord::new(CTX, BASE, &creator).unwrap();
        assert!(record.makes_creator(&creator, BASE));

        // Item 1: a rotation moves the entry, entryId and all.
        let mut rotated = creator.clone();
        rotated.did = "did:key:zRotated".into();
        assert!(record.makes_creator(&rotated, BASE));

        // Item 2: the same subject enrolled again is a different entry.
        let mut again = creator.clone();
        again.entry_id = Some(new_entry_id());
        assert!(!record.makes_creator(&again, BASE));

        // Item 4: a context created again under the same id.
        assert!(!record.makes_creator(&creator, "m/26'/2'/1'/7'"));

        // Item 3: suspended.
        let mut suspended = record.clone();
        suspended.suspension = Some(Suspension {
            departed: CREATOR.into(),
            departed_entry: creator.entry_id.clone(),
            cause: SuspensionCause::Revoked,
            suspended_at: 0,
            withdraw_after: u64::MAX,
        });
        assert!(!suspended.makes_creator(&creator, BASE));

        // A legacy record suspended for want of an entry names nobody.
        let legacy =
            CreatorRecord::suspended_legacy(CTX, BASE, CREATOR, SuspensionCause::Revoked, 0);
        assert!(!legacy.makes_creator(&creator, BASE));
    }

    /// Writing the record is bound to the creator's row as read: a creator
    /// changed meanwhile is recorded as nothing.
    #[tokio::test]
    async fn the_record_is_written_only_while_the_creator_is_as_read() {
        let (ks, _s, _d) = temp_acl();
        let (creator, stale) = put(&ks, CREATOR, Role::Initiator).await;
        let mut changed = creator.clone();
        changed.label = Some("changed".into());
        store_acl_entry(&ks, &changed).await.unwrap();
        let record = CreatorRecord::new(CTX, BASE, &creator).unwrap();
        assert!(
            !record_context_creator_if_unchanged(&ks, &record, (CREATOR, stale))
                .await
                .unwrap()
        );
        assert!(
            get_creator_record_with_bytes(&ks, CTX)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// VTI-ACL-074: the creator record is a dependant of its creator.
    #[tokio::test]
    async fn vti_acl_074_a_creator_record_is_a_dependant() {
        let (ks, _s, _d) = temp_acl();
        let (creator, _) = created(&ks).await;
        assert_eq!(
            acl_dependants_of(&ks, &creator).await.unwrap(),
            vec![Dependant::creator_record(CTX)]
        );
    }

    /// VTI-ACL-075 item 2: a revocation with no eligible adopter suspends the
    /// record in the batch that removes its creator, with its event.
    #[tokio::test]
    async fn vti_acl_075_a_departure_suspends_the_creator_record() {
        let (ks, _s, _d) = temp_acl();
        let (creator, bytes) = created(&ks).await;
        let outcomes = depart_acl_entry_if_unchanged(
            &ks,
            Departure::revocation(CREATOR, bytes, "did:key:zSuper"),
            |_, _| false,
        )
        .await
        .unwrap()
        .expect("applied");
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].dependant, Dependant::creator_record(CTX));
        assert!(matches!(outcomes[0].outcome, Outcome::Suspended(_)));

        let r = record(&ks).await;
        let s = r.suspension.as_ref().expect("suspended");
        assert_eq!(s.departed, CREATOR);
        assert_eq!(s.departed_entry, creator.entry_id);
        assert_eq!(s.cause, SuspensionCause::Revoked);
        assert!(!r.makes_creator(&creator, BASE));
        let events = creator_events(&ks).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event, DepartureEventKind::Suspend);
    }

    /// A lapse, which no caller directs, suspends it too (VTI-ACL-075).
    #[tokio::test]
    async fn vti_acl_075_a_lapse_suspends_the_creator_record() {
        let (ks, _s, _d) = temp_acl();
        let (_, bytes) = created(&ks).await;
        depart_acl_entry_if_unchanged(
            &ks,
            Departure::lapse(CREATOR, bytes, SuspensionCause::Expired, "system:sweeper"),
            |_, _| true,
        )
        .await
        .unwrap()
        .expect("applied");
        assert_eq!(
            record(&ks).await.suspension.unwrap().cause,
            SuspensionCause::Expired
        );
    }

    /// VTI-ACL-075 item 1: an eligible adopter becomes the creator, and
    /// nothing else about the record changes.
    #[tokio::test]
    async fn vti_acl_075_a_departure_transfers_the_creator_record() {
        let (ks, _s, _d) = temp_acl();
        let (_, bytes) = created(&ks).await;
        let adopter = put(&ks, ADOPTER, Role::Admin).await;
        let outcomes = depart_acl_entry_if_unchanged(
            &ks,
            Departure::revocation(CREATOR, bytes, "did:key:zSuper")
                .with_adopter(Some(adopter.clone())),
            |a, t| a.did == ADOPTER && matches!(t, crate::acl::Target::CreatorRecord(_)),
        )
        .await
        .unwrap()
        .expect("applied");
        assert!(matches!(outcomes[0].outcome, Outcome::Transferred));
        let r = record(&ks).await;
        assert!(r.suspension.is_none());
        assert_eq!(r.creator_entry, adopter.0.entry_id);
        assert_eq!(r.creator_subject, ADOPTER);
        assert_eq!(r.context_base_path, BASE);
        assert!(r.makes_creator(&adopter.0, BASE));
        assert_eq!(
            creator_events(&ks).await[0].event,
            DepartureEventKind::Transfer
        );
    }

    /// One batch: a departure refused because a row changed writes nothing,
    /// the creator record included — never a removal without its record's
    /// disposition, nor a disposition without the removal.
    #[tokio::test]
    async fn vti_acl_075_the_creator_record_moves_in_the_departure_batch() {
        let (ks, _s, _d) = temp_acl();
        let (creator, stale) = created(&ks).await;
        let mut changed = creator.clone();
        changed.label = Some("changed".into());
        store_acl_entry(&ks, &changed).await.unwrap();
        let before = get_creator_record_with_bytes(&ks, CTX).await.unwrap();
        assert!(
            depart_acl_entry_if_unchanged(
                &ks,
                Departure::revocation(CREATOR, stale, "did:key:zSuper"),
                |_, _| false,
            )
            .await
            .unwrap()
            .is_none()
        );
        assert_eq!(
            get_creator_record_with_bytes(&ks, CTX).await.unwrap(),
            before
        );
        assert!(creator_events(&ks).await.is_empty());
    }

    /// VTI-ACL-077: a suspended record is re-established by an adopter, which
    /// becomes the creator; one not suspended is not found.
    #[tokio::test]
    async fn vti_acl_077_a_suspended_creator_record_is_re_established() {
        let (ks, _s, _d) = temp_acl();
        let (_, bytes) = created(&ks).await;
        depart_acl_entry_if_unchanged(
            &ks,
            Departure::revocation(CREATOR, bytes, "did:key:zSuper"),
            |_, _| false,
        )
        .await
        .unwrap()
        .unwrap();
        let adopter = put(&ks, ADOPTER, Role::Admin).await;
        let (_, raw) = get_creator_record_with_bytes(&ks, CTX)
            .await
            .unwrap()
            .unwrap();
        let r = reestablish_creator_record_if_unchanged(&ks, raw, (&adopter.0, adopter.1.clone()))
            .await
            .unwrap()
            .expect("applied");
        assert!(r.makes_creator(&adopter.0, BASE));
        assert_eq!(record(&ks).await, r);
        assert!(
            creator_events(&ks)
                .await
                .iter()
                .any(|e| e.event == DepartureEventKind::Reestablish
                    && e.adopter.as_deref() == Some(ADOPTER))
        );

        let (_, raw) = get_creator_record_with_bytes(&ks, CTX)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            reestablish_creator_record_if_unchanged(&ks, raw, (&adopter.0, adopter.1)).await,
            Err(AppError::NotFound(_))
        ));
    }

    /// VTI-ACL-078: a suspended record past its deadline is withdrawn; one
    /// not yet due, or not suspended, stays.
    #[tokio::test]
    async fn vti_acl_078_a_due_creator_record_is_withdrawn() {
        let (ks, _s, _d) = temp_acl();
        let (_, bytes) = created(&ks).await;
        depart_acl_entry_if_unchanged(
            &ks,
            Departure::revocation(CREATOR, bytes, "did:key:zSuper"),
            |_, _| false,
        )
        .await
        .unwrap()
        .unwrap();
        let due = record(&ks).await.suspension.unwrap().withdraw_after;
        assert_eq!(
            withdraw_due_creator_records(&ks, due - 1, "t")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            withdraw_due_creator_records(&ks, due, "t").await.unwrap(),
            1
        );
        assert!(
            get_creator_record_with_bytes(&ks, CTX)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            creator_events(&ks)
                .await
                .iter()
                .any(|e| e.event == DepartureEventKind::Withdraw)
        );
    }

    /// An unreadable creator record could be anyone's: finding dependants
    /// fails closed, and the departure removes nothing.
    #[tokio::test]
    async fn an_unreadable_creator_record_refuses_the_departure() {
        let (ks, _s, _d) = temp_acl();
        let (_, bytes) = put(&ks, CREATOR, Role::Admin).await;
        ks.insert_raw(creator_record_key("broken"), b"not json".to_vec())
            .await
            .unwrap();
        assert!(
            depart_acl_entry_if_unchanged(
                &ks,
                Departure::revocation(CREATOR, bytes, "did:key:zSuper"),
                |_, _| false,
            )
            .await
            .is_err()
        );
        assert!(
            get_acl_entry_with_bytes(&ks, CREATOR)
                .await
                .unwrap()
                .is_some()
        );
    }
}
