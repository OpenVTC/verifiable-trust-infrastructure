//! When a writer departs (VTI-ACL-074 – VTI-ACL-079).
//!
//! An entry **departs** when it is revoked, when it lapses at its `expiresAt`
//! or an uncleared `claimBy`, when it is withdrawn as a suspended dependant, or
//! when the node removes it in any other way (VTI-ACL-074). A rotation is not a departure: it keeps the entry's
//! `entryId`, and every dependant names its writer by that id, so a rotation
//! moves them all without a write.
//!
//! # Dependants
//!
//! The dependants of an entry kept in this keyspace are:
//!
//! - every entry whose [`AclEntry::writer_entry`] is its `entryId` (`entry`);
//! - every `sign-attestation` grant on another entry whose
//!   [`AttestationGrant::writer_entry`] is its `entryId` (`grant`,
//!   VTI-ACL-112).
//!
//! - every context's creator record whose creator is its `entryId`
//!   (`creatorRecord`, VTI-CTX-029; [`super::creator_record`]), kept in this
//!   keyspace so that it moves in the same batch.
//!
//! # One batch
//!
//! [`depart_acl_entry_if_unchanged`] removes the departing entry and, in the
//! **same store batch**, transfers each dependant to the adopting entry or
//! suspends it (VTI-ACL-075), writes the revocation record of a revocation
//! (VTI-ACL-083), removes the departing entry's `context-secrets-release`
//! holder rows ([`super::secrets_holder`], VTI-CTX-032) and writes one
//! [`DepartureEvent`] per transfer, suspension and withdrawal (VTI-ACL-079),
//! which the node moves into its audit log and then deletes. Every row read to
//! decide the outcome — the departing entry, the caller's own, the adopter's,
//! each dependant's and the revocation record — is required unchanged, so a
//! write landing between the read and the commit refuses the batch and the
//! caller decides again. The store applies a batch whole or not at all: no
//! crash leaves a dependant standing on a removed entry, a removal without its
//! suspensions, or a suspension without its audit row.
//!
//! A cascade is a chain of such batches. A withdrawal is itself a departure
//! (VTI-ACL-078), so the withdrawn entry's own dependants are suspended in the
//! batch that removes it; a crash between two withdrawals leaves the next one
//! still suspended — conferring nothing — until the sweep runs again.
//!
//! # A suspension changes nothing else
//!
//! Suspending an entry sets [`AclEntry::suspension`] and its `version`; a
//! transfer sets its writer and `version`. Neither touches a capability, so an
//! entry holding `context-secrets-release` keeps it, and keeps its holder
//! rows, while suspended: the suspension is reversible (VTI-ACL-077), and a
//! suspended entry is refused at every release by
//! [`AclEntry::confers_authority`]. An adopter that could not itself grant the
//! capability (VTI-ACL-033) could not write the entry as it stands, so the
//! entry is suspended rather than transferred (VTI-ACL-075 item 1: "A transfer
//! MUST NOT otherwise change the dependant").

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{AclEntry, AttestationGrant, BoundRow, acl_key, now_epoch, revocation, secrets_holder};
use crate::error::AppError;
use crate::store::{Batch, KeyspaceHandle};

/// The key head of a transfer, suspension, re-establishment or withdrawal not
/// yet moved to the audit log.
pub const DEPARTURE_EVENT_PREFIX: &str = "acl-departure:";

/// The review period this node states (VTI-ACL-078): a suspended dependant not
/// re-established within it is withdrawn. Thirty days, the longest the
/// specification recommends.
pub const REVIEW_PERIOD_SECS: u64 = 30 * 24 * 60 * 60;

/// Why a dependant was suspended rather than transferred (`Suspension.cause`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum SuspensionCause {
    /// Revoked with the disposition `suspend`.
    Revoked,
    /// Revoked as compromised: every dependant is suspended (VTI-ACL-076).
    Compromised,
    /// Lapsed at its `expiresAt`.
    Expired,
    /// Lapsed at an uncleared `claimBy`.
    ClaimLapsed,
    /// Itself a suspended dependant, withdrawn at its deadline (VTI-ACL-078).
    Withdrawn,
    /// The named adopting entry could not itself have written it.
    AdopterIneligible,
    /// Removed other than by a revocation, a lapse or a withdrawal — its
    /// context or identity was deleted, or it was a provisioning entry rolled
    /// over to another (AclEntry 0.6, `acl/_shared/0.6` CONVENTIONS §15 items
    /// 1 and 8). No revocation was made.
    Removed,
    /// Not removed, but the authority the dependant was written under
    /// (`service-owner`) was removed from it (AclEntry 0.6, VTI-CTX-045
    /// item 2).
    AuthorityRemoved,
}

impl SuspensionCause {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Compromised => "compromised",
            Self::Expired => "expired",
            Self::ClaimLapsed => "claimLapsed",
            Self::Withdrawn => "withdrawn",
            Self::AdopterIneligible => "adopterIneligible",
            Self::Removed => "removed",
            Self::AuthorityRemoved => "authorityRemoved",
        }
    }

    /// Whether an AclEntry 0.5 can state this cause. `removed` and
    /// `authorityRemoved` are new in 0.6, and a 0.5 reader must never be shown
    /// either under another cause — in particular not `revoked`, which states
    /// a revocation that was not made (`acl/_shared/0.6` CONVENTIONS §17). A
    /// node answering a 0.5-era task omits or refuses what this says it
    /// cannot render.
    pub fn in_acl_entry_0_5(self) -> bool {
        !matches!(self, Self::Removed | Self::AuthorityRemoved)
    }
}

/// Why, since when and until when a dependant is suspended (VTI-ACL-075 –
/// 078). On a suspended entry it confers nothing on any axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Suspension {
    /// The subject the departed entry had when it departed.
    pub departed: String,
    /// The departed entry's `entryId`, where it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departed_entry: Option<String>,
    /// Why it was suspended.
    pub cause: SuspensionCause,
    /// Unix seconds: the departure.
    pub suspended_at: u64,
    /// Unix seconds: withdrawn after this unless re-established.
    pub withdraw_after: u64,
}

impl Suspension {
    /// Whether it is due for withdrawal at `now`.
    pub fn due(&self, now: u64) -> bool {
        now >= self.withdraw_after
    }
}

/// What a dependant is (`Dependant.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DependantKind {
    /// An entry the departing entry wrote.
    Entry,
    /// A `sign-attestation` grant on another entry the departing entry wrote.
    Grant,
    /// A context's creator record (VTI-CTX-029).
    CreatorRecord,
}

impl DependantKind {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Grant => "grant",
            Self::CreatorRecord => "creatorRecord",
        }
    }
}

/// One dependant (VTI-ACL-074), by kind, subject and resource.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Dependant {
    /// Its kind.
    pub kind: DependantKind,
    /// The entry's subject, or the subject of the entry carrying a grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// A grant's identity, or the context of a creator record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl Dependant {
    /// The entry of `subject`.
    pub fn entry(subject: impl Into<String>) -> Self {
        Self {
            kind: DependantKind::Entry,
            subject: Some(subject.into()),
            resource: None,
        }
    }

    /// The grant for `identity` carried on `carrier`'s entry.
    pub fn grant(carrier: impl Into<String>, identity: impl Into<String>) -> Self {
        Self {
            kind: DependantKind::Grant,
            subject: Some(carrier.into()),
            resource: Some(identity.into()),
        }
    }

    /// The creator record of `context`.
    pub fn creator_record(context: impl Into<String>) -> Self {
        Self {
            kind: DependantKind::CreatorRecord,
            subject: None,
            resource: Some(context.into()),
        }
    }
}

/// What a departure did with one dependant.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Transferred to the adopting entry.
    Transferred,
    /// Suspended.
    Suspended(Suspension),
}

/// One dependant and what was done with it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DependantOutcome {
    pub dependant: Dependant,
    pub outcome: Outcome,
}

impl DependantOutcome {
    pub fn new(dependant: Dependant, outcome: Outcome) -> Self {
        Self { dependant, outcome }
    }
}

/// A dependant, as the eligibility test sees it.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Target<'a> {
    /// An entry.
    Entry(&'a AclEntry),
    /// A grant, and the entry carrying it.
    Grant {
        carrier: &'a AclEntry,
        grant: &'a AttestationGrant,
    },
    /// A context's creator record (VTI-CTX-029).
    CreatorRecord(&'a super::CreatorRecord),
}

/// How an entry departs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DepartureKind {
    /// Removed by the revoke operation, by `revoked_by`. A revocation record
    /// is written (VTI-ACL-083).
    Revocation {
        revoked_by: String,
        /// Stated compromised: every dependant is suspended, none transferred
        /// (VTI-ACL-076).
        compromised: bool,
    },
    /// Lapsed: [`SuspensionCause::Expired`] or [`SuspensionCause::ClaimLapsed`].
    Lapse(SuspensionCause),
    /// Withdrawn as a suspended dependant past its deadline (VTI-ACL-078).
    Withdrawal,
    /// Removed by an operation other than the revoke operation — a context's
    /// deletion taking the entry's last context, a deleted DID's cascade, a
    /// provisioning rollover retiring an ephemeral entry. No revocation record
    /// is written. Its dependants are transferred to an adopter the operation
    /// itself names where it could write them, and suspended `removed`
    /// otherwise (VTI-ACL-078, `acl/_shared/0.6` CONVENTIONS §15 item 8); the
    /// audit rows name the operation's actor.
    Removal,
    /// `service-owner` removed from the entry, which stays (VTI-CTX-045 item
    /// 2): a departure for the dependants it wrote under that capability —
    /// its sub-service delegations ([`AclEntry::sub_service`]) — and for no
    /// other. Each is transferred to a named adopter where it could write it,
    /// and suspended otherwise (`revoked`, or `adopterIneligible` where an
    /// adopter was named, as for [`DepartureKind::Removal`]). `expected` is the
    /// entry's row as it stands without the capability; it is required
    /// unchanged and is not removed.
    ServiceOwnerRemoved,
}

impl DepartureKind {
    /// The `Suspension.cause` of every dependant this departure suspends
    /// rather than transfers (`acl/_shared/0.6` CONVENTIONS §15 item 8):
    /// `adopter_named` says whether the departure names an adopting entry.
    ///
    /// The one place a departure is mapped to its cause; a new kind of
    /// departure adds its arm here. Only a revocation states `revoked`
    /// (VTI-ACL-083): no other departure is one.
    pub fn suspension_cause(&self, adopter_named: bool) -> SuspensionCause {
        match self {
            Self::Revocation {
                compromised: true, ..
            } => SuspensionCause::Compromised,
            Self::Revocation { .. } if adopter_named => SuspensionCause::AdopterIneligible,
            Self::Revocation { .. } => SuspensionCause::Revoked,
            Self::Lapse(cause) => *cause,
            Self::Withdrawal => SuspensionCause::Withdrawn,
            // `adopterIneligible` is a revocation's cause; a removal's own
            // named adopter that could not write a dependant leaves it
            // suspended because the entry was removed.
            Self::Removal => SuspensionCause::Removed,
            // The entry stays and only `service-owner` goes: the authority its
            // sub-services stood on was removed, and it names no adopter
            // (VTI-CTX-045, spec #230 / #233).
            Self::ServiceOwnerRemoved => SuspensionCause::AuthorityRemoved,
        }
    }
}

/// One departure, for [`depart_acl_entry_if_unchanged`].
#[derive(Debug)]
#[non_exhaustive]
pub struct Departure<'a> {
    /// The departing entry's subject.
    pub did: String,
    /// Its row as read: the departure applies only while it is unchanged.
    pub expected: Vec<u8>,
    /// Another row required unchanged (the caller's own).
    pub bound: BoundRow<'a>,
    /// How it departs.
    pub kind: DepartureKind,
    /// The adopting entry the request names, with its row as read. Only a
    /// revocation names one; a lapse or a withdrawal suspends everything.
    pub adopter: Option<(AclEntry, Vec<u8>)>,
    /// Who the audit rows name as acting.
    pub actor: String,
}

impl<'a> Departure<'a> {
    /// A revocation of `did` by `revoked_by`, suspending every dependant
    /// unless an adopter is added.
    pub fn revocation(did: &str, expected: Vec<u8>, revoked_by: &str) -> Self {
        Self {
            did: did.to_string(),
            expected,
            bound: None,
            kind: DepartureKind::Revocation {
                revoked_by: revoked_by.to_string(),
                compromised: false,
            },
            adopter: None,
            actor: revoked_by.to_string(),
        }
    }

    /// The lapse of `did` (`cause`: expired or claim lapsed).
    pub fn lapse(did: &str, expected: Vec<u8>, cause: SuspensionCause, actor: &str) -> Self {
        Self {
            did: did.to_string(),
            expected,
            bound: None,
            kind: DepartureKind::Lapse(cause),
            adopter: None,
            actor: actor.to_string(),
        }
    }

    /// The removal of `did` by an operation other than the revoke operation
    /// ([`DepartureKind::Removal`]).
    pub fn removal(did: &str, expected: Vec<u8>, actor: &str) -> Self {
        Self {
            did: did.to_string(),
            expected,
            bound: None,
            kind: DepartureKind::Removal,
            adopter: None,
            actor: actor.to_string(),
        }
    }

    /// The removal of `service-owner` from `did`, whose row, without it, is
    /// `expected` ([`DepartureKind::ServiceOwnerRemoved`]).
    pub fn service_owner_removed(did: &str, expected: Vec<u8>, actor: &str) -> Self {
        Self {
            did: did.to_string(),
            expected,
            bound: None,
            kind: DepartureKind::ServiceOwnerRemoved,
            adopter: None,
            actor: actor.to_string(),
        }
    }

    /// The withdrawal of the suspended entry `did`.
    pub fn withdrawal(did: &str, expected: Vec<u8>, actor: &str) -> Self {
        Self {
            did: did.to_string(),
            expected,
            bound: None,
            kind: DepartureKind::Withdrawal,
            adopter: None,
            actor: actor.to_string(),
        }
    }

    /// Require `bound` unchanged too.
    pub fn with_bound(mut self, bound: BoundRow<'a>) -> Self {
        self.bound = bound;
        self
    }

    /// Name an adopting entry (a revocation only).
    pub fn with_adopter(mut self, adopter: Option<(AclEntry, Vec<u8>)>) -> Self {
        self.adopter = adopter;
        self
    }

    /// State the departing entry compromised (a revocation only).
    pub fn compromised(mut self, compromised: bool) -> Self {
        if let DepartureKind::Revocation { compromised: c, .. } = &mut self.kind {
            *c = compromised;
        }
        self
    }
}

/// Whether `adopter`, taking `dependant`, keeps it a sub-service: it holds
/// `service-owner` on one context strictly above the dependant's one
/// context (VTI-CTX-042). The caller has decided the adopter may write it.
fn adopts_as_service(adopter: &AclEntry, dependant: &AclEntry) -> bool {
    use super::service::{single_context, strictly_beneath};
    super::holds_service_owner(adopter)
        && matches!(
            (single_context(adopter), single_context(dependant)),
            (Some(root), Some(ctx)) if strictly_beneath(root, ctx)
        )
}

/// What a departure, transfer, re-establishment or withdrawal recorded
/// (VTI-ACL-079), until the node moves it into its audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DepartureEventKind {
    Transfer,
    Suspend,
    Reestablish,
    Withdraw,
}

impl DepartureEventKind {
    /// The audit action.
    pub fn action(self) -> &'static str {
        match self {
            Self::Transfer => "acl.dependant.transfer",
            Self::Suspend => "acl.dependant.suspend",
            Self::Reestablish => "acl.dependant.reestablish",
            Self::Withdraw => "acl.dependant.withdraw",
        }
    }
}

/// One transfer, suspension, re-establishment or withdrawal (VTI-ACL-079).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DepartureEvent {
    pub event: DepartureEventKind,
    /// The departed entry's subject.
    pub departed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departed_entry: Option<String>,
    pub dependant: Dependant,
    /// The adopting entry's subject, for a transfer or re-establishment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<SuspensionCause>,
    pub actor: String,
    pub at: u64,
}

impl DepartureEvent {
    /// A record of `event` on `dependant` of the entry `departed`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event: DepartureEventKind,
        departed: &str,
        departed_entry: Option<String>,
        dependant: Dependant,
        adopter: Option<String>,
        cause: Option<SuspensionCause>,
        actor: &str,
        at: u64,
    ) -> Self {
        Self {
            event,
            departed: departed.to_string(),
            departed_entry,
            dependant,
            adopter,
            cause,
            actor: actor.to_string(),
            at,
        }
    }
}

pub(super) fn event_into(batch: &mut Batch, event: &DepartureEvent) -> Result<(), AppError> {
    batch.insert(
        format!("{DEPARTURE_EVENT_PREFIX}{}", uuid::Uuid::new_v4()),
        event,
    )?;
    Ok(())
}

/// Every departure event not yet moved to the audit log, with its key. An
/// unreadable row is returned as `Err` beside its key, never skipped.
pub async fn list_departure_events(
    acl: &KeyspaceHandle,
) -> Result<Vec<(Vec<u8>, Result<DepartureEvent, String>)>, AppError> {
    Ok(acl
        .prefix_iter_raw(DEPARTURE_EVENT_PREFIX)
        .await?
        .into_iter()
        .map(|(key, raw)| (key, serde_json::from_slice(&raw).map_err(|e| e.to_string())))
        .collect())
}

/// Delete a departure event once its audit row is written.
pub async fn clear_departure_event(acl: &KeyspaceHandle, key: Vec<u8>) -> Result<(), AppError> {
    let mut batch = Batch::new();
    batch.remove(key);
    acl.apply_batch(batch).await?;
    crate::integrity::reseal_if_active().await
}

/// The deadline of a suspension made at `now` of a dependant expiring at
/// `expires_at`: the review period, and never later than its own expiry.
pub fn withdraw_after(now: u64, expires_at: Option<u64>) -> u64 {
    let end = now.saturating_add(REVIEW_PERIOD_SECS);
    expires_at.map_or(end, |e| end.min(e))
}

/// A stored row that depends on the departing entry, and what it carries.
struct DependantRow {
    bytes: Vec<u8>,
    entry: AclEntry,
    /// The entry itself was written by the departing entry.
    is_entry: bool,
    /// Indices of the grants on it the departing entry wrote.
    grants: Vec<usize>,
}

/// Every row that depends on the entry `entry_id`, by subject.
async fn dependant_rows(
    acl: &KeyspaceHandle,
    departing_did: &str,
    entry_id: Option<&str>,
) -> Result<BTreeMap<String, DependantRow>, AppError> {
    let mut out = BTreeMap::new();
    let Some(id) = entry_id else {
        return Ok(out); // an entry no row can name has no dependants
    };
    for (_, raw) in acl.prefix_iter_raw("acl:").await? {
        // An unreadable row could be a dependant: fail closed rather than
        // remove an entry without dealing with it (VTI-ACL-075).
        let entry: AclEntry = serde_json::from_slice(&raw).map_err(|e| {
            AppError::Internal(format!(
                "an ACL row could not be read while finding the dependants of {departing_did}, \
                 so the departure cannot account for every dependant and nothing was removed \
                 (VTI-ACL-075): {e}"
            ))
        })?;
        if entry.did == departing_did {
            continue;
        }
        let is_entry = entry.writer_entry.as_deref() == Some(id);
        let grants: Vec<usize> = entry
            .attestation_grants
            .iter()
            .enumerate()
            .filter(|(_, g)| g.writer_entry.as_deref() == Some(id))
            .map(|(i, _)| i)
            .collect();
        if is_entry || !grants.is_empty() {
            out.insert(
                entry.did.clone(),
                DependantRow {
                    bytes: raw,
                    entry,
                    is_entry,
                    grants,
                },
            );
        }
    }
    Ok(out)
}

/// The dependants of `entry` in this keyspace, without changing anything.
pub async fn acl_dependants_of(
    acl: &KeyspaceHandle,
    entry: &AclEntry,
) -> Result<Vec<Dependant>, AppError> {
    let rows = dependant_rows(acl, &entry.did, entry.entry_id.as_deref()).await?;
    let mut out = Vec::new();
    for (did, row) in &rows {
        if row.is_entry {
            out.push(Dependant::entry(did.clone()));
        }
        for i in &row.grants {
            out.push(Dependant::grant(
                did.clone(),
                row.entry.attestation_grants[*i].did.clone(),
            ));
        }
    }
    if let Some(id) = entry.entry_id.as_deref() {
        for (record, _) in super::creator_record::creator_records_of(acl, id).await? {
            out.push(Dependant::creator_record(record.context));
        }
    }
    Ok(out)
}

/// Remove the departing entry and transfer or suspend every dependant of it,
/// in one batch (VTI-ACL-074 – 079; module docs).
///
/// `eligible(adopter, dependant)` answers whether the adopting entry could
/// itself write the dependant at this moment (VTI-ACL-075 item 1, under
/// VTI-ACL-052 and VTI-ACL-053); it is asked only for a revocation that names
/// an adopter and is not stated compromised. Whatever it answers, an adopter
/// never adopts its own entry or a grant on it, nor anything at all when it is
/// itself a dependant of the departing entry.
///
/// `Ok(None)` when a row read to decide it changed meanwhile: nothing is
/// written, and the caller reads again and decides again.
/// `Ok(Some(outcomes))`: the entry is gone, and `outcomes` says what was done
/// with each dependant.
pub async fn depart_acl_entry_if_unchanged<F>(
    acl: &KeyspaceHandle,
    departure: Departure<'_>,
    eligible: F,
) -> Result<Option<Vec<DependantOutcome>>, AppError>
where
    F: Fn(&AclEntry, Target<'_>) -> bool,
{
    let departing: AclEntry = serde_json::from_slice(&departure.expected)?;
    let now = now_epoch();
    let mut rows = dependant_rows(acl, &departing.did, departing.entry_id.as_deref()).await?;
    // Only what was written under `service-owner` departs with it: the
    // entry's sub-service delegations, never its other dependants or grants.
    if departure.kind == DepartureKind::ServiceOwnerRemoved {
        if super::holds_service_owner(&departing) {
            return Err(AppError::Internal(format!(
                "{} still holds service-owner; its sub-services have not departed",
                departing.did
            )));
        }
        rows.retain(|_, row| row.is_entry && row.entry.sub_service);
        for row in rows.values_mut() {
            row.grants.clear();
        }
    }

    // The adopter applies only to a revocation not stated compromised, and
    // never when it stands on the departing entry's word itself.
    let adopter = match (&departure.kind, &departure.adopter) {
        (
            DepartureKind::Revocation {
                compromised: false, ..
            }
            | DepartureKind::Removal
            | DepartureKind::ServiceOwnerRemoved,
            Some((a, _)),
        ) if a.did != departing.did && !rows.contains_key(&a.did) => Some(a),
        _ => None,
    };
    let suspend_cause = departure.kind.suspension_cause(departure.adopter.is_some());
    let suspension = |expires_at: Option<u64>| Suspension {
        departed: departing.did.clone(),
        departed_entry: departing.entry_id.clone(),
        cause: suspend_cause,
        suspended_at: now,
        withdraw_after: withdraw_after(now, expires_at),
    };

    let mut batch = Batch::new();
    batch.require_unchanged(acl_key(&departing.did), departure.expected.clone());
    if let Some((did, bytes)) = &departure.bound {
        batch.require_unchanged(acl_key(did), bytes.clone());
    }
    if let Some((a, bytes)) = &departure.adopter {
        batch.require_unchanged(acl_key(&a.did), bytes.clone());
    }

    let mut outcomes = Vec::new();
    let mut events = Vec::new();
    let mut rewritten = Vec::new();
    for (did, row) in rows.iter_mut() {
        let original = row.entry.clone();
        let mut next = row.entry.clone();
        if row.is_entry {
            let dependant = Dependant::entry(did.clone());
            let take = adopter
                .filter(|a| a.did != *did && eligible(a, Target::Entry(&original)))
                .and_then(|a| a.entry_id.clone().map(|id| (a, id)));
            match take {
                Some((a, id)) => {
                    next.writer_entry = Some(id);
                    next.writer_subject = Some(a.did.clone());
                    // A sub-service stays one only under another service
                    // owner whose reach holds it (VTI-CTX-042); adopted by an
                    // administrator it is that administrator's grant.
                    next.sub_service = original.sub_service && adopts_as_service(a, &original);
                    events.push(DepartureEvent::new(
                        DepartureEventKind::Transfer,
                        &departing.did,
                        departing.entry_id.clone(),
                        dependant.clone(),
                        Some(a.did.clone()),
                        None,
                        &departure.actor,
                        now,
                    ));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Transferred,
                    });
                }
                None => {
                    let s = suspension(original.expires_at);
                    next.suspension = Some(s.clone());
                    events.push(DepartureEvent::new(
                        DepartureEventKind::Suspend,
                        &departing.did,
                        departing.entry_id.clone(),
                        dependant.clone(),
                        None,
                        Some(s.cause),
                        &departure.actor,
                        now,
                    ));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Suspended(s),
                    });
                }
            }
        }
        for i in &row.grants {
            let grant = &original.attestation_grants[*i];
            let dependant = Dependant::grant(did.clone(), grant.did.clone());
            let take = adopter
                .filter(|a| {
                    a.did != *did
                        && eligible(
                            a,
                            Target::Grant {
                                carrier: &original,
                                grant,
                            },
                        )
                })
                .and_then(|a| a.entry_id.clone().map(|id| (a, id)));
            let g = &mut next.attestation_grants[*i];
            match take {
                Some((a, id)) => {
                    g.writer_entry = Some(id);
                    g.granted_by = a.did.clone();
                    events.push(DepartureEvent::new(
                        DepartureEventKind::Transfer,
                        &departing.did,
                        departing.entry_id.clone(),
                        dependant.clone(),
                        Some(a.did.clone()),
                        None,
                        &departure.actor,
                        now,
                    ));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Transferred,
                    });
                }
                None => {
                    let s = suspension(original.expires_at);
                    g.suspension = Some(s.clone());
                    events.push(DepartureEvent::new(
                        DepartureEventKind::Suspend,
                        &departing.did,
                        departing.entry_id.clone(),
                        dependant.clone(),
                        None,
                        Some(s.cause),
                        &departure.actor,
                        now,
                    ));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Suspended(s),
                    });
                }
            }
        }
        next.version = next.version.saturating_add(1);
        batch.require_unchanged(acl_key(did), row.bytes.clone());
        batch.insert(acl_key(did), &next)?;
        rewritten.push((original, next));
    }

    // Every creator record naming it (VTI-CTX-029 item 3), in this batch too
    // — unless only its `service-owner` departs: no creator record is written
    // under that capability (VTI-CTX-045 item 2 departs what was).
    if departure.kind != DepartureKind::ServiceOwnerRemoved
        && let Some(id) = departing.entry_id.as_deref()
    {
        for (record, bytes) in super::creator_record::creator_records_of(acl, id).await? {
            let dependant = Dependant::creator_record(record.context.clone());
            let mut next = record.clone();
            let take = adopter
                .filter(|a| eligible(a, Target::CreatorRecord(&record)))
                .and_then(|a| a.entry_id.clone().map(|id| (a, id)));
            match take {
                Some((a, id)) => {
                    next.creator_entry = Some(id);
                    next.creator_subject = a.did.clone();
                    next.recorded_at = now;
                    events.push(DepartureEvent::new(
                        DepartureEventKind::Transfer,
                        &departing.did,
                        departing.entry_id.clone(),
                        dependant.clone(),
                        Some(a.did.clone()),
                        None,
                        &departure.actor,
                        now,
                    ));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Transferred,
                    });
                }
                None => {
                    // A creator record has no expiry of its own.
                    let s = suspension(None);
                    next.suspension = Some(s.clone());
                    events.push(DepartureEvent::new(
                        DepartureEventKind::Suspend,
                        &departing.did,
                        departing.entry_id.clone(),
                        dependant.clone(),
                        None,
                        Some(s.cause),
                        &departure.actor,
                        now,
                    ));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Suspended(s),
                    });
                }
            }
            let key = super::creator_record::creator_record_key(&record.context);
            batch.require_unchanged(key.clone(), bytes);
            batch.insert(key, &next)?;
        }
    }

    // The departing entry goes — unless only its `service-owner` did.
    if departure.kind != DepartureKind::ServiceOwnerRemoved {
        batch.remove(acl_key(&departing.did));
        batch.remove(super::moved_at_key(&departing.did));
    }
    match &departure.kind {
        DepartureKind::Revocation { revoked_by, .. } => {
            revocation::revocation_into_batch(
                acl,
                &mut batch,
                &departing.did,
                &departing,
                revoked_by,
            )
            .await?;
        }
        DepartureKind::Withdrawal => {
            // The withdrawal of the entry itself (VTI-ACL-078): not a
            // revocation, so no record.
            if let Some(s) = &departing.suspension {
                events.push(DepartureEvent::new(
                    DepartureEventKind::Withdraw,
                    &s.departed,
                    s.departed_entry.clone(),
                    Dependant::entry(departing.did.clone()),
                    None,
                    Some(s.cause),
                    &departure.actor,
                    now,
                ));
            }
        }
        DepartureKind::Lapse(_) | DepartureKind::Removal | DepartureKind::ServiceOwnerRemoved => {}
    }
    for event in &events {
        event_into(&mut batch, event)?;
    }
    let mut withdrawn = if departure.kind == DepartureKind::ServiceOwnerRemoved {
        // The entry stays, as it now stands: what its own write changed was
        // recorded by that write.
        secrets_holder::withdraw_in_batch(acl, &mut batch, Some(&departing), Some(&departing))
            .await?
    } else {
        secrets_holder::withdraw_in_batch(acl, &mut batch, Some(&departing), None).await?
    };
    for (original, next) in &rewritten {
        // A transfer and a suspension change no capability, so this removes
        // nothing; it is asked all the same, so a change that did would still
        // be recorded and its rows removed in this batch (VTI-CTX-032).
        let w =
            secrets_holder::withdraw_in_batch(acl, &mut batch, Some(original), Some(next)).await?;
        withdrawn.removed.extend(w.removed);
    }
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(None);
    }
    secrets_holder::alert_withdrawn(&withdrawn);
    crate::integrity::reseal_if_active().await?;
    for o in &outcomes {
        if let Outcome::Suspended(s) = &o.outcome {
            tracing::warn!(
                audit = true,
                departed = %departing.did,
                kind = o.dependant.kind.as_str(),
                subject = ?o.dependant.subject,
                resource = ?o.dependant.resource,
                cause = s.cause.as_str(),
                withdraw_after = s.withdraw_after,
                "dependant of a departed entry suspended: it confers nothing until an \
                 administrator who could write it re-establishes it (VTI-ACL-075, VTI-ACL-077)"
            );
        }
    }
    Ok(Some(outcomes))
}

/// Whether `entry` stands on the word of a writer that has departed but whose
/// departure has not yet been swept (VTI-ACL-075: "A node MUST NOT leave a
/// dependant of a departed entry standing on that entry's authority"): its
/// [`AclEntry::writer_entry`] names an entry that is no longer stored, or one
/// past its `expiresAt` or `claimBy` (a lapse is a departure, VTI-ACL-074).
///
/// - One level: only the direct writer. A writer *suspended* by its own
///   writer's departure has not departed, so its dependants stand.
/// - An entry with no recorded writer (the first administrator, an offline
///   write, a row written before writers were recorded) is unaffected.
/// - The writer is looked for first under [`AclEntry::writer_subject`] (one
///   read), then by a scan for its entry id (once it has rotated away).
/// - Fails closed: an ACL row that cannot be read during the scan could be
///   the writer, so the answer is an error, and two rows carrying the id is
///   departed.
pub async fn writer_departed(
    acl: &KeyspaceHandle,
    entry: &AclEntry,
    now: u64,
) -> Result<bool, AppError> {
    Ok(match find_writer(acl, entry).await? {
        Writer::NotRecorded => false,
        Writer::Missing | Writer::Ambiguous => true,
        Writer::Found(w) => w.is_expired(now),
    })
}

/// The entry recorded as `entry`'s writer ([`AclEntry::writer_entry`]).
#[derive(Debug)]
pub(super) enum Writer {
    /// No writer recorded.
    NotRecorded,
    /// No stored entry carries the recorded id.
    Missing,
    /// Two stored entries carry it: neither is the writer.
    Ambiguous,
    /// The writer as stored (live or not).
    Found(Box<AclEntry>),
}

/// Find `entry`'s writer: first under [`AclEntry::writer_subject`] (one read),
/// then by a scan for its entry id. Fails closed: an unreadable row that could
/// be the writer is an error.
pub(super) async fn find_writer(
    acl: &KeyspaceHandle,
    entry: &AclEntry,
) -> Result<Writer, AppError> {
    let Some(id) = entry.writer_entry.as_deref() else {
        return Ok(Writer::NotRecorded);
    };
    if let Some(hint) = entry.writer_subject.as_deref()
        && let Some(raw) = acl.get_raw(acl_key(hint)).await?
    {
        let writer: AclEntry = serde_json::from_slice(&raw).map_err(|e| {
            AppError::Internal(format!(
                "the ACL row of {hint}, which may be the writer of {}, cannot be read: {e}",
                entry.did
            ))
        })?;
        if writer.entry_id.as_deref() == Some(id) {
            return Ok(Writer::Found(Box::new(writer)));
        }
    }
    let mut found: Option<AclEntry> = None;
    for (key, raw) in acl.prefix_iter_raw("acl:").await? {
        let writer: AclEntry = serde_json::from_slice(&raw).map_err(|e| {
            AppError::Internal(format!(
                "the ACL row {} cannot be read and may be the writer of {}: {e}",
                String::from_utf8_lossy(&key),
                entry.did
            ))
        })?;
        if writer.entry_id.as_deref() == Some(id) {
            if found.is_some() {
                tracing::warn!(
                    security_alert = true,
                    writer_entry = id,
                    "two ACL entries carry one entry id; the entries it wrote confer nothing"
                );
                return Ok(Writer::Ambiguous);
            }
            found = Some(writer);
        }
    }
    Ok(found.map_or(Writer::Missing, |w| Writer::Found(Box::new(w))))
}

/// Whether `entry` confers authority at `now`: [`AclEntry::confers_authority`]
/// and its writer has not departed ([`writer_departed`]). An error reading the
/// writer is `false` — fail closed — and logged.
pub async fn entry_stands(acl: &KeyspaceHandle, entry: &AclEntry, now: u64) -> bool {
    if !entry.confers_authority(now) {
        return false;
    }
    match writer_departed(acl, entry, now).await {
        Ok(false) => {}
        Ok(true) => return false,
        Err(e) => {
            tracing::warn!(did = %entry.did, error = %e, "writer of an ACL entry unreadable; it confers nothing");
            return false;
        }
    }
    // A sub-service delegation also needs its service owner to stand
    // (VTI-CTX-042 item 1, VTI-ACL-071).
    match super::service::delegation_stands(acl, entry, now).await {
        Ok(stands) => stands,
        Err(e) => {
            tracing::warn!(did = %entry.did, error = %e, "sub-service writer chain unreadable; it confers nothing");
            false
        }
    }
}

/// What a re-establishment adopts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reestablish {
    /// The suspended entry itself.
    Entry,
    /// The suspended grant for this identity on the entry.
    Grant { identity: String },
}

/// Re-establish a suspended dependant on `carrier`'s row (VTI-ACL-077): the
/// entry itself, or one grant on it. `adopter` becomes its writer, its
/// suspension is lifted and nothing else changes but its `version`. Applies
/// only while `carrier`'s row is still `expected`, the adopter's row is still
/// as read, and the subject's revocation record is as read.
///
/// The caller decides eligibility before calling (VTI-ACL-075 item 1). This
/// refuses, with [`AppError::SubjectRevoked`], a dependant whose subject holds
/// a revocation record overlapping its reach (VTI-ACL-086), and returns
/// `Ok(None)` when a row changed meanwhile. `Ok(Some(entry))`: the row as now
/// stored.
pub async fn reestablish_if_unchanged(
    acl: &KeyspaceHandle,
    expected: Vec<u8>,
    what: &Reestablish,
    adopter: (&AclEntry, Vec<u8>),
) -> Result<Option<AclEntry>, AppError> {
    let mut entry: AclEntry = serde_json::from_slice(&expected)?;
    let (adopter, adopter_bytes) = adopter;
    let adopter_id = adopter.entry_id.clone().ok_or_else(|| {
        AppError::Forbidden(format!(
            "{} has no entry id to stand behind a dependant",
            adopter.did
        ))
    })?;
    let now = now_epoch();
    let suspension = match what {
        Reestablish::Entry => {
            let s = entry.suspension.take().ok_or_else(|| {
                AppError::NotFound(format!("{} is not a suspended entry", entry.did))
            })?;
            entry.writer_entry = Some(adopter_id);
            entry.writer_subject = Some(adopter.did.clone());
            entry.sub_service = entry.sub_service && adopts_as_service(adopter, &entry);
            (s, Dependant::entry(entry.did.clone()))
        }
        Reestablish::Grant { identity } => {
            let did = entry.did.clone();
            let g = entry
                .attestation_grants
                .iter_mut()
                .find(|g| g.did == *identity && g.suspension.is_some())
                .ok_or_else(|| AppError::NotFound(format!("no suspended grant for {identity}")))?;
            let s = g.suspension.take().unwrap_or_else(|| unreachable!());
            g.writer_entry = Some(adopter_id);
            g.writer_unbound = false;
            g.granted_by = adopter.did.clone();
            (s, Dependant::grant(did, identity.clone()))
        }
    };
    let (suspension, dependant) = suspension;
    entry.version = entry.version.saturating_add(1);

    let record = revocation::get_revocation_record_with_bytes(acl, &entry.did).await?;
    let read = record.as_ref().map(|(_, b)| b.clone());
    if record.is_some_and(|(r, _)| r.bars(&entry, None)) {
        return Err(revocation::subject_revoked(&entry.did));
    }

    let previous: AclEntry = serde_json::from_slice(&expected)?;
    let mut batch = Batch::new();
    batch.require_unchanged(acl_key(&entry.did), expected);
    batch.require_unchanged(acl_key(&adopter.did), adopter_bytes);
    revocation::require_record_as_read(&mut batch, &entry.did, read);
    batch.insert(acl_key(&entry.did), &entry)?;
    event_into(
        &mut batch,
        &DepartureEvent::new(
            DepartureEventKind::Reestablish,
            &suspension.departed,
            suspension.departed_entry.clone(),
            dependant,
            Some(adopter.did.clone()),
            Some(suspension.cause),
            &adopter.did,
            now,
        ),
    )?;
    let withdrawn =
        secrets_holder::withdraw_in_batch(acl, &mut batch, Some(&previous), Some(&entry)).await?;
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(None);
    }
    secrets_holder::alert_withdrawn(&withdrawn);
    crate::integrity::reseal_if_active().await?;
    Ok(Some(entry))
}

/// Withdraw the suspended grants past their deadline on `carrier`'s row
/// (VTI-ACL-078): each is removed from the entry, with an audit row. A grant
/// has no dependants of its own. `Ok(false)` when the row changed meanwhile;
/// nothing is written.
pub async fn withdraw_due_grants_if_unchanged(
    acl: &KeyspaceHandle,
    expected: Vec<u8>,
    now: u64,
    actor: &str,
) -> Result<bool, AppError> {
    let previous: AclEntry = serde_json::from_slice(&expected)?;
    let mut entry = previous.clone();
    let mut events = Vec::new();
    entry.attestation_grants.retain(|g| match &g.suspension {
        Some(s) if s.due(now) => {
            events.push(DepartureEvent::new(
                DepartureEventKind::Withdraw,
                &s.departed,
                s.departed_entry.clone(),
                Dependant::grant(previous.did.clone(), g.did.clone()),
                None,
                Some(s.cause),
                actor,
                now,
            ));
            false
        }
        _ => true,
    });
    if events.is_empty() {
        return Ok(true);
    }
    entry.version = entry.version.saturating_add(1);
    let mut batch = Batch::new();
    batch.require_unchanged(acl_key(&entry.did), expected);
    batch.insert(acl_key(&entry.did), &entry)?;
    for event in &events {
        event_into(&mut batch, event)?;
    }
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(false);
    }
    crate::integrity::reseal_if_active().await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{
        Role, check_acl_entry, get_acl_entry, get_acl_entry_with_bytes, get_revocation_record,
        store_acl_entry,
    };
    use crate::config::StoreConfig;
    use crate::store::Store;

    fn temp_store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        (store, dir)
    }

    const A: &str = "did:key:zWriterA";
    const B: &str = "did:key:zDependantB";
    const C: &str = "did:key:zDependantC";
    const ADOPTER: &str = "did:key:zAdopter";
    const IDENTITY: &str = "did:webvh:QmIdentity:example.com";

    fn admin(did: &str) -> AclEntry {
        AclEntry::new(did, Role::Admin, "did:key:zSetup")
    }

    async fn put(ks: &KeyspaceHandle, e: &AclEntry) -> AclEntry {
        store_acl_entry(ks, e).await.unwrap();
        e.clone()
    }

    async fn read(ks: &KeyspaceHandle, did: &str) -> (AclEntry, Vec<u8>) {
        get_acl_entry_with_bytes(ks, did).await.unwrap().unwrap()
    }

    /// A writes B (an entry) and a sign-attestation grant on B; B writes C.
    async fn chain(ks: &KeyspaceHandle) -> (AclEntry, AclEntry, AclEntry) {
        let a = put(ks, &admin(A)).await;
        let mut b = admin(B).written_by(&a);
        b.attestation_grants
            .push(AttestationGrant::written_by_entry(IDENTITY, &a));
        let b = put(ks, &b).await;
        let c = put(ks, &admin(C).written_by(&b)).await;
        (a, b, c)
    }

    async fn events(ks: &KeyspaceHandle) -> Vec<DepartureEvent> {
        list_departure_events(ks)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, e)| e.unwrap())
            .collect()
    }

    async fn revoke(
        ks: &KeyspaceHandle,
        did: &str,
        adopter: Option<&str>,
        compromised: bool,
        eligible: impl Fn(&AclEntry, Target<'_>) -> bool,
    ) -> Option<Vec<DependantOutcome>> {
        let (_, bytes) = read(ks, did).await;
        let adopter = match adopter {
            Some(a) => {
                let (e, b) = read(ks, a).await;
                Some((e, b))
            }
            None => None,
        };
        depart_acl_entry_if_unchanged(
            ks,
            Departure::revocation(did, bytes, "did:key:zRevoker")
                .with_adopter(adopter)
                .compromised(compromised),
            eligible,
        )
        .await
        .unwrap()
    }

    /// VTI-ACL-074, VTI-ACL-075: an entry's dependants are the entries and
    /// grants it wrote, not what its dependants wrote in turn.
    #[tokio::test]
    async fn vti_acl_074_dependants_are_what_the_entry_wrote() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        let (a, b, _) = chain(&ks).await;
        let mut deps = acl_dependants_of(&ks, &a).await.unwrap();
        deps.sort();
        let mut want = vec![Dependant::entry(B), Dependant::grant(B, IDENTITY)];
        want.sort();
        assert_eq!(deps, want);
        assert_eq!(
            acl_dependants_of(&ks, &b).await.unwrap(),
            vec![Dependant::entry(C)]
        );
    }

    /// VTI-ACL-075 item 2, VTI-ACL-083: a revocation stating suspension
    /// removes the entry, writes the record, and suspends every dependant, in
    /// one batch, with an event row for each; a suspended entry confers
    /// nothing at the authorization check.
    #[tokio::test]
    async fn vti_acl_075_a_revocation_suspends_every_dependant_in_its_batch() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        let outcomes = revoke(&ks, A, None, false, |_, _| true).await.unwrap();
        assert_eq!(outcomes.len(), 2);
        assert!(get_acl_entry(&ks, A).await.unwrap().is_none());
        assert!(get_revocation_record(&ks, A).await.unwrap().is_some());

        let (b, _) = read(&ks, B).await;
        let s = b.suspension.as_ref().expect("B suspended");
        assert_eq!(s.cause, SuspensionCause::Revoked);
        assert_eq!(s.departed, A);
        assert!(s.withdraw_after <= s.suspended_at + REVIEW_PERIOD_SECS);
        assert!(
            b.attestation_grants[0].suspension.is_some(),
            "grant suspended"
        );
        assert!(!b.confers_authority(now_epoch()));
        assert!(matches!(
            check_acl_entry(&ks, B).await,
            Err(AppError::Forbidden(_))
        ));
        // C, written by B, is untouched until B itself departs.
        assert!(read(&ks, C).await.0.suspension.is_none());

        let ev = events(&ks).await;
        assert_eq!(ev.len(), 2);
        assert!(ev.iter().all(|e| e.event == DepartureEventKind::Suspend
            && e.cause == Some(SuspensionCause::Revoked)
            && e.actor == "did:key:zRevoker"));
    }

    /// VTI-ACL-075 item 1: an eligible adopter becomes the writer of each
    /// dependant it could write, and nothing else about the dependant changes;
    /// one it could not write is suspended `adopterIneligible`.
    #[tokio::test]
    async fn vti_acl_075_an_adopter_takes_what_it_could_write_and_the_rest_is_suspended() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        let (_, b_before, _) = chain(&ks).await;
        let adopter = put(&ks, &admin(ADOPTER)).await;
        // Eligible for the entry, not for the grant.
        let outcomes = revoke(&ks, A, Some(ADOPTER), false, |_, t| {
            matches!(t, Target::Entry(_))
        })
        .await
        .unwrap();
        assert_eq!(outcomes.len(), 2);
        let (b, _) = read(&ks, B).await;
        assert_eq!(b.writer_entry, adopter.entry_id);
        assert!(b.suspension.is_none());
        let g = &b.attestation_grants[0];
        assert_eq!(
            g.suspension.as_ref().map(|s| s.cause),
            Some(SuspensionCause::AdopterIneligible)
        );
        // Nothing else changed.
        let mut same = b.clone();
        same.writer_entry = b_before.writer_entry.clone();
        same.writer_subject = b_before.writer_subject.clone();
        same.version = b_before.version;
        same.attestation_grants[0].suspension = None;
        assert_eq!(
            serde_json::to_value(&same).unwrap(),
            serde_json::to_value(&b_before).unwrap()
        );
        let ev = events(&ks).await;
        assert!(
            ev.iter().any(|e| e.event == DepartureEventKind::Transfer
                && e.adopter.as_deref() == Some(ADOPTER))
        );
    }

    /// VTI-ACL-075 item 1: a dependant cannot adopt itself, nor anything else
    /// of its departed writer's — it stands on that writer's word.
    #[tokio::test]
    async fn vti_acl_075_a_dependant_cannot_adopt() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        let outcomes = revoke(&ks, A, Some(B), false, |_, _| true).await.unwrap();
        assert!(outcomes.iter().all(|o| matches!(
            &o.outcome,
            Outcome::Suspended(s) if s.cause == SuspensionCause::AdopterIneligible
        )));
        assert!(read(&ks, B).await.0.is_suspended());
    }

    /// VTI-ACL-076: a revocation stated compromised transfers nothing.
    #[tokio::test]
    async fn vti_acl_076_compromised_suspends_everything() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        put(&ks, &admin(ADOPTER)).await;
        let outcomes = revoke(&ks, A, Some(ADOPTER), true, |_, _| true)
            .await
            .unwrap();
        assert!(outcomes.iter().all(|o| matches!(
            &o.outcome,
            Outcome::Suspended(s) if s.cause == SuspensionCause::Compromised
        )));
    }

    /// Atomicity: a row changed between the read and the write — here the
    /// adopter's — writes nothing at all: the entry stays, no dependant is
    /// touched, no record and no event.
    #[tokio::test]
    async fn a_departure_whose_rows_changed_writes_nothing() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        put(&ks, &admin(ADOPTER)).await;
        let (_, a_bytes) = read(&ks, A).await;
        let stale_adopter = read(&ks, ADOPTER).await;
        put(&ks, &admin(ADOPTER).with_label(Some("changed".into()))).await;
        let out = depart_acl_entry_if_unchanged(
            &ks,
            Departure::revocation(A, a_bytes, "did:key:zRevoker").with_adopter(Some(stale_adopter)),
            |_, _| true,
        )
        .await
        .unwrap();
        assert!(out.is_none());
        assert!(get_acl_entry(&ks, A).await.unwrap().is_some());
        assert!(get_revocation_record(&ks, A).await.unwrap().is_none());
        assert!(!read(&ks, B).await.0.is_suspended());
        assert!(events(&ks).await.is_empty());
    }

    /// VTI-ACL-074, VTI-ACL-078: a lapse suspends; the withdrawal of a
    /// suspended entry suspends its own dependants in turn (the cascade), and
    /// writes no revocation record.
    #[tokio::test]
    async fn vti_acl_078_lapse_then_withdrawal_cascades() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        let (_, a_bytes) = read(&ks, A).await;
        let out = depart_acl_entry_if_unchanged(
            &ks,
            Departure::lapse(A, a_bytes, SuspensionCause::Expired, "system:sweeper"),
            |_, _| true,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out.len(), 2);
        assert!(get_revocation_record(&ks, A).await.unwrap().is_none());
        assert_eq!(
            read(&ks, B).await.0.suspension.map(|s| s.cause),
            Some(SuspensionCause::Expired)
        );

        let (_, b_bytes) = read(&ks, B).await;
        let out = depart_acl_entry_if_unchanged(
            &ks,
            Departure::withdrawal(B, b_bytes, "system:sweeper"),
            |_, _| true,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            out,
            vec![DependantOutcome {
                dependant: Dependant::entry(C),
                outcome: out[0].outcome.clone(),
            }]
        );
        assert!(get_acl_entry(&ks, B).await.unwrap().is_none());
        assert!(
            get_revocation_record(&ks, B).await.unwrap().is_none(),
            "not a revocation"
        );
        let c = read(&ks, C).await.0;
        assert_eq!(
            c.suspension.as_ref().map(|s| s.cause),
            Some(SuspensionCause::Withdrawn)
        );
        assert_eq!(c.suspension.unwrap().departed, B);
        assert!(
            events(&ks)
                .await
                .iter()
                .any(|e| e.event == DepartureEventKind::Withdraw
                    && e.dependant == Dependant::entry(B))
        );
    }

    /// VTI-ACL-077: re-establishment clears the suspension and names the
    /// adopter the writer; a revoked subject is refused.
    #[tokio::test]
    async fn vti_acl_077_reestablish_and_its_refusals() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        let adopter = put(&ks, &admin(ADOPTER)).await;
        revoke(&ks, A, None, false, |_, _| false).await.unwrap();

        let (_, b_bytes) = read(&ks, B).await;
        let (_, ad_bytes) = read(&ks, ADOPTER).await;
        let b = reestablish_if_unchanged(&ks, b_bytes, &Reestablish::Entry, (&adopter, ad_bytes))
            .await
            .unwrap()
            .unwrap();
        assert!(!b.is_suspended());
        assert_eq!(b.writer_entry, adopter.entry_id);
        assert!(
            b.attestation_grants[0].suspension.is_some(),
            "the grant is its own"
        );
        let (_, b_bytes) = read(&ks, B).await;
        let (_, ad_bytes) = read(&ks, ADOPTER).await;
        let b = reestablish_if_unchanged(
            &ks,
            b_bytes,
            &Reestablish::Grant {
                identity: IDENTITY.into(),
            },
            (&adopter, ad_bytes),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(b.attestation_grants[0].suspension.is_none());
        assert_eq!(b.attestation_grants[0].granted_by, ADOPTER);
        assert_eq!(
            events(&ks)
                .await
                .iter()
                .filter(|e| e.event == DepartureEventKind::Reestablish)
                .count(),
            2
        );

        // C is suspended when B is revoked; C's subject is then revoked too,
        // so it cannot be re-established.
        revoke(&ks, B, None, false, |_, _| false).await.unwrap();
        let (c, c_bytes) = read(&ks, C).await;
        assert!(c.is_suspended());
        let mut batch = Batch::new();
        revocation::revocation_into_batch(&ks, &mut batch, C, &c, "did:key:zRevoker")
            .await
            .unwrap();
        assert!(ks.apply_batch(batch).await.unwrap().is_applied());
        let (_, ad_bytes) = read(&ks, ADOPTER).await;
        assert!(matches!(
            reestablish_if_unchanged(&ks, c_bytes, &Reestablish::Entry, (&adopter, ad_bytes)).await,
            Err(AppError::SubjectRevoked(_))
        ));
    }

    /// VTI-ACL-078: a suspended grant past its deadline is withdrawn from its
    /// carrier; one not yet due is kept.
    #[tokio::test]
    async fn vti_acl_078_due_grants_are_withdrawn() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        revoke(&ks, A, None, false, |_, _| false).await.unwrap();
        let (b, bytes) = read(&ks, B).await;
        let due = b.attestation_grants[0]
            .suspension
            .as_ref()
            .unwrap()
            .withdraw_after;
        assert!(
            withdraw_due_grants_if_unchanged(&ks, bytes, due - 1, "system:sweeper")
                .await
                .unwrap()
        );
        assert_eq!(
            read(&ks, B).await.0.attestation_grants.len(),
            1,
            "not yet due"
        );
        let (_, bytes) = read(&ks, B).await;
        assert!(
            withdraw_due_grants_if_unchanged(&ks, bytes, due, "system:sweeper")
                .await
                .unwrap()
        );
        assert!(read(&ks, B).await.0.attestation_grants.is_empty());
    }

    /// VTI-ACL-075 before any sweep: a dependant of a writer past its
    /// `expiresAt`, or past an uncleared `claimBy`, or whose writer row is
    /// gone, confers nothing at the authorization check; one with no recorded
    /// writer is unaffected; one whose writer is merely suspended stands.
    #[tokio::test]
    async fn vti_acl_075_a_dependant_of_a_departed_writer_confers_nothing_before_the_sweep() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        let now = now_epoch();
        let (a, b, c) = chain(&ks).await;
        assert!(check_acl_entry(&ks, B).await.is_ok(), "a live writer");
        assert!(entry_stands(&ks, &b, now).await);

        // Expired, not yet swept.
        put(&ks, &a.clone().with_expires_at(Some(now - 1))).await;
        assert!(writer_departed(&ks, &b, now).await.unwrap());
        assert!(matches!(
            check_acl_entry(&ks, B).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(!entry_stands(&ks, &b, now).await);
        // One level only: C's writer (B) has not itself departed.
        assert!(check_acl_entry(&ks, C).await.is_ok());

        // Past an uncleared claimBy.
        put(&ks, &a.clone().with_claim_by(Some(now - 1))).await;
        assert!(writer_departed(&ks, &b, now).await.unwrap());

        // Gone without a departure.
        crate::acl::delete_acl_entry(&ks, A).await.unwrap();
        assert!(matches!(
            check_acl_entry(&ks, B).await,
            Err(AppError::Forbidden(_))
        ));

        // A writer suspended (not departed) leaves its dependants standing.
        let mut b_suspended = b.clone();
        b_suspended.suspension = Some(Suspension {
            departed: A.into(),
            departed_entry: a.entry_id.clone(),
            cause: SuspensionCause::Revoked,
            suspended_at: now,
            withdraw_after: now + REVIEW_PERIOD_SECS,
        });
        put(&ks, &b_suspended).await;
        assert!(!writer_departed(&ks, &c, now).await.unwrap());
        assert!(check_acl_entry(&ks, C).await.is_ok());

        // No recorded writer: unaffected.
        let legacy = put(&ks, &admin("did:key:zLegacy")).await;
        assert!(legacy.writer_entry.is_none());
        assert!(check_acl_entry(&ks, "did:key:zLegacy").await.is_ok());
    }

    /// The writer is followed by entry id when it has rotated away from the
    /// subject the hint names, and an unreadable row fails closed.
    #[tokio::test]
    async fn a_rotated_writer_is_found_and_an_unreadable_row_fails_closed() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        let now = now_epoch();
        let (a, b, _) = chain(&ks).await;
        let mut rotated = a.clone();
        rotated.did = "did:key:zRotatedA".into();
        put(&ks, &rotated).await;
        crate::acl::delete_acl_entry(&ks, A).await.unwrap();
        assert!(!writer_departed(&ks, &b, now).await.unwrap(), "found by id");

        ks.insert_raw(acl_key("did:key:zGarbled"), b"not json".to_vec())
            .await
            .unwrap();
        crate::acl::delete_acl_entry(&ks, "did:key:zRotatedA")
            .await
            .unwrap();
        assert!(writer_departed(&ks, &b, now).await.is_err());
        assert!(!entry_stands(&ks, &b, now).await);
    }

    #[tokio::test]
    async fn vti_ctx_045_a_service_owner_removal_departs_its_sub_services_never_its_creator_records()
     {
        use crate::acl::{Capability, CreatorRecord, get_creator_record_with_bytes};
        let (store, _dir) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        let owner = AclEntry::new(A, Role::Initiator, "root")
            .with_contexts(vec!["svc".into()])
            .with_capabilities(vec![Capability::ServiceOwner]);
        let mut sub = AclEntry::new(B, Role::Application, A)
            .with_contexts(vec!["svc/a".into()])
            .written_by(&owner);
        sub.sub_service = true;
        let plain = AclEntry::new(C, Role::Application, A)
            .with_contexts(vec!["svc".into()])
            .written_by(&owner);
        store_acl_entry(&ks, &sub).await.unwrap();
        store_acl_entry(&ks, &plain).await.unwrap();
        let record = CreatorRecord::new("svc/made", "m/26'/2'/7'", &owner).unwrap();
        ks.insert(crate::acl::creator_record_key(&record.context), &record)
            .await
            .unwrap();
        // `service-owner` removed; the entry stays.
        let without = AclEntry {
            capabilities: Vec::new(),
            ..owner.clone()
        };
        store_acl_entry(&ks, &without).await.unwrap();
        let (_, bytes) = get_acl_entry_with_bytes(&ks, A).await.unwrap().unwrap();
        let outcomes = depart_acl_entry_if_unchanged(
            &ks,
            Departure::service_owner_removed(A, bytes, "root"),
            |_, _| false,
        )
        .await
        .unwrap()
        .expect("applied");
        assert_eq!(outcomes.len(), 1, "the sub-service, and nothing else");
        assert!(get_acl_entry(&ks, B).await.unwrap().unwrap().is_suspended());
        assert!(!get_acl_entry(&ks, C).await.unwrap().unwrap().is_suspended());
        assert!(
            get_acl_entry(&ks, A).await.unwrap().is_some(),
            "the entry stays"
        );
        let (kept, _) = get_creator_record_with_bytes(&ks, "svc/made")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept, record, "creator record untouched");
        let (b, _) = read(&ks, B).await;
        assert_eq!(
            b.suspension.map(|s| s.cause),
            Some(SuspensionCause::AuthorityRemoved),
            "a service owner's removal names no adopter (AclEntry 0.6)"
        );
    }

    /// VTI-ACL-078, CONVENTIONS §15 item 8: the one mapping from a departure
    /// to its cause. Only a revocation states `revoked`; a removal states
    /// `removed`, whether or not it names an adopter.
    #[test]
    fn vti_acl_078_each_departure_states_its_own_cause() {
        let revocation = |compromised| DepartureKind::Revocation {
            revoked_by: "did:key:zRevoker".into(),
            compromised,
        };
        let cases = [
            (revocation(false), false, SuspensionCause::Revoked),
            (revocation(false), true, SuspensionCause::AdopterIneligible),
            (revocation(true), true, SuspensionCause::Compromised),
            (revocation(true), false, SuspensionCause::Compromised),
            (
                DepartureKind::Lapse(SuspensionCause::Expired),
                false,
                SuspensionCause::Expired,
            ),
            (
                DepartureKind::Lapse(SuspensionCause::ClaimLapsed),
                false,
                SuspensionCause::ClaimLapsed,
            ),
            (DepartureKind::Withdrawal, false, SuspensionCause::Withdrawn),
            (DepartureKind::Removal, false, SuspensionCause::Removed),
            (DepartureKind::Removal, true, SuspensionCause::Removed),
            (
                DepartureKind::ServiceOwnerRemoved,
                false,
                SuspensionCause::AuthorityRemoved,
            ),
        ];
        for (kind, adopter_named, cause) in cases {
            assert_eq!(kind.suspension_cause(adopter_named), cause, "{kind:?}");
        }
    }

    /// CONVENTIONS §17: the two 0.6 causes are the ones a 0.5 reader cannot
    /// be shown; every other renders unchanged. The wire names are 0.6's.
    #[test]
    fn the_causes_new_in_acl_entry_0_6_are_not_rendered_to_0_5() {
        for (cause, wire, in_0_5) in [
            (SuspensionCause::Revoked, "revoked", true),
            (SuspensionCause::Compromised, "compromised", true),
            (SuspensionCause::Expired, "expired", true),
            (SuspensionCause::ClaimLapsed, "claimLapsed", true),
            (SuspensionCause::Withdrawn, "withdrawn", true),
            (
                SuspensionCause::AdopterIneligible,
                "adopterIneligible",
                true,
            ),
            (SuspensionCause::Removed, "removed", false),
            (SuspensionCause::AuthorityRemoved, "authorityRemoved", false),
        ] {
            assert_eq!(cause.as_str(), wire);
            assert_eq!(serde_json::to_value(cause).unwrap(), wire);
            assert_eq!(cause.in_acl_entry_0_5(), in_0_5, "{wire}");
        }
    }

    /// VTI-ACL-074, VTI-ACL-078: a removal other than by revocation suspends
    /// every dependant `removed`, its audit rows carry the same cause, and it
    /// writes no revocation record (VTI-ACL-083).
    #[tokio::test]
    async fn vti_acl_078_a_removal_suspends_removed_not_revoked() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        let (_, a_bytes) = read(&ks, A).await;
        let outcomes = depart_acl_entry_if_unchanged(
            &ks,
            Departure::removal(A, a_bytes, "system:context-delete"),
            |_, _| true,
        )
        .await
        .unwrap()
        .expect("applied");
        assert!(!outcomes.is_empty());
        assert!(outcomes.iter().all(|o| matches!(
            &o.outcome,
            Outcome::Suspended(s) if s.cause == SuspensionCause::Removed
        )));
        let (b, _) = read(&ks, B).await;
        assert_eq!(
            b.suspension.map(|s| s.cause),
            Some(SuspensionCause::Removed)
        );
        assert!(get_revocation_record(&ks, A).await.unwrap().is_none());
        let ev = events(&ks).await;
        assert!(ev.iter().any(|e| e.event == DepartureEventKind::Suspend));
        assert!(
            ev.iter()
                .filter(|e| e.event == DepartureEventKind::Suspend)
                .all(|e| e.cause == Some(SuspensionCause::Removed)),
            "{ev:?}"
        );
    }

    /// A removal naming an adopter (a provisioning rollover) transfers what
    /// the adopter could write, and suspends the rest `removed`, not
    /// `adopterIneligible`: that cause is a revocation's (CONVENTIONS §15
    /// items 4 and 8).
    #[tokio::test]
    async fn vti_acl_078_a_rollover_suspends_what_its_successor_cannot_write_removed() {
        let (store, _d) = temp_store();
        let ks = store.keyspace("acl").unwrap();
        chain(&ks).await;
        put(&ks, &admin(ADOPTER)).await;
        let (_, a_bytes) = read(&ks, A).await;
        let adopter = Some(read(&ks, ADOPTER).await);
        let outcomes = depart_acl_entry_if_unchanged(
            &ks,
            Departure::removal(A, a_bytes, "system:rollover").with_adopter(adopter),
            |_, t| matches!(t, Target::Entry(_)),
        )
        .await
        .unwrap()
        .expect("applied");
        assert!(
            outcomes
                .iter()
                .any(|o| matches!(o.outcome, Outcome::Transferred))
        );
        assert!(outcomes.iter().any(|o| matches!(
            &o.outcome,
            Outcome::Suspended(s) if s.cause == SuspensionCause::Removed
        )));
        assert!(outcomes.iter().all(|o| !matches!(
            &o.outcome,
            Outcome::Suspended(s) if s.cause != SuspensionCause::Removed
        )));
    }

    /// A suspension stored before AclEntry 0.6 — `revoked` for a removal —
    /// still reads, and keeps its cause: history is not rewritten.
    #[test]
    fn a_suspension_stored_before_0_6_still_reads() {
        let stored = serde_json::json!({
            "departed": A,
            "cause": "revoked",
            "suspended_at": 1,
            "withdraw_after": 2,
        });
        let s: Suspension = serde_json::from_value(stored).unwrap();
        assert_eq!(s.cause, SuspensionCause::Revoked);
        assert!(s.cause.in_acl_entry_0_5());
    }
}
