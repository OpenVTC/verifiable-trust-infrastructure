//! When a writer departs, at a community (**VTI-ACL-074 – 079**,
//! **VTI-VTC-055**, **VTI-DIR-102**). Design note:
//! `docs/05-design-notes/vtc-writer-departure.md`.
//!
//! An entry **departs** when it is removed — by `acl/revoke`, by a member's
//! removal or leaving, by an invitation's withdrawal, by an operator — when it
//! **lapses** at its `expiresAt`, or when it is **withdrawn** as a suspended
//! dependant past its deadline. A key rotation is not a departure: the entry
//! keeps its id ([`super::lineage`]) and everything that names it follows.
//!
//! # Dependants
//!
//! The dependants of a departing entry are:
//!
//! - every entry whose [`super::lineage::Lineage::writer_entry`] is its id
//!   (`entry`);
//! - every appointment on any entry whose `delegator_entry` is its id
//!   (`appointment`, VTI-VTC-053), and every other non-git resource grant it
//!   delegated (`grant`: door staff, a resource's manager);
//! - every group binding it was made under (`groupBinding`, VTI-DIR-102): the
//!   binding's record here ([`BinderRecord`]) and the group grant rows it
//!   provisioned onto members' entries.
//!
//! A git right keeps the git namespace's own departed-granter lifecycle and is
//! not one of them.
//!
//! # One batch
//!
//! [`depart_if_unchanged`] transfers each dependant to the adopting entry, or
//! suspends it, in the **same store batch** that removes the departing entry
//! (or, for a lapse, that requires it unchanged), and writes one event row per
//! transfer, suspension and withdrawal (`acl-departure:`), which
//! [`flush_events`] moves into the audit log (VTI-ACL-079). Every row read to
//! decide the outcome — the departing entry, the caller's, the adopter's, each
//! dependant's and each binder record — is required unchanged, so a write
//! landing in between refuses the batch and the caller decides again. A cascade
//! (a withdrawal suspending what the withdrawn entry wrote) is a chain of such
//! batches; a crash between them leaves the next level suspended, never
//! standing.
//!
//! # Until the sweep
//!
//! A lapse is a departure at `expiresAt`, but the sweep that performs it runs
//! every minute. Meanwhile [`resolve_writers`] marks, at every read, an entry or
//! grant whose recorded writer is no longer stored or is past its expiry, and
//! such an entry or grant confers nothing (VTI-ACL-075). One level only, and
//! nothing written before writers were recorded is affected.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::{info, warn};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use super::capability::{CapRef, Capability, ResourceQualifier};
use super::entry::{VtcAclEntry, decode};
use super::lineage::{DepartureSuspension, SuspensionCause, withdraw_after};
use super::resource_grant::ResourceGrant;
use super::storage::{BoundRow, acl_key, index_rows, removal_into_batch};
use crate::auth::session::now_epoch;
use crate::server::AppState;

/// The key head of a transfer, suspension, re-establishment or withdrawal not
/// yet moved to the audit log.
pub const DEPARTURE_EVENT_PREFIX: &str = "acl-departure:";

/// The key head of a group binding's binder record.
pub const BINDER_PREFIX: &str = "acl-binder:";

/// What a dependant is (`acl/_shared/0.5` `Dependant.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DependantKind {
    Entry,
    Grant,
    Appointment,
    GroupBinding,
}

impl DependantKind {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Grant => "grant",
            Self::Appointment => "appointment",
            Self::GroupBinding => "groupBinding",
        }
    }

    /// The kind its wire name names, if this community keeps any of it.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "entry" => Some(Self::Entry),
            "grant" => Some(Self::Grant),
            "appointment" => Some(Self::Appointment),
            "groupBinding" => Some(Self::GroupBinding),
            _ => None,
        }
    }
}

/// One dependant, by kind, subject and resource.
///
/// - `entry`: `subject` is the entry's subject.
/// - `appointment` / `grant`: `subject` is the entry carrying it, `resource`
///   the grant as `capability[/grade]@qualifier` ([`ResourceGrant::display`]).
/// - `groupBinding`: `resource` is `<groupId>/<bindingId>`; no subject.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Dependant {
    pub kind: DependantKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

impl Dependant {
    pub fn entry(subject: impl Into<String>) -> Self {
        Self {
            kind: DependantKind::Entry,
            subject: Some(subject.into()),
            resource: None,
        }
    }

    pub fn grant(carrier: impl Into<String>, g: &ResourceGrant) -> Self {
        Self {
            kind: if g.is_appointment() {
                DependantKind::Appointment
            } else {
                DependantKind::Grant
            },
            subject: Some(carrier.into()),
            resource: Some(g.display()),
        }
    }

    pub fn binding(group_id: &str, binding_id: &str) -> Self {
        Self {
            kind: DependantKind::GroupBinding,
            subject: None,
            resource: Some(binding_resource(group_id, binding_id)),
        }
    }

    /// The wire form (`acl/_shared/0.5` `Dependant`).
    pub fn wire(&self) -> Value {
        let mut v = json!({ "kind": self.kind.as_str() });
        if let Some(s) = &self.subject {
            v["subject"] = json!(s);
        }
        if let Some(r) = &self.resource {
            v["resource"] = json!(r);
        }
        v
    }
}

/// `<groupId>/<bindingId>`: how a binding is named as a dependant.
pub fn binding_resource(group_id: &str, binding_id: &str) -> String {
    format!("{group_id}/{binding_id}")
}

/// `Suspension` (`acl/_shared/0.5`), as JSON.
pub fn suspension_wire(s: &DepartureSuspension) -> Value {
    use vta_sdk::protocols::auth::epoch_to_rfc3339;
    json!({
        "departed": s.departed,
        "cause": s.cause.as_str(),
        "suspendedAt": epoch_to_rfc3339(s.suspended_at),
        "withdrawAfter": epoch_to_rfc3339(s.withdraw_after),
    })
}

/// What a departure did with one dependant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Transferred,
    Suspended(DepartureSuspension),
}

/// One dependant and what was done with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependantOutcome {
    pub dependant: Dependant,
    pub outcome: Outcome,
}

impl DependantOutcome {
    /// `DependantOutcome` (`acl/revoke/0.4`), as JSON.
    pub fn wire(&self) -> Value {
        match &self.outcome {
            Outcome::Transferred => {
                json!({ "dependant": self.dependant.wire(), "outcome": "transferred" })
            }
            Outcome::Suspended(s) => json!({
                "dependant": self.dependant.wire(),
                "outcome": "suspended",
                "suspension": suspension_wire(s),
            }),
        }
    }
}

// ─── binder records ──────────────────────────────────────────────────────

/// Who a `grants` or `role` group binding was made under, here in the ACL
/// keyspace so that its transfer or suspension is in the departure's own batch.
/// Written by a departure or a re-establishment; until then the binding's own
/// record (`groups::bindings::Binding`) names its binder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinderRecord {
    pub group_id: String,
    pub binding_id: String,
    /// The binder's subject.
    pub binder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binder_entry: Option<String>,
    /// Set while the binding is a suspended dependant: it provisions nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension: Option<DepartureSuspension>,
    /// Withdrawn at its deadline: it provisions nothing, and the binding is
    /// being removed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withdrawn: bool,
}

fn binder_key(group_id: &str, binding_id: &str) -> String {
    format!("{BINDER_PREFIX}{group_id}:{binding_id}")
}

/// The binder record of a binding, if a departure has written one.
pub async fn binder_record(
    ks: &KeyspaceHandle,
    group_id: &str,
    binding_id: &str,
) -> Result<Option<BinderRecord>, AppError> {
    ks.get(binder_key(group_id, binding_id)).await
}

async fn binder_records(ks: &KeyspaceHandle) -> Result<Vec<(Vec<u8>, BinderRecord)>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks
        .prefix_iter_raw(BINDER_PREFIX.as_bytes().to_vec())
        .await?
    {
        match serde_json::from_slice::<BinderRecord>(&raw) {
            Ok(r) => out.push((raw, r)),
            Err(e) => warn!(error = %e, "unreadable binder record"),
        }
    }
    Ok(out)
}

/// `old` rolled its entry to `new`: the binder records naming `old` name `new`.
pub async fn repoint_binders(ks: &KeyspaceHandle, old: &str, new: &str) -> Result<(), AppError> {
    for (mut raw, mut r) in binder_records(ks).await? {
        let key = binder_key(&r.group_id, &r.binding_id);
        // Only while it is still as read, so a record that went meanwhile does
        // not come back.
        while r.binder == old {
            r.binder = new.to_string();
            let mut batch = Batch::new();
            batch
                .require_unchanged(key.clone(), raw)
                .insert(key.clone(), &r)?;
            if ks.apply_batch(batch).await?.is_applied() {
                break;
            }
            let Some(now) = ks.get_raw(key.clone()).await? else {
                break;
            };
            r = serde_json::from_slice(&now)?;
            raw = now;
        }
    }
    Ok(())
}

/// A `grants` or `role` binding, as a departure sees it: its binder, and the
/// capabilities it confers (to decide whether an adopter could have made it).
#[derive(Debug, Clone)]
pub struct BindingInfo {
    pub group_id: String,
    pub binding_id: String,
    /// The binder as the binding records it (`groups::authority::binder`).
    pub binder: String,
    pub caps: Vec<CapRef>,
}

/// Every authority binding of the community, read from the directory.
pub async fn binding_infos(state: &AppState) -> Result<Vec<BindingInfo>, AppError> {
    use crate::groups::authority::{AuthorityBinding, binder, capabilities_of};
    let mut out = Vec::new();
    for b in crate::groups::bindings::all(state.directory.ks()).await? {
        let Some(ab) = AuthorityBinding::from_spec(&b.binding) else {
            continue;
        };
        out.push(BindingInfo {
            group_id: b.group_id.clone(),
            binding_id: b.binding_id.clone(),
            binder: binder(&b).to_string(),
            caps: capabilities_of(state, &ab).await?,
        });
    }
    Ok(out)
}

// ─── who may adopt ───────────────────────────────────────────────────────

/// VTI-ACL-075 item 1's "holds an administrative role", kept a condition of its
/// own so a change to who may adopt changes it alone: a live administrator that
/// confers (not a suspended dependant, not standing on a departed writer) and
/// is not held by a cooling-off reduction.
pub fn holds_adopting_role(adopter: &VtcAclEntry) -> bool {
    adopter.is_administrator() && adopter.suspension.is_none()
}

/// Whether `adopter` could itself write the entry `dependant` now — the same
/// test an `acl/*` write is judged by ([`super::granting::check_write`]), which
/// also refuses an entry adopting itself.
pub fn could_write(adopter: &VtcAclEntry, dependant: &VtcAclEntry, now: u64) -> bool {
    holds_adopting_role(adopter) && super::granting::check_write(adopter, dependant, now).is_ok()
}

/// Whether `adopter` could itself make the appointment or grant `g` on
/// `carrier`'s entry now: it holds the covering capability at the grant's
/// resource (VTI-VTC-053), and is not the carrier.
pub fn could_grant(adopter: &VtcAclEntry, carrier: &str, g: &ResourceGrant) -> bool {
    if !holds_adopting_role(adopter) || adopter.did == carrier {
        return false;
    }
    let cap = super::appointment::Kind::kind_of(g)
        .map_or(g.capability, super::appointment::Kind::covered_by);
    adopter.can(cap, Some(&g.resource))
}

/// Whether `adopter` could itself make the binding `b` now: it manages the
/// group and holds, other than through a group, every capability the binding
/// confers (VTI-DIR-102, VTI-DIR-104).
pub fn could_bind(adopter: &VtcAclEntry, b: &BindingInfo) -> bool {
    holds_adopting_role(adopter)
        && adopter.can(
            Capability::GroupsManage,
            Some(&ResourceQualifier::Group(b.group_id.clone())),
        )
        && b.caps
            .iter()
            .all(|c| crate::groups::authority::binder_holds(adopter, c))
}

// ─── finding dependants ──────────────────────────────────────────────────

/// A stored row with something depending on the departing entry.
struct Row {
    bytes: Vec<u8>,
    entry: VtcAclEntry,
    /// The entry itself depends on it (and is not already suspended).
    is_entry: bool,
    /// Indices of its resource grants that depend on it.
    grants: Vec<usize>,
    /// Indices of its group grant rows that depend on it.
    group_rows: Vec<usize>,
}

/// Whether `g` (on `carrier`'s entry) is a resource grant the departure of
/// entry `id` reaches: a non-git grant it delegated, not one the carrier made
/// for itself, not already suspended.
fn grant_depends(carrier: &str, g: &ResourceGrant, id: &str) -> bool {
    g.git_right().is_none()
        && g.delegated_by != carrier
        && g.suspension.is_none()
        && g.delegator_entry.as_deref() == Some(id)
}

/// Every row with a dependant of entry `id` (`did`), by subject. An unreadable
/// row could be one: the departure fails closed rather than leave it standing.
async fn dependant_rows(
    ks: &KeyspaceHandle,
    did: &str,
    id: Option<&str>,
    bindings: &BTreeSet<(String, String)>,
) -> Result<BTreeMap<String, Row>, AppError> {
    let mut out = BTreeMap::new();
    let Some(id) = id else {
        return Ok(out);
    };
    for (_, raw) in ks.prefix_iter_raw(b"acl:".to_vec()).await? {
        let entry = decode(&raw).map_err(|e| {
            AppError::Internal(format!(
                "an ACL row could not be read while finding the dependants of {did}, so the \
                 departure cannot account for every one and nothing was changed (VTI-ACL-075): \
                 {e}"
            ))
        })?;
        if entry.did == did {
            continue;
        }
        // An entry holding no administrative authority has nothing anybody
        // wrote: its membership is the member's own.
        let is_entry = entry.lineage.writer_entry.as_deref() == Some(id)
            && entry.lineage.suspension.is_none()
            && entry.admin.is_administrator();
        let grants: Vec<usize> = entry
            .resource_grants
            .iter()
            .enumerate()
            .filter(|(_, g)| grant_depends(&entry.did, g, id))
            .map(|(i, _)| i)
            .collect();
        let group_rows: Vec<usize> = entry
            .group_grants
            .iter()
            .enumerate()
            .filter(|(_, g)| {
                g.delegator_entry.as_deref() == Some(id)
                    || bindings.contains(&(g.group_id.clone(), g.binding_id.clone()))
            })
            .map(|(i, _)| i)
            .collect();
        if is_entry || !grants.is_empty() || !group_rows.is_empty() {
            out.insert(
                entry.did.clone(),
                Row {
                    bytes: raw,
                    entry,
                    is_entry,
                    grants,
                    group_rows,
                },
            );
        }
    }
    Ok(out)
}

/// The bindings whose binder is the departing entry, with their records as
/// stored (`None`: no record yet). A binding already suspended or withdrawn is
/// not one again.
async fn dependant_bindings(
    ks: &KeyspaceHandle,
    departing: &VtcAclEntry,
    infos: &[BindingInfo],
) -> Result<BTreeMap<(String, String), Option<(Vec<u8>, BinderRecord)>>, AppError> {
    let mut out = BTreeMap::new();
    let records: HashMap<(String, String), (Vec<u8>, BinderRecord)> = binder_records(ks)
        .await?
        .into_iter()
        .map(|(raw, r)| ((r.group_id.clone(), r.binding_id.clone()), (raw, r)))
        .collect();
    let id = departing.lineage.entry_id.as_deref();
    for ((g, b), (raw, r)) in &records {
        if r.suspension.is_none()
            && !r.withdrawn
            && (id.is_some() && r.binder_entry.as_deref() == id
                || r.binder_entry.is_none() && r.binder == departing.did)
        {
            out.insert((g.clone(), b.clone()), Some((raw.clone(), r.clone())));
        }
    }
    for i in infos {
        let k = (i.group_id.clone(), i.binding_id.clone());
        if !records.contains_key(&k) && i.binder == departing.did {
            out.insert(k, None);
        }
    }
    Ok(out)
}

/// The dependants of `entry`, without changing anything.
pub async fn dependants_of(
    ks: &KeyspaceHandle,
    entry: &VtcAclEntry,
    infos: &[BindingInfo],
) -> Result<Vec<Dependant>, AppError> {
    let bindings = dependant_bindings(ks, entry, infos).await?;
    let keys: BTreeSet<_> = bindings.keys().cloned().collect();
    let rows = dependant_rows(ks, &entry.did, entry.lineage.entry_id.as_deref(), &keys).await?;
    let mut out = Vec::new();
    for (did, row) in &rows {
        if row.is_entry {
            out.push(Dependant::entry(did.clone()));
        }
        for i in &row.grants {
            out.push(Dependant::grant(
                did.clone(),
                &row.entry.resource_grants[*i],
            ));
        }
    }
    let mut seen = keys;
    for row in rows.values() {
        for i in &row.group_rows {
            let g = &row.entry.group_grants[*i];
            seen.insert((g.group_id.clone(), g.binding_id.clone()));
        }
    }
    out.extend(seen.iter().map(|(g, b)| Dependant::binding(g, b)));
    Ok(out)
}

// ─── the departure ───────────────────────────────────────────────────────

/// How an entry departs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DepartureKind {
    /// Removed by `acl/revoke`. `compromised`: every dependant is suspended,
    /// none transferred (VTI-ACL-076).
    Revocation { compromised: bool },
    /// Removed by another operation — a member's removal or leaving, an
    /// invitation's withdrawal, an operator's offline removal. Nobody states a
    /// disposition, so every dependant is suspended (`removed`: no revocation
    /// was made, VTI-ACL-078).
    Removal,
    /// Lapsed at its `expiresAt`: the entry stays (it confers nothing), and
    /// every dependant is suspended (`expired`).
    Lapse,
    /// Itself a suspended dependant, withdrawn at its deadline (VTI-ACL-078):
    /// removed — or, for an active member's entry, stripped of the
    /// administrative authority its departed writer wrote — and its own
    /// dependants suspended (`withdrawn`).
    Withdrawal { keep_membership: bool },
}

impl DepartureKind {
    /// The `Suspension.cause` of every dependant this departure suspends
    /// rather than transfers (`acl/_shared/0.6` CONVENTIONS §15 item 8):
    /// `adopter_named` says whether a revocation names an adopting entry.
    ///
    /// The community's one mapping from a departure to its cause; the node's
    /// own is `vti_common::acl::DepartureKind::suspension_cause`. Only a
    /// revocation states `revoked` (VTI-ACL-083).
    pub fn suspension_cause(&self, adopter_named: bool) -> SuspensionCause {
        match self {
            Self::Revocation { compromised: true } => SuspensionCause::Compromised,
            Self::Revocation { .. } if adopter_named => SuspensionCause::AdopterIneligible,
            Self::Revocation { .. } => SuspensionCause::Revoked,
            Self::Removal => SuspensionCause::Removed,
            Self::Lapse => SuspensionCause::Expired,
            Self::Withdrawal { .. } => SuspensionCause::Withdrawn,
        }
    }
}

/// One departure, for [`depart_if_unchanged`].
pub struct Departure<'a> {
    /// The departing entry's subject.
    pub did: String,
    /// Its row as read: the departure applies only while it is unchanged.
    pub expected: Vec<u8>,
    /// Another row required unchanged (the caller's own).
    pub bound: BoundRow<'a>,
    pub kind: DepartureKind,
    /// The adopting entry a revocation names, with its row as read.
    pub adopter: Option<(VtcAclEntry, Vec<u8>)>,
    /// Who the audit rows name as acting.
    pub actor: String,
}

impl<'a> Departure<'a> {
    pub fn new(did: &str, expected: Vec<u8>, kind: DepartureKind, actor: &str) -> Self {
        Self {
            did: did.to_string(),
            expected,
            bound: None,
            kind,
            adopter: None,
            actor: actor.to_string(),
        }
    }

    #[must_use]
    pub fn with_bound(mut self, bound: BoundRow<'a>) -> Self {
        self.bound = bound;
        self
    }

    #[must_use]
    pub fn with_adopter(mut self, adopter: Option<(VtcAclEntry, Vec<u8>)>) -> Self {
        self.adopter = adopter;
        self
    }
}

/// One transfer, suspension, re-establishment or withdrawal (VTI-ACL-079),
/// until [`flush_events`] moves it into the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DepartureEvent {
    /// `transfer`, `suspend`, `reestablish` or `withdraw`.
    pub event: String,
    pub departed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub departed_entry: Option<String>,
    pub dependant: Dependant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adopter: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<SuspensionCause>,
    pub actor: String,
    pub at: u64,
}

fn event_into(batch: &mut Batch, event: &DepartureEvent) -> Result<(), AppError> {
    batch.insert(
        format!("{DEPARTURE_EVENT_PREFIX}{}", uuid::Uuid::new_v4()),
        event,
    )?;
    Ok(())
}

/// Remove (or, for a lapse, keep) the departing entry and transfer or suspend
/// every dependant of it, in one batch (module docs). `infos` are the
/// community's authority bindings ([`binding_infos`]); an offline caller with
/// no directory passes none, and then a binding is found by its rows alone and
/// suspended.
///
/// The adopter applies only to a revocation not stated compromised, and never
/// when it is the departing entry or one of its dependants; each dependant it
/// could not itself write is suspended `adopterIneligible`.
///
/// `Ok(None)` when a row read to decide it changed meanwhile: nothing is
/// written, and the caller reads again and decides again.
pub async fn depart_if_unchanged(
    ks: &KeyspaceHandle,
    infos: &[BindingInfo],
    departure: Departure<'_>,
) -> Result<Option<Vec<DependantOutcome>>, AppError> {
    let departing = decode(&departure.expected)?;
    let id = departing.lineage.entry_id.clone();
    let now = now_epoch();
    let bindings = dependant_bindings(ks, &departing, infos).await?;
    let keys: BTreeSet<_> = bindings.keys().cloned().collect();
    let mut rows = dependant_rows(ks, &departing.did, id.as_deref(), &keys).await?;

    let adopter = match (&departure.kind, &departure.adopter) {
        (DepartureKind::Revocation { compromised: false }, Some((a, _)))
            if a.did != departing.did && !rows.get(&a.did).is_some_and(|r| r.is_entry) =>
        {
            Some(a)
        }
        _ => None,
    };
    let cause = departure.kind.suspension_cause(departure.adopter.is_some());
    let suspension = |expires_at: Option<u64>| DepartureSuspension {
        departed: departing.did.clone(),
        departed_entry: id.clone(),
        cause,
        suspended_at: now,
        withdraw_after: withdraw_after(now, expires_at),
    };
    let event =
        |kind: &str, dependant: &Dependant, adopter: Option<&str>, c: Option<SuspensionCause>| {
            DepartureEvent {
                event: kind.to_string(),
                departed: departing.did.clone(),
                departed_entry: id.clone(),
                dependant: dependant.clone(),
                adopter: adopter.map(str::to_string),
                cause: c,
                actor: departure.actor.clone(),
                at: now,
            }
        };
    let adopter_id = adopter.and_then(|a| a.lineage.entry_id.clone());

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

    // Bindings first: their disposition decides what their rows become.
    let mut binding_taken: BTreeMap<(String, String), bool> = BTreeMap::new();
    let mut all_bindings = keys.clone();
    for row in rows.values() {
        for i in &row.group_rows {
            let g = &row.entry.group_grants[*i];
            all_bindings.insert((g.group_id.clone(), g.binding_id.clone()));
        }
    }
    for (g, b) in &all_bindings {
        let dependant = Dependant::binding(g, b);
        let info = infos
            .iter()
            .find(|i| i.group_id == *g && i.binding_id == *b);
        let take = match (adopter, &adopter_id, info) {
            (Some(a), Some(aid), Some(info)) if could_bind(a, info) => Some((a, aid)),
            _ => None,
        };
        let stored = match bindings.get(&(g.clone(), b.clone())) {
            Some(s) => s.clone(),
            None => {
                let raw = ks.get_raw(binder_key(g, b).as_bytes()).await?;
                raw.and_then(|r| {
                    serde_json::from_slice::<BinderRecord>(&r)
                        .ok()
                        .map(|rec| (r, rec))
                })
            }
        };
        let mut record = stored
            .as_ref()
            .map(|(_, r)| r.clone())
            .unwrap_or(BinderRecord {
                group_id: g.clone(),
                binding_id: b.clone(),
                binder: departing.did.clone(),
                binder_entry: id.clone(),
                suspension: None,
                withdrawn: false,
            });
        match &stored {
            Some((raw, _)) => batch.require_unchanged(binder_key(g, b), raw.clone()),
            None => batch.require_absent(binder_key(g, b)),
        };
        match take {
            Some((a, aid)) => {
                record.binder = a.did.clone();
                record.binder_entry = Some(aid.clone());
                record.suspension = None;
                events.push(event("transfer", &dependant, Some(&a.did), None));
                outcomes.push(DependantOutcome {
                    dependant,
                    outcome: Outcome::Transferred,
                });
                binding_taken.insert((g.clone(), b.clone()), true);
            }
            None => {
                let s = suspension(None);
                record.suspension = Some(s.clone());
                events.push(event("suspend", &dependant, None, Some(s.cause)));
                outcomes.push(DependantOutcome {
                    dependant,
                    outcome: Outcome::Suspended(s),
                });
                binding_taken.insert((g.clone(), b.clone()), false);
            }
        }
        batch.insert(binder_key(g, b), &record)?;
    }

    let mut suspended_subjects = Vec::new();
    for (did, row) in rows.iter_mut() {
        let original = row.entry.clone();
        let mut next = row.entry.clone();
        if row.is_entry {
            let dependant = Dependant::entry(did.clone());
            let take = adopter
                .filter(|a| a.did != *did && could_write(a, &original, now))
                .zip(adopter_id.as_ref());
            match take {
                Some((a, aid)) => {
                    next.lineage.writer_entry = Some(aid.clone());
                    next.delegated_by = Some(a.did.clone());
                    events.push(event("transfer", &dependant, Some(&a.did), None));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Transferred,
                    });
                }
                None => {
                    let s = suspension(original.expires_at);
                    next.lineage.suspension = Some(s.clone());
                    events.push(event("suspend", &dependant, None, Some(s.cause)));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Suspended(s),
                    });
                    suspended_subjects.push(did.clone());
                }
            }
        }
        for i in &row.grants {
            let grant = &original.resource_grants[*i];
            let dependant = Dependant::grant(did.clone(), grant);
            let take = adopter
                .filter(|a| could_grant(a, did, grant))
                .zip(adopter_id.as_ref());
            let g = &mut next.resource_grants[*i];
            match take {
                Some((a, aid)) => {
                    g.delegated_by = a.did.clone();
                    g.delegator_entry = Some(aid.clone());
                    events.push(event("transfer", &dependant, Some(&a.did), None));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Transferred,
                    });
                }
                None => {
                    let expires = grant
                        .expires_at
                        .map(|t| u64::try_from(crate::clock::unix_secs(t)).unwrap_or(0));
                    let s = suspension(expires);
                    g.suspension = Some(s.clone());
                    events.push(event("suspend", &dependant, None, Some(s.cause)));
                    outcomes.push(DependantOutcome {
                        dependant,
                        outcome: Outcome::Suspended(s),
                    });
                }
            }
        }
        // A group grant row follows its binding: re-pointed to the adopter,
        // or — the binding suspended — gone until it is re-established, when
        // the reconciler provisions it again.
        let mut drop_rows = BTreeSet::new();
        for i in &row.group_rows {
            let gg = &mut next.group_grants[*i];
            match binding_taken.get(&(gg.group_id.clone(), gg.binding_id.clone())) {
                Some(true) => {
                    if let (Some(a), Some(aid)) = (adopter, &adopter_id) {
                        gg.delegated_by = a.did.clone();
                        gg.delegator_entry = Some(aid.clone());
                    }
                }
                _ => {
                    drop_rows.insert(*i);
                }
            }
        }
        if !drop_rows.is_empty() {
            let mut i = 0;
            next.group_grants.retain(|_| {
                let keep = !drop_rows.contains(&i);
                i += 1;
                keep
            });
        }
        next.lineage.version = next.lineage.version.saturating_add(1);
        batch.require_unchanged(acl_key(did), row.bytes.clone());
        batch.insert(acl_key(did), &next)?;
        index_rows(&mut batch, &next);
    }

    // The departing entry itself.
    match &departure.kind {
        DepartureKind::Lapse => {}
        DepartureKind::Withdrawal { keep_membership } => {
            if let Some(s) = &departing.lineage.suspension {
                events.push(DepartureEvent {
                    event: "withdraw".into(),
                    departed: s.departed.clone(),
                    departed_entry: s.departed_entry.clone(),
                    dependant: Dependant::entry(departing.did.clone()),
                    adopter: None,
                    cause: Some(s.cause),
                    actor: departure.actor.clone(),
                    at: now,
                });
            }
            if *keep_membership {
                // What the departed writer wrote is the administrative
                // authority; the membership is the member's own.
                let mut kept = departing.clone();
                kept.admin = super::AdminAuthority::none();
                kept.delegated_by = None;
                kept.lineage.writer_entry = None;
                kept.lineage.suspension = None;
                kept.lineage.version = kept.lineage.version.saturating_add(1);
                kept.updated_at = Some(now);
                kept.updated_by = Some(departure.actor.clone());
                batch.insert(acl_key(&departing.did), &kept)?;
                index_rows(&mut batch, &kept);
            } else {
                removal_into_batch(ks, &mut batch, &departing.did, &departure.expected).await?;
            }
        }
        DepartureKind::Revocation { .. } | DepartureKind::Removal => {
            removal_into_batch(ks, &mut batch, &departing.did, &departure.expected).await?;
        }
    }
    for e in &events {
        event_into(&mut batch, e)?;
    }
    if !ks.apply_batch(batch).await?.is_applied() {
        return Ok(None);
    }
    crate::admin_events::notify_authority();
    for o in &outcomes {
        if let Outcome::Suspended(s) = &o.outcome {
            warn!(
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
    let _ = suspended_subjects;
    Ok(Some(outcomes))
}

/// [`depart_if_unchanged`] with the community's bindings read, followed by what
/// happens once it is written: the events moved to the audit log, the
/// sessions of every suspended entry's subject and of a removed entry
/// revoked, the directory's bindings re-pointed and the reconciler woken.
pub async fn depart(
    state: &AppState,
    departure: Departure<'_>,
) -> Result<Option<Vec<DependantOutcome>>, AppError> {
    let infos = binding_infos(state).await?;
    let removed = !matches!(
        departure.kind,
        DepartureKind::Lapse
            | DepartureKind::Withdrawal {
                keep_membership: true
            }
    );
    let did = departure.did.clone();
    let adopter = departure.adopter.as_ref().map(|(a, _)| a.did.clone());
    let Some(outcomes) = depart_if_unchanged(&state.acl_ks, &infos, departure).await? else {
        return Ok(None);
    };
    after(state, &outcomes, adopter.as_deref()).await;
    if removed {
        let _ = crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, &did).await;
    }
    Ok(Some(outcomes))
}

/// What follows a written departure or re-establishment (see [`depart`]).
async fn after(state: &AppState, outcomes: &[DependantOutcome], adopter: Option<&str>) {
    flush_events(state).await;
    let mut kick = false;
    for o in outcomes {
        match (&o.dependant.kind, &o.outcome) {
            (DependantKind::Entry, Outcome::Suspended(_)) => {
                if let Some(s) = &o.dependant.subject {
                    let _ =
                        crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, s).await;
                }
            }
            (DependantKind::GroupBinding, outcome) => {
                kick = true;
                if let (Outcome::Transferred, Some(a), Some((g, b))) = (
                    outcome,
                    adopter,
                    o.dependant
                        .resource
                        .as_deref()
                        .and_then(|r| r.split_once('/')),
                ) {
                    repoint_binding(state, g, b, a).await;
                }
            }
            _ => {}
        }
    }
    if kick {
        crate::groups::bindings::kick();
    }
}

/// The directory's own record of a binding names its new binder (display; the
/// binder record here is what provisioning reads).
async fn repoint_binding(state: &AppState, group_id: &str, binding_id: &str, to: &str) {
    let ks = state.directory.ks();
    match crate::groups::bindings::get(ks, group_id, binding_id).await {
        Ok(Some(mut b)) => {
            b.delegated_by = Some(to.to_string());
            if let Err(e) = crate::groups::bindings::put(ks, &b).await {
                warn!(group_id, binding_id, error = %e, "a transferred binding's record was not re-pointed");
            }
        }
        Ok(None) => {}
        Err(e) => {
            warn!(group_id, binding_id, error = %e, "a transferred binding could not be read")
        }
    }
}

/// Move every departure event into the audit log (VTI-ACL-079), deleting each
/// once its row is written. Run after every departure and by the sweep, so an
/// event a crash left behind is recorded at the next pass.
pub async fn flush_events(state: &AppState) {
    let Some(writer) = state.audit_writer.as_ref() else {
        return;
    };
    let rows = match state
        .acl_ks
        .prefix_iter_raw(DEPARTURE_EVENT_PREFIX.as_bytes().to_vec())
        .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "departure events could not be read");
            return;
        }
    };
    for (key, raw) in rows {
        let e: DepartureEvent = match serde_json::from_slice(&raw) {
            Ok(e) => e,
            Err(err) => {
                warn!(error = %err, "an unreadable departure event was kept");
                continue;
            }
        };
        let data = vtc_audit::AclDependantData::new(
            e.event.clone(),
            e.departed.clone(),
            e.departed_entry.clone(),
            e.dependant.kind.as_str(),
            e.dependant.subject.clone(),
            e.dependant.resource.clone(),
            e.adopter.clone(),
            e.cause.map(|c| c.as_str().to_string()),
        );
        let target = e.dependant.subject.as_deref().unwrap_or(&e.departed);
        match writer
            .write(
                &e.actor,
                Some(target),
                vtc_audit::AuditEvent::AclDependant(data),
            )
            .await
        {
            Ok(_) => {
                if let Err(err) = state.acl_ks.remove(key).await {
                    warn!(error = %err, "a recorded departure event was not cleared");
                }
            }
            Err(err) => {
                warn!(error = %err, "a departure event could not be audited; kept for the next pass")
            }
        }
    }
}

// ─── the read-time backstop ──────────────────────────────────────────────

/// Mark each entry, resource grant and group grant in `entries` whose recorded
/// writer has departed and whose departure has not been carried out — its entry
/// is no longer stored, or is past its expiry — so it confers nothing
/// (VTI-ACL-075). One level: a writer that is itself suspended has not
/// departed. Nothing without a recorded writer is affected. A writer is looked
/// for under the subject that names it first, then by its id across the ACL
/// (it rotated away); a store that cannot be read counts as departed.
pub async fn resolve_writers(ks: &KeyspaceHandle, entries: &mut [VtcAclEntry]) {
    let now = now_epoch();
    let mut known: HashMap<String, bool> = HashMap::new();
    let mut scanned: Option<HashMap<String, bool>> = None;
    for e in entries.iter() {
        if let Some(id) = &e.lineage.entry_id {
            known.insert(id.clone(), e.is_expired(now));
        }
    }
    let mut departed = async |id: &str, hint: Option<&str>| -> bool {
        if let Some(d) = known.get(id) {
            return *d;
        }
        if let Some(hint) = hint {
            match ks.get_raw(acl_key(hint).as_bytes()).await {
                Ok(Some(raw)) => {
                    if let Ok(w) = decode(&raw)
                        && w.lineage.entry_id.as_deref() == Some(id)
                    {
                        let d = w.is_expired(now);
                        known.insert(id.to_string(), d);
                        return d;
                    }
                }
                Ok(None) => {}
                Err(_) => return true,
            }
        }
        if scanned.is_none() {
            let mut all = HashMap::new();
            match ks.prefix_iter_raw(b"acl:".to_vec()).await {
                Ok(rows) => {
                    for (_, raw) in rows {
                        if let Ok(w) = decode(&raw)
                            && let Some(wid) = w.lineage.entry_id.clone()
                        {
                            all.insert(wid, w.is_expired(now));
                        }
                    }
                }
                Err(_) => return true,
            }
            scanned = Some(all);
        }
        let d = scanned
            .as_ref()
            .and_then(|m| m.get(id).copied())
            .unwrap_or(true);
        known.insert(id.to_string(), d);
        d
    };
    for e in entries.iter_mut() {
        if let Some(id) = e.lineage.writer_entry.clone() {
            e.lineage.writer_departed = departed(&id, e.delegated_by.as_deref()).await;
        }
        for g in e.resource_grants.iter_mut() {
            if let Some(id) = g.delegator_entry.clone() {
                g.delegator_departed = departed(&id, Some(&g.delegated_by)).await;
            }
        }
        for g in e.group_grants.iter_mut() {
            if let Some(id) = g.delegator_entry.clone() {
                g.delegator_departed = departed(&id, Some(&g.delegated_by)).await;
            }
        }
    }
}

// ─── boot ────────────────────────────────────────────────────────────────

/// Give every row written before lineage was recorded its id, and record, for
/// each entry and appointment or grant whose `delegated_by` names a stored
/// entry, that entry's id as its writer — so a row from before this release is
/// a dependant like any other. Idempotent; run at boot and after a restore.
/// Returns how many rows changed.
pub async fn assign_entry_ids(ks: &KeyspaceHandle) -> Result<usize, AppError> {
    let mut changed = 0;
    // Ids first, so the writers below can be named by them.
    for (_, raw) in ks.prefix_iter_raw(b"acl:".to_vec()).await? {
        let Ok(e) = decode(&raw) else { continue };
        if e.lineage.entry_id.is_some() {
            continue;
        }
        if super::storage::replace_acl_entry_if_unchanged(ks, raw, &e, None).await? {
            changed += 1;
        }
    }
    let ids: HashMap<String, String> = super::storage::list_acl_entries(ks)
        .await?
        .into_iter()
        .filter_map(|e| e.lineage.entry_id.map(|id| (e.did, id)))
        .collect();
    for (_, raw) in ks.prefix_iter_raw(b"acl:".to_vec()).await? {
        let Ok(mut e) = decode(&raw) else { continue };
        let mut touched = false;
        if e.lineage.writer_entry.is_none()
            && let Some(id) = e.delegated_by.as_ref().and_then(|d| ids.get(d))
            && e.delegated_by.as_deref() != Some(e.did.as_str())
        {
            e.lineage.writer_entry = Some(id.clone());
            touched = true;
        }
        let did = e.did.clone();
        for g in e.resource_grants.iter_mut() {
            if g.delegator_entry.is_none()
                && g.git_right().is_none()
                && g.delegated_by != did
                && let Some(id) = ids.get(&g.delegated_by)
            {
                g.delegator_entry = Some(id.clone());
                touched = true;
            }
        }
        for g in e.group_grants.iter_mut() {
            if g.delegator_entry.is_none()
                && let Some(id) = ids.get(&g.delegated_by)
            {
                g.delegator_entry = Some(id.clone());
                touched = true;
            }
        }
        // Written here, not through the store's stamp, which keeps a writer
        // record as it was (VTI-ACL-074): this records the writer of a row
        // from before writers were recorded.
        if touched {
            e.lineage.version = e.lineage.version.saturating_add(1);
            let mut batch = Batch::new();
            batch.require_unchanged(acl_key(&e.did), raw);
            batch.insert(acl_key(&e.did), &e)?;
            if ks.apply_batch(batch).await?.is_applied() {
                changed += 1;
            }
        }
    }
    if changed > 0 {
        info!(
            changed,
            "ACL rows given an entry id or a recorded writer (VTI-ACL-074)"
        );
    }
    Ok(changed)
}

/// Remove `did`'s entry with no daemon running (`vtc acl remove`, the
/// emergency bootstrap): a departure that suspends every dependant, its events
/// left for the daemon's sweep to move into the audit log. Bindings are found
/// by the rows they provisioned. A row that does not decode is removed as it
/// is — it names no id anything could depend on.
pub async fn remove_offline(
    ks: &KeyspaceHandle,
    did: &str,
    actor: &str,
) -> Result<Vec<DependantOutcome>, AppError> {
    for _ in 0..8 {
        let Some(raw) = ks.get_raw(acl_key(did).as_bytes()).await? else {
            return Ok(Vec::new());
        };
        if decode(&raw).is_err() {
            super::storage::delete_acl_entry(ks, did).await?;
            return Ok(Vec::new());
        }
        if let Some(o) = depart_if_unchanged(
            ks,
            &[],
            Departure::new(did, raw, DepartureKind::Removal, actor),
        )
        .await?
        {
            return Ok(o);
        }
    }
    Err(AppError::Conflict(format!(
        "ACL entry for {did} kept changing while it was being removed"
    )))
}

/// Carry out the lapse of `did`'s entry now if it is past its expiry with a
/// dependant still standing on it — before a write renews it, so a renewal
/// never revives what the lapse departed from (VTI-ACL-074). The store refuses
/// such a renewal until this has run ([`super::storage::stamp`]).
pub async fn lapse_if_due(state: &AppState, did: &str) -> Result<(), AppError> {
    let now = now_epoch();
    for _ in 0..8 {
        let Some(raw) = state.acl_ks.get_raw(acl_key(did).as_bytes()).await? else {
            return Ok(());
        };
        let Ok(e) = decode(&raw) else {
            return Ok(());
        };
        if !e.is_expired(now) {
            return Ok(());
        }
        let infos = binding_infos(state).await?;
        if dependants_of(&state.acl_ks, &e, &infos).await?.is_empty() {
            return Ok(());
        }
        if depart(
            state,
            Departure::new(did, raw, DepartureKind::Lapse, "vtc:lapse-before-renewal"),
        )
        .await?
        .is_some()
        {
            return Ok(());
        }
    }
    Err(AppError::Conflict(format!(
        "the lapse of {did}'s entry could not be carried out — its rows kept changing; \
         nothing was written, retry"
    )))
}

/// The entry id of `did`'s stored entry, if it has one: what a write under its
/// authority records as its writer.
pub async fn entry_id_of(ks: &KeyspaceHandle, did: &str) -> Result<Option<String>, AppError> {
    Ok(ks
        .get_raw(acl_key(did).as_bytes())
        .await?
        .and_then(|raw| decode(&raw).ok())
        .and_then(|e| e.lineage.entry_id))
}

#[cfg(test)]
#[path = "departure_tests.rs"]
mod tests;
