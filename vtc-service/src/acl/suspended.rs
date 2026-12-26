//! The life of a suspended dependant after its writer departed: the sweep that
//! carries out a lapse and withdraws what nobody re-established
//! (**VTI-ACL-074**, **VTI-ACL-078**), `acl/suspended/list/0.1` (VTI-ACL-078's
//! disclosure) and `acl/suspended/re-establish/0.1` (**VTI-ACL-077**). The
//! departure itself is [`super::departure`].

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tracing::{info, warn};
use vti_common::error::AppError;
use vti_common::store::Batch;

use super::capability::{Capability, ResourceQualifier};
use super::departure::{
    BINDER_PREFIX, BinderRecord, Departure, DepartureEvent, DepartureKind, Dependant,
    DependantKind, binding_infos, could_bind, could_grant, could_write, depart, flush_events,
    holds_adopting_role, suspension_wire,
};
use super::entry::{VtcAclEntry, decode};
use super::lineage::DepartureSuspension;
use super::storage::{acl_key, index_rows};
use crate::auth::session::now_epoch;
use crate::server::AppState;

/// Who the sweep's audit rows name as acting.
pub const SWEEP_ACTOR: &str = "vtc:departure-sweep";

const ATTEMPTS: usize = 8;

fn binder_key(group_id: &str, binding_id: &str) -> String {
    format!("{BINDER_PREFIX}{group_id}:{binding_id}")
}

fn event_into(batch: &mut Batch, event: &DepartureEvent) -> Result<(), AppError> {
    batch.insert(
        format!(
            "{}{}",
            super::departure::DEPARTURE_EVENT_PREFIX,
            uuid::Uuid::new_v4()
        ),
        event,
    )?;
    Ok(())
}

fn grant_expiry(g: &super::resource_grant::ResourceGrant) -> Option<u64> {
    g.expires_at
        .map(|t| u64::try_from(crate::clock::unix_secs(t)).unwrap_or(0))
}

// ─── the sweep ───────────────────────────────────────────────────────────

/// What one [`sweep`] pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Swept {
    /// Entries whose lapse was carried out.
    pub lapsed: usize,
    /// Suspended dependants withdrawn.
    pub withdrawn: usize,
}

/// One pass: move any departure event a crash left behind into the audit log;
/// carry out the departure of every entry past its `expiresAt` that still has
/// a dependant standing on it (VTI-ACL-074: a lapse is a departure); and
/// withdraw every suspended dependant past its deadline (VTI-ACL-078) —
/// cascading, since a withdrawn entry's own dependants are suspended in turn.
pub async fn sweep(state: &AppState) -> Result<Swept, AppError> {
    flush_events(state).await;
    let now = now_epoch();
    let mut out = Swept::default();

    // Lapses.
    let rows = state.acl_ks.prefix_iter_raw(b"acl:".to_vec()).await?;
    let entries: Vec<VtcAclEntry> = rows.iter().filter_map(|(_, r)| decode(r).ok()).collect();
    let mut written: BTreeSet<String> = BTreeSet::new();
    for e in &entries {
        if e.lineage.suspension.is_none()
            && let Some(w) = &e.lineage.writer_entry
        {
            written.insert(w.clone());
        }
        for g in &e.resource_grants {
            if g.git_right().is_none()
                && g.suspension.is_none()
                && let Some(w) = &g.delegator_entry
            {
                written.insert(w.clone());
            }
        }
        for g in &e.group_grants {
            if let Some(w) = &g.delegator_entry {
                written.insert(w.clone());
            }
        }
    }
    let infos = binding_infos(state).await.unwrap_or_default();
    for e in &entries {
        if !e.is_expired(now) {
            continue;
        }
        let writes = e
            .lineage
            .entry_id
            .as_ref()
            .is_some_and(|id| written.contains(id))
            || infos.iter().any(|i| i.binder == e.did);
        // Something it wrote still stands on it: a lapse already carried out
        // left nothing (its dependants are suspended), and is not repeated.
        if !writes
            || super::departure::dependants_of(&state.acl_ks, e, &infos)
                .await?
                .is_empty()
        {
            continue;
        }
        if carry_out(state, &e.did, |e| e.is_expired(now), DepartureKind::Lapse).await? {
            out.lapsed += 1;
        }
    }

    // Withdrawals: entries first (their withdrawal cascades), then grants and
    // bindings.
    for e in &entries {
        if !e.lineage.suspension.as_ref().is_some_and(|s| s.due(now)) {
            continue;
        }
        let keep = crate::members::get_member(&state.members_ks, &e.did)
            .await?
            .is_some_and(|m| !m.is_removed());
        if carry_out(
            state,
            &e.did,
            |e| e.lineage.suspension.as_ref().is_some_and(|s| s.due(now)),
            DepartureKind::Withdrawal {
                keep_membership: keep,
            },
        )
        .await?
        {
            out.withdrawn += 1;
        }
    }
    out.withdrawn += withdraw_due_grants(state, now).await?;
    out.withdrawn += withdraw_due_bindings(state, now).await?;
    flush_events(state).await;
    if out != Swept::default() {
        info!(
            lapsed = out.lapsed,
            withdrawn = out.withdrawn,
            "departure sweep"
        );
    }
    Ok(out)
}

/// Depart `did` with `kind` while `still` holds of it, re-reading after a lost
/// race. `true` when it was carried out.
async fn carry_out(
    state: &AppState,
    did: &str,
    still: impl Fn(&VtcAclEntry) -> bool,
    kind: DepartureKind,
) -> Result<bool, AppError> {
    for _ in 0..ATTEMPTS {
        let Some(raw) = state.acl_ks.get_raw(acl_key(did).as_bytes()).await? else {
            return Ok(false);
        };
        let Ok(e) = decode(&raw) else {
            return Ok(false);
        };
        if !still(&e) {
            return Ok(false);
        }
        if depart(state, Departure::new(did, raw, kind.clone(), SWEEP_ACTOR))
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    warn!(
        did,
        "a departure kept losing to other writes; the next pass retries"
    );
    Ok(false)
}

/// Remove every suspended appointment or grant past its deadline from the
/// entry carrying it, with its withdrawal's event, one batch per entry.
async fn withdraw_due_grants(state: &AppState, now: u64) -> Result<usize, AppError> {
    let mut n = 0;
    let due = |g: &super::resource_grant::ResourceGrant| {
        g.suspension.as_ref().is_some_and(|s| s.due(now))
    };
    for (_, raw) in state.acl_ks.prefix_iter_raw(b"acl:".to_vec()).await? {
        let Ok(e) = decode(&raw) else { continue };
        if !e.resource_grants.iter().any(due) {
            continue;
        }
        let mut next = e.clone();
        let mut batch = Batch::new();
        batch.require_unchanged(acl_key(&e.did), raw.clone());
        let mut gone = 0;
        for g in e.resource_grants.iter().filter(|g| due(g)) {
            let s = g.suspension.as_ref().expect("due");
            event_into(
                &mut batch,
                &DepartureEvent {
                    event: "withdraw".into(),
                    departed: s.departed.clone(),
                    departed_entry: s.departed_entry.clone(),
                    dependant: Dependant::grant(e.did.clone(), g),
                    adopter: None,
                    cause: Some(s.cause),
                    actor: SWEEP_ACTOR.into(),
                    at: now,
                },
            )?;
            gone += 1;
        }
        next.resource_grants.retain(|g| !due(g));
        next.lineage.version = next.lineage.version.saturating_add(1);
        batch.insert(acl_key(&e.did), &next)?;
        index_rows(&mut batch, &next);
        // A row that changed meanwhile is the next pass's.
        if state.acl_ks.apply_batch(batch).await?.is_applied() {
            crate::admin_events::notify_authority();
            n += gone;
        }
    }
    Ok(n)
}

/// Withdraw every suspended binding past its deadline: its record says so (it
/// provisions nothing), and the directory's binding is put into removal.
async fn withdraw_due_bindings(state: &AppState, now: u64) -> Result<usize, AppError> {
    let mut n = 0;
    for (_, raw) in state
        .acl_ks
        .prefix_iter_raw(BINDER_PREFIX.as_bytes().to_vec())
        .await?
    {
        let Ok(mut r) = serde_json::from_slice::<BinderRecord>(&raw) else {
            continue;
        };
        let Some(s) = r.suspension.clone().filter(|s| s.due(now)) else {
            continue;
        };
        if r.withdrawn {
            continue;
        }
        r.withdrawn = true;
        let mut batch = Batch::new();
        batch.require_unchanged(binder_key(&r.group_id, &r.binding_id), raw.clone());
        batch.insert(binder_key(&r.group_id, &r.binding_id), &r)?;
        event_into(
            &mut batch,
            &DepartureEvent {
                event: "withdraw".into(),
                departed: s.departed.clone(),
                departed_entry: s.departed_entry.clone(),
                dependant: Dependant::binding(&r.group_id, &r.binding_id),
                adopter: None,
                cause: Some(s.cause),
                actor: SWEEP_ACTOR.into(),
                at: now,
            },
        )?;
        if !state.acl_ks.apply_batch(batch).await?.is_applied() {
            continue;
        }
        n += 1;
        let ks = state.directory.ks();
        if let Some(mut b) = crate::groups::bindings::get(ks, &r.group_id, &r.binding_id).await?
            && b.state != crate::groups::bindings::Binding::REMOVING
        {
            b.state = crate::groups::bindings::Binding::REMOVING.into();
            crate::groups::bindings::put(ks, &b).await?;
        }
    }
    Ok(n)
}

// ─── acl/suspended/list/0.1 and 0.2 ──────────────────────────────────────

/// The AclEntry a suspended-dependant listing is read as: `acl/suspended/list`
/// 0.1 is on AclEntry 0.5, 0.2 on 0.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// `acl/suspended/list/0.1`. A suspension whose cause 0.5 cannot state
    /// (`removed`, `authorityRemoved`) is omitted, never shown under another
    /// cause (`acl/_shared/0.6` CONVENTIONS §17).
    AclEntry0_5,
    /// `acl/suspended/list/0.2`: every suspension, under its own cause.
    AclEntry0_6,
}

impl Reader {
    /// Whether this reader can be shown `s` under its own cause.
    pub fn shows(self, s: &DepartureSuspension) -> bool {
        self == Self::AclEntry0_6 || s.cause.in_acl_entry_0_5()
    }
}

/// The filters of an `acl/suspended/list` request.
#[derive(Debug, Clone, Default)]
pub struct SuspendedQuery {
    pub departed: Option<String>,
    pub kind: Option<String>,
    /// Unix seconds.
    pub withdraw_before: Option<u64>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

/// Why a suspended-dependant request was refused.
#[derive(Debug)]
pub enum SuspendedError {
    CursorMismatch,
    /// No such suspended dependant the caller covers — the same answer
    /// whatever the reason.
    NotFound,
    AdopterIneligible(String),
    DependantExpired,
    VersionConflict {
        expected: u64,
        current: u64,
    },
    App(AppError),
}

impl From<AppError> for SuspendedError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// One suspended dependant found on a stored row or binder record.
struct Found {
    dependant: Dependant,
    suspension: DepartureSuspension,
}

/// The covering capability of a grant: an appointment's appointer holds its
/// kind's, any other grant's granter the grant's own.
fn covering(g: &super::resource_grant::ResourceGrant) -> Capability {
    super::appointment::Kind::kind_of(g).map_or(g.capability, super::appointment::Kind::covered_by)
}

/// Every suspended dependant `me` covers by its act scope (VTI-ACL-078).
async fn covered(state: &AppState, me: &VtcAclEntry) -> Result<Vec<Found>, AppError> {
    let now = now_epoch();
    let mut out = Vec::new();
    for (_, raw) in state.acl_ks.prefix_iter_raw(b"acl:".to_vec()).await? {
        let Ok(e) = decode(&raw) else { continue };
        if let Some(s) = &e.lineage.suspension
            && super::granting::covers_entry(me, &e, now)
        {
            out.push(Found {
                dependant: Dependant::entry(e.did.clone()),
                suspension: s.clone(),
            });
        }
        for g in &e.resource_grants {
            if let Some(s) = &g.suspension
                && me.can(covering(g), Some(&g.resource))
            {
                out.push(Found {
                    dependant: Dependant::grant(e.did.clone(), g),
                    suspension: s.clone(),
                });
            }
        }
    }
    for (_, raw) in state
        .acl_ks
        .prefix_iter_raw(BINDER_PREFIX.as_bytes().to_vec())
        .await?
    {
        let Ok(r) = serde_json::from_slice::<BinderRecord>(&raw) else {
            continue;
        };
        if let Some(s) = r.suspension.as_ref().filter(|_| !r.withdrawn)
            && me.can(
                Capability::GroupsManage,
                Some(&ResourceQualifier::Group(r.group_id.clone())),
            )
        {
            out.push(Found {
                dependant: Dependant::binding(&r.group_id, &r.binding_id),
                suspension: s.clone(),
            });
        }
    }
    Ok(out)
}

fn query_binding(q: &SuspendedQuery) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for part in [
        q.departed.as_deref().unwrap_or(""),
        q.kind.as_deref().unwrap_or(""),
        &q.withdraw_before.map(|t| t.to_string()).unwrap_or_default(),
    ] {
        h.update(part.len().to_be_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(&h.finalize()[..12])
}

/// The caller's own stored entry, when it may adopt at all.
async fn adopting(state: &AppState, did: &str) -> Result<Option<(VtcAclEntry, Vec<u8>)>, AppError> {
    Ok(super::get_acl_entry_with_bytes(&state.acl_ks, did)
        .await?
        .filter(|(e, _)| holds_adopting_role(e)))
}

/// `acl/suspended/list`: the suspended dependants the caller covers, earliest
/// deadline first, as `reader` can be shown them. A caller that may adopt
/// nothing gets an empty list.
pub async fn list_suspended(
    state: &AppState,
    caller: &str,
    q: &SuspendedQuery,
    reader: Reader,
) -> Result<Value, SuspendedError> {
    let binding = query_binding(q);
    let offset = match &q.cursor {
        None => 0,
        Some(c) => {
            let (b, o) = c.split_once(':').ok_or(SuspendedError::CursorMismatch)?;
            if b != binding {
                return Err(SuspendedError::CursorMismatch);
            }
            o.parse::<usize>()
                .map_err(|_| SuspendedError::CursorMismatch)?
        }
    };
    let Some((me, _)) = adopting(state, caller).await? else {
        return Ok(json!({ "dependants": [] }));
    };
    let mut found: Vec<Found> = covered(state, &me)
        .await?
        .into_iter()
        .filter(|f| reader.shows(&f.suspension))
        .filter(|f| {
            q.departed
                .as_deref()
                .is_none_or(|d| f.suspension.departed == d)
        })
        .filter(|f| {
            q.kind
                .as_deref()
                .is_none_or(|k| f.dependant.kind.as_str() == k)
        })
        .filter(|f| {
            q.withdraw_before
                .is_none_or(|t| f.suspension.withdraw_after < t)
        })
        .collect();
    found.sort_by(|a, b| {
        (a.suspension.withdraw_after, &a.dependant)
            .cmp(&(b.suspension.withdraw_after, &b.dependant))
    });
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let page: Vec<Value> = found
        .iter()
        .skip(offset)
        .take(limit)
        .map(|f| {
            json!({
                "dependant": f.dependant.wire(),
                "suspension": suspension_wire(&f.suspension),
            })
        })
        .collect();
    let mut body = json!({ "dependants": page });
    if found.len() > offset + limit {
        body["nextCursor"] = json!(format!("{binding}:{}", offset + limit));
    }
    Ok(body)
}

// ─── acl/suspended/re-establish/0.1 ──────────────────────────────────────

/// `acl/suspended/re-establish/0.1` (VTI-ACL-077): `caller` adopts one
/// suspended dependant, unchanged, when its own entry could write it now. One
/// conditional batch requiring the dependant's row (or binder record) and the
/// caller's row unchanged, with the re-establishment's event row.
pub async fn reestablish(
    state: &AppState,
    caller: &str,
    dependant: &Dependant,
    departed: &str,
    expected_version: Option<u64>,
) -> Result<Value, SuspendedError> {
    let now = now_epoch();
    for _ in 0..ATTEMPTS {
        let Some((me, me_bytes)) = super::get_acl_entry_with_bytes(&state.acl_ks, caller).await?
        else {
            return Err(SuspendedError::NotFound);
        };
        let Some(me_id) = me.lineage.entry_id.clone() else {
            return Err(SuspendedError::AdopterIneligible(
                "your entry has no id yet; retry after the node restarts".into(),
            ));
        };
        let ineligible = || {
            SuspendedError::AdopterIneligible(
                "your entry could not itself write this dependant now — it would hold authority \
                 yours does not, or yours holds no administrative role or is itself suspended \
                 (VTI-ACL-075 item 1, VTI-ACL-077); nor may an entry adopt itself"
                    .into(),
            )
        };
        let event = |s: &DepartureSuspension| DepartureEvent {
            event: "reestablish".into(),
            departed: s.departed.clone(),
            departed_entry: s.departed_entry.clone(),
            dependant: dependant.clone(),
            adopter: Some(me.did.clone()),
            cause: Some(s.cause),
            actor: me.did.clone(),
            at: now,
        };
        let mut batch = Batch::new();
        batch.require_unchanged(acl_key(&me.did), me_bytes.clone());
        let mut binding: Option<(String, String)> = None;
        match dependant.kind {
            DependantKind::Entry | DependantKind::Grant | DependantKind::Appointment => {
                let Some(subject) = dependant.subject.as_deref() else {
                    return Err(SuspendedError::NotFound);
                };
                let Some(raw) = state.acl_ks.get_raw(acl_key(subject).as_bytes()).await? else {
                    return Err(SuspendedError::NotFound);
                };
                let carrier = decode(&raw)?;
                let mut next = carrier.clone();
                let s = if dependant.kind == DependantKind::Entry {
                    let Some(s) = carrier
                        .lineage
                        .suspension
                        .clone()
                        .filter(|s| s.departed == departed)
                    else {
                        return Err(SuspendedError::NotFound);
                    };
                    if !super::granting::covers_entry(&me, &carrier, now) {
                        return Err(SuspendedError::NotFound);
                    }
                    check_version(&carrier, expected_version)?;
                    if carrier.is_expired(now) {
                        return Err(SuspendedError::DependantExpired);
                    }
                    if !holds_adopting_role(&me) || !could_write(&me, &carrier, now) {
                        return Err(ineligible());
                    }
                    next.lineage.suspension = None;
                    next.lineage.writer_entry = Some(me_id.clone());
                    next.delegated_by = Some(me.did.clone());
                    s
                } else {
                    let resource = dependant.resource.as_deref().unwrap_or_default();
                    let Some(i) = carrier.resource_grants.iter().position(|g| {
                        g.display() == resource
                            && Dependant::grant(subject, g).kind == dependant.kind
                            && g.suspension
                                .as_ref()
                                .is_some_and(|s| s.departed == departed)
                    }) else {
                        return Err(SuspendedError::NotFound);
                    };
                    let g = &carrier.resource_grants[i];
                    if !me.can(covering(g), Some(&g.resource)) {
                        return Err(SuspendedError::NotFound);
                    }
                    check_version(&carrier, expected_version)?;
                    let lapsed = grant_expiry(g).is_some_and(|e| now >= e);
                    if carrier.is_expired(now) || lapsed {
                        return Err(SuspendedError::DependantExpired);
                    }
                    if !could_grant(&me, subject, g) {
                        return Err(ineligible());
                    }
                    let s = g.suspension.clone().expect("matched");
                    let ng = &mut next.resource_grants[i];
                    ng.suspension = None;
                    ng.delegated_by = me.did.clone();
                    ng.delegator_entry = Some(me_id.clone());
                    s
                };
                next.lineage.version = next.lineage.version.saturating_add(1);
                batch.require_unchanged(acl_key(subject), raw);
                batch.insert(acl_key(subject), &next)?;
                index_rows(&mut batch, &next);
                event_into(&mut batch, &event(&s))?;
            }
            DependantKind::GroupBinding => {
                let Some((g, b)) = dependant
                    .resource
                    .as_deref()
                    .and_then(|r| r.split_once('/'))
                else {
                    return Err(SuspendedError::NotFound);
                };
                let Some(raw) = state.acl_ks.get_raw(binder_key(g, b).as_bytes()).await? else {
                    return Err(SuspendedError::NotFound);
                };
                let mut record: BinderRecord =
                    serde_json::from_slice(&raw).map_err(|e| AppError::Internal(e.to_string()))?;
                let Some(s) = record
                    .suspension
                    .clone()
                    .filter(|s| s.departed == departed && !record.withdrawn)
                else {
                    return Err(SuspendedError::NotFound);
                };
                if !me.can(
                    Capability::GroupsManage,
                    Some(&ResourceQualifier::Group(g.to_string())),
                ) {
                    return Err(SuspendedError::NotFound);
                }
                let infos = binding_infos(state).await?;
                let Some(info) = infos.iter().find(|i| i.group_id == g && i.binding_id == b) else {
                    return Err(SuspendedError::NotFound);
                };
                if !could_bind(&me, info) {
                    return Err(ineligible());
                }
                record.binder = me.did.clone();
                record.binder_entry = Some(me_id.clone());
                record.suspension = None;
                batch.require_unchanged(binder_key(g, b), raw);
                batch.insert(binder_key(g, b), &record)?;
                event_into(&mut batch, &event(&s))?;
                binding = Some((g.to_string(), b.to_string()));
            }
        }
        if !state.acl_ks.apply_batch(batch).await?.is_applied() {
            continue;
        }
        crate::admin_events::notify_authority();
        flush_events(state).await;
        if let Some((g, b)) = binding {
            let ks = state.directory.ks();
            if let Some(mut rec) = crate::groups::bindings::get(ks, &g, &b).await? {
                rec.delegated_by = Some(me.did.clone());
                crate::groups::bindings::put(ks, &rec).await?;
            }
            crate::groups::authority::provision_group(state, &g).await?;
        }
        return Ok(json!({
            "dependant": dependant.wire(),
            "adopter": me.did,
        }));
    }
    Err(SuspendedError::App(AppError::Conflict(
        "the dependant kept changing while it was being re-established; nothing was written — \
         retry"
            .into(),
    )))
}

fn check_version(carrier: &VtcAclEntry, expected: Option<u64>) -> Result<(), SuspendedError> {
    match expected {
        Some(v) if v != carrier.lineage.wire_version() => Err(SuspendedError::VersionConflict {
            expected: v,
            current: carrier.lineage.wire_version(),
        }),
        _ => Ok(()),
    }
}
