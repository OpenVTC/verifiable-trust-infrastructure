//! When a writer departs — the VTA's `acl/revoke/0.4` and `0.5`,
//! `acl/suspended/list/0.1` and `0.2`, `acl/suspended/re-establish/0.1`,
//! `acl/show/0.5` and `0.6` (VTI-ACL-074 – VTI-ACL-079), over AclEntry 0.5
//! and 0.6.
//!
//! The storage half — finding an entry's dependants and transferring or
//! suspending them in the batch that removes it — is
//! `vti_common::acl::depart_acl_entry_if_unchanged`; the decision of who may
//! adopt what is [`super::acl::could_write`]. This module renders the 0.5
//! shapes and answers the three tasks.
//!
//! # Rendering AclEntry 0.5
//!
//! AclEntry 0.5 is 0.3 with `delegatedBy` replaced by `delegator`, and with
//! `version`, `writer`, `claimBy`, `redelegate` and `suspension` added
//! (`acl/_shared/0.5` CONVENTIONS §16). This VTA writes no delegations
//! (VTI-ACL-071's `delegator` is not yet supported), so every entry renders as
//! an ordinary entry, with no `delegator` and no `redelegate`. `writer` is the
//! current subject of the entry whose `entryId` the row names, absent where no
//! stored entry wrote it — the first administrator, an offline write, a row
//! written before writers were recorded, or a suspended entry whose writer
//! departed (the departed subject is in `suspension.departed`).
//!
//! # AclEntry 0.6, and what a 0.5 reader is shown
//!
//! AclEntry 0.6 is 0.5 with two more suspension causes, `removed` and
//! `authorityRemoved` (`acl/_shared/0.6` CONVENTIONS §15 item 8); the
//! renderings are the same document. A 0.5-era task (`acl/show/0.5`,
//! `acl/suspended/list/0.1`, `acl/revoke/0.4`) is never shown either cause
//! under another (§17). This VTA answers it **as for an entry that does not
//! exist** ([`Reader`]): a listing omits the dependant, a lookup answers
//! `entry: null`, and an operation whose answer would render the entry is
//! refused as for an absent subject, before it changes anything. A suspension
//! with any other cause renders to a 0.5 reader unchanged.
//!
//! `version` is the row's own counter, at least 1. It is not the single
//! counter across the ACL CONVENTIONS §13 item 2 asks for: an entry removed
//! and granted anew starts again. It is compared for equality only, by
//! `acl/suspended/re-establish`'s `expectedVersion`.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use vta_sdk::protocols::auth::epoch_to_rfc3339;

use super::acl::{
    Disposition, RevokeError, RevokeRequest, claims_of, could_adopt_creator_record, could_write,
    could_write_grant, revoke_entry,
};
use super::acl_v0_3::{AttestationGrantWriter, render_json};
use crate::acl::{
    AclEntry, Dependant, DependantKind, DependantOutcome, Outcome, Reach, Reestablish, Suspension,
    get_acl_entry, list_acl_entries,
};
use crate::auth::AuthClaims;
use crate::auth::session::now_epoch;
use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// Which AclEntry a task reads (`acl/_shared/0.6` CONVENTIONS §17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// A 0.5-era task: `acl/show/0.5`, `acl/suspended/list/0.1`,
    /// `acl/revoke/0.4`.
    AclEntry0_5,
    /// `acl/show/0.6`, `acl/list/0.7`, `acl/suspended/list/0.2`,
    /// `acl/revoke/0.5`.
    AclEntry0_6,
}

impl Reader {
    /// Whether `s` can be shown to this reader under its own cause.
    pub fn shows(self, s: &Suspension) -> bool {
        self == Self::AclEntry0_6 || s.cause.in_acl_entry_0_5()
    }

    /// Whether `e` can be rendered to this reader at all: an entry whose
    /// suspension it cannot state is, to it, an entry that does not exist.
    pub fn shows_entry(self, e: &AclEntry) -> bool {
        e.suspension.as_ref().is_none_or(|s| self.shows(s))
    }
}

/// `Suspension` (`acl/_shared/0.5` and `0.6`).
pub(crate) fn suspension_json(s: &Suspension) -> Value {
    json!({
        "departed": s.departed,
        "cause": s.cause.as_str(),
        "suspendedAt": epoch_to_rfc3339(s.suspended_at),
        "withdrawAfter": epoch_to_rfc3339(s.withdraw_after),
    })
}

/// `Dependant` (`acl/_shared/0.5`).
pub(crate) fn dependant_json(d: &Dependant) -> Value {
    let mut v = json!({ "kind": d.kind.as_str() });
    if let Some(s) = &d.subject {
        v["subject"] = json!(s);
    }
    if let Some(r) = &d.resource {
        v["resource"] = json!(r);
    }
    v
}

/// `DependantOutcome` (`acl/revoke/0.4`).
pub(crate) fn outcome_json(o: &DependantOutcome) -> Value {
    match &o.outcome {
        Outcome::Transferred => {
            json!({ "dependant": dependant_json(&o.dependant), "outcome": "transferred" })
        }
        Outcome::Suspended(s) => json!({
            "dependant": dependant_json(&o.dependant),
            "outcome": "suspended",
            "suspension": suspension_json(s),
        }),
        _ => json!({ "dependant": dependant_json(&o.dependant), "outcome": "suspended" }),
    }
}

/// The current subject of every stored entry, by `entryId`: how a row's
/// writer is named on the wire.
pub(crate) async fn subjects_by_entry_id(
    acl_ks: &KeyspaceHandle,
) -> Result<BTreeMap<String, String>, AppError> {
    Ok(list_acl_entries(acl_ks)
        .await?
        .into_iter()
        .filter_map(|e| e.entry_id.map(|id| (id, e.did)))
        .collect())
}

/// The version a 0.5 rendering states: the row's own, at least 1.
pub(crate) fn wire_version(e: &AclEntry) -> u64 {
    u64::from(e.version).max(1)
}

/// A stored entry as AclEntry 0.5 or 0.6 (module docs): the same document,
/// whose `suspension.cause` only 0.6 may state as `removed` or
/// `authorityRemoved`. Check [`Reader::shows_entry`] before rendering to 0.5.
pub(crate) fn render_v0_5(e: &AclEntry, subjects: &BTreeMap<String, String>) -> Value {
    let mut v = render_json(e);
    if let Value::Object(m) = &mut v {
        // 0.5 has no `delegatedBy`; this VTA writes no delegation.
        m.remove("delegatedBy");
        m.insert("version".into(), json!(wire_version(e)));
        if let Some(w) = e.writer_entry.as_ref().and_then(|id| subjects.get(id)) {
            m.insert("writer".into(), json!(w));
        }
        if let Some(c) = e.claim_by {
            m.insert("claimBy".into(), json!(epoch_to_rfc3339(c)));
        }
        if let Some(s) = &e.suspension {
            m.insert("suspension".into(), suspension_json(s));
        }
    }
    v
}

// ─── acl/revoke/0.4 ──────────────────────────────────────────────────────

/// An `acl/revoke/0.4` removal (`revocation.kind: entry`): the departure of
/// the subject's entry, with the dependants' disposition the request states.
#[allow(clippy::too_many_arguments)]
pub async fn revoke_removal(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    grants: &AttestationGrantWriter<'_>,
    subject: &str,
    disposition: Disposition,
    compromised: bool,
    reason: Option<String>,
    channel: &str,
) -> Result<Value, RevokeError> {
    let adopter = match &disposition {
        Disposition::Adopt(a) => Some(a.clone()),
        _ => None,
    };
    let outcomes = revoke_entry(
        acl_ks,
        audit,
        auth,
        subject,
        RevokeRequest {
            disposition,
            compromised,
            reason,
        },
        Some(grants),
        channel,
    )
    .await?;
    let mut body = json!({
        "entry": null,
        "dependants": outcomes.iter().map(outcome_json).collect::<Vec<_>>(),
    });
    if let Some(a) = adopter.filter(|_| {
        outcomes
            .iter()
            .any(|o| matches!(o.outcome, Outcome::Transferred))
    }) {
        body["adopter"] = json!(a);
    }
    Ok(body)
}

// ─── acl/suspended/list/0.1 ──────────────────────────────────────────────

/// The filters of an `acl/suspended/list/0.1` request.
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
#[non_exhaustive]
pub enum SuspendedError {
    /// `acl/suspended/list`: the cursor was minted under other filters.
    CursorMismatch,
    /// `acl/suspended/re-establish`: no such suspended dependant the caller
    /// covers — the same answer whatever the reason.
    NotFound,
    /// The caller could not itself write the dependant now.
    AdopterIneligible(String),
    /// The dependant is past its own expiry.
    DependantExpired,
    /// The dependant's subject holds a revocation record overlapping it.
    SubjectRevoked,
    /// `expectedVersion` is not the stored one.
    VersionConflict {
        expected: u64,
        current: u64,
    },
    App(AppError),
}

impl From<AppError> for SuspendedError {
    fn from(e: AppError) -> Self {
        match e {
            AppError::SubjectRevoked(_) => Self::SubjectRevoked,
            e => Self::App(e),
        }
    }
}

/// The caller's live, unsuspended stored entry, if it has one. The token is
/// never the authority here (VTI-ACL-078 discloses by the stored act scope).
async fn querying_entry(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
) -> Result<Option<(AclEntry, Vec<u8>)>, AppError> {
    let now = now_epoch();
    match vti_common::acl::get_acl_entry_with_bytes(acl_ks, &auth.did).await? {
        Some((e, b))
            if !e.is_unclaimed() && vti_common::acl::entry_stands(acl_ks, &e, now).await =>
        {
            Ok(Some((e, b)))
        }
        _ => Ok(None),
    }
}

/// Whether `me` covers `carrier`'s whole reach by its act scope
/// (`acl/suspended/list/0.1` consumer item 1).
fn covers(me: &AclEntry, carrier: &AclEntry) -> bool {
    Reach::of_entry(carrier).covered_by(&me.act_scope())
}

/// One suspended dependant: on a stored row (`carrier`), or a context's
/// creator record, which no entry carries.
struct Found<'a> {
    dependant: Dependant,
    suspension: &'a Suspension,
    carrier: Option<&'a AclEntry>,
}

fn suspended_on(e: &AclEntry) -> Vec<Found<'_>> {
    let mut out = Vec::new();
    if let Some(s) = &e.suspension {
        out.push(Found {
            dependant: Dependant::entry(e.did.clone()),
            suspension: s,
            carrier: Some(e),
        });
    }
    for g in &e.attestation_grants {
        if let Some(s) = &g.suspension {
            out.push(Found {
                dependant: Dependant::grant(e.did.clone(), g.did.clone()),
                suspension: s,
                carrier: Some(e),
            });
        }
    }
    out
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

/// `acl/suspended/list`: the suspended dependants the caller's live,
/// unsuspended entry covers by its act scope, earliest deadline first
/// (VTI-ACL-078), as `reader` may be shown them: a 0.1 listing omits a
/// dependant suspended with a cause AclEntry 0.5 cannot state, and the `entry`
/// of a carrier it cannot render (CONVENTIONS §17). A caller with no such
/// entry, or covering none, gets an empty list — never an error that says why.
pub async fn list_suspended(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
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
    let Some((me, _)) = querying_entry(acl_ks, auth).await? else {
        return Ok(json!({ "dependants": [] }));
    };
    let entries = list_acl_entries(acl_ks).await?;
    let subjects: BTreeMap<String, String> = entries
        .iter()
        .filter_map(|e| e.entry_id.clone().map(|id| (id, e.did.clone())))
        .collect();
    // Creator records (VTI-CTX-029): disclosed to an administrator whose act
    // scope covers the context. An unreadable one refuses the listing.
    let creators = vti_common::acl::list_creator_records(acl_ks).await?;
    let scope = me.act_scope();
    let mut found: Vec<Found<'_>> = entries
        .iter()
        .filter(|e| covers(&me, e))
        .flat_map(suspended_on)
        .chain(creators.iter().filter_map(|(r, _)| {
            r.suspension
                .as_ref()
                .filter(|_| scope.covers(&r.context))
                .map(|s| Found {
                    dependant: Dependant::creator_record(r.context.clone()),
                    suspension: s,
                    carrier: None,
                })
        }))
        .filter(|f| reader.shows(f.suspension))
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
            let mut v = json!({
                "dependant": dependant_json(&f.dependant),
                "suspension": suspension_json(f.suspension),
            });
            // `entry` for `kind: entry` and `kind: grant` only, and only
            // where this reader can be shown the carrier's own suspension.
            if let Some(carrier) = f.carrier.filter(|c| reader.shows_entry(c)) {
                v["entry"] = render_v0_5(carrier, &subjects);
            }
            v
        })
        .collect();
    let mut body = json!({ "dependants": page });
    if found.len() > offset + limit {
        body["nextCursor"] = json!(format!("{binding}:{}", offset + limit));
    }
    Ok(body)
}

// ─── acl/suspended/re-establish/0.1 ──────────────────────────────────────

/// `acl/suspended/re-establish/0.1` (VTI-ACL-077): the caller adopts one
/// suspended dependant, unchanged. Returns the response payload.
///
/// The caller is the adopter, so the test is of the caller's **own stored
/// entry**, now: a live, unsuspended, claimed administrator, other than the
/// dependant, that could write the dependant as it stands
/// ([`could_write`], [`could_write_grant`]). A dependant holding
/// `context-secrets-release` therefore needs an adopter with unrestricted act
/// authority (VTI-ACL-033), exactly as a transfer does.
#[allow(clippy::too_many_arguments)]
pub async fn reestablish(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    grants: &AttestationGrantWriter<'_>,
    dependant: &Dependant,
    departed: &str,
    expected_version: Option<u64>,
    reason: Option<&str>,
    channel: &str,
) -> Result<Value, SuspendedError> {
    let what = match (dependant.kind, &dependant.subject, &dependant.resource) {
        (DependantKind::Entry, Some(_), _) => Reestablish::Entry,
        (DependantKind::Grant, Some(_), Some(identity)) => Reestablish::Grant {
            identity: identity.clone(),
        },
        (DependantKind::CreatorRecord, _, Some(context)) => {
            return reestablish_creator_record(
                acl_ks, audit, auth, dependant, context, departed, reason, channel,
            )
            .await;
        }
        // An appointment or binding is not held by this VTA; nothing of that
        // kind is suspended here.
        _ => return Err(SuspendedError::NotFound),
    };
    let subject = dependant.subject.as_deref().unwrap_or_default();
    let _lock = vti_common::acl::lock_acl_entry(subject).await;
    let mut retry = vti_common::acl::AclWriteRetry::attempts();
    let stored = loop {
        let Some((me, me_bytes)) = querying_entry(acl_ks, auth).await? else {
            return Err(SuspendedError::NotFound);
        };
        let Some((carrier, bytes)) =
            vti_common::acl::get_acl_entry_with_bytes(acl_ks, subject).await?
        else {
            return Err(SuspendedError::NotFound);
        };
        // Item 1: suspended, on this departed subject, and covered.
        let suspension = match &what {
            Reestablish::Entry => carrier.suspension.as_ref(),
            Reestablish::Grant { identity } => carrier
                .attestation_grants
                .iter()
                .find(|g| g.did == *identity)
                .and_then(|g| g.suspension.as_ref()),
            _ => None,
        };
        if suspension.is_none_or(|s| s.departed != departed) || !covers(&me, &carrier) {
            return Err(SuspendedError::NotFound);
        }
        // Item 2.
        if let Some(expected) = expected_version
            && expected != wire_version(&carrier)
        {
            return Err(SuspendedError::VersionConflict {
                expected,
                current: wire_version(&carrier),
            });
        }
        // Item 3.
        let now = now_epoch();
        if carrier.is_expired(now) {
            return Err(SuspendedError::DependantExpired);
        }
        if vti_common::acl::get_revocation_record(acl_ks, subject)
            .await?
            .is_some_and(|r| r.bars(&carrier, None))
        {
            return Err(SuspendedError::SubjectRevoked);
        }
        // Item 4.
        let eligible = match &what {
            Reestablish::Entry => could_write(&me, &carrier, now),
            Reestablish::Grant { identity } => {
                let holds = grants.party_holds(&claims_of(&me), &me, identity).await?;
                could_write_grant(&me, &carrier, holds, now)
            }
            _ => false,
        };
        if !eligible {
            return Err(SuspendedError::AdopterIneligible(format!(
                "your entry could not itself write this dependant now — it would hold authority \
                 yours does not, reach outside your act scope, or carry an additive capability \
                 only unrestricted act authority grants (VTI-ACL-075 item 1, VTI-ACL-033, \
                 VTI-ACL-053){}",
                if me.did == carrier.did {
                    "; nor can an entry adopt itself"
                } else {
                    ""
                }
            )));
        }
        // Item 5.
        if let Some(entry) =
            vti_common::acl::reestablish_if_unchanged(acl_ks, bytes, &what, (&me, me_bytes)).await?
        {
            break entry;
        }
        if !retry.another() {
            return Err(retry.exhausted(subject).into());
        }
    };
    // Item 6: the re-establishment's audit row (VTI-ACL-079).
    let _ = crate::acl_sweeper::audit_departure_events(acl_ks, audit).await;
    crate::audit::record_with_detail_best_effort(
        audit,
        "acl.reestablish",
        &auth.did,
        Some(subject),
        "success",
        Some(channel),
        None,
        Some(&format!(
            "re-established a {} suspended by the departure of {departed} (VTI-ACL-077){}",
            dependant.kind.as_str(),
            reason.map(|r| format!("; reason={r}")).unwrap_or_default()
        )),
    )
    .await;
    let subjects = subjects_by_entry_id(acl_ks).await?;
    let mut body = json!({
        "dependant": dependant_json(dependant),
        "adopter": auth.did,
    });
    // `acl/suspended/re-establish/0.1` is on AclEntry 0.5. A grant
    // re-established on an entry itself suspended `removed` leaves that
    // entry unrenderable to it; `entry` is optional, and is then left out
    // (CONVENTIONS §17).
    if Reader::AclEntry0_5.shows_entry(&stored) {
        body["entry"] = render_v0_5(&stored, &subjects);
    }
    Ok(body)
}

/// [`reestablish`] for a context's creator record (VTI-ACL-077, VTI-CTX-029
/// item 3): the caller's own stored entry becomes the context's creator.
///
/// Found only when it is suspended on `departed` and the caller's act scope
/// covers the context; eligible only where the caller could itself have
/// created the context now ([`could_adopt_creator_record`]). A creator record
/// has no expiry, no subject and no `version`, so items 2 and 3 of the
/// consumer rules have nothing to test, and the response carries no `entry`.
#[allow(clippy::too_many_arguments)]
async fn reestablish_creator_record(
    acl_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    dependant: &Dependant,
    context: &str,
    departed: &str,
    reason: Option<&str>,
    channel: &str,
) -> Result<Value, SuspendedError> {
    let mut retry = vti_common::acl::AclWriteRetry::attempts();
    loop {
        let Some((me, me_bytes)) = querying_entry(acl_ks, auth).await? else {
            return Err(SuspendedError::NotFound);
        };
        let Some((record, bytes)) =
            vti_common::acl::get_creator_record_with_bytes(acl_ks, context).await?
        else {
            return Err(SuspendedError::NotFound);
        };
        // Item 1: suspended, on this departed subject, and covered.
        if record
            .suspension
            .as_ref()
            .is_none_or(|s| s.departed != departed)
            || !me.act_scope().covers(context)
        {
            return Err(SuspendedError::NotFound);
        }
        // Item 4.
        if !could_adopt_creator_record(&me, &record, now_epoch()) {
            return Err(SuspendedError::AdopterIneligible(
                "your entry could not itself have created this context now — it holds no \
                 administrative role, or its act scope does not cover the context's parent \
                 (VTI-ACL-075 item 1, VTI-CTX-020)"
                    .into(),
            ));
        }
        // Item 5.
        if vti_common::acl::reestablish_creator_record_if_unchanged(acl_ks, bytes, (&me, me_bytes))
            .await?
            .is_some()
        {
            break;
        }
        if !retry.another() {
            return Err(retry.exhausted(context).into());
        }
    }
    // Item 6 (VTI-ACL-079).
    let _ = crate::acl_sweeper::audit_departure_events(acl_ks, audit).await;
    crate::audit::record_with_detail_best_effort(
        audit,
        "acl.reestablish",
        &auth.did,
        Some(context),
        "success",
        Some(channel),
        None,
        Some(&format!(
            "re-established the creator record of context {context} suspended by the departure \
             of {departed} (VTI-ACL-077, VTI-CTX-029){}",
            reason.map(|r| format!("; reason={r}")).unwrap_or_default()
        )),
    )
    .await;
    Ok(json!({
        "dependant": dependant_json(dependant),
        "adopter": auth.did,
    }))
}

/// `acl/show/0.5` and `0.6`: one entry as `reader`'s AclEntry, to a caller
/// that may read it. To a 0.5 reader an entry suspended with a cause it
/// cannot state is absent, `None` (CONVENTIONS §17).
pub async fn show(
    acl_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    subject: &str,
    reader: Reader,
) -> Result<Option<Value>, AppError> {
    auth.require_manage()?;
    let Some(e) = get_acl_entry(acl_ks, subject).await? else {
        return Ok(None);
    };
    if !crate::acl::is_acl_entry_auditable(auth, &e) || !reader.shows_entry(&e) {
        return Ok(None);
    }
    let subjects = subjects_by_entry_id(acl_ks).await?;
    Ok(Some(render_v0_5(&e, &subjects)))
}
