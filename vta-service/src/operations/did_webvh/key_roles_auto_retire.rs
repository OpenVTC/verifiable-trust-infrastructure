//! Auto-retire: a rotation's predecessor retired by the VTA itself once its
//! overlap has ended (key-roles plan, step 10b; CONVENTIONS §10.2 phase 4,
//! §7, §12; VTI-KEY-122, VTI-KEY-125).
//!
//! `vta/dids/keys/rotate` records `autoRetire` (absent reads as true) and
//! `overlapUntil` in each side's schedule row (`role_keys::SCHEDULE_PREFIX`).
//! From `overlapUntil` the predecessor is `retired` in the use gate already
//! (`vta_key_roles::rotate::check_schedule`): nothing signs, encrypts or
//! decrypts with it. What is left is the entry removing it from the identity,
//! its record catching up and the schedule rows ending — which is what
//! `vta/dids/keys/retire` of the predecessor does by request. This module makes
//! exactly that retirement, through the same handler
//! ([`key_roles_retire::retire_scheduled`], one code path: the same preview,
//! plan, judgement at apply, log append, activation and `end_schedules`).
//!
//! # On whose authority
//!
//! CONVENTIONS §12: a scheduled action's actor is "the initiator whose
//! authorization it acts under"; §7: the cells are never granted to "a service
//! acting under its own authority". So the VTA retires on the authority of the
//! rotation's initiator — the plan's caller, recorded in the schedule row
//! (`KeySchedule::initiated_by`) — and only while that authority still holds:
//! the initiator's ACL entry is read live (`check_acl_entry`: present and not
//! expired), and the retirement then passes every check a request of theirs
//! would (the identity in their reach, the role's cell, CONVENTIONS §7).
//!
//! **Fail closed.** With no initiator recorded (a row an earlier build wrote),
//! or the initiator's authority removed, narrowed or expired, the VTA retires
//! nothing. The predecessor stays published and `retired` in the gate — used
//! for nothing, so no key is used past its phase — and the refusal is audited
//! `did.keys.autoRetire` (`denied`), alerted, and repeated at most every
//! [`REALERT_SECS`] while it stands. Someone holding the cell retires it by
//! request (`vta/dids/keys/retire`, which completes the rotation), or the
//! initiator's authority is restored and the next pass does.
//!
//! # No second step-up
//!
//! The rotation's preview — which the initiator approved, bound step-up and
//! all — carried `autoRetire`: the approver saw that the VTA would retire the
//! predecessor at `overlapUntil`. The scheduled retirement asks for no further
//! approval (`Mode::Scheduled`), as a quorum's final apply needs none from the
//! initiator (CONVENTIONS §6.4).
//!
//! # When it runs
//!
//! Each pass of the key-role reconciler (`key_role_reconcile::spawn`): shortly
//! after start — the catch-up of every overlap that ended while the VTA was
//! down — and then every `key_role_reconcile::PASS_EVERY`, after the pass has
//! settled the stalled plans, so a scheduled retirement interrupted earlier is
//! finished before a new one is planned. A dedicated sweeper would duplicate
//! that loop and race the reconciler over the same plans. Nothing runs it from
//! a caller's request: the use gate already refuses the key from
//! `overlapUntil` whoever touches the identity, so what lags is publication
//! alone (by at most a pass), and a log append made inside another caller's
//! request, on a third party's authority, would hold the identity against the
//! very change that caller asked for.
//!
//! # Crash safety (R2.1)
//!
//! The plan is the idempotency anchor, as for every key-role change, and the
//! request is fixed by the schedule row ([`request_for`]), so its digest is
//! the same every pass:
//!
//! - dies before the plan is stored: the next pass plans it again;
//! - dies with the plan `Pending`: the next pass finds it (same caller, Type
//!   URI and digest, at the head it was computed against) and applies it,
//!   judged afresh; a plan computed against an older head is superseded by a
//!   fresh preview (one outstanding plan per identity, role and caller);
//! - dies with it claimed or holding its signed entry: the predecessor is out
//!   of force already (its pending retirement), and the reconciler settles the
//!   plan once its lease has passed — publishing the same entry, committing,
//!   activating — before this module looks again;
//! - dies after activation: the schedule rows are gone, so nothing is due.
//!
//! A pass that finds another change to the identity in flight, or outstanding
//! (a preview awaiting its step-up), leaves the retirement to a later pass
//! rather than moving the head under it. The successor is never touched but
//! to end its schedule row once the switch has passed, and a retired key never
//! comes back (`role_keys::end_schedules`).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use serde_json::{Value, json};
use vta_key_roles::plan::{PlanSubject, bare, request_digest};
use vta_key_roles::rotate::KeySchedule;

use super::key_role_append::{AppendDeps, read_head};
use super::key_roles_retire::{self, KeyRoleRetire, KeyRoleRetireError};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::DidStores;
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::role_keys::SCHEDULE_PREFIX;

/// The audit action of a retirement the VTA made on schedule (CONVENTIONS
/// §12).
pub const DID_KEYS_AUTO_RETIRE_ACTION: &str = "did.keys.autoRetire";

/// The `reason` of the scheduled retirement's request: never published, kept
/// in the plan and the response's change record.
pub const AUTO_RETIRE_REASON: &str =
    "autoRetire: the rotation's overlap ended at overlapUntil (CONVENTIONS §10.2 phase 4)";

/// How long a refusal that repeats every pass stays quiet after it was
/// audited and alerted.
pub const REALERT_SECS: i64 = 86_400;

/// What one pass did with one predecessor due for retirement.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AutoRetired {
    /// Retired: the entry is published (or, self-published, committed) and
    /// the rotation completed.
    Applied {
        /// The identity's new version.
        version_id: String,
    },
    /// Left for a later pass: another change to the identity is in flight or
    /// outstanding, or this retirement's own plan is being applied.
    Deferred(&'static str),
    /// Refused, fail closed: the predecessor stays published and used for
    /// nothing. `code` is the refusal's (`permissionDenied`, a family code,
    /// `taskFailed`), `reason` the words.
    Refused { code: String, reason: String },
}

/// Retire every predecessor whose rotation asked for `autoRetire` and whose
/// `overlapUntil` has passed. One unreadable schedule row is skipped (it
/// keeps refusing its key, `role_keys::schedule`); a predecessor that cannot
/// be retired now is reported and tried again next pass.
pub async fn auto_retire_due(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
) -> Result<Vec<(String, AutoRetired)>, AppError> {
    let now = chrono::Utc::now().timestamp();
    let mut due = Vec::new();
    for (_, raw) in deps.keys_ks.prefix_iter_raw(SCHEDULE_PREFIX).await? {
        if let Ok(s) = serde_json::from_slice::<KeySchedule>(&raw)
            && s.auto_retire_due(now)
        {
            due.push(s);
        }
    }
    let mut out = Vec::with_capacity(due.len());
    for s in due {
        let outcome = auto_retire_one(deps, stores, &s).await;
        report(deps, &s, &outcome).await;
        out.push((s.key_id.clone(), outcome));
    }
    Ok(out)
}

/// The `vta/dids/keys/retire/1.2` request the VTA makes for `s`: fixed by the
/// schedule row alone, so a pass resuming an interrupted retirement finds its
/// plan by the request's digest.
pub fn request_for(s: &KeySchedule) -> Value {
    json!({
        "did": s.did,
        "verificationMethod": s.key_id,
        "role": s.role,
        "rotationId": s.rotation_id,
        "reason": AUTO_RETIRE_REASON,
    })
}

fn refused(code: &str, reason: impl Into<String>) -> AutoRetired {
    AutoRetired::Refused {
        code: code.to_string(),
        reason: reason.into(),
    }
}

/// The initiator's authority as it stands now: their live ACL entry's role
/// and act scope, as a session of theirs would carry it. `None` when no entry
/// is present, or it has expired.
async fn initiator_claims(deps: &AppendDeps<'_>, initiator: &str) -> Option<AuthClaims> {
    let entry = vti_common::acl::check_acl_entry(deps.acl_ks, initiator)
        .await
        .ok()?;
    Some(AuthClaims {
        did: entry.did,
        role: entry.role,
        allowed_contexts: entry.allowed_contexts,
        ..Default::default()
    })
}

async fn auto_retire_one(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    s: &KeySchedule,
) -> AutoRetired {
    let Some(initiator) = s.initiated_by.as_deref() else {
        return refused(
            "permissionDenied",
            "the rotation's schedule records no initiator (written by an earlier build), so the \
             VTA has no authority to retire the predecessor on; retire it by request \
             (vta/dids/keys/retire)",
        );
    };
    let Some(auth) = initiator_claims(deps, initiator).await else {
        return refused(
            "permissionDenied",
            format!(
                "the rotation's initiator {initiator} no longer holds an ACL entry here; the VTA \
                 retires on the initiator's authority alone (CONVENTIONS §7, §12), so nothing is \
                 retired. Retire the predecessor by request (vta/dids/keys/retire)"
            ),
        );
    };
    let mut raw = request_for(s);
    let type_uri = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2;
    let digest = match request_digest(type_uri, &raw) {
        Ok(d) => d,
        Err(e) => return refused("taskFailed", format!("request digest: {e}")),
    };

    // Another change in flight, or outstanding (awaiting its step-up), holds
    // the retirement back: it is never planned past one. This retirement's
    // own plan, if an earlier pass left one pending at the current head, is
    // applied rather than planned again.
    let plans = PlanStore::new(deps.plans_ks);
    let subject = PlanSubject::Identity { did: s.did.clone() };
    let found = match plans.for_subject(&subject).await {
        Ok(f) => f,
        Err(e) => return refused("taskFailed", format!("read the plans of {}: {e}", s.did)),
    };
    let head_version = match read_head(deps.webvh_ks, &s.did).await {
        Ok(Some(h)) => h.version_id,
        Ok(None) => {
            return refused(
                "vta/dids:notFound",
                format!("{} is no longer held here", s.did),
            );
        }
        Err(e) => return refused("taskFailed", e.to_string()),
    };
    let now = chrono::Utc::now().timestamp();
    let mut resume = None;
    for p in &found {
        let own =
            p.caller == initiator && p.type_uri == bare(type_uri) && p.request_digest == digest;
        if p.is_in_flight() {
            return AutoRetired::Deferred(if own {
                "this retirement is being applied; the reconciler finishes it"
            } else {
                "another change to the identity is in flight"
            });
        }
        if !p.is_outstanding(now) {
            continue;
        }
        if own && p.base_version_id.as_deref() == Some(head_version.as_str()) {
            resume = Some(p.preview_id.clone());
        } else if !own {
            return AutoRetired::Deferred("another change to the identity is outstanding");
        }
    }

    let preview_id = match resume {
        Some(id) => id,
        None => {
            let (outcome, _) = key_roles_retire::retire_scheduled(deps, stores, &auth, &raw).await;
            match outcome {
                Ok(KeyRoleRetire::Previewed { response, .. }) => {
                    match response["preview"]["previewId"].as_str() {
                        Some(id) => id.to_string(),
                        None => return refused("taskFailed", "the preview names no previewId"),
                    }
                }
                Ok(_) => return refused("taskFailed", "the scheduled preview was not a preview"),
                Err(e) => return refusal(e),
            }
        }
    };
    raw["previewId"] = json!(preview_id);
    let (outcome, _) = key_roles_retire::retire_scheduled(deps, stores, &auth, &raw).await;
    match outcome {
        Ok(KeyRoleRetire::Applied(response)) => AutoRetired::Applied {
            version_id: response["newVersionId"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        },
        Ok(_) => refused(
            "taskFailed",
            "the scheduled retirement was held; it asks for no step-up",
        ),
        Err(e) => refusal(e),
    }
}

fn refusal(e: KeyRoleRetireError) -> AutoRetired {
    match e {
        KeyRoleRetireError::Refused { code, message, .. } => refused(code, message),
        KeyRoleRetireError::Denied(reason) => refused("permissionDenied", reason),
        KeyRoleRetireError::OwnIdentity => {
            refused("taskFailed", key_roles_retire::OWN_IDENTITY_REFUSAL)
        }
        KeyRoleRetireError::App(AppError::Conflict(reason)) => refused("taskFailed", reason),
        KeyRoleRetireError::App(e) => refused("taskFailed", e.to_string()),
        #[allow(unreachable_patterns)]
        _ => refused("taskFailed", "refused"),
    }
}

/// When each repeating refusal was last audited, by key and code: a refusal
/// that stands is audited and alerted once, then at most every
/// [`REALERT_SECS`] (and again after a restart).
static LAST_ALERT: LazyLock<Mutex<HashMap<String, i64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Forget which refusals were alerted, so a test sees its own audited.
#[cfg(test)]
pub(crate) fn forget_alerts() {
    if let Ok(mut m) = LAST_ALERT.lock() {
        m.clear();
    }
}

/// Log, alert and audit one outcome (CONVENTIONS §12: the actor is the
/// initiator whose authorization the VTA acts under).
async fn report(deps: &AppendDeps<'_>, s: &KeySchedule, outcome: &AutoRetired) {
    let actor = s.initiated_by.as_deref().unwrap_or("unknown");
    let now = chrono::Utc::now().timestamp();
    let key = s.key_id.as_str();
    let (result, detail) = match outcome {
        AutoRetired::Applied { version_id } => {
            if let Ok(mut m) = LAST_ALERT.lock() {
                m.retain(|k, _| !k.starts_with(&format!("{key}|")));
            }
            tracing::info!(
                did = %s.did,
                key_id = %key,
                rotation_id = %s.rotation_id,
                version = %version_id,
                "a rotation's predecessor was retired on schedule at its overlapUntil"
            );
            (
                "success",
                format!(
                    "role={} verificationMethod={key} rotationId={} newVersionId={version_id} \
                     state=completed scheduled=true{}",
                    s.role,
                    s.rotation_id,
                    if matches!(s.role.as_str(), "attestation" | "messaging") {
                        " destroyed=false reason=derivedFromSeed"
                    } else {
                        ""
                    }
                ),
            )
        }
        AutoRetired::Deferred(why) => {
            tracing::debug!(did = %s.did, key_id = %key, why, "a scheduled retirement waits");
            return;
        }
        AutoRetired::Refused { code, reason } => {
            let alert_key = format!("{key}|{code}");
            let quiet = LAST_ALERT
                .lock()
                .map(|mut m| match m.get(&alert_key) {
                    Some(at) if now - at < REALERT_SECS => true,
                    _ => {
                        m.insert(alert_key, now);
                        false
                    }
                })
                .unwrap_or(false);
            if quiet {
                return;
            }
            tracing::warn!(
                security_alert = true,
                did = %s.did,
                key_id = %key,
                rotation_id = %s.rotation_id,
                initiator = actor,
                code = %code,
                reason = %reason,
                "a rotation's predecessor is past its overlapUntil and was not retired on \
                 schedule: it stays published, used for nothing, until it is"
            );
            (
                "denied",
                format!(
                    "role={} verificationMethod={key} rotationId={} code={code} scheduled=true",
                    s.role, s.rotation_id
                ),
            )
        }
    };
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_KEYS_AUTO_RETIRE_ACTION,
        actor,
        Some(&s.did),
        result,
        Some(key_roles_retire::SCHEDULED_CHANNEL),
        None,
        Some(&detail),
    )
    .await;
}
