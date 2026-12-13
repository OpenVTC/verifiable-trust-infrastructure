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
//!
//! - the initiator's ACL entry is read live (`check_acl_entry`: present and
//!   not expired), and its role and act scope are what the retirement acts
//!   with: the identity in their reach and the role's cell (CONVENTIONS §7),
//!   checked by the handler as for their request;
//! - the operator's policy rules are evaluated for the request the VTA makes,
//!   under the initiator's identity, exactly as the pre-dispatch gate
//!   evaluates a request of theirs (`trust_tasks::decide_scheduled`, the same
//!   input, rules and strictness; #3275 review, M1), before the preview and
//!   again before the apply. Anything but `allow` refuses: `deny` is a
//!   refusal; `requireStepUp` and `requireConsent` cannot be answered by a
//!   request nobody is sending, and a consent grant is consumed by the one
//!   task it was approved for, never by a later one.
//!
//! **A rotation applied under a consent grant's delegated authority.** The
//! grant widened the requester's authority for that one dispatch
//! (`AuthClaims::with_delegated_authority`), and the plan's caller — the
//! initiator recorded — is the requester, whose own entry lacks the cell. The
//! retirement is therefore withheld, every time: fail closed, by construction.
//! It is a standing condition, not an attack, so it is not alerted
//! (`Withheld` below); someone holding the cell retires the predecessor by
//! request, as for any withheld retirement.
//!
//! # What a pass reports
//!
//! - **Applied**: audited `did.keys.autoRetire` (`success`).
//! - **Deferred**: a state the next pass gets past — another change to the
//!   identity in flight or outstanding, this retirement's own plan being
//!   applied or its publish not yet confirmed (the reconciler finishes it), a
//!   plan the head moved past, the rotation ended meanwhile. Logged at debug,
//!   never audited or alerted (#3275 review, S3).
//! - **Withheld**: the authority it acts on does not reach the retirement and
//!   will not until someone changes it — no initiator recorded (a row an
//!   earlier build wrote), the initiator's entry gone, expired or not
//!   reaching the cell (a delegated rotation), a policy rule asking for a
//!   step-up or consent — or the identity is no longer held here. Logged at
//!   warn and audited (`denied`) once per process for each distinct state;
//!   never `security_alert`, which would fire for ever on a row nothing can
//!   fix (#3275 review, L3).
//! - **Refused**: anything else, a policy `deny` included. Alerted
//!   (`security_alert`) and audited (`denied`) when the state is first met or
//!   changes, then again at most every [`REALERT_SECS`] while it stands. The
//!   quiet window is keyed on the whole state (code and reason), so an
//!   earlier, different outcome never silences a refusal's row.
//!
//! Either way the predecessor stays published and `retired` in the gate —
//! used for nothing, so no key is used past its phase. Someone holding the
//! cell retires it by request (`vta/dids/keys/retire`, which completes the
//! rotation), or the cause is fixed and the next pass does.
//!
//! The initiator's authority and the rules are read at the start of each step
//! (preview, apply), not again inside it: an ACL removal landing between them
//! is met by the next step or pass, the window a session-checked request has
//! too (#3275 review, L5).
//!
//! # No second step-up
//!
//! The rotation's step-up is bound to a preview whose `rotation` record
//! states `autoRetire` and `overlapUntil`, and the words the approver is
//! shown say that this VTA retires the predecessor itself at `overlapUntil`
//! (`trust_tasks::dids_keys_rotate::step_up_reason`; #3275 review, S1). The
//! scheduled retirement asks for no further approval (`Mode::Scheduled`), as
//! a quorum's final apply needs none from the initiator (CONVENTIONS §6.4),
//! and `retire_scheduled` refuses to make one for any row that is not due.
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
//!   judged afresh; a plan computed against an older head, or one declined,
//!   is replaced by a fresh preview;
//! - dies with it claimed or holding its signed entry: the predecessor is out
//!   of force already (its pending retirement), and the reconciler settles the
//!   plan once its lease has passed — publishing the same entry, committing,
//!   activating — before this module looks again;
//! - dies after activation: the schedule rows are gone, so nothing is due.
//!
//! # Never past another change
//!
//! A pass that finds another change to the identity in flight, or outstanding
//! (a preview awaiting its step-up), leaves the retirement to a later pass
//! rather than moving the head under it — checked before the preview and
//! again before the apply. The preview itself never supersedes a plan of the
//! initiator's (`PlanStore::preview_beside`, one compare-and-set; #3275
//! review, S4). Another caller's preview landing after the second check and
//! before the apply is not aborted, but the apply moves the head past it, so
//! it is previewed again — as for any two changes made at once. The successor
//! is never touched but to end its schedule row once the switch has passed,
//! and a retired key never comes back (`role_keys::end_schedules`).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use serde_json::{Value, json};
use vta_key_roles::plan::{Plan, PlanState, PlanSubject, bare, request_digest};
use vta_key_roles::rotate::KeySchedule;

use super::key_role_append::{AppendDeps, read_head};
use super::key_roles_retire::{self, KeyRoleRetire, KeyRoleRetireError};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::DidStores;
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::role_keys::{SCHEDULE_PREFIX, schedule};
use crate::server::AppState;
use crate::trust_tasks::{ScheduledRefusal, decide_scheduled};

/// The audit action of a retirement the VTA made on schedule (CONVENTIONS
/// §12).
pub const DID_KEYS_AUTO_RETIRE_ACTION: &str = "did.keys.autoRetire";

/// The `reason` of the scheduled retirement's request: never published, kept
/// in the plan and the response's change record.
pub const AUTO_RETIRE_REASON: &str =
    "autoRetire: the rotation's overlap ended at overlapUntil (CONVENTIONS §10.2 phase 4)";

/// How long a refusal that stands, unchanged, stays quiet after it was
/// alerted and audited.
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
    /// Left for a later pass: a state the next pass gets past (see the
    /// module docs). Not a refusal: never audited or alerted.
    Deferred(String),
    /// Withheld, fail closed, for a standing condition nothing in the VTA
    /// changes: the authority it acts on does not reach the retirement, or
    /// the identity is gone. `code` is the refusal's (`permissionDenied`,
    /// `vta/dids:notFound`), `reason` the words. Logged and audited once per
    /// process for each distinct state, never alerted.
    Withheld { code: String, reason: String },
    /// Refused, fail closed: the predecessor stays published and used for
    /// nothing. `code` is the refusal's (`permissionDenied`, a family code,
    /// `taskFailed`), `reason` the words. Alerted and audited.
    Refused { code: String, reason: String },
}

/// Retire every predecessor whose rotation asked for `autoRetire` and whose
/// `overlapUntil` has passed. One unreadable schedule row is skipped, with a
/// warning (it keeps refusing its key, `role_keys::schedule`); a predecessor
/// that cannot be retired now is reported and tried again next pass.
pub async fn auto_retire_due(
    state: &AppState,
    deps: &AppendDeps<'_>,
) -> Result<Vec<(String, AutoRetired)>, AppError> {
    let stores = DidStores::from_state(state);
    let now = chrono::Utc::now().timestamp();
    let mut due = Vec::new();
    for (key, raw) in deps.keys_ks.prefix_iter_raw(SCHEDULE_PREFIX).await? {
        match serde_json::from_slice::<KeySchedule>(&raw) {
            Ok(s) if s.auto_retire_due(now) => due.push(s),
            Ok(_) => {}
            Err(e) => tracing::warn!(
                row = %String::from_utf8_lossy(&key),
                error = %e,
                "a schedule row this build cannot read was skipped by the scheduled retirements; \
                 its key stays refused"
            ),
        }
    }
    let mut out = Vec::with_capacity(due.len());
    for s in due {
        let outcome = auto_retire_one(state, deps, stores, &s).await;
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

fn withheld(code: &str, reason: impl Into<String>) -> AutoRetired {
    AutoRetired::Withheld {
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

/// The operator's policy rules for the request `raw`, made on `auth`'s
/// authority: `None` when they allow it (#3275 review, M1).
async fn policy(state: &AppState, auth: &AuthClaims, raw: &Value) -> Option<AutoRetired> {
    let type_uri = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2;
    match decide_scheduled(state, auth, type_uri, raw).await {
        Ok(()) => None,
        Err(ScheduledRefusal::Denied(why)) => Some(refused(
            "permissionDenied",
            format!("the VTA's policy denies the retirement on the initiator's authority: {why}"),
        )),
        Err(ScheduledRefusal::NeedsApproval(what)) => Some(withheld(
            "permissionDenied",
            format!(
                "the VTA's policy answers `{what}` for the retirement, which a retirement the \
                 VTA makes on schedule cannot satisfy; retire the predecessor by request \
                 (vta/dids/keys/retire)"
            ),
        )),
        Err(ScheduledRefusal::Unavailable) => Some(refused(
            "permissionDenied",
            "the VTA's policy could not be evaluated for the retirement (fail closed)",
        )),
    }
}

/// What the plans of the identity say about this retirement: `Err` when
/// another change holds it back; `Ok(Some(id))` when this retirement's own
/// plan waits, pending at the current head, to be applied. `mine` names a
/// plan this pass just made, which neither holds it back nor is resumed.
fn read_plans(
    found: &[Plan],
    initiator: &str,
    digest: &str,
    head_version: &str,
    mine: Option<&str>,
    now: i64,
) -> Result<Option<String>, AutoRetired> {
    let type_uri = bare(vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2);
    let mut resume = None;
    for p in found {
        if Some(p.preview_id.as_str()) == mine {
            continue;
        }
        let own = p.caller == initiator && p.type_uri == type_uri && p.request_digest == digest;
        if p.is_in_flight() {
            return Err(AutoRetired::Deferred(if own {
                "this retirement is being applied; the reconciler finishes it".into()
            } else {
                "another change to the identity is in flight".into()
            }));
        }
        if !p.is_outstanding(now) {
            continue;
        }
        if !own {
            return Err(AutoRetired::Deferred(
                "another change to the identity is outstanding".into(),
            ));
        }
        // Only a plan waiting to be applied is resumed: a declined one is
        // spent, and is replaced by the next preview (#3275 review, L1), as
        // is one computed against an older head.
        if p.state == PlanState::Pending && p.base_version_id.as_deref() == Some(head_version) {
            resume = Some(p.preview_id.clone());
        }
    }
    Ok(resume)
}

async fn auto_retire_one(
    state: &AppState,
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    s: &KeySchedule,
) -> AutoRetired {
    let outcome = attempt(state, deps, stores, s).await;
    // A refusal met because the rotation ended meanwhile — the predecessor
    // retired by request between the scan and the apply — is no refusal.
    if matches!(outcome, AutoRetired::Refused { .. }) {
        let still_due = match schedule(deps.keys_ks, &s.key_id).await {
            Ok(Some(row)) => {
                row.rotation_id == s.rotation_id
                    && row.auto_retire_due(chrono::Utc::now().timestamp())
            }
            Ok(None) => false,
            Err(_) => true,
        };
        if !still_due {
            return AutoRetired::Deferred("the rotation ended meanwhile".into());
        }
    }
    outcome
}

async fn attempt(
    state: &AppState,
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    s: &KeySchedule,
) -> AutoRetired {
    let Some(initiator) = s.initiated_by.as_deref() else {
        return withheld(
            "permissionDenied",
            "the rotation's schedule records no initiator (written by an earlier build), so the \
             VTA has no authority to retire the predecessor on; retire it by request \
             (vta/dids/keys/retire)",
        );
    };
    let Some(auth) = initiator_claims(deps, initiator).await else {
        return withheld(
            "permissionDenied",
            format!(
                "the rotation's initiator {initiator} no longer holds an ACL entry here; the VTA \
                 retires on the initiator's authority alone (CONVENTIONS §7, §12), so nothing is \
                 retired. Retire the predecessor by request (vta/dids/keys/retire)"
            ),
        );
    };
    let head_version = match read_head(deps.webvh_ks, &s.did).await {
        Ok(Some(h)) => h.version_id,
        Ok(None) => {
            return withheld(
                "vta/dids:notFound",
                format!("{} is no longer held here", s.did),
            );
        }
        Err(e) => return refused("taskFailed", e.to_string()),
    };
    let mut raw = request_for(s);
    if let Some(r) = policy(state, &auth, &raw).await {
        return r;
    }
    let type_uri = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2;
    let digest = match request_digest(type_uri, &raw) {
        Ok(d) => d,
        Err(e) => return refused("taskFailed", format!("request digest: {e}")),
    };

    let plans = PlanStore::new(deps.plans_ks);
    let subject = PlanSubject::Identity { did: s.did.clone() };
    let found = match plans.for_subject(&subject).await {
        Ok(f) => f,
        Err(e) => return refused("taskFailed", format!("read the plans of {}: {e}", s.did)),
    };
    let now = chrono::Utc::now().timestamp();
    let resume = match read_plans(&found, initiator, &digest, &head_version, None, now) {
        Ok(r) => r,
        Err(wait) => return wait,
    };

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
                Err(e) => return classify(e),
            }
        }
    };

    // Again before the apply: a change another caller previewed while this
    // one was planned holds it back too. The plan stays pending, and the
    // next pass applies it if the head has not moved.
    let found = match plans.for_subject(&subject).await {
        Ok(f) => f,
        Err(e) => return refused("taskFailed", format!("read the plans of {}: {e}", s.did)),
    };
    let now = chrono::Utc::now().timestamp();
    if let Err(wait) = read_plans(
        &found,
        initiator,
        &digest,
        &head_version,
        Some(&preview_id),
        now,
    ) {
        return wait;
    }
    // The initiator's authority and the rules, read again for the apply.
    let Some(auth) = initiator_claims(deps, initiator).await else {
        return withheld(
            "permissionDenied",
            format!("the rotation's initiator {initiator} no longer holds an ACL entry here"),
        );
    };
    raw["previewId"] = json!(preview_id);
    if let Some(r) = policy(state, &auth, &raw).await {
        return r;
    }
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
        Err(e) => classify(e),
    }
}

/// A refused scheduled retirement, as a pass reports it.
fn classify(e: KeyRoleRetireError) -> AutoRetired {
    match e {
        KeyRoleRetireError::Wait(why) => AutoRetired::Deferred(why),
        // The initiator's live authority does not reach the identity or the
        // role's cell: narrowed, or never held but under a consent grant's
        // delegated authority (module docs).
        KeyRoleRetireError::Denied(reason) => withheld("permissionDenied", reason),
        // The identity is held (its head was read before the handler ran),
        // so `notFound` here is §7's answer to an identity outside the
        // initiator's reach: their authority again, not a fault.
        KeyRoleRetireError::Refused { code, message, .. } if code == "vta/dids:notFound" => {
            withheld(code, message)
        }
        KeyRoleRetireError::Refused { code, message, .. } => refused(code, message),
        KeyRoleRetireError::OwnIdentity => {
            refused("taskFailed", key_roles_retire::OWN_IDENTITY_REFUSAL)
        }
        KeyRoleRetireError::App(e) => refused("taskFailed", e.to_string()),
        #[allow(unreachable_patterns)]
        _ => refused("taskFailed", "refused"),
    }
}

/// The last withheld or refused state reported for each key: its class, code
/// and reason, and when it was last alerted and audited.
static LAST_REPORTED: LazyLock<Mutex<HashMap<String, (String, i64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Whether `state` of `key` is reported now: when it is new or differs from
/// the last one reported, or — `repeat` — has stood unchanged for
/// [`REALERT_SECS`]. Keyed on the whole state, so an earlier, different
/// outcome never silences it.
fn reported_now(key: &str, state: String, now: i64, repeat: bool) -> bool {
    let Ok(mut m) = LAST_REPORTED.lock() else {
        return true;
    };
    match m.get(key) {
        Some((last, at)) if *last == state && (!repeat || now - at < REALERT_SECS) => false,
        _ => {
            m.insert(key.to_string(), (state, now));
            true
        }
    }
}

/// Log, alert and audit one outcome (CONVENTIONS §12: the actor is the
/// initiator whose authorization the VTA acts under).
pub(crate) async fn report(deps: &AppendDeps<'_>, s: &KeySchedule, outcome: &AutoRetired) {
    let actor = s.initiated_by.as_deref().unwrap_or("unknown");
    let now = chrono::Utc::now().timestamp();
    let key = s.key_id.as_str();
    let (result, detail) = match outcome {
        AutoRetired::Applied { version_id } => {
            if let Ok(mut m) = LAST_REPORTED.lock() {
                m.remove(key);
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
        AutoRetired::Withheld { code, reason } => {
            if !reported_now(key, format!("withheld|{code}|{reason}"), now, false) {
                return;
            }
            tracing::warn!(
                did = %s.did,
                key_id = %key,
                rotation_id = %s.rotation_id,
                initiator = actor,
                code = %code,
                reason = %reason,
                "a rotation's predecessor is past its overlapUntil and its retirement on schedule \
                 is withheld: it stays published, used for nothing, until it is retired by request"
            );
            (
                "denied",
                format!(
                    "role={} verificationMethod={key} rotationId={} code={code} withheld=true \
                     scheduled=true",
                    s.role, s.rotation_id
                ),
            )
        }
        AutoRetired::Refused { code, reason } => {
            if !reported_now(key, format!("refused|{code}|{reason}"), now, true) {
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
