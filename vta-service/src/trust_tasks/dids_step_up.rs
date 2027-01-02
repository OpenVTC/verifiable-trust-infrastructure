//! The step-up bound to a key-role plan, and the two holds that ask for it
//! (CONVENTIONS §6.1 – 6.3; `vta/dids/create/1.2`, *A step-up hold is a next
//! step*; `auth/step-up/approve-request/0.6`, *Inline delivery*; VTI-KEY-180,
//! VTI-APV-013).
//!
//! A mutating `vta/dids/*` request this VTA holds for a human's step-up is
//! answered with a `trust-task-next-step`, never an error response:
//!
//! - **no `previewId`**: the plan is computed and stored as for a dry run, and
//!   the next step's one entry names the task itself, with the dry run's
//!   `#response` payload as its hint ([`hold_with_preview`]);
//! - **a live `previewId`, not yet approved**: the next step's two entries name
//!   `approve-response/0.7` and `0.8` (0.8 item 6a, VTI-KEY-234), each with the
//!   same `approve-request/0.6` payload as its hint — `boundTo` the plan, no
//!   `sessionId` ([`hold_for_step_up`]).
//!
//! The approver's answer is consumed by `step_up::handle_approve_response`,
//! which hands a plan-bound one to [`answer`]: it marks the plan approved, or
//! declined, and elevates no session. The apply request then finds the mark
//! on the plan ([`vta_key_roles::plan::Plan::is_approved`]); a session's `acr`
//! is never read (§6.2).
//!
//! The holds' first caller is `vta/dids/create/1.2` (key-roles plan, step 7).

use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};
use vta_key_roles::plan::{Plan, step_up_binding};
use vti_common::auth::step_up::{PendingStepUp, new_pending_step_up, store_pending_step_up};
use vti_specs::auth::step_up::approve_request::v0_6 as approve_request;
use vti_specs::auth::step_up::approve_response::v0_7 as approve_response;
use vti_specs::auth::step_up::approve_response::v0_8 as approve_response_v0_8;

use crate::audit::audit;
use crate::operations::dids::plans::{MarkOutcome, PlanStore};
use crate::server::AppState;

use super::helpers::{TrustTaskOutcome, next_step_response, reject_with, success_response};
use super::step_up::{
    STEP_UP_TARGET_ACR, STEP_UP_TTL_SECS, fresh_challenge, step_up_failure, subject_has_passkey,
};

/// The prefix a pending step-up's `bound_to` carries when it is bound to a
/// key-role plan, ahead of the `previewId`. Internal state, never wire: the
/// approver sees [`step_up_binding`]. It tells the answer which store the
/// binding names, so a plan is never looked for among persona previews, or
/// the reverse.
pub(super) const PLAN_BINDING: &str = "vta/dids/plan:";

/// The VTA's own DID, which never approves a key-role change (CONVENTIONS
/// §6.3 item 2).
async fn node_did(state: &AppState) -> String {
    state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default()
}

fn in_response_to(doc: &TrustTask<Value>) -> Value {
    json!({ "typeUri": doc.type_uri.to_string(), "id": doc.id })
}

fn next_step(doc: &TrustTask<Value>, payload: Value) -> TrustTaskOutcome {
    match serde_json::from_value(payload) {
        Ok(p) => next_step_response(doc, &p),
        Err(e) => reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("next step: {e}"),
            },
        ),
    }
}

/// Hold a request that carried no `previewId` (`vta/dids/create/1.2` item 2):
/// the plan has been computed and stored as for a dry run, and `response` is
/// the `#response` payload the dry run returns — `outcome: "preview"` with the
/// `preview`, its `previewId` included — which the caller has built through
/// the task's generated response type. Nothing is applied, and no step-up is
/// issued, until a request carries that `previewId` back.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))] // caller: vta/dids/create/1.2
pub(crate) fn hold_with_preview(doc: &TrustTask<Value>, response: Value) -> TrustTaskOutcome {
    let own_type = vta_key_roles::plan::bare(&doc.type_uri.to_string()).to_string();
    next_step(
        doc,
        json!({
            "expects": [{
                "typeUri": own_type,
                "reason": "This change is held for a step-up bound to its preview. Show the \
                           preview, then send the request again with its previewId.",
                "hint": response,
            }],
            "continuation": "proceed",
            "inResponseTo": in_response_to(doc),
        }),
    )
}

/// Hold a request whose `previewId` names `plan`, live and not yet approved,
/// for a step-up bound to it (`vta/dids/create/1.2` item 1; CONVENTIONS §6.2).
///
/// `reason` is what the human consents to, and names the identity, the role
/// and the operation in words — *"Rotate the attestation key of
/// vtc.example: …"* — never "confirm this action".
///
/// The step-up is the caller's own: its subject and approver are the plan's
/// caller, the pending record has no session, and the evidence offered is the
/// session step-up's — a passkey only, once the caller has one. A caller who
/// may not approve the plan at all (CONVENTIONS §6.3 item 2: the identity
/// itself, or the node) is refused here rather than handed a step-up its
/// answer could never satisfy.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))] // caller: vta/dids/create/1.2
pub(crate) async fn hold_for_step_up(
    state: &AppState,
    doc: &TrustTask<Value>,
    plan: &Plan,
    reason: &str,
) -> TrustTaskOutcome {
    hold(state, doc, plan, reason, false).await
}

/// What the step-up of `plan` is bound to: its `previewId`, or, for a task
/// that has no preview, the request itself ([`payload_approval`]).
fn bound_subject(plan: &Plan) -> &str {
    if approves_payload(plan) {
        &plan.request_digest
    } else {
        &plan.preview_id
    }
}

const APPROVES_PAYLOAD: &str = "approvesPayload";
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
const PERSON_PRESENT: &str = "personPresent";

fn approves_payload(plan: &Plan) -> bool {
    plan.preview[APPROVES_PAYLOAD] == true
}

/// The approval of a request whose task has no preview
/// (`vta/dids/changes/advance/0.1` and `abort/0.1`, *A step-up hold is a next
/// step*): bound to the task and the payload, and spent on that payload alone.
/// The plan that carries it changes nothing by itself.
///
/// `Ok` is the approved plan, claimed: complete it with the act it approved, or
/// release it if nothing was done. `Err` is the hold, or the refusal, to answer
/// with. `person` asks for evidence that a person was there (CONVENTIONS
/// §22.8): a passkey, never a signature a program can make.
#[cfg(feature = "webvh")]
pub(super) async fn payload_approval(
    state: &AppState,
    doc: &TrustTask<Value>,
    caller: &str,
    did: &str,
    reason: &str,
    person: bool,
) -> Result<crate::operations::dids::plans::ClaimedPlan, TrustTaskOutcome> {
    use vta_key_roles::plan::{
        ApplyRequest, DEFAULT_PLAN_TTL_SECS, PlanDraft, PlanState, PlanSubject, bare,
        new_preview_id, request_digest,
    };
    let failed = |e: String| {
        reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("step-up: {e}"),
            },
        )
    };
    let type_uri = doc.type_uri.to_string();
    let digest = request_digest(&type_uri, &doc.payload).map_err(|e| failed(e.to_string()))?;
    let subject = PlanSubject::Identity {
        did: did.to_string(),
    };
    let plans = PlanStore::new(&state.dids_plans_ks);
    let now = crate::clock::now_secs();
    let found = plans
        .for_subject(&subject)
        .await
        .map_err(|e| failed(e.to_string()))?
        .into_iter()
        .find(|p| {
            p.caller == caller
                && p.type_uri == bare(&type_uri)
                && p.request_digest == digest
                && approves_payload(p)
                && p.preview[PERSON_PRESENT] == person
                && now < p.expires_at
        });
    let plan = match found {
        Some(p) if matches!(p.state, PlanState::Declined { .. }) => {
            return Err(reject_with(
                doc,
                RejectReason::PermissionDenied {
                    reason: "the step-up for this request was declined".into(),
                },
            ));
        }
        Some(p) if p.approval.is_some() => {
            let request = ApplyRequest {
                type_uri: &type_uri,
                caller,
                request_digest: &digest,
                current_version_id: None,
            };
            return plans
                .claim(&p.preview_id, &request, now)
                .await
                .map_err(|_| {
                    crate::trust_tasks::helpers::app_error_to_reject(
                        doc,
                        crate::error::AppError::Conflict(
                            "this request is being applied; send it again".into(),
                        ),
                    )
                });
        }
        Some(p) => p,
        None => {
            let draft = PlanDraft {
                type_uri: type_uri.clone(),
                subject,
                caller: caller.to_string(),
                // It holds no role: it stands in no other change's way.
                roles: Vec::new(),
                assurance_level: vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated,
                request_digest: digest,
                base_version_id: None,
                identity_keys: Vec::new(),
                preview: json!({ (APPROVES_PAYLOAD): true, (PERSON_PRESENT): person }),
                pending_keys: Vec::new(),
            };
            plans
                .preview_with_id(draft, new_preview_id(), None, now, DEFAULT_PLAN_TTL_SECS)
                .await
                .map_err(|e| failed(format!("{e:?}")))?
        }
    };
    Err(hold(state, doc, &plan, reason, person).await)
}

/// [`hold_for_step_up`]; `person` asks for evidence that a person was there, as
/// in [`payload_approval`].
pub(super) async fn hold(
    state: &AppState,
    doc: &TrustTask<Value>,
    plan: &Plan,
    reason: &str,
    person: bool,
) -> TrustTaskOutcome {
    let vta_did = node_did(state).await;
    if plan.check_approver(&plan.caller, &[&vta_did]).is_err() {
        return reject_with(
            doc,
            RejectReason::PermissionDenied {
                reason: "a key of the identity being changed, or of this VTA, cannot approve the \
                         change; send it as an administrator acting under their own DID"
                    .to_string(),
            },
        );
    }

    let approver_has_passkey = subject_has_passkey(state, &plan.caller).await;
    if person && !approver_has_passkey {
        return reject_with(
            doc,
            RejectReason::PermissionDenied {
                reason: "your credential was given this identity's private keys, so it needs an \
                         approval that shows a person was there, and it has no passkey here. \
                         Register one, or let another administrator do this"
                    .to_string(),
            },
        );
    }
    let (acceptable, accepts): (Vec<String>, Vec<&str>) = if approver_has_passkey {
        (vec!["webauthn".into()], vec!["webauthn"])
    } else {
        (
            vec!["did-signed".into(), "webauthn".into()],
            vec!["didSigned", "webauthn"],
        )
    };
    let challenge = fresh_challenge();
    let bound_to = match step_up_binding(&plan.type_uri, bound_subject(plan), &challenge) {
        Ok(b) => b,
        Err(e) => {
            return reject_with(
                doc,
                RejectReason::InternalError {
                    reason: format!("step-up binding: {e}"),
                },
            );
        }
    };

    let mut webauthn = json!({ "challenge": challenge, "userVerification": "required" });
    if let Some(rp_id) = rp_id(state).await {
        webauthn["rpId"] = json!(rp_id);
    }
    let hint = json!({
        "subject": plan.caller,
        "challenge": challenge,
        "boundTo": bound_to,
        "reason": reason,
        "targetAcr": STEP_UP_TARGET_ACR,
        "accepts": accepts,
        "webauthn": webauthn,
        "ttlSeconds": STEP_UP_TTL_SECS,
    });
    // 0.6 is superseded by 0.7; the hold still issues 0.6, which its
    // approvers read, until they move.
    #[allow(deprecated)]
    let checked = vta_sdk::schema_cache::check_payload::<approve_request::Payload>(&hint);
    if let Err(e) = checked {
        tracing::error!(error = %e, "a plan's step-up request does not conform to approve-request/0.6");
        return reject_with(
            doc,
            RejectReason::InternalError {
                reason: "failed to initiate step-up".to_string(),
            },
        );
    }

    // Sessionless: the step-up authorizes this plan and elevates nothing.
    let mut pending = new_pending_step_up(
        challenge,
        "",
        &plan.caller,
        &plan.caller,
        STEP_UP_TARGET_ACR,
        acceptable,
        STEP_UP_TTL_SECS,
    );
    pending.bound_to = Some(format!("{PLAN_BINDING}{}", plan.preview_id));
    if let Err(e) = store_pending_step_up(&state.sessions_ks, &pending).await {
        tracing::error!(error = %e, "failed to persist a plan's pending step-up");
        return reject_with(
            doc,
            RejectReason::InternalError {
                reason: "failed to initiate step-up".to_string(),
            },
        );
    }
    audit!(
        "did.step_up.requested",
        actor = &plan.caller,
        resource = &plan.preview_id,
        outcome = "success"
    );

    next_step(
        doc,
        json!({
            // approve-response/0.8 item 6a, VTI-KEY-234: the entries are
            // alternatives, and 0.8 is named beside 0.7 with the same hint, so
            // an approver at key level 2 or 3 — who may sign only 0.8 — is
            // never asked only for a version it cannot sign.
            "expects": [{
                "typeUri": <approve_response::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                "reason": "a step-up bound to this change's preview is required",
                "hint": hint,
            }, {
                "typeUri": <approve_response_v0_8::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                "reason": "a step-up bound to this change's preview is required",
                "hint": hint,
            }],
            "continuation": "resubmit",
            "inResponseTo": in_response_to(doc),
        }),
    )
}

/// The WebAuthn relying-party id passkey assertions are checked against: the
/// host of the VTA's public URL, as `vti_webauthn::VerifierConfig` reads it.
async fn rp_id(state: &AppState) -> Option<String> {
    let public_url = state.config.read().await.public_url.clone()?;
    url::Url::parse(&public_url)
        .ok()?
        .host_str()
        .map(str::to_string)
}

/// The approver's decision, as the verified approve-response states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Decision {
    /// `approved`, its evidence verified.
    Approved,
    /// `denied`, with the approver's reason if it gave one.
    Denied(Option<String>),
}

/// Record a verified answer to a step-up bound to the plan `preview_id`.
/// Called by `handle_approve_response` once the answer's proof, its signer
/// and — for an approval — its evidence have been verified and the pending
/// step-up consumed.
///
/// An approval marks the plan and is acknowledged `recorded`, with the
/// `boundTo` the approver was shown; nothing is elevated. A refusal ends the
/// hold: the plan is marked declined, and the request is refused when it is
/// next sent. An answer whose plan has lapsed, been replaced or been answered
/// already changes nothing and is acknowledged `rejected`, so the approver
/// knows the gesture authorized nothing.
pub(super) async fn answer(
    state: &AppState,
    doc: &TrustTask<Value>,
    pending: &PendingStepUp,
    preview_id: &str,
    issuer: &str,
    challenge: &str,
    decision: Decision,
) -> TrustTaskOutcome {
    let (approved, denied_reason) = match decision {
        Decision::Approved => (true, None),
        Decision::Denied(reason) => (false, reason),
    };
    let vta_did = node_did(state).await;
    let outcome = PlanStore::new(&state.dids_plans_ks)
        .answer_step_up(
            preview_id,
            issuer,
            approved,
            &[&vta_did],
            crate::clock::now_secs(),
        )
        .await;
    match outcome {
        Ok(MarkOutcome::Marked(plan)) if approved => {
            audit!(
                "did.step_up.approved",
                actor = &pending.subject,
                resource = preview_id,
                outcome = "success"
            );
            match step_up_binding(&plan.type_uri, bound_subject(&plan), challenge) {
                Ok(bound_to) => {
                    success_response(doc, json!({ "status": "recorded", "boundTo": bound_to }))
                }
                Err(e) => reject_with(
                    doc,
                    RejectReason::InternalError {
                        reason: format!("step-up binding: {e}"),
                    },
                ),
            }
        }
        Ok(MarkOutcome::Marked(_)) => {
            audit!(
                "did.step_up.declined",
                actor = &pending.subject,
                resource = preview_id,
                outcome = "declined"
            );
            success_response(
                doc,
                json!({
                    "status": "rejected",
                    "reason": denied_reason.unwrap_or_else(|| "user declined".to_string()),
                }),
            )
        }
        Ok(MarkOutcome::Gone) => {
            audit!(
                "did.step_up.unbound",
                actor = &pending.subject,
                resource = preview_id,
                outcome = "expired"
            );
            success_response(
                doc,
                json!({
                    "status": "rejected",
                    "reason": "the change this step-up was bound to has expired, been replaced or \
                               been answered already; preview it again",
                }),
            )
        }
        Ok(MarkOutcome::Refused(refusal)) => {
            tracing::warn!(
                security_alert = true,
                preview_id,
                issuer,
                ?refusal,
                "an answer to a plan's step-up came from a party that may not approve it"
            );
            reject_with(
                doc,
                step_up_failure("auth/step-up/approve-response:approverUnauthorized"),
            )
        }
        Err(e) => reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("record the step-up: {e}"),
            },
        ),
    }
}

/// `auth/step-up/approve-request/0.6`'s `maxLength` for `reason`, in
/// characters (JSON Schema counts code points). A longer reason fails the
/// hold's own conformance check, and the change could never be approved.
#[cfg(feature = "webvh")]
pub(crate) const REASON_MAX_CHARS: usize = 500;

/// How far [`fit_reason`] has had to shorten a reason: what a composer reads
/// to write each degradable part.
#[derive(Debug, Clone, Copy)]
#[cfg(feature = "webvh")]
pub(crate) struct Fit<'a> {
    base: Option<&'a str>,
    terse: bool,
    id_max: Option<usize>,
}

#[cfg(feature = "webvh")]
impl<'a> Fit<'a> {
    /// The base version id, if the change has one, until it is dropped after
    /// the first elision.
    pub(crate) fn base(&self) -> Option<&'a str> {
        self.base
    }

    /// Whether optional detail (a timestamp, a qualifying clause) is to be
    /// left out. Never what the approver consents to: a clause that justifies
    /// a later step taken without a step-up (`autoRetire`) is kept.
    pub(crate) fn terse(&self) -> bool {
        self.terse
    }

    /// An identifier (a DID, a verification method), whole until the last
    /// stage, then its middle elided: `did:webvh:QmWL…:people`. The plan's
    /// digest binds the exact identifier, so an elided one still names it
    /// well enough to consent to.
    pub(crate) fn id(&self, id: &str) -> String {
        match self.id_max {
            Some(max) => elide_middle(id, max),
            None => id.to_string(),
        }
    }
}

#[cfg(feature = "webvh")]
fn elide_middle(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max || max < 3 {
        return s.to_string();
    }
    let head = (max - 1) * 2 / 3;
    let tail = max - 1 - head;
    let mut out: String = s.chars().take(head).collect();
    out.push('…');
    out.extend(s.chars().skip(n - tail));
    out
}

/// A step-up reason fitted to [`REASON_MAX_CHARS`] (#3278 review, M1).
/// `compose` writes the words for a [`Fit`]; it is called with more
/// shortening each time until the words fit: the whole text, then terse, then
/// with every identifier's middle elided — the base version id (`base`, if
/// the change has one) dropped only after the first elision, so a
/// medium-length DID keeps it (#3281 review, nit) — then to ever fewer
/// characters.
///
/// Should even that not fit — a composer whose fixed text alone is too long,
/// which the family's tests rule out — the words are **not** cut: a cut could
/// drop exactly the clause the approver consents to (`autoRetire`). They are
/// returned whole, logged, and the hold's own conformance check against
/// `approve-request/0.6` refuses them with `internalError`: fail closed
/// (#3281 review, L2).
#[cfg(feature = "webvh")]
pub(crate) fn fit_reason(base: Option<&str>, compose: impl Fn(&Fit<'_>) -> String) -> String {
    let fits = |s: &String| s.chars().count() <= REASON_MAX_CHARS;
    let mut stages = vec![
        Fit {
            base,
            terse: false,
            id_max: None,
        },
        Fit {
            base,
            terse: true,
            id_max: None,
        },
        Fit {
            base,
            terse: true,
            id_max: Some(96),
        },
    ];
    for max in [96, 64, 48, 32, 24] {
        stages.push(Fit {
            base: None,
            terse: true,
            id_max: Some(max),
        });
    }
    let mut last = String::new();
    for fit in &stages {
        last = compose(fit);
        if fits(&last) {
            return last;
        }
    }
    tracing::error!(
        chars = last.chars().count(),
        "a step-up reason does not fit even shortened; the hold is refused rather than the \
         words cut"
    );
    last
}

#[cfg(test)]
#[path = "dids_step_up_tests.rs"]
mod tests;
