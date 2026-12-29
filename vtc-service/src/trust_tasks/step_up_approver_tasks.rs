//! Step-up approvers on the signed-document spine —
//! `auth/step-up/approver/{redeem/start,redeem/finish,enroll,list,revoke}/0.1`
//! and `/0.2`, `invite/0.2` and `/0.3`. The operations are
//! [`crate::step_up_approver`]'s, over each task's current version; this file
//! decides only who is asking, and reads and answers each version under its
//! own schema.
//!
//! **Versions.** The current versions (over `approver/_shared/0.2`,
//! trust-tasks-tf #1552) admit a `subject` DID of up to 4,096 characters — a
//! post-quantum `did:key` — where their predecessors stop at 2,048. A
//! predecessor's payload is read under its own bounds and then as the current
//! type ([`read`]: each successor only widens it, `invite/0.3`'s new `url`
//! bound being on the response), and its answer is held to its own response
//! schema ([`answer`]): an answer that names what the earlier version cannot
//! carry is refused, never sent out of schema.
//!
//! Every one arrives here the same way over TSP, DIDComm or HTTPS, and there is
//! no other door: no REST route issues, redeems, enrols, lists or revokes one.
//! Each declares its proof REQUIRED, so the spine has verified it before
//! dispatch.
//!
//! | task | signed by | authority |
//! |---|---|---|
//! | `invite` | a community administrator ([`admin_signer`]), never for themselves | their ACL row, **and** their own step-up bound to this document |
//! | `redeem/start`, `redeem/finish` | the invited subject's **own** DID — a console key is refused | the invite token, its claim code and the signer, together |
//! | `enroll` | the subject's **own** DID — a console key is refused | a step-up factor the subject already holds, bound to these terms |
//! | `list` | the subject (or a console key acting for them), or an administrator over the subject | the subject's own standing, or the administrator's ACL row |
//! | `revoke` | as `list` | as `list`, **and** the caller's own step-up bound to this document |

use super::routing::{Routes, on};
use serde_json::Value;
use trust_tasks_rs::validate::ValidatedPayload;
use trust_tasks_rs::{RejectReason, StandardCode, TrustTask, TrustTaskCode};
use vti_specs::auth::step_up::approver::enroll::v0_2 as enroll;
use vti_specs::auth::step_up::approver::invite::v0_3 as invite;
use vti_specs::auth::step_up::approver::list::v0_2 as list;
use vti_specs::auth::step_up::approver::redeem::finish::v0_2 as redeem_finish;
use vti_specs::auth::step_up::approver::redeem::start::v0_2 as redeem_start;
use vti_specs::auth::step_up::approver::revoke::v0_2 as revoke;
// The predecessors, superseded by the versions above and still served: each is
// read and answered under its own (narrower) bounds.
#[allow(deprecated)]
use vti_specs::auth::step_up::approver::{
    enroll::v0_1 as enroll_v1, invite::v0_2 as invite_v2, list::v0_1 as list_v1,
    redeem::finish::v0_1 as redeem_finish_v1, redeem::start::v0_1 as redeem_start_v1,
    revoke::v0_1 as revoke_v1,
};

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, declared_code, reject_with, reject_with_code,
    success_response,
};
use super::{JoinAuthCtx, admin_signer, parse_spec_payload};
use crate::acl::bound_step_up::{self, Gate};
use crate::server::AppState;
use crate::step_up_approver::ApproverTaskError;

pub(crate) const INVITE_TYPE: &str = <invite::Payload as trust_tasks_rs::Payload>::TYPE_URI;
#[allow(deprecated)] // invite/0.2 is superseded by 0.3 and still served.
pub(crate) const INVITE_V0_2_TYPE: &str = <invite_v2::Payload as trust_tasks_rs::Payload>::TYPE_URI;
pub(crate) const REDEEM_START_TYPE: &str =
    <redeem_start::Payload as trust_tasks_rs::Payload>::TYPE_URI;
#[allow(deprecated)] // redeem/start/0.1 is superseded by 0.2 and still served.
pub(crate) const REDEEM_START_V0_1_TYPE: &str =
    <redeem_start_v1::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Tasks whose response carries a bearer secret — the invite's token and claim
/// code, a redemption's `enrollmentId` and challenge. The duplicate-execution
/// record keeps no copy of these responses.
pub(crate) const SECRET_RESPONSES: &[&str] = &[
    INVITE_TYPE,
    INVITE_V0_2_TYPE,
    REDEEM_START_TYPE,
    REDEEM_START_V0_1_TYPE,
];

/// Register every task this family serves (#2579): each current version and
/// the predecessor it supersedes, on one handler that tells them apart by the
/// document's type.
#[allow(deprecated)] // the predecessors are registered on purpose.
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, invite::Payload => |state, ctx, doc| handle_invite(state, ctx, doc));
    let routes =
        on!(routes, invite_v2::Payload => |state, ctx, doc| handle_invite(state, ctx, doc));
    let routes = on!(routes, redeem_start::Payload => |state, ctx, doc| handle_redeem_start(state, ctx, doc));
    let routes = on!(routes, redeem_start_v1::Payload => |state, ctx, doc| handle_redeem_start(state, ctx, doc));
    let routes = on!(routes, redeem_finish::Payload => |state, ctx, doc| handle_redeem_finish(state, ctx, doc));
    let routes = on!(routes, redeem_finish_v1::Payload => |state, ctx, doc| handle_redeem_finish(state, ctx, doc));
    let routes = on!(routes, enroll::Payload => |state, ctx, doc| handle_enroll(state, ctx, doc));
    let routes =
        on!(routes, enroll_v1::Payload => |state, ctx, doc| handle_enroll(state, ctx, doc));
    let routes = on!(routes, list::Payload => |state, ctx, doc| handle_list(state, ctx, doc));
    let routes = on!(routes, list_v1::Payload => |state, ctx, doc| handle_list(state, ctx, doc));
    let routes = on!(routes, revoke::Payload => |state, ctx, doc| handle_revoke(state, ctx, doc));
    on!(routes, revoke_v1::Payload => |state, ctx, doc| handle_revoke(state, ctx, doc))
}

/// Whether `doc` is at the current version `P` names.
fn is_current<P: trust_tasks_rs::Payload>(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == P::TYPE_URI
}

/// The payload as the current version's type `New`. A document at the current
/// version is read under its own schema; one at the predecessor `Old` is read
/// under **that** schema — so its narrower DID bounds hold — and then as
/// `New`, which only widens it.
fn read<Old, New>(doc: &TrustTask<Value>) -> Result<New, TrustTaskOutcome>
where
    Old: ValidatedPayload + serde::de::DeserializeOwned + serde::Serialize,
    New: ValidatedPayload + serde::de::DeserializeOwned + trust_tasks_rs::Payload,
{
    if is_current::<New>(doc) {
        return parse_spec_payload::<New>(doc);
    }
    let old: Old = parse_spec_payload(doc)?;
    serde_json::to_value(&old)
        .and_then(serde_json::from_value)
        .map_err(|e| {
            reject_with(
                doc,
                RejectReason::MalformedRequest {
                    reason: format!("payload: {e}"),
                },
            )
        })
}

/// Answer `doc` with `body` at the version it was sent at: as is at the
/// current version, held to the predecessor's response schema `OldResponse`
/// otherwise. An answer the earlier version cannot carry — a `subject` longer
/// than its 2,048 characters — is refused as `taskFailed`, naming the version
/// that can, never sent out of schema.
fn answer<New, OldResponse>(doc: &TrustTask<Value>, body: impl serde::Serialize) -> TrustTaskOutcome
where
    New: trust_tasks_rs::Payload,
    OldResponse: ValidatedPayload,
{
    if is_current::<New>(doc) {
        return success_response(doc, body);
    }
    let value = match serde_json::to_value(&body) {
        Ok(v) => v,
        Err(e) => {
            return app_error_to_reject(doc, &vti_common::error::AppError::Internal(e.to_string()));
        }
    };
    if OldResponse::validate_value(&value).is_err() {
        return reject_with(
            doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "the answer names a DID longer than {} carries; send this request as {}",
                    doc.type_uri,
                    New::TYPE_URI
                ),
                details: None,
            },
        );
    }
    success_response(doc, value)
}

/// An [`ApproverTaskError`] as the trust-task-error document it is.
fn refusal(doc: &TrustTask<Value>, e: &ApproverTaskError) -> TrustTaskOutcome {
    match e {
        ApproverTaskError::Refused {
            code,
            message,
            details,
        } => reject_with_code(doc, declared_code(code), message, details.clone()),
        ApproverTaskError::StepUp(request) => reject_with_code(
            doc,
            TrustTaskCode::Standard(StandardCode::PermissionDenied),
            "a step-up bound to this operation is required",
            Some(bound_step_up::refusal_details(request)),
        ),
        ApproverTaskError::App(e) => app_error_to_reject(doc, e),
    }
}

/// The verified signer, or the refusal for its absence.
fn signer_of(ctx: &JoinAuthCtx, doc: &TrustTask<Value>) -> Result<String, TrustTaskOutcome> {
    ctx.verified_signer
        .clone()
        .ok_or_else(|| reject_with(doc, RejectReason::ProofRequired))
}

/// The bound step-up `actor` owes for this document: `Ok(())` once spent, the
/// refusal that asks for it otherwise.
async fn gate(
    state: &AppState,
    actor: &str,
    doc: &TrustTask<Value>,
    reason: &str,
) -> Result<(), TrustTaskOutcome> {
    match bound_step_up::redeem_or_request(
        state,
        actor,
        &doc.type_uri.to_string(),
        &doc.payload,
        reason,
    )
    .await
    {
        Ok(Gate::Satisfied) => Ok(()),
        Ok(Gate::Required(request)) => Err(refusal(doc, &ApproverTaskError::StepUp(request))),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

/// `auth/step-up/approver/invite/0.2`. Binding someone a factor is an act of
/// authority, so beyond the administrator's signature it takes a step-up of
/// their own bound to this document (invite/0.1, *Authorization*): a single
/// stolen administrator key cannot mint factors for others.
async fn handle_invite(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match admin_signer(state, ctx, &doc).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    #[allow(deprecated)] // invite/0.2 is read under its own bounds.
    let payload = match read::<invite_v2::Payload, invite::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    // invite/0.3's `url` is `https://` and at most 2,048 characters: a
    // community that cannot give one answers 0.3 with nothing minted.
    if is_current::<invite::Payload>(&doc) && !https_invite_url(state) {
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "this community's public URL is not https://, so an invite cannot be \
                     answered at {INVITE_TYPE}; send it as {INVITE_V0_2_TYPE}"
                ),
                details: None,
            },
        );
    }
    // Everything that decides whether the invite may be issued, before the
    // administrator is asked for a gesture over it.
    if let Err(e) = crate::step_up_approver::check_invite(state, &actor.did, &payload).await {
        return refusal(&doc, &e);
    }
    let reason = format!(
        "Invite {} to enrol a step-up approver",
        payload.subject.as_str()
    );
    if let Err(out) = gate(state, &actor.did, &doc, &reason).await {
        return out;
    }
    match crate::step_up_approver::issue_invite(state, &actor.did, &payload).await {
        Ok(body) if is_current::<invite::Payload>(&doc) => {
            vti_trust_task_server::typed::respond::<invite::Response>(&doc, body)
        }
        #[allow(deprecated)] // invite/0.2 is answered under its own schema.
        Ok(body) => vti_trust_task_server::typed::respond::<invite_v2::Response>(&doc, body),
        Err(e) => refusal(&doc, &e),
    }
}

/// Whether an invite URL under this community's public URL fits invite/0.3's
/// response (`^https://`, at most 2,048 characters; the token and path add
/// under 200).
fn https_invite_url(state: &AppState) -> bool {
    state
        .public_url
        .as_deref()
        .is_some_and(|u| u.starts_with("https://") && u.len() <= 1800)
}

/// `auth/step-up/approver/redeem/start/0.1`, signed by the invited subject.
async fn handle_redeem_start(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let signer = match signer_of(ctx, &doc) {
        Ok(s) => s,
        Err(reject) => return reject,
    };
    #[allow(deprecated)] // redeem/start/0.1 is read under its own bounds.
    let payload = match read::<redeem_start_v1::Payload, redeem_start::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    match crate::step_up_approver::redeem_start(state, &signer, &payload).await {
        #[allow(deprecated)] // 0.1 is answered under its own schema.
        Ok(response) => answer::<redeem_start::Payload, redeem_start_v1::Response>(&doc, response),
        Err(e) => refusal(&doc, &e),
    }
}

/// `auth/step-up/approver/redeem/finish/0.1`, signed by the invited subject,
/// with the approver's statement carried exactly as received.
async fn handle_redeem_finish(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let signer = match signer_of(ctx, &doc) {
        Ok(s) => s,
        Err(reject) => return reject,
    };
    #[allow(deprecated)] // redeem/finish/0.1 is read under its own bounds.
    let payload = match read::<redeem_finish_v1::Payload, redeem_finish::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let statement = doc.payload.get("statement").cloned().unwrap_or(Value::Null);
    match crate::step_up_approver::redeem_finish(state, &signer, &payload, &statement).await {
        #[allow(deprecated)] // 0.1 is answered under its own schema.
        Ok(response) => {
            answer::<redeem_finish::Payload, redeem_finish_v1::Response>(&doc, response)
        }
        Err(e) => refusal(&doc, &e),
    }
}

/// `auth/step-up/approver/enroll/0.1`, signed by the subject's own DID.
async fn handle_enroll(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let signer = match signer_of(ctx, &doc) {
        Ok(s) => s,
        Err(reject) => return reject,
    };
    #[allow(deprecated)] // enroll/0.1 is read under its own bounds.
    let payload = match read::<enroll_v1::Payload, enroll::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let type_uri = doc.type_uri.to_string();
    match crate::step_up_approver::enroll(state, &signer, &type_uri, &doc.payload, &payload).await {
        #[allow(deprecated)] // 0.1 is answered under its own schema.
        Ok(response) => answer::<enroll::Payload, enroll_v1::Response>(&doc, response),
        Err(e) => refusal(&doc, &e),
    }
}

/// Who a `list` or `revoke` is from: the verified signer, or — when that
/// signer holds no ACL row of its own and signed through a console key — the
/// administrator that key acts for (list/0.1 and revoke/0.1 item 1).
async fn identity_of(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &TrustTask<Value>,
) -> Result<String, TrustTaskOutcome> {
    let signer = signer_of(ctx, doc)?;
    let has_own_row = crate::acl::get_acl_entry(&state.acl_ks, &signer)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?
        .is_some();
    if !has_own_row
        && let Some(delegation) =
            crate::acl::console_key::resolve_delegated_admin(&state.console_keys_ks, &signer)
                .await
                .map_err(|e| app_error_to_reject(doc, &e))?
    {
        crate::acl::console_key::touch_last_used(&state.console_keys_ks, &delegation).await;
        return Ok(delegation.admin_did);
    }
    Ok(signer)
}

/// Whether `identity` may act on `subject`'s approvers: their own, or an
/// administrator whose standing covers the subject. Read from this service's
/// own state, never the document.
async fn may_act_for(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &TrustTask<Value>,
    identity: &str,
    subject: &str,
) -> Result<bool, TrustTaskOutcome> {
    if identity == subject {
        return Ok(true);
    }
    let Ok(actor) = admin_signer(state, ctx, doc).await else {
        return Ok(false);
    };
    crate::step_up_approver::admin_covers(state, &actor, subject)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))
}

/// `auth/step-up/approver/list/0.1`. A subject other than the caller is
/// answered only to an administrator over them, and refused identically
/// whether or not the subject exists (item 3).
async fn handle_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let identity = match identity_of(state, ctx, &doc).await {
        Ok(i) => i,
        Err(reject) => return reject,
    };
    #[allow(deprecated)] // list/0.1 is read under its own bounds.
    let payload = match read::<list_v1::Payload, list::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let subject = payload
        .subject
        .as_ref()
        .map_or_else(|| identity.clone(), |s| s.to_string());
    match may_act_for(state, ctx, &doc, &identity, &subject).await {
        Ok(true) => {}
        Ok(false) => {
            return reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: "you may list only your own step-up approvers, or those of a member \
                             within your administrative authority"
                        .into(),
                },
            );
        }
        Err(reject) => return reject,
    }
    match crate::step_up_approver::list(state, &subject).await {
        #[allow(deprecated)] // 0.1 is answered under its own schema.
        Ok(response) => answer::<list::Payload, list_v1::Response>(&doc, response),
        Err(e) => refusal(&doc, &e),
    }
}

/// `auth/step-up/approver/revoke/0.1`: the subject's own approver, or an
/// administrator revoking one on a member's behalf. Behind the caller's own
/// step-up bound to this document (revoke/0.1, *Authorization*), so a stolen
/// signing key alone cannot strip a subject of the factors that protect them;
/// a subject whose only factor is the one being revoked answers with it.
async fn handle_revoke(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let identity = match identity_of(state, ctx, &doc).await {
        Ok(i) => i,
        Err(reject) => return reject,
    };
    #[allow(deprecated)] // revoke/0.1 is read under its own bounds.
    let payload = match read::<revoke_v1::Payload, revoke::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let subject = payload
        .subject
        .as_ref()
        .map_or_else(|| identity.clone(), |s| s.to_string());
    let not_found = || {
        refusal(
            &doc,
            &ApproverTaskError::Refused {
                code: revoke::error_codes::NOT_FOUND.code,
                message: "no binding of this approver that you may revoke".into(),
                details: None,
            },
        )
    };
    // Item 3: one answer for "never bound", "bound to someone else" and "no
    // authority over its subject", so the code cannot probe who holds what.
    match may_act_for(state, ctx, &doc, &identity, &subject).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(reject) => return reject,
    }
    match crate::step_up_approver::check_revoke(state, &subject, payload.approver_did.as_str())
        .await
    {
        // Already revoked: succeed, changing nothing — no step-up for a no-op.
        Ok(Some(_)) => {}
        Ok(None) => {
            let reason = if identity == subject {
                format!(
                    "Revoke your step-up approver {}",
                    payload.approver_did.as_str()
                )
            } else {
                format!(
                    "Revoke the step-up approver {} of {subject}",
                    payload.approver_did.as_str()
                )
            };
            if let Err(out) = gate(state, &identity, &doc, &reason).await {
                return out;
            }
        }
        Err(e) => return refusal(&doc, &e),
    }
    match crate::step_up_approver::revoke(state, &identity, &subject, &payload).await {
        #[allow(deprecated)] // 0.1 is answered under its own schema.
        Ok(response) => answer::<revoke::Payload, revoke_v1::Response>(&doc, response),
        Err(e) => refusal(&doc, &e),
    }
}
