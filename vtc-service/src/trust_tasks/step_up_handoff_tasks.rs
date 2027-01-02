//! The step-up hand-off on the signed-document spine —
//! `auth/step-up/requests/show/0.2`, and `0.1` beside it while producers move
//! (VTI-LNK-125 – VTI-LNK-131).
//!
//! A step-up refused to a party that cannot answer it — a key the subject
//! delegated, such as an assistant's — carries a single-use handle beside the
//! inline request ([`bound_step_up::refusal_details`]). That party shows the
//! subject a `step-up` trigger link, and the subject's wallet sends this task
//! with the handle, **issued and signed by the subject** (VTI-LNK-129). It gets
//! back the step-up request as a document this community signs, addressed to
//! the subject, and the operation exactly as received, so it can show the
//! operation itself and recompute the binding (VTI-LNK-130). The answer is the
//! ordinary `auth/step-up/approve-response`, signed by the subject (show 0.2
//! producer item 5, consumer item 6; VTI-KEY-089): 0.8, signed for
//! `authentication`, or 0.7, signed for `assertionMethod` by an approver at key
//! level 1. Both are served by the one approve-response handler, whose proof
//! check picks the relationship by version, and the refusal's `expects` names
//! both ([`bound_step_up::refusal_details`]).
//!
//! | task | signed by | authority |
//! |---|---|---|
//! | `requests/show` | the step-up's subject, for `authentication`, never a key acting for them | being the subject and holding a live handle, which authorizes this one read and nothing else |
//!
//! VTI-LNK-126 holds for both versions: a handle is answered only to a
//! reading signed by its step-up's subject, and every other reading — another
//! issuer, a delegated key's proof, a proof not made for `authentication` —
//! gets the same `notFound` as an unknown handle and **does not spend it**
//! (show 0.2 consumer item 1). The subject's first read spends the handle
//! (item 2), and every handle that answers nothing gets the one `notFound`
//! (item 3), so a handle tells nobody which of unknown, spent, expired,
//! settled or someone else's it was. Reading is no part of an approval (item
//! 6): the step-up is still recorded only from an approve-response meeting
//! that task's own checks.
//!
//! The hand-off itself still rides in the refusal's `details.stepUpHandoff`
//! and names 0.1, as every producer here reads it; the handle is the same for
//! both versions. Carrying it as an `expects` entry naming 0.2 belongs to a
//! `trust-task-next-step` hold (show 0.2 relying-party item 1 forbids it in an
//! error response), so it moves when the hold does, not with this read.

// approve-request 0.5 is what approvers accept (vta-mobile-core matches it exactly);
// 0.6 differs only in its framework version, and moves with the approvers.
#![allow(deprecated)]

use super::routing::{Routes, on};
use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_specs::auth::step_up::approve_request::v0_5 as approve_request_v0_5;
use vti_specs::auth::step_up::approve_request::v0_7 as approve_request_v0_7;
use vti_specs::auth::step_up::requests::show::v0_1 as show_v0_1;
use vti_specs::auth::step_up::requests::show::v0_2 as show_v0_2;

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, declared_code, reject_with, reject_with_code,
    success_response,
};
use super::{JoinAuthCtx, parse_spec_payload};
use crate::acl::bound_step_up::{self, HandoffShown};
use crate::server::AppState;
use vti_common::error::AppError;

/// Register every task this family serves (#2579).
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, show_v0_1::Payload => |state, ctx, doc| handle_show(state, ctx, doc, Version::V0_1));
    on!(routes, show_v0_2::Payload => |state, ctx, doc| handle_show(state, ctx, doc, Version::V0_2))
}

/// The `requests/show` version a reading was sent as: it names the
/// approve-request version the response carries, and the response schema.
#[derive(Clone, Copy)]
enum Version {
    V0_1,
    V0_2,
}

/// The one refusal every unanswerable reading gets (show 0.2 consumer item 3).
/// Both versions declare the same code.
fn not_found(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    debug_assert_eq!(
        show_v0_1::error_codes::NOT_FOUND.code,
        show_v0_2::error_codes::NOT_FOUND.code
    );
    reject_with_code(
        doc,
        declared_code(show_v0_2::error_codes::NOT_FOUND.code),
        "no pending step-up answers to this handle",
        None,
    )
}

/// Whether the reading's proof is made for `authentication` (show 0.2
/// consumer item 1). The spine has verified it against the issuer and bound
/// the key to the relationship it names (VTI-KEY-022); this reads which. A
/// subject with two keys signs with both, and then every proof of the set must
/// be made for `authentication`.
fn made_for_authentication(doc: &TrustTask<Value>) -> bool {
    doc.proof.as_ref().is_some_and(|proofs| {
        !proofs.is_empty() && proofs.iter().all(|p| p.proof_purpose == "authentication")
    })
}

/// `auth/step-up/requests/show/0.1` and `0.2`.
async fn handle_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    version: Version,
) -> TrustTaskOutcome {
    // The proof is REQUIRED, so the spine verified it and bound it to the
    // document's `issuer`.
    let Some(signer) = ctx.verified_signer.as_deref() else {
        return reject_with(&doc, RejectReason::ProofRequired);
    };
    let handle = match version {
        Version::V0_1 => match parse_spec_payload::<show_v0_1::Payload>(&doc) {
            Ok(p) => p.handle.to_string(),
            Err(reject) => return reject,
        },
        Version::V0_2 => match parse_spec_payload::<show_v0_2::Payload>(&doc) {
            Ok(p) => p.handle.to_string(),
            Err(reject) => return reject,
        },
    };
    // A key this community records as acting for someone — a console key, a
    // portal sign-in key — is never the subject's own reading, whoever it
    // acts for (consumer item 1; VTI-KEY-235). Refused as an unknown handle,
    // before the handle is looked at, so nothing about it is learned or spent.
    let delegated = match crate::trust_tasks::helpers::acts_for_approver(state, signer).await {
        Ok(d) => d,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    if delegated || !made_for_authentication(&doc) {
        warn_refused_reading(&doc, signer);
        return not_found(&doc);
    }
    // VTI-LNK-126: answered only to the step-up's subject; anyone else's
    // reading leaves the handle live.
    let shown = match bound_step_up::take_handoff(state, &handle, signer).await {
        Ok(Some(shown)) => shown,
        Ok(None) => return not_found(&doc),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    tracing::info!(
        subject = %shown.subject,
        task = %shown.type_uri,
        "step-up hand-off read by its subject"
    );
    match response_for(state, shown, version).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// A reading refused before the handle was looked at: a security event, logged
/// without the handle (show 0.2, *Retention*).
fn warn_refused_reading(doc: &TrustTask<Value>, signer: &str) {
    tracing::warn!(
        reader = %signer,
        task = %doc.type_uri.for_routing(),
        "step-up hand-off reading refused: not signed by a subject's own key for authentication"
    );
}

/// The response: the inline request as an `approve-request` document this
/// community signs, addressed to the subject (show 0.2 consumer item 4) —
/// `0.7` for a 0.2 reading, `0.5` for a 0.1 one, the stored payload unchanged
/// (0.7's request schema is 0.5's, with `accepts` capped at its three kinds) —
/// and the operation exactly as received (item 5).
async fn response_for(
    state: &AppState,
    shown: HandoffShown,
    version: Version,
) -> Result<Value, AppError> {
    use trust_tasks_rs::validate::ValidatedPayload as _;
    let request_type = match version {
        Version::V0_1 => <approve_request_v0_5::Payload as trust_tasks_rs::Payload>::TYPE_URI,
        Version::V0_2 => {
            approve_request_v0_7::Payload::validate_value(&shown.request).map_err(|e| {
                AppError::Internal(format!("approve-request 0.7 does not conform: {e}"))
            })?;
            <approve_request_v0_7::Payload as trust_tasks_rs::Payload>::TYPE_URI
        }
    };
    let signer = state.credential_signer.as_deref().ok_or_else(|| {
        AppError::Internal("this community has no signing key to sign the step-up request".into())
    })?;
    let vtc_did = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .ok_or_else(|| AppError::Internal("this community has no DID configured".into()))?;
    let mut request = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": request_type,
        "issuer": vtc_did,
        "recipient": shown.subject,
        "expiresAt": bound_step_up::rfc3339(shown.expires_at),
        "payload": shown.request,
    });
    signer.sign_operational_doc(&mut request).await?;
    let response = json!({
        "request": request,
        "operation": { "type": shown.type_uri, "payload": shown.payload },
    });
    match version {
        Version::V0_1 => show_v0_1::Response::validate_value(&response),
        Version::V0_2 => show_v0_2::Response::validate_value(&response),
    }
    .map_err(|e| AppError::Internal(format!("requests/show response does not conform: {e}")))?;
    Ok(response)
}
