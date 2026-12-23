//! The step-up hand-off on the signed-document spine —
//! `auth/step-up/requests/show/0.1` (VTI-LNK-125 – VTI-LNK-131).
//!
//! A step-up refused to a party that cannot answer it — a key the subject
//! delegated, such as an assistant's — carries a single-use handle beside the
//! inline request ([`bound_step_up::refusal_details`]). That party shows the
//! subject a `step-up` trigger link, and the subject's wallet sends this task
//! with the handle, **issued and signed by the subject** (VTI-LNK-129). It gets
//! back the step-up request as a document this community signs, addressed to
//! the subject, and the operation exactly as received, so it can show the
//! operation itself and recompute the binding (VTI-LNK-130). The answer is the
//! ordinary `auth/step-up/approve-response`, signed by the subject.
//!
//! | task | signed by | authority |
//! |---|---|---|
//! | `requests/show` | the step-up's subject, for `authentication`, never a key acting for them | being the subject and holding a live handle, which authorizes this one read and nothing else |
//!
//! VTI-LNK-126: a handle is answered only to a reading signed by its
//! step-up's subject, and every other reading — another issuer, a delegated
//! key's proof, a proof not made for `authentication` — gets the same
//! `notFound` as an unknown handle and **does not spend it**. The subject's
//! first read spends the handle (consumer item 1), and every handle that
//! answers nothing gets the one `notFound` (item 2), so a handle tells nobody
//! which of unknown, spent, expired, settled or someone else's it was. Reading
//! is no part of an approval (item 5): the step-up is still recorded only from
//! an approve-response meeting that task's own checks.

// approve-request 0.5 is what approvers accept (vta-mobile-core matches it exactly);
// 0.6 differs only in its framework version, and moves with the approvers.
#![allow(deprecated)]

use super::routing::{Routes, on};
use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_specs::auth::step_up::approve_request::v0_5 as approve_request;
use vti_specs::auth::step_up::requests::show::v0_1 as show;

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, declared_code, reject_with, reject_with_code,
    success_response,
};
use super::{JoinAuthCtx, parse_spec_payload};
use crate::acl::bound_step_up::{self, HandoffShown};
use crate::server::AppState;
use vti_common::error::AppError;

const APPROVE_REQUEST_TYPE: &str = <approve_request::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Register every task this family serves (#2579).
pub(super) fn register(routes: Routes) -> Routes {
    on!(routes, show::Payload => |state, ctx, doc| handle_show(state, ctx, doc))
}

/// The one refusal every unanswerable reading gets (consumer item 2).
fn not_found(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        declared_code(show::error_codes::NOT_FOUND.code),
        "no pending step-up answers to this handle",
        None,
    )
}

/// Whether the reading's proof is made for `authentication`, as a reading by
/// the subject's own DID is (VTI-LNK-129). The spine has verified it against the issuer and bound
/// the key to the relationship it names (VTI-KEY-022); this reads which. A
/// proof set is not one proof made for `authentication`.
fn made_for_authentication(doc: &TrustTask<Value>) -> bool {
    serde_json::to_value(&doc.proof)
        .ok()
        .is_some_and(|p| p.get("proofPurpose").and_then(Value::as_str) == Some("authentication"))
}

/// `auth/step-up/requests/show/0.1`.
async fn handle_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // The proof is REQUIRED, so the spine verified it and bound it to the
    // document's `issuer`.
    let Some(signer) = ctx.verified_signer.as_deref() else {
        return reject_with(&doc, RejectReason::ProofRequired);
    };
    let payload: show::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let handle = payload.handle.to_string();
    // A key this community records as acting for someone — a console key, a
    // portal sign-in key — is never the subject's own reading, whoever it
    // acts for (VTI-LNK-126; VTI-KEY-235). Refused as an unknown handle,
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
    match response_for(state, shown).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// A reading refused before the handle was looked at: a security event, logged
/// without the handle.
fn warn_refused_reading(doc: &TrustTask<Value>, signer: &str) {
    tracing::warn!(
        reader = %signer,
        task = %doc.type_uri.for_routing(),
        "step-up hand-off reading refused: not signed by a subject's own key for authentication"
    );
}

/// The response: the inline request as an `approve-request/0.5` document this
/// community signs, addressed to the subject (consumer item 3), and the
/// operation exactly as received (item 4).
async fn response_for(state: &AppState, shown: HandoffShown) -> Result<show::Response, AppError> {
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
        "type": APPROVE_REQUEST_TYPE,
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
    use trust_tasks_rs::validate::ValidatedPayload as _;
    show::Response::validate_value(&response)
        .map_err(|e| AppError::Internal(format!("requests/show response does not conform: {e}")))?;
    serde_json::from_value(response)
        .map_err(|e| AppError::Internal(format!("requests/show response does not parse: {e}")))
}
