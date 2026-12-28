//! `policy/*` slice trust-task handlers — runtime Policy Decision Point
//! management.
//!
//! Wire adapters; the logic lives in [`crate::operations::policy`].
//!
//! Auth: `list`/`get`/`evaluate` are admin, `upsert`/`delete` are super-admin —
//! enforced inside the operation functions — and besides that one whose own
//! entry is not narrowed ([`require_whole_policy`]).

use serde_json::Value;
use trust_tasks_rs::TrustTask;

use vta_sdk::protocols::policy_management::{
    DeletePolicyBody, GetPolicyBody, ListPoliciesBody, UpsertPolicyBody,
};

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, parse_payload, success_response,
};
use crate::auth::AuthClaims;
use crate::operations;
use crate::server::AppState;

/// Handler for canonical `policy/list/0.3`.
pub(super) async fn handle_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: ListPoliciesBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::policy::list_policies(
        &state.policy_ks,
        auth,
        req.context_id.as_deref(),
        req.enabled_only,
        req.cursor.as_deref(),
        req.limit,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Handler for canonical `policy/get/0.1`.
pub(super) async fn handle_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: GetPolicyBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::policy::get_policy(&state.policy_ks, auth, &req.id, TRANSPORT_TRUST_TASK)
        .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Whether the caller may change the policies: they name who approves here and
/// what needs approval, for every context and after the caller's own entry has
/// ended. So it is an unrestricted administrator with authority over every
/// subject.
async fn require_whole_policy(
    state: &AppState,
    auth: &AuthClaims,
    door: &str,
) -> Result<(), crate::error::AppError> {
    auth.require_super_admin()?;
    operations::subject_authority::require_authority_over_all(
        state,
        auth,
        door,
        TRANSPORT_TRUST_TASK,
    )
    .await
}

/// Handler for canonical `policy/upsert/0.3`. Super-admin.
pub(super) async fn handle_upsert(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: UpsertPolicyBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(e) = require_whole_policy(state, auth, "policy/upsert").await {
        return app_error_to_reject(&doc, e);
    }
    let before = approvers_now(state).await;
    match operations::policy::upsert_policy(
        &state.policy_ks,
        &state.audit_sink,
        auth,
        req,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => {
            for did in approvers_now(state).await.difference(&before) {
                operations::subject_exposure::note(state, auth, did, TRANSPORT_TRUST_TASK).await;
            }
            success_response(&doc, body)
        }
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Handler for canonical `policy/delete/0.1`. Super-admin.
pub(super) async fn handle_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: DeletePolicyBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if let Err(e) = require_whole_policy(state, auth, "policy/delete").await {
        return app_error_to_reject(&doc, e);
    }
    match operations::policy::delete_policy(
        &state.policy_ks,
        &state.audit_sink,
        auth,
        &req.id,
        req.expected_version,
        req.reason.as_deref(),
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Every DID an approver set names now; none where they cannot be read, for
/// what a change is noted by and not for a decision.
async fn approvers_now(state: &AppState) -> std::collections::BTreeSet<String> {
    match operations::approvers::Approvers::beside(&state.policy_ks) {
        Some(approvers) => approvers.named().await.unwrap_or_default(),
        None => Default::default(),
    }
}
