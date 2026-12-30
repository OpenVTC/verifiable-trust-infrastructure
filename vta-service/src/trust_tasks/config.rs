//! Config slice trust-task handlers.
//!
//! Auth: any authenticated caller for `get`; Super Admin for
//! `update` (enforced inside the operation function).

use super::helpers::TrustTaskOutcome;
use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask};
use vta_sdk::protocols::vta_management::get_config::GetConfigBody;
use vta_sdk::protocols::vta_management::update_config::UpdateConfigBody;

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations;
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, app_error_to_reject, parse_payload, reject_with, success_response,
};

/// Handler for canonical `config/show/0.1`.
pub(super) async fn handle_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: GetConfigBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::config::get_config(&state.config, auth, req.keys, TRANSPORT_TRUST_TASK).await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Handler for canonical `config/patch/0.1`. Super-admin only.
pub(super) async fn handle_update(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: UpdateConfigBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::config::update_config(
        &state.config,
        &state.audit_sink,
        auth,
        req.overrides,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => config_write_error_to_reject(&doc, e),
    }
}

/// The refusal of a task that changes the config file. The file is the
/// operator's: read-only, missing, or no longer TOML is not a fault of this
/// service, and not one a retry clears.
pub(super) fn config_write_error_to_reject(
    doc: &TrustTask<Value>,
    e: AppError,
) -> TrustTaskOutcome {
    match e {
        AppError::Io(_) | AppError::Config(_) => {
            tracing::error!(error = %e, "the config file cannot be updated");
            reject_with(
                doc,
                RejectReason::TaskFailed {
                    reason: operations::config::CONFIG_FILE_REFUSED.into(),
                    details: None,
                },
            )
        }
        e => app_error_to_reject(doc, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A config file that cannot be written is said to be that, with nothing
    /// changed and without its path, and not as an internal error.
    #[tokio::test]
    async fn a_patch_the_config_file_cannot_take_is_refused_as_such() {
        let (state, dir) = crate::test_support::build_signing_test_app_state().await;
        state.config.write().await.config_path = dir.path().join("no-such-dir/config.toml");
        let before = state.config.read().await.public_url.clone();
        let doc = TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            vta_sdk::trust_tasks::TASK_CONFIG_PATCH_0_1.parse().unwrap(),
            json!({ "overrides": { "public_url": "https://other.example" } }),
        );
        let out = handle_update(&state, &crate::test_support::super_admin_claims(), doc).await;
        let body: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(body["payload"]["code"], "taskFailed", "{body}");
        let message = body["payload"]["message"].as_str().unwrap();
        assert!(message.contains("nothing was changed"), "{message}");
        assert!(!message.contains("no-such-dir"), "{message}");
        assert_eq!(state.config.read().await.public_url, before);
    }
}
