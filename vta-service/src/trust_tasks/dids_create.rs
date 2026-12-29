//! `vta/dids/create/1.2` and `1.3` — create a key-role identity (CONVENTIONS §4), at
//! key assurance level 2, under the did:webvh profile (key-roles plan, step
//! 7). The operation is `operations::did_webvh::key_roles`; this module is its
//! wire: the dry run's `#response`, the two holds of *A step-up hold is a next
//! step* ([`super::dids_step_up`]), the applied `#response`, and the family's
//! codes.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold_for_step_up, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations;
use crate::operations::did_webvh::key_roles::{
    KeyRoleCreate, KeyRoleCreateError, create_key_role_identity,
};

/// What the step-up asks a human to approve, in words (CONVENTIONS §6.2),
/// fitted to `approve-request`'s 500 characters (#3278 review, M1).
pub(super) fn step_up_reason(plan: &vta_key_roles::plan::Plan) -> String {
    let id = plan.preview["document"]["id"]
        .as_str()
        .unwrap_or("a new did:webvh");
    let roles = plan
        .roles
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    super::dids_step_up::fit_reason(None, |f| {
        format!(
            "Create the identity previewed as {}, at key assurance level {}, with fresh keys \
             for: {roles}",
            f.id(id),
            plan.assurance_level
        )
    })
}

/// `vta/dids/create/1.2` and `1.3`.
pub(super) async fn handle_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let config = state.config.read().await;
    let Some(did_resolver) = state.did_resolver.as_ref() else {
        return app_error_to_reject(
            &doc,
            AppError::Internal("DID resolver not available".into()),
        );
    };
    let deps =
        operations::did_webvh::CreateDidWebvhDeps::from_app_state(state, &config, did_resolver);
    let type_uri = doc.type_uri.to_string();
    let outcome =
        create_key_role_identity(&deps, &state.dids_plans_ks, auth, &type_uri, &doc.payload).await;
    drop(config);
    match outcome {
        Ok(KeyRoleCreate::Previewed {
            response,
            held: false,
        }) => success_response(&doc, response),
        Ok(KeyRoleCreate::Previewed {
            response,
            held: true,
        }) => hold_with_preview(&doc, response),
        Ok(KeyRoleCreate::AwaitingStepUp(plan)) => {
            let reason = step_up_reason(&plan);
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRoleCreate::Applied(response)) => success_response(&doc, response),
        Err(KeyRoleCreateError::Refused {
            code,
            message,
            details,
        }) => {
            let (slug, local) = code.split_once(':').unwrap_or((code, ""));
            reject_with_code(
                &doc,
                TrustTaskCode::Extended {
                    slug: slug.to_string(),
                    local: local.to_string(),
                },
                message,
                details,
            )
        }
        Err(KeyRoleCreateError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRoleCreateError::App(e)) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "dids_create_tests.rs"]
mod tests;
