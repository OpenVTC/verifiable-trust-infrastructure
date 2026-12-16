//! `vta/dids/update/1.1` and `1.2` — change a key-role identity's non-key
//! members under the did:webvh profile (key-roles plan, step 8b). The
//! operation is `operations::did_webvh::key_roles_update`, over the shared log
//! append (`operations::did_webvh::key_role_append`); this module is its wire:
//! the dry run's `#response`, the two holds of *A step-up hold is a next step*
//! ([`super::dids_step_up`]), the applied `#response`, and the family's codes.
//!
//! All three versions are served: 1.2 and 1.3 differ only in the `KeyType`
//! their preview may name (`mldsa87`, `mlkem1024`), which an update's preview
//! never does, and 1.1 is the version every key-role client of create 1.2 was
//! built against.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold_for_step_up, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_update::{
    KeyRoleUpdate, KeyRoleUpdateError, update_key_role_identity,
};
use crate::operations::dids::DidStores;

/// Read `doc`'s payload against its version's generated type.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn check_payload(doc: &TrustTask<Value>) -> Result<(), TrustTaskOutcome> {
    let uri = doc.type_uri.to_string();
    if uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_3 {
        super::helpers::parse_payload::<vti_specs::vta::dids::update::v1_3::Payload>(doc)
            .map(|_| ())
    } else if uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_2 {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::update::v1_2::Payload>(doc)
            .map(|_| ())
    } else {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::update::v1_1::Payload>(doc)
            .map(|_| ())
    }
}

/// `response` through `doc`'s version's generated response type, which checks
/// it against the schema on the way out.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    let uri = doc.type_uri.to_string();
    let checked = if uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_3 {
        serde_json::from_value::<vti_specs::vta::dids::update::v1_3::Response>(response)
            .and_then(serde_json::to_value)
    } else if uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_2 {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::update::v1_2::Response>(response)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::update::v1_1::Response>(response)
            .and_then(serde_json::to_value)
    };
    checked.map_err(|e| {
        reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("{} response does not match its schema: {e}", doc.type_uri),
            },
        )
    })
}

/// What the step-up asks a human to approve, in words (CONVENTIONS §6.2),
/// fitted to `approve-request`'s 500 characters (#3278 review, M1).
pub(super) fn step_up_reason(doc: &TrustTask<Value>, base: &str) -> String {
    let did = doc.payload["did"].as_str().unwrap_or("the identity");
    super::dids_step_up::fit_reason(Some(base), |f| {
        format!(
            "Update {}: publish the change previewed{}, and move its update key to the key \
             committed there, committing a fresh one",
            f.id(did),
            f.base()
                .map_or(String::new(), |b| format!(" at version {b}"))
        )
    })
}

/// `vta/dids/update/1.1`, `1.2` and `1.3`.
pub(super) async fn handle_update(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = check_payload(&doc) {
        return r;
    }
    let config = state.config.read().await;
    let Some(did_resolver) = state.did_resolver.as_ref() else {
        return app_error_to_reject(
            &doc,
            AppError::Internal("DID resolver not available".into()),
        );
    };
    let deps = AppendDeps::from_app_state(state, &config, did_resolver);
    let type_uri = doc.type_uri.to_string();
    let outcome = update_key_role_identity(
        &deps,
        DidStores::from_state(state),
        auth,
        &type_uri,
        &doc.payload,
    )
    .await;
    drop(config);
    match outcome {
        Ok(KeyRoleUpdate::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRoleUpdate::AwaitingStepUp(plan)) => {
            let reason = step_up_reason(&doc, plan.base_version_id.as_deref().unwrap_or("?"));
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRoleUpdate::Applied(response)) => match conform(&doc, response) {
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Err(KeyRoleUpdateError::Refused {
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
        Err(KeyRoleUpdateError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRoleUpdateError::App(e)) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "dids_update_tests.rs"]
mod tests;
