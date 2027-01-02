//! `vta/dids/keys/add/1.1`, `1.2` and `1.3` — add a key to a role of a key-role
//! identity under the did:webvh profile (key-roles plan, step 8c). The
//! operation is `operations::did_webvh::key_roles_add`, over the shared log
//! append (`operations::did_webvh::key_role_append`); this module is its wire:
//! the dry run's `#response`, the two holds of *A step-up hold is a next step*
//! ([`super::dids_step_up`]), the applied `#response`, and the family's codes.
//!
//! All four versions are served: 1.2 speaks `vta/dids/_shared/0.3`, whose
//! `KeyType` adds `mldsa87`; 1.1, which cannot name it, is refused one
//! (`vta/dids:unsupportedKeyType`). 1.4 speaks `0.4`, which adds `mlkem1024`;
//! the versions before it are refused one the same way. 1.3 is 1.2's payload and response,
//! declaring `methodNotEligible` and `assuranceLevelMismatch`; 1.1 and 1.2
//! are sent the code they declare instead
//! (`key_roles_add::as_declared`).

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_add::{KeyRoleAdd, KeyRoleAddError, add_key_role_key};
use crate::operations::did_webvh::key_roles_held;
use crate::operations::dids::DidStores;

fn is(doc: &TrustTask<Value>, type_uri: &str) -> bool {
    doc.type_uri.to_string() == type_uri
}

/// Read `doc`'s payload against its version's generated type.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn check_payload(doc: &TrustTask<Value>) -> Result<(), TrustTaskOutcome> {
    use vta_sdk::trust_tasks::{
        TASK_VTA_DIDS_KEYS_ADD_1_2, TASK_VTA_DIDS_KEYS_ADD_1_3, TASK_VTA_DIDS_KEYS_ADD_1_4,
    };
    if is(doc, TASK_VTA_DIDS_KEYS_ADD_1_4) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::add::v1_4::Payload>(doc)
            .map(|_| ())
    } else if is(doc, TASK_VTA_DIDS_KEYS_ADD_1_3) {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::add::v1_3::Payload>(doc)
            .map(|_| ())
    } else if is(doc, TASK_VTA_DIDS_KEYS_ADD_1_2) {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::add::v1_2::Payload>(doc)
            .map(|_| ())
    } else {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::add::v1_1::Payload>(doc)
            .map(|_| ())
    }
}

/// `response` through `doc`'s version's generated response type, which checks
/// it against the schema on the way out.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    use vta_sdk::trust_tasks::{
        TASK_VTA_DIDS_KEYS_ADD_1_2, TASK_VTA_DIDS_KEYS_ADD_1_3, TASK_VTA_DIDS_KEYS_ADD_1_4,
    };
    let checked = if is(doc, TASK_VTA_DIDS_KEYS_ADD_1_4) {
        serde_json::from_value::<vti_specs::vta::dids::keys::add::v1_4::Response>(response)
            .and_then(serde_json::to_value)
    } else if is(doc, TASK_VTA_DIDS_KEYS_ADD_1_3) {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::add::v1_3::Response>(response)
            .and_then(serde_json::to_value)
    } else if is(doc, TASK_VTA_DIDS_KEYS_ADD_1_2) {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::add::v1_2::Response>(response)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::add::v1_1::Response>(response)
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
    let role = doc.payload["role"].as_str().unwrap_or("a");
    let key_type = doc.payload["keyType"].as_str().unwrap_or("new");
    super::dids_step_up::fit_reason(Some(base), |f| {
        format!(
            "Add a {key_type} key to the {role} role of {}: it will speak for the identity from \
             the version published {}, and the identity's update key moves to the key \
             committed there, committing a fresh one",
            f.id(did),
            f.base()
                .map_or("next".to_string(), |b| format!("after {b}"))
        )
    })
}

/// `vta/dids/keys/add/1.1` through `1.4`.
pub(super) async fn handle_keys_add(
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
    let outcome = add_key_role_key(
        &deps,
        DidStores::from_state(state),
        auth,
        &type_uri,
        &doc.payload,
    )
    .await;
    let person = match &outcome {
        Ok(KeyRoleAdd::AwaitingStepUp(plan)) => key_roles_held::needs_person(&deps, plan).await,
        _ => Ok(false),
    };
    drop(config);
    let person = match person {
        Ok(person) => person,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    match outcome {
        Ok(KeyRoleAdd::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRoleAdd::AwaitingStepUp(plan)) => {
            let reason = step_up_reason(&doc, plan.base_version_id.as_deref().unwrap_or("?"));
            hold(state, &doc, &plan, &reason, person).await
        }
        Ok(KeyRoleAdd::Applied(response)) => match conform(&doc, response) {
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Err(KeyRoleAddError::Refused {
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
        Err(KeyRoleAddError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRoleAddError::App(e)) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "dids_keys_add_tests.rs"]
mod tests;
