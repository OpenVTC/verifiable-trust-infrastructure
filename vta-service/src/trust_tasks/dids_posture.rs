//! `vta/dids/posture/set/1.0` and `1.1` (1.0 with `acknowledgeHolderBreak`
//! and the declared held-key codes, `vta/dids/_shared/0.6` §22) — move an
//! identity to a cryptographic posture
//! (`vta/dids/_shared/0.5` CONVENTIONS §21.7). The operation is
//! `operations::did_webvh::key_roles_posture`; this module is its wire: the
//! payload checked against its generated type, the dry run's `#response`, the
//! two holds of *A step-up hold is a next step* ([`super::dids_step_up`]), the
//! applied `#response`, and the family's codes.

use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold_for_step_up, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_posture::{
    KeyRolePosture, KeyRolePostureError, set_posture,
};
use crate::operations::dids::DidStores;

/// The code the own-identity refusal carries: the task declares none for it,
/// so it is the standard conflict, its plan in `details.change` for display.
const OWN_IDENTITY_SLUG: &str = "vta/dids";
const OWN_IDENTITY_LOCAL: &str = "ownIdentityPostureUnsupported";

/// `vta/dids/_shared/0.6` §22: 1.0 with `acknowledgeHolderBreak` and the
/// declared held-key codes (`holder_guard`).
fn is_1_1(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1
}

/// `response` through `doc`'s version's generated response type (1.1's is
/// 1.0's), which checks it against the schema on the way out.
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    let checked = if is_1_1(doc) {
        serde_json::from_value::<vti_specs::vta::dids::posture::set::v1_1::Response>(response)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)] // 1.0, superseded by 1.1, still served
        serde_json::from_value::<vti_specs::vta::dids::posture::set::v1_0::Response>(response)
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

/// What the step-up asks a human to approve, in words (CONVENTIONS §6.2;
/// posture/set's *A step-up hold is a next step*: the identity, the posture
/// and, for `pq`, that classical parties are cut off).
fn step_up_reason(doc: &TrustTask<Value>, base: &str) -> String {
    let did = doc.payload["did"].as_str().unwrap_or("the identity");
    let posture = doc.payload["posture"].as_str().unwrap_or("a new");
    super::dids_step_up::fit_reason(Some(base), |f| {
        let cut_off = if posture == "pq" {
            "; classical parties will no longer reach it"
        } else {
            ""
        };
        format!(
            "Move {} to the {posture} cryptographic posture from the version published {}: its \
             post-quantum keys are minted or retired and its DIDComm accept lists rewritten{cut_off}",
            f.id(did),
            f.base()
                .map_or("next".to_string(), |b| format!("after {b}"))
        )
    })
}

/// `vta/dids/posture/set/1.0` and `1.1`.
pub(super) async fn handle_posture_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let parsed = if is_1_1(&doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::posture::set::v1_1::Payload>(&doc)
            .map(|_| ())
    } else {
        #[allow(deprecated)] // 1.0, superseded by 1.1, still served
        super::helpers::parse_payload::<vti_specs::vta::dids::posture::set::v1_0::Payload>(&doc)
            .map(|_| ())
    };
    if let Err(r) = parsed {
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
    let outcome = set_posture(
        &deps,
        DidStores::from_state(state),
        auth,
        &type_uri,
        &doc.payload,
    )
    .await;
    drop(config);
    match outcome {
        Ok(KeyRolePosture::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRolePosture::AwaitingStepUp(plan)) => {
            let reason = step_up_reason(&doc, plan.base_version_id.as_deref().unwrap_or("?"));
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRolePosture::Applied(response)) => match conform(&doc, response) {
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Err(KeyRolePostureError::Refused {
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
        Err(KeyRolePostureError::OwnIdentity { message, change }) => reject_with_code(
            &doc,
            TrustTaskCode::Extended {
                slug: OWN_IDENTITY_SLUG.to_string(),
                local: OWN_IDENTITY_LOCAL.to_string(),
            },
            message,
            Some(json!({
                "followUp": "own_raise::apply_own_role_change",
                "change": change,
            })),
        ),
        Err(KeyRolePostureError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRolePostureError::App(e)) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "dids_posture_tests.rs"]
mod tests;
