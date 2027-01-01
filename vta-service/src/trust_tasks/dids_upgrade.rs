//! `vta/dids/upgrade/1.1`, `1.2`, `1.3` and `1.5` — raise a single-key identity to a
//! key-role identity at level 2 under the did:webvh profile (key-roles plan,
//! step 8c-iii). The operation is `operations::did_webvh::key_roles_upgrade`,
//! over the shared log append (`operations::did_webvh::key_role_append`); this
//! module is its wire: the dry run's `#response`, the two holds of *A step-up
//! hold is a next step* ([`super::dids_step_up`]), the applied `#response`, and
//! the family's codes.
//!
//! Every version is served. 1.5 is 1.3 over `vta/dids/_shared/0.6`, adding
//! §22's declared held-key codes and `acknowledgeHolderBreak`
//! (`operations::did_webvh::holder_guard`). 1.2 speaks `vta/dids/_shared/0.3`, whose
//! `KeyType` adds `mldsa87`, and 1.3 speaks `0.4`, which adds `mlkem1024`.
//! An older version's schema refuses a layout naming a type it cannot name as
//! a malformed request.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold_for_step_up, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_upgrade::{
    KeyRoleUpgrade, KeyRoleUpgradeError, upgrade_identity,
};
use crate::operations::dids::DidStores;

fn is_1_2(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_2
}

fn is_1_3(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3
}

/// `vta/dids/_shared/0.6` §22: 1.3 with `acknowledgeHolderBreak` and the
/// declared held-key codes (`holder_guard`).
fn is_1_5(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5
}

/// Read `doc`'s payload against its version's generated type.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn check_payload(doc: &TrustTask<Value>) -> Result<(), TrustTaskOutcome> {
    if is_1_5(doc) {
        return super::helpers::parse_payload::<vti_specs::vta::dids::upgrade::v1_5::Payload>(doc)
            .map(|_| ());
    }
    if is_1_3(doc) {
        return super::helpers::parse_payload::<vti_specs::vta::dids::upgrade::v1_3::Payload>(doc)
            .map(|_| ());
    }
    if is_1_2(doc) {
        #[allow(deprecated)]
        return super::helpers::parse_payload::<vti_specs::vta::dids::upgrade::v1_2::Payload>(doc)
            .map(|_| ());
    }
    // 1.1's `KeyType` has no `mldsa87`: its schema refuses a layout naming
    // one as a malformed request, before anything is read.
    #[allow(deprecated)]
    super::helpers::parse_payload::<vti_specs::vta::dids::upgrade::v1_1::Payload>(doc).map(|_| ())
}

/// `response` through `doc`'s version's generated response type, which checks
/// it against the schema on the way out.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    let checked = if is_1_5(doc) {
        serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_5::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_3(doc) {
        serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_3::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_2(doc) {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_2::Response>(response)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_1::Response>(response)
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
            "Raise {} to key assurance level 2: new keys for every role, the single key settled \
             as asked, and the update authority moved to a level-2 key, from the version \
             published {}. A level is never lowered",
            f.id(did),
            f.base()
                .map_or("next".to_string(), |b| format!("after {b}"))
        )
    })
}

/// `vta/dids/upgrade/1.1`, `1.2`, `1.3` and `1.5`.
pub(super) async fn handle_upgrade(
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
    let outcome = upgrade_identity(
        &deps,
        DidStores::from_state(state),
        auth,
        &type_uri,
        doc.issued_at.as_ref().map(|t| t.system_time()),
        &doc.payload,
    )
    .await;
    drop(config);
    match outcome {
        Ok(KeyRoleUpgrade::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRoleUpgrade::AwaitingStepUp(plan)) => {
            let reason = step_up_reason(&doc, plan.base_version_id.as_deref().unwrap_or("?"));
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRoleUpgrade::Applied(response)) => {
            // This VTA's own identity, raised: the running VTA switches to
            // the level-2 keys before it answers, and the level-1 material is
            // retired for good (VTI-KEY-125, VTI-KEY-147; `own_raise`).
            let vta_did = state.config.read().await.vta_did.clone();
            if let Some(vta_did) = vta_did
                && crate::operations::own_identity::own_raise_in_flight(&vta_did)
            {
                crate::operations::did_webvh::own_raise::switch_in(state, &vta_did, "trust-task")
                    .await;
            }
            // The raise retired the level-1 keys: a collected session of the
            // identity drops them now, not at the collector's next pass.
            state.collection.kick();
            // An identity a service holds is not raised with its keys revoked
            // (VTI-KEY-230). Should one have taken them since that was
            // checked, it is told.
            super::held_changes::tell_revoked_soon(state).await;
            match conform(&doc, response) {
                Ok(r) => success_response(&doc, r),
                Err(r) => r,
            }
        }
        Err(KeyRoleUpgradeError::Refused {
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
        Err(KeyRoleUpgradeError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRoleUpgradeError::Unconfirmed(message)) => {
            // The VTA's own raise, published and not confirmed: its keys stay
            // refused, and the supervisor settles it now rather than at its
            // next pass (`own_raise`).
            crate::operations::did_webvh::own_raise::kick();
            app_error_to_reject(
                &doc,
                AppError::Conflict(format!(
                    "{message}. This VTA's keys are refused until the host serves the raise; \
                     it settles it in the background, and /readyz answers 503 until then"
                )),
            )
        }
        Err(KeyRoleUpgradeError::App(e)) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "dids_upgrade_tests.rs"]
mod tests;
