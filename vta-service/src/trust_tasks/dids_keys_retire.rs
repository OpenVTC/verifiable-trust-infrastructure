//! `vta/dids/keys/retire/1.1`, `1.2`, `1.3` and `1.5` — a sound key of a key-role identity
//! retired on schedule under the did:webvh profile (key-roles plan, step 10).
//! The operation is `operations::did_webvh::key_roles_retire`, over the shared
//! log append (`operations::did_webvh::key_role_append`); this module is its
//! wire: the dry run's `#response`, the two holds of *A step-up hold is a next
//! step* ([`super::dids_step_up`]), the applied `#response`, and the family's
//! codes.
//!
//! Every version is served. 1.5 is 1.3 over `vta/dids/_shared/0.6`, adding
//! §22's declared held-key codes and `acknowledgeHolderBreak`
//! (`operations::did_webvh::holder_guard`). 1.2 speaks `vta/dids/_shared/0.3`, whose
//! `KeyType` adds `mldsa87`, and 1.3 speaks `0.4`, which adds `mlkem1024`. A
//! version that cannot name the key's type is refused retiring it (1.1:
//! `mldsa87`, a conflict; 1.1 and 1.2: `mlkem1024`,
//! `vta/dids:unsupportedKeyType`, CONVENTIONS 0.4 §14 item 6).

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_held;
use crate::operations::did_webvh::key_roles_retire::{
    KeyRoleRetire, KeyRoleRetireError, OWN_IDENTITY_REFUSAL, retire_key_role_key,
};
use crate::operations::dids::DidStores;

fn is_1_2(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2
}

fn is_1_3(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_3
}

/// `vta/dids/_shared/0.6` §22: 1.3 with `acknowledgeHolderBreak` and the
/// declared held-key codes (`holder_guard`).
fn is_1_5(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5
}

/// Read `doc`'s payload against its version's generated type.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn check_payload(doc: &TrustTask<Value>) -> Result<(), TrustTaskOutcome> {
    if is_1_5(doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::retire::v1_5::Payload>(doc)
            .map(|_| ())
    } else if is_1_3(doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::retire::v1_3::Payload>(doc)
            .map(|_| ())
    } else if is_1_2(doc) {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::retire::v1_2::Payload>(doc)
            .map(|_| ())
    } else {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::retire::v1_1::Payload>(doc)
            .map(|_| ())
    }
}

/// `response` through `doc`'s version's generated response type, which checks
/// it against the schema on the way out.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    let checked = if is_1_5(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::retire::v1_5::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_3(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::retire::v1_3::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_2(doc) {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::retire::v1_2::Response>(response)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::retire::v1_1::Response>(response)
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

/// What the step-up asks a human to approve, in words (CONVENTIONS §6.2): the
/// identity, the role and the operation, and what it does to the key — never
/// used again, but, at level 2, derived from the seed and so not destroyed
/// (see `key_roles_retire`): an approver is told no more than is done.
pub(super) fn step_up_reason(plan: &vta_key_roles::plan::Plan, did: &str, base: &str) -> String {
    let change = plan.preview["changes"]
        .as_array()
        .and_then(|c| c.iter().find(|c| c["op"] == "retireKey"));
    let role = change.and_then(|c| c["role"].as_str()).unwrap_or("");
    let vm = change
        .and_then(|c| c["verificationMethod"].as_str())
        .unwrap_or("the key");
    // Fitted to `approve-request`'s 500 characters (#3278 review, M1).
    super::dids_step_up::fit_reason(Some(base), |f| {
        let (vm, did) = (f.id(vm), f.id(did));
        let after = f
            .base()
            .map_or("next".to_string(), |b| format!("after {b}"));
        match role {
            "attestation" => format!(
                "Retire the attestation key {vm} of {did}: it leaves the identity {after} and \
                 this VTA never signs with it again; every credential and status list it signed \
                 stays valid. It is derived from this VTA's seed, so it is retired, not destroyed"
            ),
            "messaging" => format!(
                "Retire the messaging key {vm} of {did}: it leaves the identity {after} and \
                 this VTA never decrypts with it again, so a message encrypted to it afterwards \
                 is not read. It is derived from this VTA's seed, so it is retired, not destroyed"
            ),
            role => format!(
                "Retire the {role} key {vm} of {did}: it leaves the identity {after} and is \
                 never used again; the identity's update key moves to its committed successor"
            ),
        }
    })
}

/// `vta/dids/keys/retire/1.1`, `1.2` and `1.3`.
pub(super) async fn handle_keys_retire(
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
    let outcome = retire_key_role_key(
        &deps,
        DidStores::from_state(state),
        auth,
        &type_uri,
        &doc.payload,
    )
    .await;
    let person = match &outcome {
        Ok(KeyRoleRetire::AwaitingStepUp(plan)) => key_roles_held::needs_person(&deps, plan).await,
        _ => Ok(false),
    };
    drop(config);
    let person = match person {
        Ok(person) => person,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    match outcome {
        Ok(KeyRoleRetire::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRoleRetire::AwaitingStepUp(plan)) => {
            let did = doc.payload["did"].as_str().unwrap_or("the identity");
            let reason = step_up_reason(&plan, did, plan.base_version_id.as_deref().unwrap_or("?"));
            hold(state, &doc, &plan, &reason, person).await
        }
        Ok(KeyRoleRetire::Applied(response)) => {
            // A collected session of the identity drops the retired key now.
            state.collection.kick();
            match conform(&doc, response) {
                Ok(r) => success_response(&doc, r),
                Err(r) => r,
            }
        }
        Err(KeyRoleRetireError::Refused {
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
        Err(KeyRoleRetireError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRoleRetireError::OwnIdentity) => {
            app_error_to_reject(&doc, AppError::Conflict(OWN_IDENTITY_REFUSAL.into()))
        }
        Err(KeyRoleRetireError::App(e)) => app_error_to_reject(&doc, e),
        // Only a scheduled retirement waits; a request is never answered so.
        Err(KeyRoleRetireError::Wait(why)) => app_error_to_reject(&doc, AppError::Conflict(why)),
        Err(KeyRoleRetireError::NotDue(why)) => app_error_to_reject(&doc, AppError::Internal(why)),
    }
}
