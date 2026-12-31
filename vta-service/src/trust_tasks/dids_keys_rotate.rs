//! `vta/dids/keys/rotate/1.1` and `1.2` — the planned rotation of one role of
//! a key-role identity under the did:webvh profile (key-roles plan, step 9).
//! The operation is `operations::did_webvh::key_roles_rotate`, over the shared
//! log append (`operations::did_webvh::key_role_append`); this module is its
//! wire: the dry run's `#response`, the two holds of *A step-up hold is a next
//! step* ([`super::dids_step_up`]), the applied `#response`, and the family's
//! codes.
//!
//! All three versions are served: 1.2 speaks `vta/dids/_shared/0.3`, whose
//! `KeyType` adds `mldsa87`, and 1.3 speaks `0.4`, which adds `mlkem1024`. A
//! version that cannot name a successor's type is refused it
//! (`vta/dids:unsupportedKeyType`).

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold_for_step_up, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_rotate::{
    KeyRoleRotate, KeyRoleRotateError, rotate_key_role_keys,
};
use crate::operations::dids::DidStores;

fn is_1_2(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_2
}

fn is_1_3(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3
}

fn is_1_6(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6
}

/// Read `doc`'s payload against its version's generated type.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn check_payload(doc: &TrustTask<Value>) -> Result<(), TrustTaskOutcome> {
    if is_1_6(doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::rotate::v1_6::Payload>(doc)
            .map(|_| ())
    } else if is_1_3(doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::rotate::v1_3::Payload>(doc)
            .map(|_| ())
    } else if is_1_2(doc) {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::rotate::v1_2::Payload>(doc)
            .map(|_| ())
    } else {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::rotate::v1_1::Payload>(doc)
            .map(|_| ())
    }
}

/// `response` through `doc`'s version's generated response type, which checks
/// it against the schema on the way out.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    let checked = if is_1_6(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::rotate::v1_6::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_3(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::rotate::v1_3::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_2(doc) {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::rotate::v1_2::Response>(response)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::rotate::v1_1::Response>(response)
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

/// What the step-up asks a human to approve, in words (CONVENTIONS §6.2).
///
/// For a role key it says what becomes of the key replaced at the end of the
/// overlap: with `autoRetire` (absent reads as true), that this VTA retires
/// it itself at `overlapUntil`, on the approver's authority — the retirement
/// `key_roles_auto_retire` makes with no step-up of its own, so this is where
/// the human is shown it (#3275 review, S1). The words come from the request,
/// which the plan's digest binds. The preview cannot state it:
/// `IdentityChangePreview` and its `IdentityChange` items admit no member for
/// it (`additionalProperties: false`), and `KeyChangeRecord`'s `autoRetire`
/// and `overlapUntil` are the applied rotation's (`rotation`), whose
/// `overlapUntil` is fixed only once the entry is published.
pub(super) fn step_up_reason(doc: &TrustTask<Value>, base: &str) -> String {
    // `auth/step-up/approve-request` caps `reason` at 500 characters; the
    // fit is measured, never hoped for (#3278 review, M1). The overlap's
    // end-of-life clause is kept at every stage: it is what the scheduled
    // retirement's skipped step-up rests on.
    let did = doc.payload["did"].as_str().unwrap_or("the identity");
    let role = doc.payload["role"].as_str().unwrap_or("");
    super::dids_step_up::fit_reason(Some(base), |f| {
        let did = f.id(did);
        let after = f
            .base()
            .map_or("next".to_string(), |b| format!("after {b}"));
        match role {
            "update" => format!(
                "Rotate the update key of {did}: from the version published {after}, its change \
                 authority moves to the successor committed there, and a fresh successor is \
                 committed"
            ),
            "attestation" => format!(
                "Rotate the attestation key of {did}: a new key is published {after} and, from \
                 the cache horizon, signs every credential and status list in place of the old \
                 key. {}",
                end_of_overlap(&doc.payload, f.terse())
            ),
            role => format!(
                "Rotate the {role} key of {did}: a new key is published {after} and replaces \
                 the old key from the cache horizon; the update key moves to its committed \
                 successor. {}",
                end_of_overlap(&doc.payload, f.terse())
            ),
        }
    })
}

/// [`step_up_reason`] for a role a service holds: who is given the new key
/// first, and that nothing is published until it has it.
fn held_step_up_reason(doc: &TrustTask<Value>, holders: &[String]) -> String {
    let did = doc.payload["did"].as_str().unwrap_or("the identity");
    let role = doc.payload["role"].as_str().unwrap_or("");
    let auto = doc.payload["autoRetire"].as_bool().unwrap_or(true);
    let end = if auto {
        "This VTA then retires the old key itself at the end of the overlap, on your authority, \
         unless your access or its policy no longer allows it (autoRetire)"
    } else {
        "The old key then stays published until retired by request (autoRetire: false)"
    };
    super::dids_step_up::fit_reason(None, |f| {
        let to = match holders {
            [one] => f.id(one),
            many => format!("{} services", many.len()),
        };
        format!(
            "Rotate the {role} key of {}: the new key goes to {to}, which holds the present one, \
             and is published once it proves it has it. {end}",
            f.id(did)
        )
    })
}

/// What becomes of the replaced key when the overlap ends, in words: the
/// request's `autoRetire` (absent reads as true) and `overlapUntil` (absent:
/// `DEFAULT_OVERLAP_SECS` after the switch). `terse` leaves the time out,
/// never the clause.
fn end_of_overlap(payload: &Value, terse: bool) -> String {
    // The schedule's `overlapUntil` is the requested one, but never before
    // the switch, which publication can move later (`effective_overlap_until`;
    // #3275 re-review, N1).
    let until = match payload["overlapUntil"].as_str() {
        _ if terse => String::new(),
        Some(at) => format!(" ({at}, or just after the switch if that is later)"),
        None => format!(
            " ({} hours after the switch)",
            vta_key_roles::rotate::DEFAULT_OVERLAP_SECS / 3600
        ),
    };
    if payload["autoRetire"].as_bool().unwrap_or(true) {
        // No step-up, but never past the authority that remains: the
        // initiator's ACL entry and the VTA's policy are read then
        // (`key_roles_auto_retire`; #3275 re-review, N2).
        format!(
            "When the overlap ends{until} this VTA retires the old key itself, on your \
             authority, unless your access or its policy no longer allows it (autoRetire)"
        )
    } else {
        format!(
            "When the overlap ends{until} the old key is used for nothing and stays published \
             until retired by request (autoRetire: false)"
        )
    }
}

/// `vta/dids/keys/rotate/1.1` and `1.2`.
pub(super) async fn handle_keys_rotate(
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
    let outcome = rotate_key_role_keys(
        &deps,
        DidStores::from_state(state),
        auth,
        &type_uri,
        &doc.payload,
    )
    .await;
    drop(config);
    match outcome {
        Ok(KeyRoleRotate::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRoleRotate::AwaitingStepUp(plan)) => {
            let reason = step_up_reason(&doc, plan.base_version_id.as_deref().unwrap_or("?"));
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRoleRotate::AwaitingStepUpHeld { plan, holders }) => {
            let reason = held_step_up_reason(&doc, &holders);
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRoleRotate::WaitingForHolder(response)) => {
            // Told at once; the sweep of the push engine is behind it.
            super::held_changes::send_due_soon(state).await;
            match conform(&doc, response) {
                Ok(r) => success_response(&doc, r),
                Err(r) => r,
            }
        }
        Ok(KeyRoleRotate::Applied(response)) => {
            // A collected session of the identity re-reads its keys now.
            state.collection.kick();
            match conform(&doc, response) {
                Ok(r) => success_response(&doc, r),
                Err(r) => r,
            }
        }
        Err(KeyRoleRotateError::Refused {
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
        Err(KeyRoleRotateError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRoleRotateError::App(e)) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "dids_keys_rotate_tests.rs"]
mod tests;
