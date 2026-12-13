//! `vta/dids/keys/revoke/1.1` and `1.2` — a key of a key-role identity
//! revoked for compromise under the did:webvh profile (key-roles plan, step
//! 10c). The operation is `operations::did_webvh::key_roles_revoke`, over the
//! shared log append (`operations::did_webvh::key_role_append`); this module
//! is its wire: the dry run's `#response`, the two holds of *A step-up hold is
//! a next step* ([`super::dids_step_up`]), the applied `#response`, and the
//! family's codes.
//!
//! Both versions are served: 1.2 speaks `vta/dids/_shared/0.3`, whose
//! `KeyType` adds `mldsa87`; 1.1, which cannot name it, is refused revoking or
//! minting one.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{hold_for_step_up, hold_with_preview};
use super::helpers::{app_error_to_reject, reject_with, reject_with_code, success_response};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_revoke::{
    KeyRoleRevoke, KeyRoleRevokeError, OWN_IDENTITY_REFUSAL, revoke_key_role_key,
};
use crate::operations::dids::DidStores;

fn is_1_2(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_2
}

/// Read `doc`'s payload against its version's generated type.
fn check_payload(doc: &TrustTask<Value>) -> Result<(), TrustTaskOutcome> {
    if is_1_2(doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::revoke::v1_2::Payload>(doc)
            .map(|_| ())
    } else {
        #[allow(deprecated)]
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::revoke::v1_1::Payload>(doc)
            .map(|_| ())
    }
}

/// `response` through `doc`'s version's generated response type, which checks
/// it against the schema on the way out.
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    let checked = if is_1_2(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::revoke::v1_2::Response>(response)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::revoke::v1_1::Response>(response)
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
/// `vta/dids/keys/revoke/1.2`, *Consent/purpose*): the identity, the role and
/// the operation; that verifiers will refuse what the key signed from the
/// compromise time; a replacement, if one is minted; and, for an attestation
/// key, what must be re-issued. `approve-request/0.6` caps it at 500
/// characters.
pub(crate) fn step_up_reason(plan: &vta_key_roles::plan::Plan, did: &str) -> String {
    let changes = plan.preview["changes"].as_array();
    let find = |op: &str| changes.and_then(|c| c.iter().find(|c| c["op"] == op));
    let revoked = find("revokeKey");
    let role = revoked.and_then(|c| c["role"].as_str()).unwrap_or("");
    let since = plan.preview["keys"]
        .as_array()
        .and_then(|k| k.iter().find(|k| k["state"] == "revoked"))
        .and_then(|k| k["compromisedSince"].as_str())
        .unwrap_or("the stated time");
    if role == "update" {
        return format!(
            "Revoke the exposed update key of {did} for compromise since {since}: the authority \
             moves at once to its committed successor and a fresh one is committed"
        );
    }
    let vm = revoked
        .and_then(|c| c["verificationMethod"].as_str())
        .unwrap_or("the key");
    let mut words = format!(
        "Revoke the {role} key {vm} of {did} for compromise: verifiers will refuse what it signed \
         from {since}, with no overlap"
    );
    if find("retireKey").is_some() {
        words.push_str("; its rotation is aborted and the staged successor never used");
    }
    if find("addKey").is_some() {
        words.push_str("; a replacement is published, active at once");
    }
    if role == "attestation" {
        words.push_str(
            ". Re-sign every status list now and re-issue every credential it signed still in \
             force",
        );
    }
    words
}

/// `vta/dids/keys/revoke/1.1` and `1.2`.
pub(super) async fn handle_keys_revoke(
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
    let outcome = revoke_key_role_key(
        &deps,
        DidStores::from_state(state),
        auth,
        &type_uri,
        doc.issued_at.as_ref().map(vta_sdk::tt_time::to_chrono),
        &doc.payload,
    )
    .await;
    drop(config);
    match outcome {
        Ok(KeyRoleRevoke::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRoleRevoke::AwaitingStepUp(plan)) => {
            let did = doc.payload["did"].as_str().unwrap_or("the identity");
            let reason = step_up_reason(&plan, did);
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRoleRevoke::Applied(response)) => {
            // A collected session of the identity drops the revoked key now.
            state.collection.kick();
            match conform(&doc, response) {
                Ok(r) => success_response(&doc, r),
                Err(r) => r,
            }
        }
        Err(KeyRoleRevokeError::Refused {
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
        Err(KeyRoleRevokeError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeyRoleRevokeError::OwnIdentity) => {
            app_error_to_reject(&doc, AppError::Conflict(OWN_IDENTITY_REFUSAL.into()))
        }
        Err(KeyRoleRevokeError::App(e)) => app_error_to_reject(&doc, e),
    }
}
