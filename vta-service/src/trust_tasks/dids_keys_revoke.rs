//! `vta/dids/keys/revoke/1.1`, `1.2`, `1.3` and `1.5` — a key of a key-role identity
//! revoked for compromise under the did:webvh profile (key-roles plan, step
//! 10c). The operation is `operations::did_webvh::key_roles_revoke`, over the
//! shared log append (`operations::did_webvh::key_role_append`); this module
//! is its wire: the dry run's `#response`, the two holds of *A step-up hold is
//! a next step* ([`super::dids_step_up`]), the applied `#response`, and the
//! family's codes.
//!
//! Every version is served. 1.5 is 1.3 over `vta/dids/_shared/0.6`, adding
//! §22's declared held-key codes (no acknowledgement: a held last key is revoked offline only)
//! (`operations::did_webvh::holder_guard`). 1.2 speaks `vta/dids/_shared/0.3`, whose
//! `KeyType` adds `mldsa87`, and 1.3 speaks `0.4`, which adds `mlkem1024`. A
//! version that cannot name a key's type is refused revoking or minting one
//! (1.1: `mldsa87`, a conflict; 1.1 and 1.2: `mlkem1024`,
//! `vta/dids:unsupportedKeyType`, CONVENTIONS 0.4 §14 item 6). At 1.3 a
//! revoked ML-KEM key's replacement is an ML-KEM key of the same or a higher
//! parameter set (§14 item 7).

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

fn is_1_3(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_3
}

/// `vta/dids/_shared/0.6` §22: 1.3 with `acknowledgeHolderBreak` and the
/// declared held-key codes (`holder_guard`).
fn is_1_5(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5
}

/// Read `doc`'s payload against its version's generated type.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn check_payload(doc: &TrustTask<Value>) -> Result<(), TrustTaskOutcome> {
    if is_1_5(doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::revoke::v1_5::Payload>(doc)
            .map(|_| ())
    } else if is_1_3(doc) {
        super::helpers::parse_payload::<vti_specs::vta::dids::keys::revoke::v1_3::Payload>(doc)
            .map(|_| ())
    } else if is_1_2(doc) {
        #[allow(deprecated)]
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
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conform(doc: &TrustTask<Value>, response: Value) -> Result<Value, TrustTaskOutcome> {
    let checked = if is_1_5(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::revoke::v1_5::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_3(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::revoke::v1_3::Response>(response)
            .and_then(serde_json::to_value)
    } else if is_1_2(doc) {
        #[allow(deprecated)]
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
/// the operation; the compromise time from which verifiers will refuse what
/// the key signed; a replacement, if one is minted; and, for an attestation
/// key, what must be re-issued. Fitted to `approve-request/0.6`'s 500
/// characters ([`super::dids_step_up::fit_reason`]), the compromise time and
/// the re-issue obligation never dropped (#3279 review, S1, L8).
///
/// The compromise time is the one the plan's document publishes — the revoked
/// method's `revoked` — and, for an `update` key, which the document does not
/// list, the request's `compromisedSince`, which the plan's digest binds
/// (this hold is answered only for the request the plan was previewed for),
/// floored to whole seconds as the document's is.
pub(crate) fn step_up_reason(
    plan: &vta_key_roles::plan::Plan,
    did: &str,
    requested_since: Option<&str>,
) -> String {
    let changes = plan.preview["changes"].as_array();
    let find = |op: &str| changes.and_then(|c| c.iter().find(|c| c["op"] == op));
    let revoked = find("revokeKey");
    let role = revoked.and_then(|c| c["role"].as_str()).unwrap_or("");
    let vm = revoked
        .and_then(|c| c["verificationMethod"].as_str())
        .unwrap_or("the key");
    let published = plan.preview["document"]["verificationMethod"]
        .as_array()
        .and_then(|m| {
            m.iter().find(|m| {
                let id = m["id"].as_str().unwrap_or_default();
                id == vm || (id.starts_with('#') && vm.ends_with(id))
            })
        })
        .and_then(|m| m["revoked"].as_str())
        .map(str::to_string);
    let since = published
        .or_else(|| {
            requested_since
                .and_then(crate::clock::parse)
                .map(crate::clock::rfc3339_secs)
        })
        .unwrap_or_else(|| "the stated time".to_string());
    let base = plan.base_version_id.as_deref().unwrap_or("?");
    super::dids_step_up::fit_reason(Some(base), |f| {
        let did = f.id(did);
        let at = f.base().map_or(String::new(), |b| format!(" after {b}"));
        if role == "update" {
            return format!(
                "Revoke the exposed update key of {did} for compromise since {since}: the \
                 authority moves at once{at} to its committed successor and a fresh one is \
                 committed"
            );
        }
        let vm = f.id(vm);
        let mut words = format!(
            "Revoke the {role} key {vm} of {did} for compromise since {since}: verifiers will \
             refuse what it signed from then, with no overlap"
        );
        if find("retireKey").is_some() {
            words.push_str(if f.terse() {
                "; its rotation is aborted"
            } else {
                "; its rotation is aborted and the staged successor never used"
            });
        }
        if find("addKey").is_some() {
            words.push_str(if f.terse() {
                "; a replacement is published"
            } else {
                "; a replacement is published, active at once"
            });
        }
        if role == "attestation" {
            words.push_str(
                ". Re-sign every status list now and re-issue every credential it signed still \
                 in force",
            );
        }
        words
    })
}

/// `vta/dids/keys/revoke/1.1`, `1.2` and `1.3`.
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
        doc.issued_at.as_ref().map(|t| t.system_time()),
        &doc.payload,
    )
    .await;
    drop(config);
    // A collected session of the identity drops the revoked key now: kicked
    // on every apply that may have marked it out of force — applied, being
    // applied, unconfirmed — not only on `applied` (#3279 review, L7). A
    // pass with nothing to drop costs one read.
    let applying =
        doc.payload.get("previewId").is_some() && !doc.payload["dryRun"].as_bool().unwrap_or(false);
    if applying && !matches!(outcome, Ok(KeyRoleRevoke::AwaitingStepUp(_))) {
        state.collection.kick();
    }
    if matches!(outcome, Ok(KeyRoleRevoke::Applied(_))) {
        super::held_changes::tell_revoked_soon(state).await;
    }
    match outcome {
        Ok(KeyRoleRevoke::Previewed { response, held }) => match conform(&doc, response) {
            Ok(r) if held => hold_with_preview(&doc, r),
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
        Ok(KeyRoleRevoke::AwaitingStepUp(plan)) => {
            let did = doc.payload["did"].as_str().unwrap_or("the identity");
            let reason = step_up_reason(&plan, did, doc.payload["compromisedSince"].as_str());
            hold_for_step_up(state, &doc, &plan, &reason).await
        }
        Ok(KeyRoleRevoke::Applied(response)) => match conform(&doc, response) {
            Ok(r) => success_response(&doc, r),
            Err(r) => r,
        },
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
