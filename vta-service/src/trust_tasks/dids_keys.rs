//! `vta/dids/keys/list/1.1` and `1.2` — a key-role identity's keys, role by
//! role (key-roles plan, step 8; CONVENTIONS §7, §11). The operation is
//! `operations::did_webvh::key_roles_list`; this module is its wire.
//!
//! 1.0 is not served: no client has sent it, and the family takes a breaking
//! change rather than serving the version it supersedes
//! (`docs/05-design-notes/key-roles-implementation.md`, decision 8). 1.0's
//! `KeyType` could not name an `mldsa87` key this VTA can now hold.
//!
//! 1.2 speaks `vta/dids/_shared/0.4`, whose `KeyType` adds `mlkem1024`. 1.1
//! cannot name one, so its answer leaves such keys out, as `keys/list` 0.4
//! leaves out a key its vocabulary cannot name.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::helpers::{app_error_to_reject, parse_payload, reject_with, reject_with_code};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::operations::did_webvh::key_roles_list::{
    KeysListDeps, KeysListError, list_identity_keys,
};
use crate::operations::dids::DidStores;

fn is_1_2(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_LIST_1_2
}

/// Drop the keys 1.1's `KeyType` cannot name.
fn without_unlisted_keys(mut v: Value) -> Value {
    if let Some(roles) = v.get_mut("roles").and_then(Value::as_array_mut) {
        for role in roles {
            if let Some(keys) = role.get_mut("keys").and_then(Value::as_array_mut) {
                keys.retain(|k| k.get("keyType").and_then(Value::as_str) != Some("mlkem1024"));
            }
        }
    }
    v
}

/// `response` through `doc`'s version's generated response type, which checks
/// it against the schema on the way out.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn conform(doc: &TrustTask<Value>, v: Value) -> Result<Value, serde_json::Error> {
    if is_1_2(doc) {
        serde_json::from_value::<vti_specs::vta::dids::keys::list::v1_2::Response>(v)
            .and_then(serde_json::to_value)
    } else {
        #[allow(deprecated)]
        serde_json::from_value::<vti_specs::vta::dids::keys::list::v1_1::Response>(
            without_unlisted_keys(v),
        )
        .and_then(serde_json::to_value)
    }
}

/// `vta/dids/keys/list/1.1` and `1.2`.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
pub(super) async fn handle_keys_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let parsed = if is_1_2(&doc) {
        parse_payload::<vti_specs::vta::dids::keys::list::v1_2::Payload>(&doc).map(|_| ())
    } else {
        #[allow(deprecated)]
        parse_payload::<vti_specs::vta::dids::keys::list::v1_1::Payload>(&doc).map(|_| ())
    };
    if let Err(r) = parsed {
        return r;
    }
    let config = state.config.read().await;
    let deps = KeysListDeps {
        stores: DidStores::from_state(state),
        plans_ks: &state.dids_plans_ks,
        audit: &state.audit_sink,
        config: &config,
    };
    let outcome = list_identity_keys(&deps, auth, &doc.payload).await;
    drop(config);
    match outcome {
        // Through the generated response type, which checks it against the
        // schema on the way out.
        Ok(v) => match conform(&doc, v) {
            Ok(r) => super::helpers::success_response(&doc, r),
            Err(e) => reject_with(
                &doc,
                RejectReason::InternalError {
                    reason: format!("{} response does not match its schema: {e}", doc.type_uri),
                },
            ),
        },
        Err(KeysListError::Refused {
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
        Err(KeysListError::Denied(reason)) => {
            reject_with(&doc, RejectReason::PermissionDenied { reason })
        }
        Err(KeysListError::App(e)) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "dids_keys_tests.rs"]
mod tests;
