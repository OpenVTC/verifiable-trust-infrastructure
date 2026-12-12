//! `vta/dids/keys/list/1.1` — a key-role identity's keys, role by role
//! (key-roles plan, step 8; CONVENTIONS §7, §11). The operation is
//! `operations::did_webvh::key_roles_list`; this module is its wire.
//!
//! Only 1.1 is served: no client has sent 1.0, and the family takes a
//! breaking change rather than serving the version it supersedes
//! (`docs/05-design-notes/key-roles-implementation.md`, decision 8). 1.0's
//! `KeyType` could not name an `mldsa87` key this VTA can now hold.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};
use vti_specs::vta::dids::keys::list::v1_1 as t;

use super::helpers::{app_error_to_reject, parse_payload, reject_with, reject_with_code};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::operations::did_webvh::key_roles_list::{
    KeysListDeps, KeysListError, list_identity_keys,
};
use crate::operations::dids::DidStores;

/// `vta/dids/keys/list/1.1`.
pub(super) async fn handle_keys_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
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
        Ok(v) => match serde_json::from_value::<t::Response>(v) {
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
