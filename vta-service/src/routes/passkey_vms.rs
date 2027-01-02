//! REST routes for passkey-as-verificationMethod enrolment.
//!
//! Mounted at:
//!
//! - `POST /did/verification-methods/passkey/challenge`
//! - `POST /did/verification-methods/passkey`
//! - `GET  /did/verification-methods/passkey?did=…`
//! - `DELETE /did/verification-methods/passkey/{fragment}?did=…`
//!
//! All gated by [`AdminAuth`]. Per-DID context membership is asserted
//! inside the operations layer. None of them reaches the Trust Task dispatcher,
//! so each asks its task's gate through `trust_tasks::rest_gate`: the approval
//! rules for the task, and the caller's entry's own step-up requirement
//! (VTI-ACL-002, VTI-CTX-036), hold the route as they hold the task.
//!
//! **REST by design — the WebAuthn exception.** Every other remote operation
//! is a Trust Task over TSP, DIDComm or HTTPS; the only transport restriction
//! permitted is a foreign-protocol interface. Passkey enrolment is a WebAuthn
//! ceremony driven from a browser (the VTA auth portal,
//! `examples/vta-auth-demo`) that holds only the bearer passkey-login issued
//! and no DID key with which to sign a Trust Task, so these routes stay. A
//! DID-holding client uses the `vta/passkey-vms/*` Trust Tasks, which share
//! the operations below. The exception is declared in
//! [`crate::deprecation::rest_exceptions_table`] and pinned to these routes by
//! a test; these routes are not superseded and carry no `Deprecation` header.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vta_sdk::protocols::did_management::passkey_vms::{
    EnrollPasskeyChallengeBody, EnrollPasskeyChallengeResponse, EnrollPasskeySubmitBody,
    EnrollPasskeySubmitResponse, ListPasskeyVmsBody, ListPasskeyVmsResponse, RevokePasskeyVmBody,
};
use vta_sdk::trust_tasks::{
    TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2, TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2,
    TASK_PASSKEY_VMS_LIST_0_1, TASK_PASSKEY_VMS_REVOKE_0_1,
};

use crate::auth::AdminAuth;
use crate::error::AppError;
use crate::operations;
use crate::server::AppState;
use crate::trust_tasks::rest_gate;

/// Runtime gate: refuse every passkey-VM management call when the
/// WebAuthn-RP service is disabled. Without the service entry
/// advertising the RP, any newly-enrolled VM would point at an
/// unreachable surface; refuse rather than persist orphan state.
///
/// Returns `Forbidden` (rather than `Unauthorized`) because the
/// problem is service config, not caller credentials.
async fn ensure_webauthn_enabled(state: &AppState) -> Result<(), AppError> {
    if !state.config.read().await.services.webauthn {
        return Err(AppError::Forbidden(
            "WebAuthn service is disabled on this VTA. Operator: enable with \
             `pnm services webauthn enable --url <url>`."
                .into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PasskeyVmDidQuery {
    pub did: String,
}

/// POST /did/verification-methods/passkey/challenge — begin passkey-VM enrolment. Auth: admin.
#[utoipa::path(
    post, path = "/did/verification-methods/passkey/challenge", tag = "passkey-vms",
    security(("bearer_jwt" = [])),
    request_body = EnrollPasskeyChallengeBody,
    responses(
        (status = 200, description = "Enrolment challenge", body = EnrollPasskeyChallengeResponse),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Caller is not an admin, WebAuthn is disabled, or an approval rule for the task refuses the call or asks for an approval"),
    ),
)]
pub async fn enroll_challenge_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Json(body): Json<EnrollPasskeyChallengeBody>,
) -> Result<Json<EnrollPasskeyChallengeResponse>, AppError> {
    ensure_webauthn_enabled(&state).await?;
    let admitted =
        rest_gate::admit(&state, auth, TASK_PASSKEY_VMS_ENROLL_CHALLENGE_0_2, &body).await?;
    let config = state.config.read().await.clone();
    let start = operations::passkey_vms::start_enrollment(
        &state.webvh_ks,
        &state.passkey_vms_ks,
        operations::subject_authority::Subjects::from_state(&state),
        &state.audit_sink,
        &config,
        &admitted.auth,
        &body.did,
        body.label,
        "rest",
    );
    let result = admitted.run(&state, start).await?;
    Ok(Json(result))
}

/// POST /did/verification-methods/passkey — finish passkey-VM enrolment. Auth: admin.
#[utoipa::path(
    post, path = "/did/verification-methods/passkey", tag = "passkey-vms",
    security(("bearer_jwt" = [])),
    request_body = EnrollPasskeySubmitBody,
    responses(
        (status = 200, description = "Passkey enrolled", body = EnrollPasskeySubmitResponse),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Caller is not an admin, WebAuthn is disabled, or an approval rule for the task refuses the call or asks for an approval"),
    ),
)]
pub async fn enroll_submit_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Json(body): Json<EnrollPasskeySubmitBody>,
) -> Result<Json<EnrollPasskeySubmitResponse>, AppError> {
    ensure_webauthn_enabled(&state).await?;
    let admitted =
        rest_gate::admit(&state, auth, TASK_PASSKEY_VMS_ENROLL_SUBMIT_0_2, &body).await?;
    let did_resolver = state
        .did_resolver
        .as_ref()
        .ok_or_else(|| AppError::Internal("DID resolver not available".into()))?;
    let vta_did = state.config.read().await.vta_did.clone();
    let config = state.config.read().await.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(&state, did_resolver);
    let enrol = operations::passkey_vms::finish_enrollment(
        &deps,
        &state.passkey_vms_ks,
        &state.sessions_ks,
        &admitted.auth,
        body,
        vta_did.as_deref(),
        &config,
        Some(state.attestation_trust.clone()),
        "rest",
    );
    let result = admitted.run(&state, enrol).await?;
    Ok(Json(result))
}

/// GET /did/verification-methods/passkey — list a DID's passkey VMs. Auth: admin.
#[utoipa::path(
    get, path = "/did/verification-methods/passkey", tag = "passkey-vms",
    security(("bearer_jwt" = [])),
    params(PasskeyVmDidQuery),
    responses(
        (status = 200, description = "Passkey verification methods", body = ListPasskeyVmsResponse),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Caller is not an admin, or an approval rule for the task refuses the call or asks for an approval"),
    ),
)]
pub async fn list_passkeys_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Query(q): Query<PasskeyVmDidQuery>,
) -> Result<Json<ListPasskeyVmsResponse>, AppError> {
    let body = ListPasskeyVmsBody { did: q.did };
    let admitted = rest_gate::admit(&state, auth, TASK_PASSKEY_VMS_LIST_0_1, &body).await?;
    let list = operations::passkey_vms::list_passkeys(
        &state.webvh_ks,
        &state.passkey_vms_ks,
        &admitted.auth,
        &body.did,
    );
    Ok(Json(admitted.run(&state, list).await?))
}

/// DELETE /did/verification-methods/passkey/{fragment} — revoke a passkey VM. Auth: admin.
#[utoipa::path(
    delete, path = "/did/verification-methods/passkey/{fragment}", tag = "passkey-vms",
    security(("bearer_jwt" = [])),
    params(
        ("fragment" = String, Path, description = "Verification-method fragment"),
        PasskeyVmDidQuery,
    ),
    responses(
        (status = 204, description = "Passkey revoked"),
        (status = 401, description = "Missing or invalid bearer token"),
        (status = 403, description = "Caller is not an admin, or an approval rule for the task refuses the call or asks for an approval"),
        (status = 404, description = "Passkey VM not found"),
    ),
)]
pub async fn revoke_passkey_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Path(fragment): Path<String>,
    Query(q): Query<PasskeyVmDidQuery>,
) -> Result<StatusCode, AppError> {
    let body = RevokePasskeyVmBody {
        did: q.did,
        fragment,
    };
    let admitted = rest_gate::admit(&state, auth, TASK_PASSKEY_VMS_REVOKE_0_1, &body).await?;
    let did_resolver = state
        .did_resolver
        .as_ref()
        .ok_or_else(|| AppError::Internal("DID resolver not available".into()))?;
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(&state, did_resolver);
    let revoke = operations::passkey_vms::revoke_passkey(
        &deps,
        &state.passkey_vms_ks,
        &admitted.auth,
        &body.did,
        &body.fragment,
        vta_did.as_deref(),
        "rest",
    );
    admitted.run(&state, revoke).await?;
    Ok(StatusCode::NO_CONTENT)
}
