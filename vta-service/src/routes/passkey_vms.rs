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
//! inside the operations layer. None of them reaches the Trust Task gate, so
//! each applies the caller's entry's own step-up requirement itself
//! (VTI-ACL-002, VTI-CTX-036; `trust_tasks::entry_step_up`).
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
    EnrollPasskeySubmitResponse, ListPasskeyVmsResponse,
};

use crate::auth::standing::{self, ClaimsSource};
use crate::auth::{AdminAuth, AuthClaims};
use crate::error::AppError;
use crate::operations;
use crate::server::AppState;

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

/// The administrator as it stands once the whole request is in: the extractor
/// judged it on the headers, before the body arrived.
async fn admin_now(state: &AppState, auth: AdminAuth) -> Result<AuthClaims, AppError> {
    let auth = standing::reread(state, ClaimsSource::Bearer, &auth.0).await?;
    auth.require_admin()?;
    Ok(auth)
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
        (status = 403, description = "Caller is not an admin, or WebAuthn is disabled"),
    ),
)]
pub async fn enroll_challenge_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Json(body): Json<EnrollPasskeyChallengeBody>,
) -> Result<Json<EnrollPasskeyChallengeResponse>, AppError> {
    let auth = admin_now(&state, auth).await?;
    crate::trust_tasks::require_entry_step_up_for_rest(&state, &auth).await?;
    ensure_webauthn_enabled(&state).await?;
    let config = state.config.read().await.clone();
    let start = operations::passkey_vms::start_enrollment(
        &state.webvh_ks,
        &state.passkey_vms_ks,
        operations::subject_authority::Subjects::from_state(&state),
        &state.audit_sink,
        &config,
        &auth,
        &body.did,
        body.label,
        "rest",
    );
    let result =
        standing::with_dispatch(&state, ClaimsSource::Bearer, &auth, Vec::new(), start).await?;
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
        (status = 403, description = "Caller is not an admin, or WebAuthn is disabled"),
    ),
)]
pub async fn enroll_submit_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Json(body): Json<EnrollPasskeySubmitBody>,
) -> Result<Json<EnrollPasskeySubmitResponse>, AppError> {
    let auth = admin_now(&state, auth).await?;
    crate::trust_tasks::require_entry_step_up_for_rest(&state, &auth).await?;
    ensure_webauthn_enabled(&state).await?;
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
        &auth,
        body,
        vta_did.as_deref(),
        &config,
        Some(state.attestation_trust.clone()),
        "rest",
    );
    let result =
        standing::with_dispatch(&state, ClaimsSource::Bearer, &auth, Vec::new(), enrol).await?;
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
        (status = 403, description = "Caller is not an admin"),
    ),
)]
pub async fn list_passkeys_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Query(q): Query<PasskeyVmDidQuery>,
) -> Result<Json<ListPasskeyVmsResponse>, AppError> {
    let auth = admin_now(&state, auth).await?;
    crate::trust_tasks::require_entry_step_up_for_rest(&state, &auth).await?;
    let result = operations::passkey_vms::list_passkeys(
        &state.webvh_ks,
        &state.passkey_vms_ks,
        &auth,
        &q.did,
    )
    .await?;
    Ok(Json(result))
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
        (status = 403, description = "Caller is not an admin"),
        (status = 404, description = "Passkey VM not found"),
    ),
)]
pub async fn revoke_passkey_handler(
    auth: AdminAuth,
    State(state): State<AppState>,
    Path(fragment): Path<String>,
    Query(q): Query<PasskeyVmDidQuery>,
) -> Result<StatusCode, AppError> {
    let auth = admin_now(&state, auth).await?;
    crate::trust_tasks::require_entry_step_up_for_rest(&state, &auth).await?;
    let did_resolver = state
        .did_resolver
        .as_ref()
        .ok_or_else(|| AppError::Internal("DID resolver not available".into()))?;
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(&state, did_resolver);
    let revoke = operations::passkey_vms::revoke_passkey(
        &deps,
        &state.passkey_vms_ks,
        &auth,
        &q.did,
        &fragment,
        vta_did.as_deref(),
        "rest",
    );
    standing::with_dispatch(&state, ClaimsSource::Bearer, &auth, Vec::new(), revoke).await?;
    Ok(StatusCode::NO_CONTENT)
}
