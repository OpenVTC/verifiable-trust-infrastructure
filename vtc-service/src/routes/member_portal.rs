//! `/v1/member/*` — the member portal's routes.
//!
//! Sign-in is by the trigger-link key grant (`auth/oob/*` on the Trust Task
//! door, [`crate::trust_tasks::oob_tasks`]) — the default — by a portal
//! passkey, or, **deprecated**, by SIOPv2 issued by the member's own VTA; and
//! only for an active member. See [`crate::member_portal`] for how these
//! sessions are kept apart from the console's.
//!
//! **Why these are plain REST routes with no Trust Task binding.** They are the
//! browser's own plumbing, the same class as the console's wallet aliases and
//! sign-out: a WebAuthn ceremony (a foreign protocol), the wallet's header-less
//! SIOP round-trip — whose `{type, payload}` body already names the canonical
//! `auth/authenticate/0.3` / `auth/refresh/0.2` — and the cookies a browser
//! keeps its session in, which no Trust Task describes. Nothing here confers
//! or exercises community authority; anything a member *does* in the portal
//! belongs on the Trust Task surface, signed by the member's own DID.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use std::time::SystemTime;
use tracing::{info, warn};
use trust_tasks_rs::TrustTask;
use uuid::Uuid;
use vta_sdk::protocols::auth::{AuthenticateResponse, ChallengeRequest, ChallengeResponse};
use vtc_audit::{AuditEvent, MemberPasskeyData};
use vti_common::auth::session::{
    Session, SessionState, delete_session, now_epoch, store_refresh_index, store_session,
};
use vti_passkey::store::{CeremonyFailure, finish_authentication, finish_registration};
use vti_passkey::store::{
    PasskeyUser, get_all_passkeys, get_passkey_user_by_cred, get_passkey_user_by_did, get_pending,
    store_auth_state, store_credential_mapping, store_passkey_user, store_pending,
    store_registration_state,
};
use vti_specs::auth::refresh::v0_2 as refresh_spec;

use crate::error::AppError;
use crate::member_portal::{
    MEMBER_REFRESH_COOKIE, MEMBER_SESSION_COOKIE, MemberAuth, MemberAuthBackend, cookies,
    require_active_member,
};
use crate::server::AppState;

const REFRESH_TASK_URI: &str = "https://trusttasks.org/spec/auth/refresh/0.2";

/// Labels a member gives a passkey are display text, not data: capped so the
/// row stays small.
const PASSKEY_LABEL_MAX: usize = 64;

/// Prefix of the rows pinning a portal passkey registration to the member
/// and user handle that started it. They expire with the ceremony and the
/// retention sweep removes lapsed ones.
pub(crate) const MEMBER_REG_PREFIX: &str = "member_reg:";

// ── SIOPv2 sign-in (deprecated) ─────────────────────────────────────────────
//
// **Deprecated** (sign-in contract C7): kept for older wallets, behind "Using
// an older wallet?" on the sign-in page, until a removal date is set. New
// wallets use `auth/oob/*`.
//
// The portal takes a challenge here for the member's VTA persona, has the VTA
// mint the `id_token` through the wallet extension (`proxyLogin`), and posts it
// back — the same shapes as the console's `/v1/wallet`. The verifier does not
// care which holder minted the token; the active-member gate decides who gets
// in, and only a member's VTA identity is on the ACL.

/// **Deprecated** (contract C7): legacy SIOPv2 sign-in.
///
/// `POST /v1/member/wallet/auth/challenge`. Answers every caller alike; a
/// session is persisted only for an active member (VTI-SES-006, -007).
pub async fn wallet_challenge(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, AppError> {
    let backend = MemberAuthBackend::from_state(&state).await?;
    let resp = vti_common::auth::handlers::handle_challenge(
        &backend,
        vti_common::auth::ChallengeInput {
            did: req.did,
            session_pubkey_b58btc: None,
        },
    )
    .await?;
    Ok(Json(resp))
}

/// **Deprecated** (contract C7): legacy SIOPv2 sign-in.
///
/// `POST /v1/member/wallet/auth/`. The SIOP `id_token` envelope only — the
/// verifier is the console's own ([`super::auth::authenticate_siop_with`]),
/// pointed at the member keyspace and backend.
pub async fn wallet_authenticate(
    State(state): State<AppState>,
    body: String,
) -> Result<Json<AuthenticateResponse>, AppError> {
    let backend = MemberAuthBackend::from_state(&state).await?;
    let resp =
        super::auth::authenticate_siop_with(&state, &body, &state.member_sessions_ks, &backend)
            .await?
            .ok_or_else(|| AppError::Authentication("expected a SIOPv2 id_token sign-in".into()))?;
    info!(did = %resp.session.subject, "member portal sign-in (SIOPv2)");
    Ok(Json(resp))
}

/// `POST /v1/member/wallet/auth/refresh` — the wallet spending the refresh
/// token it was handed, as an `auth/refresh/0.2` document.
pub async fn wallet_refresh(
    State(state): State<AppState>,
    body: String,
) -> Result<Json<AuthenticateResponse>, AppError> {
    let doc: TrustTask<serde_json::Value> = serde_json::from_str(&body)
        .map_err(|_| AppError::Authentication("expected an auth/refresh/0.2 document".into()))?;
    if doc.type_uri.to_string() != REFRESH_TASK_URI {
        return Err(AppError::Authentication(
            "expected an auth/refresh/0.2 document".into(),
        ));
    }
    let payload: refresh_spec::Payload = serde_json::from_value(doc.payload)
        .map_err(|e| AppError::Authentication(format!("invalid refresh payload: {e}")))?;
    let backend = MemberAuthBackend::from_state(&state).await?;
    let resp = vti_common::auth::handlers::handle_refresh(
        &backend,
        vti_common::auth::RefreshInput {
            refresh_token: payload.refresh_token.to_string(),
            signer_did: None,
        },
    )
    .await?;
    Ok(Json(resp))
}

// ── Wallet sign-in (trigger link) ───────────────────────────────────────────
//
// The flow itself is `auth/oob/*` on `POST /v1/trust-tasks`
// (`crate::trust_tasks::oob_tasks`). The page needs three facts to draw the
// trigger link the wallet scans or the plugin catches: this community's DID,
// the link host, and the flow.

/// What the portal page needs to build a sign-in trigger link (contract C1).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInConfigResponse {
    /// `_from`: this community's DID.
    pub vtc_did: String,
    /// The link host (`admin_ui.sign_in_link_host`, default
    /// `link.trustoverip.org`).
    pub link_host: String,
    /// `_type`, path form.
    pub flow: String,
    /// Whether this community's published DID document lists what a wallet
    /// needs to sign in (`TrustTaskHTTPS`, `SignInPortal`): `ok`, `missing`
    /// (with the service types) or `unknown`. Only facts of the public DID
    /// document (`crate::did_self_check`). The page shows wallet sign-in
    /// unless this is `missing`.
    pub did_document: crate::did_self_check::PublicView,
}

/// `GET /v1/member/sign-in/config`. Refuses, naming the fix, when the
/// configured link host breaks VTI-LNK-060 or VTI-LNK-084, rather than letting
/// the page show a code that cannot open a wallet.
pub async fn sign_in_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let cfg = state.config.read().await;
    let vtc_did = cfg.vtc_did.clone().ok_or_else(|| {
        AppError::NotFound(
            "this community has not finished setting up, so sign-in isn't available yet".into(),
        )
    })?;
    let link_host = cfg.admin_ui.sign_in_link_host().to_string();
    let public_url = cfg.public_url.clone();
    drop(cfg);
    let portal_host = public_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_string))
        .or_else(|| {
            headers
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|h| h.split(':').next().unwrap_or(h).to_string())
        });
    crate::member_portal::oob::check_link_host(&link_host, portal_host.as_deref())
        .map_err(AppError::Config)?;
    let did_document = state.did_self_check.current(&state).await.public_view();
    let mut response = Json(SignInConfigResponse {
        vtc_did,
        link_host,
        flow: crate::member_portal::oob::SIGN_IN_FLOW.into(),
        did_document,
    })
    .into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

// ── Cookie session ──────────────────────────────────────────────────────────

/// Body of `POST /v1/member/session`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberSessionRequest {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

/// Written by hand so neither token reaches a log: a derived `Debug` would
/// print both.
impl std::fmt::Debug for MemberSessionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberSessionRequest")
            .field("access_token", &"<redacted>")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// What the portal is told about the session it now holds in cookies.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberSessionResponse {
    pub session_id: String,
    pub subject: String,
    pub expires_at: u64,
}

/// `POST /v1/member/session` — mirror a member-audience bearer (from the
/// wallet sign-in) into the portal's cookies. Grants nothing the caller does
/// not already hold: a console token fails the audience check here, and the
/// subject must still be an active member.
pub async fn session(
    State(state): State<AppState>,
    Json(req): Json<MemberSessionRequest>,
) -> Result<Response, AppError> {
    let (claims, _session) =
        crate::member_portal::extractor::authenticate_member_token(&state, &req.access_token)
            .await
            .map_err(|_| AppError::Authentication("invalid or expired access token".into()))?;
    require_active_member(&state, &claims.sub).await?;

    let refresh_ttl = state.config.read().await.auth.refresh_token_expiry;
    let access_max_age = claims.exp.saturating_sub(now_epoch()).max(1);
    let csrf_window = if req.refresh_token.is_some() {
        refresh_ttl.max(access_max_age)
    } else {
        access_max_age
    };
    let mut set = vec![
        cookies::session_cookie(&req.access_token, access_max_age),
        cookies::csrf_cookie(&cookies::new_csrf(), csrf_window),
    ];
    if let Some(rt) = &req.refresh_token {
        set.push(cookies::refresh_cookie(rt, refresh_ttl));
    }

    let mut response = Json(MemberSessionResponse {
        session_id: claims.session_id,
        subject: claims.sub,
        expires_at: claims.exp,
    })
    .into_response();
    cookies::append(response.headers_mut(), set)?;
    Ok(response)
}

/// `POST /v1/member/auth/refresh` — renew the portal's cookie session from
/// `vtc_member_refresh`. Rotation, reuse detection and the active-member
/// re-check are the shared handler's, against the member keyspace.
pub async fn cookie_refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let token = cookies::cookie_value(&headers, MEMBER_REFRESH_COOKIE)
        .ok_or_else(|| AppError::Unauthorized("no member refresh cookie".into()))?;
    let backend = MemberAuthBackend::from_state(&state).await?;
    let resp = vti_common::auth::handlers::handle_refresh(
        &backend,
        vti_common::auth::RefreshInput {
            refresh_token: token,
            signer_did: None,
        },
    )
    .await?;

    // The time the rotated token really has left, which is less than the
    // configured TTL when the session has an absolute end (a wallet
    // sign-in's grant `notAfter`) — the cookie must not outlive it.
    let refresh_ttl = match resp.tokens.refresh_expires_in {
        Some(left) => left.max(1),
        None => state.config.read().await.auth.refresh_token_expiry,
    };
    let mut set = vec![cookies::session_cookie(
        &resp.tokens.access_token,
        resp.tokens.expires_in.max(1),
    )];
    if let Some(rt) = &resp.tokens.refresh_token {
        set.push(cookies::refresh_cookie(rt, refresh_ttl));
    }
    // Same CSRF value, longer life — the portal already mirrors it.
    if let Some(csrf) = cookies::csrf_value(&headers) {
        set.push(cookies::csrf_cookie(&csrf, refresh_ttl));
    }
    // The access token's own expiry, as the shared handler minted it from its
    // one clock reading (`session.expiresAt`). Adding `expires_in` to a second
    // `now_epoch()` here reported a second late whenever the two readings
    // straddled a second boundary — past the session's `notAfter` when the
    // token was clamped to it.
    let expires_at = affinidi_time::parse_rfc3339(&resp.session.expires_at)
        .ok()
        .and_then(|t| u64::try_from(affinidi_time::unix_seconds(t)).ok())
        .ok_or_else(|| {
            AppError::Internal(format!(
                "member refresh: the renewed session's expiresAt {:?} is not a time",
                resp.session.expires_at
            ))
        })?;
    let mut response = Json(MemberSessionResponse {
        session_id: resp.session.id.clone(),
        subject: resp.session.subject.clone(),
        expires_at,
    })
    .into_response();
    cookies::append(response.headers_mut(), set)?;
    Ok(response)
}

/// `POST /v1/member/sign-out` — end the session the portal cookie names (if
/// it still verifies) and clear the cookies. Always `204`: a caller whose
/// session already lapsed is signed out either way.
pub async fn sign_out(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    if let Some(token) = cookies::cookie_value(&headers, MEMBER_SESSION_COOKIE)
        && let Ok((claims, _)) =
            crate::member_portal::extractor::authenticate_member_token(&state, &token).await
    {
        delete_session(&state.member_sessions_ks, &claims.session_id).await?;
        info!(did = %claims.sub, session_id = %claims.session_id, "member portal sign-out");
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    cookies::append(response.headers_mut(), cookies::cleared())?;
    Ok(response)
}

// ── Who am I ────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberCommunity {
    pub name: Option<String>,
    pub logo_url: Option<String>,
    /// The logo the community stored, drawn in preference to `logoUrl`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo: Option<crate::community::logo::PublicLogo>,
    pub did: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberMeResponse {
    pub did: String,
    pub session_id: String,
    pub access_expires_at: u64,
    /// How this session was established: `did` (wallet) or `passkey`.
    pub amr: Vec<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub joined_at: SystemTime,
    /// The member's community role (`member`, `moderator`, …) — what it is,
    /// not a grant of anything in the portal.
    pub role: String,
    pub personhood: bool,
    /// Whether this session may add or remove portal passkeys (wallet-proven).
    pub can_manage_passkeys: bool,
    pub community: MemberCommunity,
}

/// `GET /v1/member/me`.
pub async fn me(
    auth: MemberAuth,
    State(state): State<AppState>,
) -> Result<Json<MemberMeResponse>, AppError> {
    let profile = crate::community::load_profile(&state.community_ks).await?;
    let vtc_did = state.config.read().await.vtc_did.clone();
    Ok(Json(MemberMeResponse {
        can_manage_passkeys: auth.proved_did(),
        did: auth.did,
        session_id: auth.session_id,
        access_expires_at: auth.access_expires_at,
        amr: auth.amr,
        joined_at: auth.member.member.joined_at,
        role: auth.member.entry.role.to_string(),
        personhood: auth.member.member.personhood,
        community: MemberCommunity {
            name: profile
                .as_ref()
                .map(|p| p.name.clone())
                .filter(|n| !n.is_empty()),
            logo_url: profile.as_ref().and_then(|p| p.logo_url.clone()),
            logo: state.community_logo.public_logo(&state.community_ks).await,
            did: vtc_did,
        },
    }))
}

// ── Portal passkeys ─────────────────────────────────────────────────────────

/// Display metadata for a member's portal passkeys, beside the passkey store's
/// own rows (which carry no label). Prefix chosen not to collide with the
/// store's `pk_*` keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasskeyMeta {
    passkeys: Vec<MemberPasskey>,
}

/// A member's portal passkey: the stored row, as `GET /v1/member/passkeys`
/// lists it (with [`ListedMemberPasskey`]).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MemberPortalPasskeyRow)]
pub struct MemberPasskey {
    pub credential_id: String,
    pub label: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub registered_at: SystemTime,
}

fn meta_key(did: &str) -> String {
    format!("member_meta:{did}")
}

async fn load_meta(state: &AppState, did: &str) -> Result<PasskeyMeta, AppError> {
    Ok(state
        .member_passkey_ks
        .get::<PasskeyMeta>(meta_key(did))
        .await?
        .unwrap_or_default())
}

fn require_webauthn(state: &AppState) -> Result<&vti_passkey::RelyingParty, AppError> {
    state
        .webauthn
        .as_deref()
        .ok_or_else(|| AppError::Authentication("passkeys are not configured on this VTC".into()))
}

async fn audit_passkey(
    state: &AppState,
    did: &str,
    stage: &str,
    credential_id: &str,
    label: Option<String>,
) -> Result<(), AppError> {
    let Some(writer) = state.audit_writer.as_ref() else {
        warn!(%did, stage, "audit writer not configured; member passkey change not audited");
        return Ok(());
    };
    writer
        .write(
            did,
            None,
            AuditEvent::MemberPasskeyChanged(MemberPasskeyData {
                stage: stage.into(),
                subject: did.into(),
                credential_id: credential_id.into(),
                label,
            }),
        )
        .await?;
    Ok(())
}

/// `GET /v1/member/passkeys` — the caller's own portal passkeys.
pub async fn list_passkeys(
    auth: MemberAuth,
    State(state): State<AppState>,
) -> Result<Json<Vec<ListedMemberPasskey>>, AppError> {
    let held = get_passkey_user_by_did(&state.member_passkey_ks, &auth.did)
        .await?
        .map(|u| u.credentials)
        .unwrap_or_default();
    let cfg = state.config.read().await.webauthn.attestation.clone();
    let requirement = crate::webauthn::RoleRequirement::new(
        &cfg,
        crate::config::PasskeyRole::Member,
        state.webauthn.as_deref(),
    );
    let required = requirement.requirement.is_required();
    let listed = load_meta(&state, &auth.did)
        .await?
        .passkeys
        .into_iter()
        .map(|passkey| {
            let held = held
                .iter()
                .find(|p| hex::encode(p.cred_id().as_slice()) == passkey.credential_id);
            ListedMemberPasskey {
                attestation: held.and_then(|p| p.attestation_info()),
                meets_requirement: required
                    .then(|| held.is_some_and(|p| requirement.check(p).is_ok())),
                passkey,
            }
        })
        .collect();
    Ok(Json(listed))
}

/// A member's passkey as `GET /v1/member/passkeys` lists it: the stored
/// [`MemberPasskey`] and, when its registration recorded one, what was
/// established about its attestation.
///
/// A component of the OpenAPI document although the route is outside it, so
/// the member portal reads its passkeys with a generated type.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = MemberPortalPasskey)]
pub struct ListedMemberPasskey {
    #[serde(flatten)]
    pub passkey: MemberPasskey,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<crate::passkey_attestation::PasskeyAttestation>)]
    pub attestation: Option<vti_passkey::AttestationInfo>,
    /// Whether it meets `[webauthn.attestation.require] member` now; absent
    /// when nothing is required. A passkey that does not cannot sign in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meets_requirement: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterStartResponse {
    pub registration_id: String,
    /// For `navigator.credentials.create({ publicKey: … })`.
    pub options: vti_passkey::webauthn::PublicKeyCredentialCreationOptions,
}

/// `POST /v1/member/passkeys/register/start` — wallet-proven sessions only
/// ([`MemberAuth::require_proved_did`]).
pub async fn register_start(
    auth: MemberAuth,
    State(state): State<AppState>,
) -> Result<Json<RegisterStartResponse>, AppError> {
    auth.require_proved_did()?;
    let webauthn = require_webauthn(&state)?;
    let existing = get_passkey_user_by_did(&state.member_passkey_ks, &auth.did).await?;
    let (user_uuid, exclude) = match &existing {
        Some(u) => (
            u.user_uuid,
            Some(u.credentials.iter().map(|p| p.cred_id().clone()).collect()),
        ),
        None => (Uuid::new_v4(), None),
    };
    let name = vti_passkey::AuthenticatorName::for_did(&auth.did);
    let conveyance = state
        .config
        .read()
        .await
        .webauthn
        .attestation
        .conveyance(crate::config::PasskeyRole::Member);
    let (options, reg_state) = crate::webauthn::start_passkey_registration(
        webauthn, user_uuid, &name, exclude, conveyance,
    )?;
    let registration_id = Uuid::new_v4().to_string();
    store_registration_state(
        &state.member_passkey_ks,
        &registration_id,
        Some(&auth.did),
        &reg_state,
    )
    .await?;
    // Pin the ceremony to its subject and user handle so finish cannot be
    // completed by another member's session.
    store_pending(
        &state.member_passkey_ks,
        format!("{MEMBER_REG_PREFIX}{registration_id}"),
        &(auth.did.clone(), user_uuid),
    )
    .await?;
    Ok(Json(RegisterStartResponse {
        registration_id,
        options: options.public_key,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterFinishRequest {
    pub registration_id: String,
    pub credential: vti_passkey::webauthn::RegisterPublicKeyCredential,
    #[serde(default)]
    pub label: Option<String>,
}

/// `POST /v1/member/passkeys/register/finish`.
pub async fn register_finish(
    auth: MemberAuth,
    State(state): State<AppState>,
    Json(req): Json<RegisterFinishRequest>,
) -> Result<(StatusCode, Json<MemberPasskey>), AppError> {
    auth.require_proved_did()?;
    let webauthn = require_webauthn(&state)?;
    let label = req
        .label
        .map(|l| l.trim().chars().take(PASSKEY_LABEL_MAX).collect::<String>())
        .filter(|l| !l.is_empty());

    let pin_key = format!("{MEMBER_REG_PREFIX}{}", req.registration_id);
    let pinned: Option<(String, Uuid)> =
        get_pending(&state.member_passkey_ks, pin_key.clone()).await?;
    let Some((pinned_did, user_uuid)) = pinned else {
        return Err(AppError::Unauthorized("no registration in progress".into()));
    };
    if pinned_did != auth.did {
        return Err(AppError::Forbidden(
            "this registration belongs to another session".into(),
        ));
    }
    state.member_passkey_ks.remove(pin_key).await?;
    // Taken atomically by the finish: the ceremony finishes at most once.
    let passkey = match finish_registration(
        webauthn,
        &state.member_passkey_ks,
        &req.registration_id,
        &req.credential,
    )
    .await
    {
        Ok(p) => p,
        Err(CeremonyFailure::Rejected { error, .. }) => {
            return Err(AppError::Authentication(format!(
                "passkey registration failed: {error}"
            )));
        }
        Err(CeremonyFailure::Store(e)) => return Err(e),
        Err(_) => return Err(AppError::Unauthorized("no registration in progress".into())),
    };
    // WebAuthn L3 §7.1 step 26: one credential id, one credential.
    if crate::webauthn::credential_id_taken(&state, &passkey).await? {
        return Err(AppError::Conflict(
            "that credential is already registered with this community".into(),
        ));
    }
    // `[webauthn.attestation.require] member` (the `MemberAuth` extractor
    // has already required an active member).
    crate::webauthn::passkey_meets_requirement(
        &state,
        crate::config::PasskeyRole::Member,
        &passkey,
        &auth.did,
        "register",
    )
    .await
    .map_err(AppError::Forbidden)?;
    let credential_id = hex::encode(<_ as AsRef<[u8]>>::as_ref(passkey.cred_id()));

    let mut user = get_passkey_user_by_did(&state.member_passkey_ks, &auth.did)
        .await?
        .unwrap_or_else(|| PasskeyUser {
            user_uuid,
            did: auth.did.clone(),
            display_name: auth.did.clone(),
            credentials: Vec::new(),
        });
    user.credentials.push(passkey);
    store_passkey_user(&state.member_passkey_ks, &user).await?;
    store_credential_mapping(&state.member_passkey_ks, &credential_id, user.user_uuid).await?;

    let entry = MemberPasskey {
        credential_id: credential_id.clone(),
        label: label.clone(),
        registered_at: SystemTime::now(),
    };
    let mut meta = load_meta(&state, &auth.did).await?;
    meta.passkeys.push(entry.clone());
    state
        .member_passkey_ks
        .insert(meta_key(&auth.did), &meta)
        .await?;

    audit_passkey(&state, &auth.did, "registered", &credential_id, label).await?;
    info!(did = %auth.did, %credential_id, "member portal passkey registered");
    Ok((StatusCode::OK, Json(entry)))
}

/// `DELETE /v1/member/passkeys/{credential_id}` — wallet-proven sessions only.
pub async fn remove_passkey(
    auth: MemberAuth,
    State(state): State<AppState>,
    Path(credential_id): Path<String>,
) -> Result<StatusCode, AppError> {
    auth.require_proved_did()?;
    let mut meta = load_meta(&state, &auth.did).await?;
    let before = meta.passkeys.len();
    meta.passkeys.retain(|p| p.credential_id != credential_id);
    if meta.passkeys.len() == before {
        return Err(AppError::NotFound("no such passkey".into()));
    }
    if let Some(mut user) = get_passkey_user_by_did(&state.member_passkey_ks, &auth.did).await? {
        user.credentials
            .retain(|p| hex::encode(<_ as AsRef<[u8]>>::as_ref(p.cred_id())) != credential_id);
        store_passkey_user(&state.member_passkey_ks, &user).await?;
    }
    state
        .member_passkey_ks
        .remove(format!("pk_cred:{credential_id}"))
        .await?;
    state
        .member_passkey_ks
        .insert(meta_key(&auth.did), &meta)
        .await?;
    audit_passkey(&state, &auth.did, "removed", &credential_id, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ── Passkey sign-in ─────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyLoginStartResponse {
    pub auth_id: String,
    /// For `navigator.credentials.get({ publicKey: … })`.
    pub options: vti_passkey::webauthn::PublicKeyCredentialRequestOptions,
}

/// `POST /v1/member/passkey-login/start` — a discoverable challenge across
/// portal passkeys only. Unauthenticated: the assertion is the proof.
pub async fn passkey_login_start(
    State(state): State<AppState>,
) -> Result<Json<PasskeyLoginStartResponse>, AppError> {
    let webauthn = require_webauthn(&state)?;
    let passkeys = get_all_passkeys(&state.member_passkey_ks).await?;
    if passkeys.is_empty() {
        return Err(AppError::Authentication(
            "no member has added a passkey yet — sign in with your wallet first".into(),
        ));
    }
    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(format!("webauthn auth start failed: {e}")))?;
    let auth_id = Uuid::new_v4().to_string();
    store_auth_state(&state.member_passkey_ks, &auth_id, None, &auth_state).await?;
    Ok(Json(PasskeyLoginStartResponse {
        auth_id,
        options: rcr.public_key,
    }))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyLoginFinishRequest {
    pub auth_id: String,
    pub credential: vti_passkey::webauthn::PublicKeyCredential,
}

/// `POST /v1/member/passkey-login/finish` — verify, re-check active
/// membership, mint a member session (`aal2`), set the portal cookies.
pub async fn passkey_login_finish(
    State(state): State<AppState>,
    Json(req): Json<PasskeyLoginFinishRequest>,
) -> Result<Response, AppError> {
    let webauthn = require_webauthn(&state)?;
    let result = match finish_authentication(
        webauthn,
        &state.member_passkey_ks,
        &req.auth_id,
        &req.credential,
    )
    .await
    {
        Ok(r) => r,
        Err(CeremonyFailure::Rejected { error, .. }) => {
            warn!(error = %error, "member passkey authentication failed");
            return Err(AppError::Authentication("passkey sign-in failed".into()));
        }
        Err(CeremonyFailure::Store(e)) => return Err(e),
        Err(_) => {
            return Err(AppError::Authentication(
                "sign-in expired; try again".into(),
            ));
        }
    };
    let cred_id = hex::encode(result.cred_id());
    let mut user = get_passkey_user_by_cred(&state.member_passkey_ks, &cred_id)
        .await?
        .ok_or_else(|| AppError::Authentication("passkey not recognised".into()))?;
    for c in &mut user.credentials {
        c.update_credential(&result);
    }
    store_passkey_user(&state.member_passkey_ks, &user).await?;

    // The passkey proves who; membership is decided now, not at enrolment.
    require_active_member(&state, &user.did).await?;

    // `[webauthn.attestation.require] member`, re-checked at every sign-in —
    // after membership, so a non-member never learns the configured level.
    let used = user
        .credentials
        .iter()
        .find(|c| hex::encode(c.cred_id().as_slice()) == cred_id)
        .ok_or_else(|| AppError::Authentication("passkey not recognised".into()))?;
    crate::webauthn::passkey_meets_requirement(
        &state,
        crate::config::PasskeyRole::Member,
        used,
        &user.did,
        "signIn",
    )
    .await
    .map_err(AppError::Forbidden)?;

    let backend = MemberAuthBackend::from_state(&state).await?;
    let session_id = Uuid::new_v4().to_string();
    let amr = vec!["passkey".to_string()];
    let acr = "aal2".to_string();
    let minted = vti_common::auth::handlers::mint_session_tokens(
        &backend,
        &user.did,
        &session_id,
        &crate::acl::Role::Reader,
        &[],
        &amr,
        &acr,
        false,
    )
    .await?;
    store_session(
        &state.member_sessions_ks,
        &Session {
            session_id: session_id.clone(),
            did: user.did.clone(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: minted.issued_at,
            last_seen: minted.issued_at,
            refresh_token: Some(minted.refresh_token.clone()),
            refresh_expires_at: Some(minted.refresh_expires_at),
            tee_attested: false,
            amr,
            acr,
            acr_expires_at: None,
            token_id: Some(minted.token_id.clone()),
            session_pubkey_b58btc: None,
            not_after: None,
        },
    )
    .await?;
    store_refresh_index(
        &state.member_sessions_ks,
        &minted.refresh_token,
        &session_id,
    )
    .await?;
    info!(did = %user.did, %session_id, "member portal sign-in (passkey)");

    let access_max_age = minted.access_expires_at.saturating_sub(now_epoch()).max(1);
    let refresh_max_age = minted.refresh_expires_at.saturating_sub(now_epoch()).max(1);
    let mut response = Json(MemberSessionResponse {
        session_id,
        subject: user.did.clone(),
        expires_at: minted.access_expires_at,
    })
    .into_response();
    cookies::append(
        response.headers_mut(),
        [
            cookies::session_cookie(&minted.access_token, access_max_age),
            cookies::refresh_cookie(&minted.refresh_token, refresh_max_age),
            cookies::csrf_cookie(&cookies::new_csrf(), refresh_max_age),
        ],
    )?;
    Ok(response)
}
