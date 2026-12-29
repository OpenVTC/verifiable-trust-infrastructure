//! Passkey-login REST routes.
//!
//! `POST /auth/challenge`, `POST /auth/` (authenticate) and
//! `POST /auth/refresh` used to live here. They are pre-session Trust-Task
//! operations now — `auth/challenge/0.1`, `auth/authenticate/{0.3,0.4}` and
//! `auth/refresh/0.2` — served on `/trust-tasks` by a family-owned dispatch
//! (`trust_tasks::auth::owns` / `dispatch_pre_session`) that runs ahead of the
//! ACL-gated pipeline, exactly like every other Trust Task and over every
//! transport (REST, DIDComm, TSP), rather than on a dedicated unauth REST
//! route reachable only over HTTPS.
//!
//! Passkey login stays REST: it is a WebAuthn ceremony driven from a browser
//! that holds only the bearer token `passkey-login` issues and no DID key
//! with which to sign a Trust Task — the same reason the passkey-VM
//! enrolment routes are the WebAuthn exception in `deprecation::REST_EXCEPTIONS`.

use axum::Json;
use axum::extract::State;
use uuid::Uuid;

use vta_sdk::protocols::auth::AuthenticateResponse;

use vti_common::auth::{AuthBackend, AuthError};

use crate::audit::audit;
use crate::auth::VtaAuthBackend;
use crate::auth::session::{Session, SessionState, get_session, now_epoch, store_session};
use crate::error::AppError;
use crate::server::AppState;
use tracing::{info, warn};

// The session routes that sat here — `GET /auth/sessions`,
// `DELETE /auth/sessions/{session_id}` and `DELETE /auth/sessions?did=` — are
// Trust Tasks now, over every transport: `auth/sessions/list/0.1` (the caller's
// own sessions) and `auth/revoke-session/0.2` (one session, all of the caller's,
// or every session of a `subject` the caller may manage — VTI-SES-043,
// VTI-ACL-050). See `trust_tasks::auth`.

// ---------- Passkey login ----------
//
// Per the trust-task migration registry these correspond to:
//   - vta/auth/passkey-login-start/1.0
//   - vta/auth/passkey-login-finish/1.0
//
// They are UNAUTHENTICATED (the user has no session yet) — mounted on the
// same unauth router branch as the pre-session auth family. WebAuthn ceremony,
// not a Trust-Task envelope: see the module doc.

use base64::Engine as _;
use base64::engine::general_purpose;
use vta_sdk::protocols::passkey_login::{
    PasskeyLoginFinishRequest, PasskeyLoginStartRequest, PasskeyLoginStartResponse,
};

use crate::operations::passkey_login::{
    VtaVmResolver, enumerate_passkey_vms, verify_passkey_login,
};
use vti_webauthn::VmResolver as _;

/// POST /auth/passkey-login/start — issue a passkey-bound challenge. Auth: unauthenticated.
#[utoipa::path(
    post, path = "/auth/passkey-login/start", tag = "auth",
    request_body = PasskeyLoginStartRequest,
    responses(
        (status = 200, description = "Passkey login challenge", body = PasskeyLoginStartResponse),
        (status = 403, description = "WebAuthn service disabled or DID method not allowed"),
    ),
)]
pub async fn passkey_login_start(
    State(state): State<AppState>,
    Json(req): Json<PasskeyLoginStartRequest>,
) -> Result<Json<PasskeyLoginStartResponse>, AppError> {
    // Runtime gate: WebAuthn-RP service must be advertised.
    // Returns 403 with a clear message when the service is off so a
    // misconfigured demo doesn't spend operator time on
    // "why isn't login working".
    if !state.config.read().await.services.webauthn {
        return Err(AppError::Forbidden(
            "WebAuthn service is disabled on this VTA.".into(),
        ));
    }

    // The DID-method and enrolment hooks of `auth/challenge`. Enrolment decides
    // only whether the session is stored, never the reply, so the route cannot
    // be used to probe the ACL (VTI-SES-007).
    let backend = VtaAuthBackend::from_state(&state).await?;
    backend.validate_did(&req.did).await?;
    let enrolled = backend.has_effective_entry(&req.did).await;

    // Mint challenge.
    let session_id = Uuid::new_v4().to_string();
    let mut challenge_bytes = [0u8; 32];
    rand::fill(&mut challenge_bytes);
    let challenge = hex::encode(challenge_bytes);

    // Pending session — same shape as the legacy auth challenge so existing
    // JWT-mint plumbing in `passkey_login_finish` can consume it.
    let session = Session {
        session_id: session_id.clone(),
        did: req.did.clone(),
        challenge: challenge.clone(),
        state: SessionState::ChallengeSent,
        created_at: now_epoch(),
        last_seen: now_epoch(),
        refresh_token: None,
        refresh_expires_at: None,
        tee_attested: false,
        // AAL is unknown at challenge time. passkey_login_finish sets
        // it to amr=["passkey"], acr="aal2" when the assertion verifies
        // and the session transitions to Authenticated.
        amr: Vec::new(),
        acr: String::new(),
        acr_expires_at: None,
        token_id: None,
        session_pubkey_b58btc: None,
        not_after: None,
    };
    if enrolled {
        store_session(&state.sessions_ks, &session).await?;
        info!(did = %req.did, session_id = %session_id, "passkey login challenge issued");
        audit!(
            "auth.passkey_login_start",
            actor = &req.did,
            resource = &session_id,
            outcome = "success"
        );
    } else {
        warn!(
            did = %req.did,
            "passkey login challenge requested for a subject with no effective ACL entry — \
             answered with an unusable challenge, nothing persisted"
        );
    }

    // Enumerate the DID's passkey VMs to populate allowCredentials.
    // v0.1 returns empty; browsers fall back to discoverable credentials.
    // The list is part of the reply, so it must not depend on `enrolled`.
    let allow_credentials = match state.did_resolver.clone() {
        Some(resolver) => {
            let vta_resolver = VtaVmResolver::new(resolver);
            enumerate_passkey_vms(&vta_resolver, &req.did)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|vm| general_purpose::URL_SAFE_NO_PAD.encode(vm.credential_id))
                .collect()
        }
        None => Vec::new(),
    };

    Ok(Json(PasskeyLoginStartResponse {
        session_id,
        challenge,
        allow_credentials,
    }))
}

/// POST /auth/passkey-login/finish — verify the WebAuthn assertion and issue tokens. Auth: unauthenticated.
#[utoipa::path(
    post, path = "/auth/passkey-login/finish", tag = "auth",
    request_body = PasskeyLoginFinishRequest,
    responses(
        (status = 200, description = "Access + refresh tokens", body = AuthenticateResponse),
        (status = 401, description = "Authentication failed"),
        (status = 403, description = "WebAuthn service disabled"),
    ),
)]
pub async fn passkey_login_finish(
    State(state): State<AppState>,
    Json(req): Json<PasskeyLoginFinishRequest>,
) -> Result<Json<AuthenticateResponse>, AppError> {
    // Runtime gate (mirrors `passkey_login_start`).
    if !state.config.read().await.services.webauthn {
        return Err(AppError::Forbidden(
            "WebAuthn service is disabled on this VTA.".into(),
        ));
    }

    let did_resolver = state
        .did_resolver
        .clone()
        .ok_or_else(|| AppError::Authentication("DID resolver not configured".into()))?;

    // Read before the session lookup, so a misconfiguration answers every
    // caller alike.
    let public_url = state.config.read().await.public_url.clone();
    let public_url =
        public_url.ok_or_else(|| AppError::Config("public_url not configured".into()))?;
    let config = vti_webauthn::VerifierConfig::from_public_url(&public_url, true)
        .map_err(|e| AppError::Config(format!("invalid public_url: {e}")))?;

    // One reply for every failure reachable without the passkey, so this step
    // does not disclose what `passkey_login_start` withholds (VTI-SES-007).
    let refuse = |reason: &str| {
        warn!(session_id = %req.session_id, reason, "passkey login rejected");
        AppError::Authentication("authentication failed".into())
    };

    // Resolve the claimed verification method before anything can tell an
    // enrolled subject's session from a missing one. Verifying an enrolled
    // subject's assertion resolves its DID; a missing session (an unenrolled
    // subject, `passkey_login_start`) would otherwise fail without that
    // round trip, and the difference, a network fetch for a DID not in the
    // cache, is a timing answer to the question VTI-SES-007 withholds. Done
    // first and unconditionally, so every path (missing, replayed or expired
    // session, malformed assertion) pays it alike; the verification below
    // then reads the DID from the resolver's cache. The outcome is not used
    // here: a failure surfaces, as the one refusal, from the verification.
    let resolver = VtaVmResolver::new(did_resolver);
    let _ = resolver.resolve_vm(&req.verification_method).await;

    // 1. Look up pending session.
    let session = get_session(&state.sessions_ks, &req.session_id)
        .await?
        // Any caller can provoke this one, so it is logged at debug by the
        // shared mapping, which also supplies the message `refuse` matches.
        .ok_or(AuthError::SessionNotFound)?;
    if session.state != SessionState::ChallengeSent {
        return Err(refuse("session replay"));
    }

    // 2. Challenge TTL — gate early so we don't burn a crypto verify on an
    //    expired challenge. (The canonical handler re-checks it too.)
    let challenge_ttl = state.config.read().await.auth.challenge_ttl;
    if now_epoch().saturating_sub(session.created_at) > challenge_ttl {
        return Err(refuse("challenge expired"));
    }

    // 3. Build AssertionPayload.
    let decode = |s: &str, what: &'static str| {
        general_purpose::URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .or_else(|_| general_purpose::URL_SAFE.decode(s.as_bytes()))
            .map_err(|_| refuse(&format!("{what} is not valid base64url")))
    };
    let assertion = vti_webauthn::AssertionPayload {
        credential_id: decode(&req.credential_id, "credential_id")?,
        authenticator_data: decode(&req.authenticator_data, "authenticator_data")?,
        client_data_json: decode(&req.client_data_json, "client_data_json")?,
        signature: decode(&req.signature, "signature")?,
        verification_method: req.verification_method.clone(),
    };

    // 4. Sanity-check that the assertion is against the DID this
    //    session was issued for — defence in depth before crypto.
    let claimed_did = req
        .verification_method
        .split_once('#')
        .map(|(did, _frag)| did)
        .unwrap_or(&req.verification_method);
    if claimed_did != session.did {
        return Err(refuse(&format!(
            "verification_method DID {claimed_did:?} does not match session DID {}",
            session.did
        )));
    }

    // 5. Verify the assertion.
    let _verified =
        verify_passkey_login(&assertion, session.challenge.as_bytes(), &resolver, &config)
            .await
            .map_err(|e| refuse(&format!("assertion verification failed: {e}")))?;
    resolver
        .require_enrolled(&req.verification_method, &assertion.credential_id)
        .await
        .map_err(|e| refuse(&e.to_string()))?;

    // 5a. `[webauthn.require]`: the verification method that answered must
    //     meet the requirement for the subject's role, re-checked now. Told
    //     only to a caller who has just proved possession of the passkey.
    crate::operations::passkey_requirement::passkey_vm_meets_requirement(
        &crate::operations::passkey_requirement::PasskeyRequirementDeps::of(&state).await,
        &session.did,
        &req.verification_method,
        "signIn",
    )
    .await
    .map_err(AppError::Forbidden)?;

    // 6. Mint tokens through the single canonical authenticate path
    //    (`handle_authenticate_with_aal`) rather than re-deriving the
    //    session/JWT/refresh-token logic here (P1.4). The one factor proven
    //    here is the passkey: `passkey_login_start` takes a bare `did` and
    //    stores a session only if it is in the ACL — no DID-key signature is
    //    asked for on this path — and this WebAuthn assertion proves possession
    //    of a passkey VM of that DID, with user verification required. So we issue
    //    `amr=["passkey"]` (#2620): `amr` names the methods actually
    //    exercised, and a policy reading it must not see a DID-key proof that
    //    never happened. `acr="aal2"` stands on the user-verified passkey
    //    (a multi-factor authenticator by itself). The challenge was already
    //    verified cryptographically above (step 5), so we pass the session's
    //    own challenge for the handler's constant-time match. Routing through
    //    the handler also applies the acr-correct (shortened) aal2 access-token
    //    TTL, which the bespoke mint here did not.
    let backend = VtaAuthBackend::from_state(&state).await?;
    let resp = vti_common::auth::handlers::handle_authenticate_with_aal(
        &backend,
        vti_common::auth::AuthenticateInput {
            session_id: session.session_id.clone(),
            challenge: session.challenge.clone(),
            signer_did: session.did.clone(),
            created_time: None,
            session_pubkey_b58btc: None,
            audience: vti_common::auth::AudienceBinding::Transport,
        },
        vec!["passkey".to_string()],
        "aal2".to_string(),
    )
    .await?;

    info!(did = %session.did, session_id = %session.session_id, "passkey login successful");
    audit!(
        "auth.passkey_login_finish",
        actor = &session.did,
        resource = &session.session_id,
        outcome = "success"
    );
    // The macro is a log line only; a sign-in has to be in the queryable trail
    // too (SEC-4254 VTI-B096). Only the success is persisted: it is reachable
    // only with the passkey, so a caller cannot use it to grow the audit store.
    // Refusals and `start` stay in tracing — both are reachable without any
    // credential, and a durable row per attempt would be an unauthenticated
    // write amplifier.
    crate::audit::record_best_effort(
        &state.audit_sink,
        "auth.passkey_login_finish",
        &session.did,
        Some(&session.session_id),
        "success",
        Some("rest"),
        None,
    )
    .await;

    Ok(Json(resp))
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use crate::auth::session::get_session;
    use crate::test_support::{SoftAuthenticator, build_test_app, did_for_seed};

    async fn post(app: &axum::Router, path: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .uri(path)
            .method("POST")
            .header("content-type", "application/json")
            .header("x-forwarded-for", "192.0.2.1")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).expect("JSON body"))
    }

    /// The claimed verification method is resolved before the session is
    /// looked up, so a missing session (an unenrolled subject) pays the same
    /// resolution an enrolled subject's verification does, and the time
    /// `finish` takes does not tell the two apart (VTI-SES-007).
    #[tokio::test]
    async fn vti_ses_007_finish_resolves_before_it_looks_up_the_session() {
        let (app, ctx) = build_test_app().await;
        {
            let mut cfg = ctx.state.config.write().await;
            cfg.services.webauthn = true;
            cfg.public_url = Some("https://vta.test".into());
        }
        let resolver = ctx.state.did_resolver.clone().expect("resolver configured");
        let (did, _) = did_for_seed(43);
        resolver.remove(&did).await;

        let (status, body) = post(
            &app,
            "/auth/passkey-login/finish",
            json!({
                "sessionId": "00000000-0000-4000-8000-000000000000",
                "credentialId": "AA",
                "authenticatorData": "AA",
                "clientDataJSON": "AA",
                "signature": "AA",
                "verificationMethod": format!("{did}#passkey-x"),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(
            resolver.remove(&did).await.is_some(),
            "the claimed DID was resolved although no session exists"
        );
    }

    /// An enrolled DID and a stranger, each holding a valid passkey: neither
    /// step tells them apart without the passkey, and only the enrolled one
    /// signs in with it.
    #[tokio::test]
    async fn vti_ses_007_passkey_login_does_not_disclose_enrolment() {
        const RP_ID: &str = "vta.test";
        const ORIGIN: &str = "https://vta.test";

        let (app, ctx) = build_test_app().await;
        {
            let mut cfg = ctx.state.config.write().await;
            cfg.services.webauthn = true;
            cfg.public_url = Some(ORIGIN.into());
        }
        let (enrolled, _) = did_for_seed(41);
        let (stranger, _) = did_for_seed(42);
        ctx.ensure_acl_entry(&enrolled, "admin", vec![]).await;
        let mut resolver = ctx.state.did_resolver.clone().expect("resolver configured");

        let mut seen = Vec::new();
        for (seed, did, is_enrolled) in [(0x71, &enrolled, true), (0x72, &stranger, false)] {
            let authenticator = SoftAuthenticator::new(seed);
            let vm = format!("{did}#{}", authenticator.enrolled_fragment());
            let doc = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": vm,
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase":
                        authenticator.register(RP_ID, ORIGIN, "unused").public_key_multibase,
                }],
                "authentication": [vm],
            });
            resolver
                .add_did_document(did, serde_json::from_value(doc).unwrap())
                .await;

            let (status, started) =
                post(&app, "/auth/passkey-login/start", json!({ "subject": did })).await;
            assert_eq!(status, StatusCode::OK, "{did}: {started}");
            let session_id = started["sessionId"].as_str().unwrap();
            let challenge = started["challenge"].as_str().unwrap();
            let stored = get_session(&ctx.sessions_ks, session_id).await.unwrap();
            assert_eq!(stored.is_some(), is_enrolled, "{did}");

            let finish = |assertion: crate::test_support::SoftAssertion| {
                post(
                    &app,
                    "/auth/passkey-login/finish",
                    json!({
                        "sessionId": session_id,
                        "credentialId": assertion.credential_id,
                        "authenticatorData": assertion.authenticator_data,
                        "clientDataJSON": assertion.client_data_json,
                        "signature": assertion.signature,
                        "verificationMethod": vm,
                    }),
                )
            };
            // Signed over the wrong challenge: what a caller without the
            // passkey for this challenge can send.
            let refused = finish(authenticator.assert(RP_ID, ORIGIN, "AA", true)).await;
            assert_eq!(refused.0, StatusCode::UNAUTHORIZED, "{did}: {}", refused.1);

            let mut keys: Vec<&String> = started.as_object().unwrap().keys().collect();
            keys.sort();
            seen.push((
                format!("{keys:?}"),
                challenge.len(),
                started["allowCredentials"].clone(),
                refused,
            ));

            let (status, finished) = finish(authenticator.assert(
                RP_ID,
                ORIGIN,
                &URL_SAFE_NO_PAD.encode(challenge),
                true,
            ))
            .await;
            assert_eq!(status == StatusCode::OK, is_enrolled, "{did}: {finished}");
            assert_eq!(
                finished["tokens"]["accessToken"].is_string(),
                is_enrolled,
                "{did}: {finished}"
            );
        }
        assert_eq!(seen[0], seen[1]);

        // SEC-4254 VTI-B096: the enrolled sign-in is a durable audit row, and
        // nothing the stranger (or the refused attempts) did is.
        let rows: Vec<String> = ctx
            .state
            .audit_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .into_iter()
            .map(|(_, v)| String::from_utf8_lossy(&v).into_owned())
            .filter(|r| r.contains("auth.passkey_login_finish"))
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(rows[0].contains(&enrolled), "{rows:?}");
        assert!(!rows[0].contains(&stranger), "{rows:?}");
    }

    /// `[webauthn.require]`: an administrator's passkey verification method
    /// with no attestation record (not enrolled at this VTA, so none was
    /// kept) does not meet `attested`, and signs in once the requirement is
    /// back at `any`. The refusal names the requirement, nothing else.
    #[tokio::test]
    async fn passkey_login_is_refused_below_the_roles_attestation_requirement() {
        const RP_ID: &str = "vta.test";
        const ORIGIN: &str = "https://vta.test";

        let (app, ctx) = build_test_app().await;
        {
            let mut cfg = ctx.state.config.write().await;
            cfg.services.webauthn = true;
            cfg.public_url = Some(ORIGIN.into());
            cfg.webauthn.require = toml::from_str("admin = \"attested\"").unwrap();
        }
        let (did, _) = did_for_seed(44);
        ctx.ensure_acl_entry(&did, "admin", vec![]).await;
        let mut resolver = ctx.state.did_resolver.clone().expect("resolver configured");
        let authenticator = SoftAuthenticator::new(0x73);
        let vm = format!("{did}#{}", authenticator.enrolled_fragment());
        let doc = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": vm, "type": "Multikey", "controller": did,
                "publicKeyMultibase":
                    authenticator.register(RP_ID, ORIGIN, "unused").public_key_multibase,
            }],
            "authentication": [vm],
        });
        resolver
            .add_did_document(&did, serde_json::from_value(doc).unwrap())
            .await;

        let sign_in = || async {
            let (status, started) =
                post(&app, "/auth/passkey-login/start", json!({ "subject": did })).await;
            assert_eq!(status, StatusCode::OK, "{started}");
            let challenge = started["challenge"].as_str().unwrap();
            let a = authenticator.assert(RP_ID, ORIGIN, &URL_SAFE_NO_PAD.encode(challenge), true);
            post(
                &app,
                "/auth/passkey-login/finish",
                json!({
                    "sessionId": started["sessionId"],
                    "credentialId": a.credential_id,
                    "authenticatorData": a.authenticator_data,
                    "clientDataJSON": a.client_data_json,
                    "signature": a.signature,
                    "verificationMethod": vm,
                }),
            )
            .await
        };
        let (status, body) = sign_in().await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body.to_string().contains(
                "does not meet the attestation requirement for admin passkeys (attested)"
            ),
            "{body}"
        );
        assert!(body["tokens"].is_null(), "{body}");

        ctx.state.config.write().await.webauthn.require = Default::default();
        let (status, body) = sign_in().await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A test attestation PKI: a root, and a packed-profile attestation
    /// certificate under it (WebAuthn L3 §8.2.1; no AAGUID extension).
    #[cfg(feature = "webvh")]
    struct AttestationCa {
        root_der: Vec<u8>,
        leaf_der: Vec<u8>,
        leaf_key: rcgen::KeyPair,
    }

    #[cfg(feature = "webvh")]
    impl AttestationCa {
        fn new() -> Self {
            use rcgen::{
                BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer,
                KeyPair, KeyUsagePurpose,
            };
            let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut root = CertificateParams::default();
            root.distinguished_name = DistinguishedName::new();
            root.distinguished_name
                .push(DnType::CommonName, "Corporate Root");
            root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            root.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let root_der = root.self_signed(&root_key).unwrap().der().to_vec();
            let issuer = Issuer::new(root, root_key);
            let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut leaf = CertificateParams::default();
            leaf.distinguished_name = DistinguishedName::new();
            leaf.distinguished_name.push(DnType::CountryName, "SE");
            leaf.distinguished_name
                .push(DnType::OrganizationName, "Test Authenticators");
            leaf.distinguished_name
                .push(DnType::OrganizationalUnitName, "Authenticator Attestation");
            leaf.distinguished_name
                .push(DnType::CommonName, "Corporate Key");
            leaf.is_ca = IsCa::ExplicitNoCa;
            let leaf_der = leaf.signed_by(&leaf_key, &issuer).unwrap().der().to_vec();
            Self {
                root_der,
                leaf_der,
                leaf_key,
            }
        }

        fn trust_store(&self) -> std::sync::Arc<vti_passkey::AttestationTrustStore> {
            let root =
                vti_passkey::webauthn::ConfiguredRoot::from_der(self.root_der.clone(), None, &[])
                    .unwrap();
            std::sync::Arc::new(vti_passkey::AttestationTrustStore::new(false, vec![root]))
        }

        /// `reg`'s `none` attestation object, re-made as a packed full
        /// attestation by this CA's attestation certificate.
        fn packed(&self, reg: &crate::test_support::SoftRegistration) -> String {
            use ciborium::value::Value as C;
            use sha2::{Digest, Sha256};
            let auth_data = URL_SAFE_NO_PAD.decode(&reg.authenticator_data).unwrap();
            let client_data = URL_SAFE_NO_PAD.decode(&reg.client_data_json).unwrap();
            let signed = [&auth_data[..], &Sha256::digest(&client_data)[..]].concat();
            // DER ECDSA, as X.509 and packed `sig` both carry it.
            let sig = rcgen::SigningKey::sign(&self.leaf_key, &signed).unwrap();
            let object = C::Map(vec![
                (C::Text("fmt".into()), C::Text("packed".into())),
                (
                    C::Text("attStmt".into()),
                    C::Map(vec![
                        (C::Text("alg".into()), C::Integer((-7).into())),
                        (C::Text("sig".into()), C::Bytes(sig)),
                        (
                            C::Text("x5c".into()),
                            C::Array(vec![C::Bytes(self.leaf_der.clone())]),
                        ),
                    ]),
                ),
                (C::Text("authData".into()), C::Bytes(auth_data)),
            ]);
            let mut out = Vec::new();
            ciborium::ser::into_writer(&object, &mut out).unwrap();
            URL_SAFE_NO_PAD.encode(out)
        }
    }

    /// The passing case: a passkey verification method whose enrolment
    /// carried a packed attestation chaining to a configured root meets
    /// `configured` (and `attested`) and signs in; the same method under a
    /// trust store that no longer configures the root does not.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn passkey_login_accepts_a_passkey_attested_under_a_configured_root() {
        const RP_ID: &str = "vta.test";
        const ORIGIN: &str = "https://vta.test";

        let ca = AttestationCa::new();
        let (app, ctx) =
            crate::test_support::build_test_app_with(crate::test_support::TestAppOptions {
                attestation_trust: Some(ca.trust_store()),
                ..Default::default()
            })
            .await;
        {
            let mut cfg = ctx.state.config.write().await;
            cfg.services.webauthn = true;
            cfg.public_url = Some(ORIGIN.into());
            cfg.webauthn.require = toml::from_str("admin = \"configured\"").unwrap();
        }
        let (did, _) = did_for_seed(45);
        ctx.ensure_acl_entry(&did, "admin", vec![]).await;
        let authenticator = SoftAuthenticator::new(0x74);
        let vm = format!("{did}#{}", authenticator.enrolled_fragment());

        // The enrolment ceremony's registration, verified by a relying party
        // trusting the CA's root — what `passkey_vms` records for the method.
        let rp = vti_passkey::build_webauthn_with_trust(ORIGIN, Some(ca.trust_store())).unwrap();
        let (ccr, reg_state) = vti_passkey::start_passkey_registration(
            &rp,
            uuid::Uuid::new_v4(),
            &vti_passkey::AuthenticatorName::for_did(&did),
            None,
        )
        .unwrap();
        let challenge = URL_SAFE_NO_PAD.encode(ccr.public_key.challenge.as_slice());
        let reg = authenticator.register(RP_ID, ORIGIN, &challenge);
        let credential: vti_passkey::RegisterPublicKeyCredential = serde_json::from_value(json!({
            "id": reg.credential_id,
            "rawId": reg.credential_id,
            "type": "public-key",
            "response": {
                "attestationObject": ca.packed(&reg),
                "clientDataJSON": reg.client_data_json,
            },
            "clientExtensionResults": {},
        }))
        .unwrap();
        let passkey = rp
            .finish_registration(
                vti_passkey::webauthn::ceremony::MemoryStore::taken(&reg_state),
                &credential,
            )
            .result
            .expect("the packed registration verifies");
        let info = passkey.attestation_info().expect("recorded").clone();
        assert_eq!(
            info.trust,
            vti_passkey::webauthn::AttestationTrust::Verified
        );
        ctx.state
            .passkey_vms_ks
            .insert(crate::operations::passkey_vms::attestation_key(&vm), &info)
            .await
            .unwrap();

        let mut resolver = ctx.state.did_resolver.clone().expect("resolver configured");
        let doc = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": vm, "type": "Multikey", "controller": did,
                "publicKeyMultibase": reg.public_key_multibase,
            }],
            "authentication": [vm],
        });
        resolver
            .add_did_document(&did, serde_json::from_value(doc).unwrap())
            .await;

        let sign_in = || async {
            let (status, started) =
                post(&app, "/auth/passkey-login/start", json!({ "subject": did })).await;
            assert_eq!(status, StatusCode::OK, "{started}");
            let challenge = started["challenge"].as_str().unwrap();
            let a = authenticator.assert(RP_ID, ORIGIN, &URL_SAFE_NO_PAD.encode(challenge), true);
            post(
                &app,
                "/auth/passkey-login/finish",
                json!({
                    "sessionId": started["sessionId"],
                    "credentialId": a.credential_id,
                    "authenticatorData": a.authenticator_data,
                    "clientDataJSON": a.client_data_json,
                    "signature": a.signature,
                    "verificationMethod": vm,
                }),
            )
            .await
        };
        let (status, body) = sign_in().await;
        assert_eq!(status, StatusCode::OK, "configured: {body}");
        ctx.state.config.write().await.webauthn.require =
            toml::from_str("admin = \"attested\"").unwrap();
        let (status, body) = sign_in().await;
        assert_eq!(status, StatusCode::OK, "attested: {body}");
        // `certified` needs FIDO metadata.
        ctx.state.config.write().await.webauthn.require =
            toml::from_str("admin = \"certified\"").unwrap();
        let (status, body) = sign_in().await;
        assert_eq!(status, StatusCode::FORBIDDEN, "certified: {body}");
    }

    /// Only an enrolled passkey signs in: a method named after the credential
    /// that answers, as every enrolment names it, or one the document binds to
    /// the `authenticator` role.
    /// Any other P-256 key under `authentication` may be held in software, and
    /// a sign-in with it is not a second factor.
    #[tokio::test]
    async fn passkey_login_takes_only_an_enrolled_passkey() {
        const RP_ID: &str = "vta.test";
        const ORIGIN: &str = "https://vta.test";
        let authenticator = SoftAuthenticator::new(0x76);
        let other = SoftAuthenticator::new(0x77);
        let (did, _) = did_for_seed(46);
        let enrolled = authenticator.enrolled_fragment();
        // A `did:key` of the same kind of key, which resolves without a host.
        let key = authenticator
            .register(RP_ID, ORIGIN, "unused")
            .public_key_multibase;
        let did_key = format!("did:key:{key}");

        let none = json!(null);
        let mut seen = Vec::new();
        let mut wrong = 0;
        for (case, fragment, answers, key_roles, accepted) in [
            (
                "enrolled",
                enrolled.as_str(),
                &authenticator,
                none.clone(),
                true,
            ),
            (
                "an ordinary key",
                "key-3",
                &authenticator,
                none.clone(),
                false,
            ),
            (
                "another name",
                "passkey-x",
                &authenticator,
                none.clone(),
                false,
            ),
            // Its key answers, for a credential other than the one enrolled.
            (
                "another credential",
                enrolled.as_str(),
                &other,
                none.clone(),
                false,
            ),
            (
                "bound to the authenticator role",
                "key-3",
                &authenticator,
                json!({ "authenticator": ["#key-3"] }),
                true,
            ),
            (
                "bound to another role",
                "key-3",
                &authenticator,
                json!({ "operational": ["#key-3"] }),
                false,
            ),
            ("did:key", key.as_str(), &authenticator, none.clone(), false),
        ] {
            let subject = if case == "did:key" { &did_key } else { &did };
            let vm = format!("{subject}#{fragment}");
            // An app of its own: the sign-in routes are rate limited.
            let (app, ctx) = build_test_app().await;
            {
                let mut cfg = ctx.state.config.write().await;
                cfg.services.webauthn = true;
                cfg.public_url = Some(ORIGIN.into());
            }
            ctx.ensure_acl_entry(subject, "admin", vec![]).await;
            if subject == &did {
                let mut doc = json!({
                    "@context": ["https://www.w3.org/ns/did/v1"],
                    "id": did,
                    "verificationMethod": [{
                        "id": vm, "type": "Multikey", "controller": did,
                        "publicKeyMultibase": key,
                    }],
                    "authentication": [vm],
                });
                if !key_roles.is_null() {
                    doc["keyRoles"] = key_roles;
                }
                let mut resolver = ctx.state.did_resolver.clone().expect("resolver configured");
                resolver
                    .add_did_document(&did, serde_json::from_value(doc).unwrap())
                    .await;
            }

            let (status, started) = post(
                &app,
                "/auth/passkey-login/start",
                json!({ "subject": subject }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{case}: {started}");
            let challenge = started["challenge"].as_str().unwrap();
            let a = authenticator.assert(RP_ID, ORIGIN, &URL_SAFE_NO_PAD.encode(challenge), true);
            let (status, body) = post(
                &app,
                "/auth/passkey-login/finish",
                json!({
                    "sessionId": started["sessionId"],
                    "credentialId": answers.assert(RP_ID, ORIGIN, "AA", true).credential_id,
                    "authenticatorData": a.authenticator_data,
                    "clientDataJSON": a.client_data_json,
                    "signature": a.signature,
                    "verificationMethod": vm,
                }),
            )
            .await;
            let expected = if accepted {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            };
            wrong += usize::from(status != expected);
            seen.push(format!("{case}: {status}"));
            assert_eq!(
                body["tokens"].is_object(),
                status == StatusCode::OK,
                "{case}: {body}"
            );
        }
        assert_eq!(wrong, 0, "{seen:#?}");
    }

    /// Only a key the subject lists under `authentication`, and does not mark
    /// as revoked or expired, signs it in.
    #[tokio::test]
    async fn passkey_login_takes_only_a_standing_authentication_key() {
        const RP_ID: &str = "vta.test";
        const ORIGIN: &str = "https://vta.test";
        let authenticator = SoftAuthenticator::new(0x75);
        let key = authenticator
            .register(RP_ID, ORIGIN, "unused")
            .public_key_multibase;
        let (did, _) = did_for_seed(45);
        let vm = format!("{did}#{}", authenticator.enrolled_fragment());

        let past = "2026-01-01T00:00:00Z";
        let later = "9999-01-01T00:00:00Z";
        let mut seen = Vec::new();
        let mut wrong = 0;
        for (case, listed_in, marks, accepted) in [
            ("standing", "authentication", json!({}), true),
            (
                "expires later",
                "authentication",
                json!({ "expires": later }),
                true,
            ),
            ("listed elsewhere", "assertionMethod", json!({}), false),
            ("listed nowhere", "", json!({}), false),
            (
                "revoked, listed nowhere",
                "",
                json!({ "revoked": past }),
                false,
            ),
            (
                "revoked, still listed",
                "authentication",
                json!({ "revoked": past }),
                false,
            ),
            (
                "expired, still listed",
                "authentication",
                json!({ "expires": past }),
                false,
            ),
            ("removed", "", json!(null), false),
        ] {
            // An app of its own: the sign-in routes are rate limited.
            let (app, ctx) = build_test_app().await;
            {
                let mut cfg = ctx.state.config.write().await;
                cfg.services.webauthn = true;
                cfg.public_url = Some(ORIGIN.into());
            }
            ctx.ensure_acl_entry(&did, "admin", vec![]).await;
            let mut resolver = ctx.state.did_resolver.clone().expect("resolver configured");
            let mut doc = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [],
            });
            if let Some(marks) = marks.as_object() {
                let mut method = json!({
                    "id": vm, "type": "Multikey", "controller": did, "publicKeyMultibase": key,
                });
                method.as_object_mut().unwrap().extend(marks.clone());
                doc["verificationMethod"] = json!([method]);
            }
            if !listed_in.is_empty() {
                doc[listed_in] = json!([vm]);
            }
            resolver
                .add_did_document(&did, serde_json::from_value(doc).unwrap())
                .await;

            let (status, started) =
                post(&app, "/auth/passkey-login/start", json!({ "subject": did })).await;
            assert_eq!(status, StatusCode::OK, "{case}: {started}");
            let challenge = started["challenge"].as_str().unwrap();
            let a = authenticator.assert(RP_ID, ORIGIN, &URL_SAFE_NO_PAD.encode(challenge), true);
            let (status, body) = post(
                &app,
                "/auth/passkey-login/finish",
                json!({
                    "sessionId": started["sessionId"],
                    "credentialId": a.credential_id,
                    "authenticatorData": a.authenticator_data,
                    "clientDataJSON": a.client_data_json,
                    "signature": a.signature,
                    "verificationMethod": vm,
                }),
            )
            .await;
            let expected = if accepted {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            };
            wrong += usize::from(status != expected);
            seen.push(format!("{case}: {status}"));
            assert_eq!(
                body["tokens"].is_object(),
                status == StatusCode::OK,
                "{case}: {body}"
            );
        }
        assert_eq!(wrong, 0, "{seen:#?}");
    }
}
