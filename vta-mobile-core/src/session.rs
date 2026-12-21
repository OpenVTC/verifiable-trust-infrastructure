//! VTA authentication, expressed as `auth/<task>` Trust Tasks.
//!
//! The agent authenticates to its VTA the custody-correct way — composing the
//! engine's own primitives rather than reusing `vta-sdk`'s session (which holds
//! the raw private key + is REST/keyring-backed, incompatible with the
//! `Signer`-callback / enclave custody model). The flow:
//!
//! 1. `build_auth_challenge` → request a nonce (`auth/challenge`, no proof).
//! 2. `parse_auth_challenge_response` → read the challenge + session id.
//! 3. `build_authenticate` → present the challenge; the framework **proof**,
//!    signed by the holder via the native [`Signer`] (reusing the DID-signed
//!    proof machinery in [`crate::proof`]), IS the authentication.
//! 4. `parse_authenticate_response` → the issued access/refresh tokens.
//!
//! Once the access token nears expiry the agent refreshes without re-prompting
//! the user:
//!
//! 5. `build_refresh` → present the refresh token (`auth/refresh`, **no proof**
//!    — the opaque refresh token is itself the credential, verified
//!    server-side, exactly as `IS_PROOF_REQUIRED == false` on the spec says).
//! 6. `parse_refresh_response` → the rotated tokens (+ an optional session
//!    snapshot, e.g. an `acr` bump after a step-up).
//!
//! Introspection, callable any time the agent holds a session, to reconcile its
//! local view (acr after a step-up, roles/scopes after a policy edit) without
//! re-issuing tokens:
//!
//! - `build_whoami` → ask the auth service for its view of the holder
//!   (`auth/whoami`). Like authenticate it is `IS_PROOF_REQUIRED == true`: the
//!   request carries an empty payload but a holder-signed framework **proof**,
//!   so the introspection itself proves who is asking.
//! - `parse_whoami_response` → the current session + roles + scopes
//!   ([`SessionInfo`]).
//!
//! Teardown (logout / device-lost / key-rotation), also `IS_PROOF_REQUIRED ==
//! true` so the revocation is holder-signed:
//!
//! - `build_revoke_session` → invalidate one named session (`auth/revoke-session`).
//! - `build_revoke_all_sessions` → invalidate every session the service holds
//!   for the holder. (One named session vs all is the spec payload's mutually
//!   exclusive `oneOf`; exposing two builders makes misuse impossible.)
//! - `parse_revoke_session_response` → how many sessions were invalidated.
//!
//! Transport is the [`crate::didcomm::DidcommSession`]; these functions only
//! build/parse the JSON.

use trust_tasks_rs::{Payload, TrustTask};
// authenticate 0.4 and revoke-session 0.3 are superseded by 0.5 and 0.4
// (trust-tasks-tf #1648), which only admit longer DIDs: a device's own
// `did:key` fits these, and every VTA that serves the newer versions serves
// these too, so the builders keep signing them.
#[allow(deprecated)]
use vti_specs::auth::{
    authenticate::v0_4 as authenticate, challenge::v0_1 as challenge, refresh::v0_2 as refresh,
    revoke_session::v0_3 as revoke_session, whoami::v0_1 as whoami,
};
// The versions the builders above supersede, for an auth service that predates
// them: `build_authenticate_v0_3`, `build_revoke_session_v0_2` and
// `build_revoke_all_sessions_v0_2` sign the same payload at the earlier type.
#[allow(deprecated)]
use vti_specs::auth::{
    authenticate::v0_3 as authenticate_v3, revoke_session::v0_2 as revoke_session_v2,
};
use vti_specs::messaging::ping::v0_2 as ping;

use crate::error::FfiError;
use crate::keys::Signer;
use crate::proof::attach_did_signed_proof;

/// Envelope fields shared by the auth request documents. `id` / `issued_at` are
/// supplied by the native layer (it owns identifiers and the clock).
#[derive(Debug, Clone, uniffi::Record)]
pub struct AuthEnvelope {
    /// Document id (e.g. a fresh UUID).
    pub id: String,
    /// The holder DID — the subject authenticating (document `issuer`).
    pub holder_did: String,
    /// The VTA / auth-service DID (document `recipient`).
    pub vta_did: String,
    /// RFC 3339 timestamp for `issuedAt` (and the authenticate proof's `created`).
    pub issued_at: String,
}

/// Parsed `auth/challenge` response.
#[derive(Debug, Clone, uniffi::Record)]
pub struct AuthChallenge {
    pub challenge: String,
    pub session_id: String,
    pub expires_at: String,
}

/// Parsed token bundle (+ session summary) from an `authenticate` response.
#[derive(Clone, uniffi::Record)]
pub struct AuthTokens {
    pub access_token: String,
    /// Token presentation scheme — almost always `"Bearer"`. The native layer
    /// uses it as the `Authorization` header scheme.
    pub token_type: String,
    pub expires_in: u64,
    pub refresh_token: Option<String>,
    pub refresh_expires_in: Option<u64>,
    /// Authentication context class of the issued session (e.g. `"aal2"`).
    pub acr: Option<String>,
    /// Authentication methods references (e.g. `["did"]`).
    pub amr: Vec<String>,
}

/// Written by hand so the access and refresh tokens never reach a log: a derived `Debug` would print them.
impl std::fmt::Debug for AuthTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthTokens")
            .field("access_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("refresh_expires_in", &self.refresh_expires_in)
            .field("acr", &self.acr)
            .field("amr", &self.amr)
            .finish()
    }
}

/// The auth service's view of the holder, from a `whoami` response — the full
/// current session plus the roles/scopes the service holds. The native layer
/// uses it to reconcile local AAL/authorization state after a step-up or policy
/// edit without re-issuing tokens.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SessionInfo {
    /// Opaque, server-chosen session id.
    pub session_id: String,
    /// The authenticated party's VID (typically a DID URL).
    pub subject: String,
    /// RFC 3339 timestamp the session was created.
    pub issued_at: String,
    /// RFC 3339 timestamp the session ceases to be valid.
    pub expires_at: String,
    /// Authentication context class of the session (e.g. `"aal2"`).
    pub acr: Option<String>,
    /// Authentication methods references (e.g. `["did", "passkey"]`).
    pub amr: Vec<String>,
    /// Role assignments the auth service holds for the holder.
    pub roles: Vec<String>,
    /// Capability tags effective on the holder's current session.
    pub scopes: Vec<String>,
}

/// Build an `auth/challenge/0.1` request to start VTA authentication. No proof —
/// the response carries the nonce the holder will sign in `authenticate`.
#[uniffi::export]
pub fn build_auth_challenge(
    env: AuthEnvelope,
    subject: Option<String>,
    purpose: Option<String>,
) -> Result<String, FfiError> {
    let payload: challenge::Payload = challenge::Payload::builder()
        .subject(
            subject
                .map(challenge::PayloadSubject::try_from)
                .transpose()
                .map_err(conv)?,
        )
        .purpose(
            purpose
                .map(challenge::PayloadPurpose::try_from)
                .transpose()
                .map_err(conv)?,
        )
        .try_into()
        .map_err(conv)?;
    serialize(&envelope_doc(&env, payload)?)
}

/// Parse an `auth/challenge/0.1#response`.
#[uniffi::export]
pub fn parse_auth_challenge_response(json: String) -> Result<AuthChallenge, FfiError> {
    let doc: TrustTask<challenge::Response> = serde_json::from_str(&json).map_err(decode)?;
    Ok(AuthChallenge {
        challenge: doc.payload.challenge.to_string(),
        session_id: doc.payload.session_id.to_string(),
        expires_at: offset_text(doc.payload.expires_at.system_time())?,
    })
}

/// Build a signed `auth/authenticate/0.4`. The framework Data Integrity proof —
/// signed by the holder via `signer` — IS the authentication; `challenge` and
/// `session_id` are echoed from the challenge response. `scope` holds at most
/// 64 tags of at most 256 characters (0.4's bounds). A VTA that predates 0.4
/// answers it `unsupportedType` (or, over REST, `401`): build the same request
/// with [`build_authenticate_v0_3`] and send that.
#[uniffi::export]
pub fn build_authenticate(
    env: AuthEnvelope,
    challenge: String,
    session_id: String,
    scope: Vec<String>,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    let payload = authenticate_payload(challenge, session_id, scope)?;
    let mut doc = envelope_doc(&env, payload)?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

/// [`build_authenticate`] as `auth/authenticate/0.3`, for a VTA that does not
/// serve 0.4. The same request: 0.4 only bounds `scope` and widens the members
/// this builder never sets.
#[uniffi::export]
pub fn build_authenticate_v0_3(
    env: AuthEnvelope,
    challenge: String,
    session_id: String,
    scope: Vec<String>,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    #[allow(deprecated)] // 0.3 for a VTA that predates 0.4.
    let payload: authenticate_v3::Payload =
        reread(&authenticate_payload(challenge, session_id, scope)?)?;
    let mut doc = envelope_doc(&env, payload)?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

/// A payload read as the type of the version it is sent at. Every request
/// these builders make is valid at both versions, so this only changes the
/// type the document is named by.
fn reread<T: serde::de::DeserializeOwned>(payload: &impl serde::Serialize) -> Result<T, FfiError> {
    serde_json::to_value(payload)
        .and_then(serde_json::from_value)
        .map_err(conv)
}

#[allow(deprecated)] // authenticate 0.4 / revoke-session 0.3, still what a device signs
fn authenticate_payload(
    challenge: String,
    session_id: String,
    scope: Vec<String>,
) -> Result<authenticate::Payload, FfiError> {
    authenticate::Payload::builder()
        .challenge(authenticate::PayloadChallenge::try_from(challenge).map_err(conv)?)
        .session_id(authenticate::PayloadSessionId::try_from(session_id).map_err(conv)?)
        .scope({
            // An empty scope is left out: keep the session's scope.
            let scope = scope
                .into_iter()
                .map(authenticate::PayloadScopeItem::try_from)
                .collect::<Result<Vec<_>, _>>()
                .map_err(conv)?;
            (!scope.is_empty()).then_some(scope)
        })
        .try_into()
        .map_err(conv)
}

/// Parse an `auth/authenticate/0.4#response` (or `0.3#response`: the same
/// shape) — the issued tokens + session.
#[uniffi::export]
#[allow(deprecated)] // authenticate 0.4 / revoke-session 0.3, still what a device signs
pub fn parse_authenticate_response(json: String) -> Result<AuthTokens, FfiError> {
    let doc: TrustTask<authenticate::Response> = serde_json::from_str(&json).map_err(decode)?;
    let tokens = doc.payload.tokens;
    let session = doc.payload.session;
    Ok(AuthTokens {
        access_token: tokens.access_token.to_string(),
        token_type: tokens.token_type.to_string(),
        expires_in: tokens.expires_in.get(),
        refresh_token: tokens.refresh_token.map(|t| t.to_string()),
        refresh_expires_in: tokens.refresh_expires_in.map(|n| n.get()),
        acr: session.acr,
        amr: session
            .amr
            .iter()
            .flatten()
            .map(|a| a.to_string())
            .collect(),
    })
}

/// Build an `auth/refresh/0.2` request: exchange a previously-issued refresh
/// token for a new access token. **No proof** — `auth/refresh` is
/// `IS_PROOF_REQUIRED == false`; the opaque refresh token is the credential and
/// is verified server-side. `scope` MAY narrow (never widen) the issued scope;
/// pass empty to keep the session's current scope.
#[uniffi::export]
pub fn build_refresh(
    env: AuthEnvelope,
    refresh_token: String,
    scope: Vec<String>,
) -> Result<String, FfiError> {
    let payload: refresh::Payload = refresh::Payload::builder()
        .refresh_token(refresh::PayloadRefreshToken::try_from(refresh_token).map_err(conv)?)
        .scope({
            // An empty scope is left out: keep the session's scope.
            let scope = scope
                .into_iter()
                .map(refresh::PayloadScopeItem::try_from)
                .collect::<Result<Vec<_>, _>>()
                .map_err(conv)?;
            (!scope.is_empty()).then_some(scope)
        })
        .try_into()
        .map_err(conv)?;
    serialize(&envelope_doc(&env, payload)?)
}

/// Parse an `auth/refresh/0.2#response` — the rotated tokens. Unlike
/// authenticate, the session snapshot is **optional**: when the response omits
/// it, `acr` is `None` and `amr` is empty (the caller keeps its prior session
/// state). A consumer that doesn't rotate refresh tokens may also omit
/// `refreshToken`, in which case the caller keeps reusing the current one.
#[uniffi::export]
pub fn parse_refresh_response(json: String) -> Result<AuthTokens, FfiError> {
    let doc: TrustTask<refresh::Response> = serde_json::from_str(&json).map_err(decode)?;
    let tokens = doc.payload.tokens;
    let session = doc.payload.session;
    Ok(AuthTokens {
        access_token: tokens.access_token.to_string(),
        token_type: tokens.token_type.to_string(),
        expires_in: tokens.expires_in.get(),
        refresh_token: tokens.refresh_token.map(|t| t.to_string()),
        refresh_expires_in: tokens.refresh_expires_in.map(|n| n.get()),
        acr: session.as_ref().and_then(|s| s.acr.clone()),
        amr: session
            .map(|s| s.amr.iter().flatten().map(|a| a.to_string()).collect())
            .unwrap_or_default(),
    })
}

/// Build a signed `auth/whoami/0.1` introspection request. The payload is empty;
/// like authenticate, `auth/whoami` is `IS_PROOF_REQUIRED == true`, so the
/// holder-signed framework proof (via `signer`, reusing [`crate::proof`]) is
/// what authenticates the request.
#[uniffi::export]
pub fn build_whoami(env: AuthEnvelope, signer: Box<dyn Signer>) -> Result<String, FfiError> {
    let mut doc = envelope_doc(&env, whoami::Payload::default())?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

/// Parse an `auth/whoami/0.1#response` — the auth service's view of the holder:
/// the current session plus the roles/scopes it holds.
#[uniffi::export]
pub fn parse_whoami_response(json: String) -> Result<SessionInfo, FfiError> {
    let doc: TrustTask<whoami::Response> = serde_json::from_str(&json).map_err(decode)?;
    let r = doc.payload;
    let session = r.session;
    Ok(SessionInfo {
        session_id: session.id.to_string(),
        subject: session.subject.to_string(),
        issued_at: offset_text(session.issued_at.system_time())?,
        expires_at: offset_text(session.expires_at.system_time())?,
        acr: session.acr,
        amr: session
            .amr
            .iter()
            .flatten()
            .map(|a| a.to_string())
            .collect(),
        roles: r.roles.iter().flatten().map(|x| x.to_string()).collect(),
        scopes: r.scopes.iter().flatten().map(|x| x.to_string()).collect(),
    })
}

/// Build a signed `messaging/ping/0.2` liveness probe to the VTA.
///
/// Over TSP this is how the device announces its reachability: the VTA records
/// the sealed sender of any inbound frame as TSP-reachable (learn-from-inbound)
/// and answers the ping. It is holder-signed like every other document the
/// device sends — the VTA refuses an unsigned one (`proofRequired`). `env.id`
/// doubles as the ping's correlation `nonce`.
#[uniffi::export]
pub fn build_messaging_ping(
    env: AuthEnvelope,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    let payload: ping::Payload = ping::Payload::builder()
        .nonce(Some(env.id.clone()))
        .try_into()
        .map_err(conv)?;
    let mut doc = envelope_doc(&env, payload)?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

/// Build a signed `auth/revoke-session/0.3` that invalidates one named session.
/// `reason` is an optional audit-log rationale (e.g. `"logout"`, `"device-lost"`,
/// `"key-rotation"`). `auth/revoke-session` is `IS_PROOF_REQUIRED == true`, so
/// the holder-signed proof (via `signer`) authorizes the revocation.
#[uniffi::export]
pub fn build_revoke_session(
    env: AuthEnvelope,
    session_id: String,
    reason: Option<String>,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    let payload = revoke_session_payload(session_id, reason)?;
    let mut doc = envelope_doc(&env, payload)?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

/// [`build_revoke_session`] as `auth/revoke-session/0.2`, for a VTA that does
/// not serve 0.3 (which only widens `subject`, a member this builder never
/// sets).
#[uniffi::export]
pub fn build_revoke_session_v0_2(
    env: AuthEnvelope,
    session_id: String,
    reason: Option<String>,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    #[allow(deprecated)] // 0.2 for a VTA that predates 0.3.
    let payload: revoke_session_v2::Payload = reread(&revoke_session_payload(session_id, reason)?)?;
    let mut doc = envelope_doc(&env, payload)?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

#[allow(deprecated)] // authenticate 0.4 / revoke-session 0.3, still what a device signs
fn revoke_session_payload(
    session_id: String,
    reason: Option<String>,
) -> Result<revoke_session::Payload, FfiError> {
    // 0.24's generated `revoke_session::v0_2::Payload` is a single flat,
    // `#[non_exhaustive]` permissive struct (every member `Option`) rather
    // than the old one-of-two-variants enum: the schema's "exactly one of
    // `sessionId`, `all`, `subject`" constraint is no longer encoded in the
    // Rust type, only in the JSON Schema the auth service validates the raw
    // payload against. Building through `builder()` (rather than a struct
    // literal, which `#[non_exhaustive]` refuses outside this crate) and
    // leaving the other members unset is what keeps this call one of the
    // schema's valid shapes.
    revoke_session::Payload::builder()
        .session_id(Some(
            // `reason` and `sessionId` are bounded newtypes as of the 0.17
            // registry, not bare `String`s. Parsing them here fails on the
            // device that would otherwise sign a document the auth service
            // must reject.
            revoke_session::PayloadSessionId::try_from(session_id).map_err(conv)?,
        ))
        .reason(
            reason
                .map(revoke_session::PayloadReason::try_from)
                .transpose()
                .map_err(conv)?,
        )
        .try_into()
        .map_err(conv)
}

/// Build a signed `auth/revoke-session/0.3` that invalidates **every** session
/// the auth service holds for the holder (e.g. "log out everywhere"). `reason`
/// is an optional audit-log rationale. Holder-signed, as
/// [`build_revoke_session`].
#[uniffi::export]
pub fn build_revoke_all_sessions(
    env: AuthEnvelope,
    reason: Option<String>,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    let payload = revoke_all_payload(reason)?;
    let mut doc = envelope_doc(&env, payload)?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

/// [`build_revoke_all_sessions`] as `auth/revoke-session/0.2`, for a VTA that
/// does not serve 0.3.
#[uniffi::export]
pub fn build_revoke_all_sessions_v0_2(
    env: AuthEnvelope,
    reason: Option<String>,
    signer: Box<dyn Signer>,
) -> Result<String, FfiError> {
    #[allow(deprecated)] // 0.2 for a VTA that predates 0.3.
    let payload: revoke_session_v2::Payload = reread(&revoke_all_payload(reason)?)?;
    let mut doc = envelope_doc(&env, payload)?;
    attach_did_signed_proof(&mut doc, &*signer, &env.issued_at)?;
    serialize(&doc)
}

#[allow(deprecated)] // authenticate 0.4 / revoke-session 0.3, still what a device signs
fn revoke_all_payload(reason: Option<String>) -> Result<revoke_session::Payload, FfiError> {
    // See the comment in `revoke_session_payload`: 0.24's `Payload` is one
    // flat, `#[non_exhaustive]` permissive struct now, not an enum of variants.
    revoke_session::Payload::builder()
        .all(Some(true))
        .reason(
            reason
                .map(revoke_session::PayloadReason::try_from)
                .transpose()
                .map_err(conv)?,
        )
        .try_into()
        .map_err(conv)
}

/// Parse an `auth/revoke-session/0.3#response` (or `0.2#response`: the same
/// shape) — the number of sessions invalidated. Zero is a valid outcome (e.g.
/// the session was already revoked).
#[uniffi::export]
#[allow(deprecated)] // authenticate 0.4 / revoke-session 0.3, still what a device signs
pub fn parse_revoke_session_response(json: String) -> Result<u64, FfiError> {
    let doc: TrustTask<revoke_session::Response> = serde_json::from_str(&json).map_err(decode)?;
    Ok(doc.payload.revoked_count)
}

/// An instant handed to the app as chrono's `to_rfc3339()` wrote it: `+00:00`,
/// as many fractional digits as it needs. The apps read this string; its form
/// is part of the FFI surface.
fn offset_text(at: std::time::SystemTime) -> Result<String, FfiError> {
    vta_sdk::tt_time::rfc3339_offset(at).map_err(|e| FfiError::InvalidInput {
        reason: format!("an instant in the answer cannot be written as RFC 3339: {e}"),
    })
}

/// Build the request envelope (issuer/recipient/issuedAt) for an auth payload.
fn envelope_doc<P: Payload>(env: &AuthEnvelope, payload: P) -> Result<TrustTask<P>, FfiError> {
    let issued_at =
        affinidi_time::parse_rfc3339(&env.issued_at).map_err(|e| FfiError::InvalidInput {
            reason: format!("issued_at is not an RFC 3339 timestamp: {e}"),
        })?;
    let mut doc = TrustTask::for_payload(env.id.clone(), payload);
    doc.issuer = Some(env.holder_did.clone());
    doc.recipient = Some(env.vta_did.clone());
    doc.issued_at =
        Some(
            vta_sdk::tt_time::to_timestamp(issued_at).map_err(|e| FfiError::InvalidInput {
                reason: format!("issued_at cannot be written as RFC 3339: {e}"),
            })?,
        );
    Ok(doc)
}

fn serialize<P: serde::Serialize>(doc: &TrustTask<P>) -> Result<String, FfiError> {
    serde_json::to_string(doc).map_err(|e| FfiError::InvalidInput {
        reason: format!("failed to serialize auth document: {e}"),
    })
}

fn conv<E: ::std::fmt::Display>(e: E) -> FfiError {
    FfiError::InvalidInput {
        reason: e.to_string(),
    }
}

fn decode<E: ::std::fmt::Display>(e: E) -> FfiError {
    FfiError::Decode {
        reason: format!("not a valid auth document: {e}"),
    }
}

#[cfg(test)]
#[allow(deprecated)] // reads what the builders sign: authenticate 0.4, revoke-session 0.3
mod tests {
    use super::*;

    fn env() -> AuthEnvelope {
        AuthEnvelope {
            id: "auth-1".to_string(),
            holder_did: "did:key:zHolder".to_string(),
            vta_did: "did:web:vta.example".to_string(),
            issued_at: "2026-05-30T10:00:00Z".to_string(),
        }
    }

    #[test]
    fn challenge_request_has_no_proof_and_right_type() {
        let json = build_auth_challenge(env(), Some("did:key:zHolder".into()), None).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], "https://trusttasks.org/spec/auth/challenge/0.1");
        assert_eq!(v["issuer"], "did:key:zHolder");
        assert_eq!(v["recipient"], "did:web:vta.example");
        assert!(v.get("proof").is_none());
    }

    #[test]
    fn authenticate_is_signed_and_verifies_against_the_holder_key() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use multibase::Base;

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key();
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(pk.as_bytes());
        let mb = multibase::encode(Base::Base58Btc, mc);
        let did = format!("did:key:{mb}");

        struct EnclaveStub {
            sk: SigningKey,
            did: String,
        }
        impl Signer for EnclaveStub {
            fn did(&self) -> String {
                self.did.clone()
            }
            fn sign(&self, payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
                Ok(self.sk.sign(&payload).to_bytes().to_vec())
            }
        }

        let e = AuthEnvelope {
            id: "auth-2".to_string(),
            holder_did: did.clone(),
            vta_did: "did:web:vta.example".to_string(),
            issued_at: "2026-05-30T10:00:00Z".to_string(),
        };
        let json = build_authenticate(
            e,
            "VHJhbnNmZXJDb25maXJtTm9uY2VYWQ".to_string(),
            "sess-1".to_string(),
            vec!["vault-read".to_string()],
            Box::new(EnclaveStub {
                sk,
                did: did.clone(),
            }),
        )
        .unwrap();

        let doc: TrustTask<authenticate::Payload> = serde_json::from_str(&json).unwrap();
        let proof = doc.proof.clone().expect("authenticate must be signed");
        let di: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(serde_json::to_value(&proof).unwrap()).unwrap();
        assert_eq!(di.verification_method, format!("{did}#{mb}"));

        let mut unsigned = doc;
        unsigned.proof = None;
        di.verify_with_public_key(
            &unsigned,
            pk.as_bytes(),
            affinidi_data_integrity::VerifyOptions::default(),
        )
        .expect("the authenticate proof must verify against the holder key");
    }

    /// A wallet stamps `issued_at` however its platform clock formats it —
    /// Swift/Kotlin/`Utc::now().to_rfc3339()` give fractional seconds and
    /// `+00:00`, JavaScript gives three-digit milliseconds. Whatever it sends,
    /// the signed document must verify **as received**, with the verifier
    /// every VTA ingress uses (`verify_trust_task_proof_value`), and its
    /// `issuedAt` and proof `created` must name the same instant in the same
    /// spelling.
    #[tokio::test]
    async fn authenticate_verifies_as_received_for_every_issued_at_shape() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_value};

        struct EnclaveStub {
            sk: SigningKey,
            did: String,
        }
        impl Signer for EnclaveStub {
            fn did(&self) -> String {
                self.did.clone()
            }
            fn sign(&self, payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
                Ok(self.sk.sign(&payload).to_bytes().to_vec())
            }
        }

        let sk = SigningKey::from_bytes(&[43u8; 32]);
        let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&sk.verifying_key().to_bytes());

        for issued_at in [
            "2026-05-30T10:00:00Z",
            "2026-05-30T10:00:00.000Z",
            "2026-05-30T10:00:00.123Z",
            "2026-05-30T10:00:00.123456Z",
            "2026-05-30T10:00:00.123456789+00:00",
            "2026-05-30T10:00:00+00:00",
            "2026-05-30T15:30:00.5+05:30",
            "2026-05-30T10:00:00.1z",
        ] {
            let json = build_authenticate(
                AuthEnvelope {
                    id: "auth-shape".to_string(),
                    holder_did: did.clone(),
                    vta_did: "did:web:vta.example".to_string(),
                    issued_at: issued_at.to_string(),
                },
                "VHJhbnNmZXJDb25maXJtTm9uY2VYWQ".to_string(),
                "sess-1".to_string(),
                vec![],
                Box::new(EnclaveStub {
                    sk: sk.clone(),
                    did: did.clone(),
                }),
            )
            .unwrap_or_else(|e| panic!("{issued_at}: {e}"));

            let received: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(
                received["issuedAt"], received["proof"]["created"],
                "{issued_at}: issuedAt and created must agree"
            );
            let proven =
                verify_trust_task_proof_value(&received, &TrustTaskVmResolver::did_key_only())
                    .await
                    .unwrap_or_else(|e| panic!("{issued_at}: proof refused as received: {e}"));
            assert_eq!(proven, did, "{issued_at}");
        }
    }

    #[test]
    fn parses_authenticate_response_tokens() {
        let json = r#"{
          "id": "r-1",
          "type": "https://trusttasks.org/spec/auth/authenticate/0.3#response",
          "issuer": "did:web:vta.example",
          "recipient": "did:key:zHolder",
          "payload": {
            "session": {
              "id": "sess-1",
              "subject": "did:key:zHolder",
              "issuedAt": "2026-05-30T10:00:01Z",
              "expiresAt": "2026-05-30T10:30:01Z",
              "amr": ["did"],
              "acr": "aal1"
            },
            "tokens": {
              "accessToken": "eyJhbGciOi.access",
              "tokenType": "Bearer",
              "expiresIn": 900,
              "refreshToken": "rt_abc",
              "refreshExpiresIn": 86400
            }
          }
        }"#;
        let t = parse_authenticate_response(json.to_string()).unwrap();
        assert_eq!(t.access_token, "eyJhbGciOi.access");
        assert_eq!(t.token_type, "Bearer");
        assert_eq!(t.expires_in, 900);
        assert_eq!(t.refresh_token.as_deref(), Some("rt_abc"));
        assert_eq!(t.refresh_expires_in, Some(86400));
        assert_eq!(t.acr.as_deref(), Some("aal1"));
        assert_eq!(t.amr, vec!["did".to_string()]);
    }

    #[test]
    fn refresh_request_has_no_proof_and_carries_the_token() {
        let json =
            build_refresh(env(), "rt_abc".to_string(), vec!["acl:read".to_string()]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], "https://trusttasks.org/spec/auth/refresh/0.2");
        assert_eq!(v["issuer"], "did:key:zHolder");
        assert_eq!(v["recipient"], "did:web:vta.example");
        assert_eq!(v["payload"]["refreshToken"], "rt_abc");
        assert_eq!(v["payload"]["scope"][0], "acl:read");
        // auth/refresh is IS_PROOF_REQUIRED == false — the token is the credential.
        assert!(v.get("proof").is_none());
    }

    #[test]
    fn empty_scope_is_omitted_from_the_refresh_request() {
        let json = build_refresh(env(), "rt_abc".to_string(), vec![]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        // `scope` skips serialization when empty — keep the session's scope.
        assert!(v["payload"].get("scope").is_none());
    }

    #[test]
    fn parses_refresh_response_with_rotated_token_and_session_bump() {
        let json = r#"{
          "id": "r-2",
          "type": "https://trusttasks.org/spec/auth/refresh/0.2#response",
          "issuer": "did:web:vta.example",
          "recipient": "did:key:zHolder",
          "payload": {
            "session": {
              "id": "sess-1",
              "subject": "did:key:zHolder",
              "issuedAt": "2026-05-30T10:00:01Z",
              "expiresAt": "2026-05-30T12:30:01+02:00",
              "amr": ["did", "passkey"],
              "acr": "aal2"
            },
            "tokens": {
              "accessToken": "eyJhbGciOi.access2",
              "tokenType": "Bearer",
              "expiresIn": 900,
              "refreshToken": "rt_rotated",
              "refreshExpiresIn": 86400
            }
          }
        }"#;
        let t = parse_refresh_response(json.to_string()).unwrap();
        assert_eq!(t.access_token, "eyJhbGciOi.access2");
        assert_eq!(t.refresh_token.as_deref(), Some("rt_rotated"));
        // Session snapshot present → the step-up acr/amr bump is surfaced.
        assert_eq!(t.acr.as_deref(), Some("aal2"));
        assert_eq!(t.amr, vec!["did".to_string(), "passkey".to_string()]);
    }

    #[test]
    fn parses_refresh_response_without_session_or_rotated_token() {
        // Non-rotating consumer: no session snapshot, no new refresh token.
        let json = r#"{
          "id": "r-3",
          "type": "https://trusttasks.org/spec/auth/refresh/0.2#response",
          "issuer": "did:web:vta.example",
          "recipient": "did:key:zHolder",
          "payload": {
            "tokens": {
              "accessToken": "eyJhbGciOi.access3",
              "tokenType": "Bearer",
              "expiresIn": 900
            }
          }
        }"#;
        let t = parse_refresh_response(json.to_string()).unwrap();
        assert_eq!(t.access_token, "eyJhbGciOi.access3");
        assert_eq!(t.expires_in, 900);
        // No rotation, no session → caller keeps its prior refresh token + acr.
        assert_eq!(t.refresh_token, None);
        assert_eq!(t.refresh_expires_in, None);
        assert_eq!(t.acr, None);
        assert!(t.amr.is_empty());
    }

    #[test]
    fn whoami_request_is_signed_and_verifies_against_the_holder_key() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use multibase::Base;

        let sk = SigningKey::from_bytes(&[99u8; 32]);
        let pk = sk.verifying_key();
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(pk.as_bytes());
        let mb = multibase::encode(Base::Base58Btc, mc);
        let did = format!("did:key:{mb}");

        struct EnclaveStub {
            sk: SigningKey,
            did: String,
        }
        impl Signer for EnclaveStub {
            fn did(&self) -> String {
                self.did.clone()
            }
            fn sign(&self, payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
                Ok(self.sk.sign(&payload).to_bytes().to_vec())
            }
        }

        let e = AuthEnvelope {
            id: "whoami-1".to_string(),
            holder_did: did.clone(),
            vta_did: "did:web:vta.example".to_string(),
            issued_at: "2026-05-30T10:00:00Z".to_string(),
        };
        let json = build_whoami(
            e,
            Box::new(EnclaveStub {
                sk,
                did: did.clone(),
            }),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], "https://trusttasks.org/spec/auth/whoami/0.1");

        let doc: TrustTask<whoami::Payload> = serde_json::from_str(&json).unwrap();
        let proof = doc.proof.clone().expect("whoami must be signed");
        let di: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(serde_json::to_value(&proof).unwrap()).unwrap();
        assert_eq!(di.verification_method, format!("{did}#{mb}"));

        let mut unsigned = doc;
        unsigned.proof = None;
        di.verify_with_public_key(
            &unsigned,
            pk.as_bytes(),
            affinidi_data_integrity::VerifyOptions::default(),
        )
        .expect("the whoami proof must verify against the holder key");
    }

    #[test]
    fn parses_whoami_response_with_session_roles_and_scopes() {
        let json = r#"{
          "id": "w-1",
          "type": "https://trusttasks.org/spec/auth/whoami/0.1#response",
          "issuer": "did:web:vta.example",
          "recipient": "did:key:zHolder",
          "payload": {
            "session": {
              "id": "sess-1",
              "subject": "did:key:zHolder",
              "issuedAt": "2026-05-30T10:00:01Z",
              "expiresAt": "2026-05-30T10:30:01Z",
              "amr": ["did", "passkey"],
              "acr": "aal2"
            },
            "roles": ["admin", "operator"],
            "scopes": ["acl:read", "acl:write"]
          }
        }"#;
        let s = parse_whoami_response(json.to_string()).unwrap();
        assert_eq!(s.session_id, "sess-1");
        assert_eq!(s.subject, "did:key:zHolder");
        // The app reads these strings: chrono's `to_rfc3339()` form, `+00:00`,
        // the instant in UTC, as many fractional digits as it needs.
        assert_eq!(s.issued_at, "2026-05-30T10:00:01+00:00");
        assert_eq!(s.expires_at, "2026-05-30T10:30:01+00:00");
        // A fraction of a second keeps the digits it needs, as chrono did.
        let at = affinidi_time::parse_rfc3339("2026-05-30T10:30:01.5Z").unwrap();
        assert_eq!(offset_text(at).unwrap(), "2026-05-30T10:30:01.500+00:00");
        assert_eq!(s.acr.as_deref(), Some("aal2"));
        assert_eq!(s.amr, vec!["did".to_string(), "passkey".to_string()]);
        assert_eq!(s.roles, vec!["admin".to_string(), "operator".to_string()]);
        assert_eq!(
            s.scopes,
            vec!["acl:read".to_string(), "acl:write".to_string()]
        );
    }

    #[test]
    fn parses_whoami_response_with_omitted_roles_and_scopes() {
        // roles/scopes skip-serialize when empty; acr may be absent too.
        let json = r#"{
          "id": "w-2",
          "type": "https://trusttasks.org/spec/auth/whoami/0.1#response",
          "issuer": "did:web:vta.example",
          "recipient": "did:key:zHolder",
          "payload": {
            "session": {
              "id": "sess-2",
              "subject": "did:key:zHolder",
              "issuedAt": "2026-05-30T10:00:01Z",
              "expiresAt": "2026-05-30T10:30:01Z"
            }
          }
        }"#;
        let s = parse_whoami_response(json.to_string()).unwrap();
        assert_eq!(s.session_id, "sess-2");
        assert_eq!(s.acr, None);
        assert!(s.amr.is_empty());
        assert!(s.roles.is_empty());
        assert!(s.scopes.is_empty());
    }

    /// A test `Signer` standing in for the native enclave, with a `did:key`
    /// derived from an Ed25519 test key. Returns the signer plus the public key
    /// and method-specific id so callers can verify the produced proof.
    fn enclave_signer(seed: u8) -> (Box<dyn Signer>, ed25519_dalek::VerifyingKey, String) {
        use ed25519_dalek::{Signer as _, SigningKey};
        use multibase::Base;

        let sk = SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key();
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(pk.as_bytes());
        let mb = multibase::encode(Base::Base58Btc, mc);
        let did = format!("did:key:{mb}");

        struct EnclaveStub {
            sk: SigningKey,
            did: String,
        }
        impl Signer for EnclaveStub {
            fn did(&self) -> String {
                self.did.clone()
            }
            fn sign(&self, payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
                Ok(self.sk.sign(&payload).to_bytes().to_vec())
            }
        }
        (
            Box::new(EnclaveStub {
                sk,
                did: did.clone(),
            }),
            pk,
            mb,
        )
    }

    #[test]
    fn revoke_one_session_is_signed_and_carries_session_id() {
        let (signer, pk, mb) = enclave_signer(11);
        let did = signer.did();
        let e = AuthEnvelope {
            id: "revoke-1".to_string(),
            holder_did: did.clone(),
            vta_did: "did:web:vta.example".to_string(),
            issued_at: "2026-05-30T10:00:00Z".to_string(),
        };
        let json =
            build_revoke_session(e, "sess-1".to_string(), Some("logout".to_string()), signer)
                .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            v["type"],
            "https://trusttasks.org/spec/auth/revoke-session/0.3"
        );
        assert_eq!(v["payload"]["sessionId"], "sess-1");
        assert_eq!(v["payload"]["reason"], "logout");
        // Variant0 is the named-session arm — `all` must not appear.
        assert!(v["payload"].get("all").is_none());

        // The revocation must be holder-signed and verify against the key.
        let doc: TrustTask<revoke_session::Payload> = serde_json::from_str(&json).unwrap();
        let proof = doc.proof.clone().expect("revoke must be signed");
        let di: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(serde_json::to_value(&proof).unwrap()).unwrap();
        assert_eq!(di.verification_method, format!("{did}#{mb}"));
        let mut unsigned = doc;
        unsigned.proof = None;
        di.verify_with_public_key(
            &unsigned,
            pk.as_bytes(),
            affinidi_data_integrity::VerifyOptions::default(),
        )
        .expect("the revoke proof must verify against the holder key");
    }

    /// The TSP reachability announce is a signed ping: the VTA refuses an
    /// unsigned document on either messaging transport.
    #[test]
    fn messaging_ping_is_signed_under_authentication_and_verifies() {
        let (signer, pk, mb) = enclave_signer(13);
        let did = signer.did();
        let e = AuthEnvelope {
            id: "urn:uuid:ping-1".to_string(),
            holder_did: did.clone(),
            vta_did: "did:web:vta.example".to_string(),
            issued_at: "2026-09-25T10:00:00Z".to_string(),
        };
        let json = build_messaging_ping(e, signer).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["type"], "https://trusttasks.org/spec/messaging/ping/0.2");
        assert_eq!(v["issuer"], did.as_str());
        assert_eq!(v["recipient"], "did:web:vta.example");
        assert_eq!(v["payload"]["nonce"], "urn:uuid:ping-1");
        assert_eq!(v["proof"]["proofPurpose"], "authentication");

        let doc: TrustTask<ping::Payload> = serde_json::from_str(&json).unwrap();
        let di: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(serde_json::to_value(doc.proof.clone().unwrap()).unwrap())
                .unwrap();
        assert_eq!(di.verification_method, format!("{did}#{mb}"));
        let mut unsigned = doc;
        unsigned.proof = None;
        di.verify_with_public_key(
            &unsigned,
            pk.as_bytes(),
            affinidi_data_integrity::VerifyOptions::default(),
        )
        .expect("the ping proof must verify against the holder key");
    }

    /// A document issued in a name other than the signer's is refused before
    /// anything is signed: the VTA binds proof signer, issuer and transport
    /// sender to one DID, so it could never be accepted.
    #[test]
    fn a_document_issued_in_another_name_is_not_signed() {
        let (signer, _pk, _mb) = enclave_signer(14);
        let err = build_whoami(env(), signer).unwrap_err();
        assert!(
            matches!(&err, FfiError::InvalidInput { reason } if reason.contains("issuer")),
            "{err:?}"
        );
    }

    #[test]
    fn revoke_all_sessions_carries_all_flag_not_session_id() {
        let (signer, _pk, _mb) = enclave_signer(12);
        let e = AuthEnvelope {
            id: "revoke-2".to_string(),
            holder_did: signer.did(),
            vta_did: "did:web:vta.example".to_string(),
            issued_at: "2026-05-30T10:00:00Z".to_string(),
        };
        let json = build_revoke_all_sessions(e, None, signer).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["payload"]["all"], true);
        // Variant1 is the all-sessions arm — `sessionId` must not appear, and
        // an omitted reason skip-serializes.
        assert!(v["payload"].get("sessionId").is_none());
        assert!(v["payload"].get("reason").is_none());
        assert!(v.get("proof").is_some());
    }

    #[test]
    fn parses_revoke_session_response_count() {
        let json = r#"{
          "id": "rv-1",
          "type": "https://trusttasks.org/spec/auth/revoke-session/0.2#response",
          "issuer": "did:web:vta.example",
          "recipient": "did:key:zHolder",
          "payload": { "revokedCount": 3 }
        }"#;
        assert_eq!(parse_revoke_session_response(json.to_string()).unwrap(), 3);
    }
}
