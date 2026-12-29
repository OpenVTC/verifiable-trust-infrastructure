//! Pre-session authentication on the signed-document spine:
//! `auth/challenge/0.1`, `auth/authenticate/0.3` and `auth/refresh/0.2`.
//!
//! These replace the dedicated, `Trust-Task`-header-gated REST mounts at
//! `POST /v1/auth/{challenge,,refresh}` (the third being the bare `/auth/`
//! authenticate path) with the genuine article: a signed document dispatched
//! through the shared `POST /v1/trust-tasks` door, on every transport. Modelled
//! on affinidi-webvh-service's `did-hosting-control/src/trust_tasks_auth.rs`
//! (its module doc makes the same argument for did-hosting-control that this
//! one makes for the VTC), adapted to this dispatcher's `dispatch_typed`
//! idiom rather than that crate's `Dispatcher`/`run_pipeline` abstraction.
//!
//! # No ACL pre-filter
//!
//! Every other family in this module tree resolves the verified signer's ACL
//! row before running its handler ([`super::admin_signer`], [`super::
//! admin_tasks::member_signer`]) — the operation is authorizing someone who is
//! *already* a member or administrator. This family is different in kind:
//! `challenge` and `authenticate` are how a DID **becomes** an authenticated
//! session in the first place, so there is no prior standing to check. The
//! document's own proof — verified generically by the spine before
//! `dispatch_typed` ever runs (`dispatch_trust_task_core` step 3) — is the
//! entire authentication; the handlers below read [`JoinAuthCtx::
//! verified_signer`] and hand it straight to the canonical
//! `vti_common::auth::handlers`, exactly as the REST/SIOP/DIDComm login paths
//! in `routes::auth` already do.
//!
//! `challenge` and `refresh` do not even require that: a challenge names no
//! identity to authorize (anyone may ask for one; only an *enrolled* subject
//! gets a session written against it — see `vti_common::auth::handlers::
//! handle_challenge`'s module doc), and a refresh's opaque token is the
//! credential (RFC 6749 §10.4 rotation), not a proof.
//!
//! # What stays on REST, and why
//!
//! - `POST /v1/auth/refresh`'s **cookie** path (`vtc_admin_refresh`) is the
//!   admin console's session-renewal mechanism — a browser cookie carries no
//!   DID key to sign a document with, and nothing here replaces it. That REST
//!   route therefore stays (see `routes::auth::refresh`'s cookie branch);
//!   this module only adds the *signed-document* refresh path (`0.2`) beside
//!   it, for TSP/DIDComm/HTTPS callers that hold a key.
//! - The header-less `/wallet/auth/{challenge,,refresh}` SIOP aliases the VTA
//!   wallet browser extension posts to are untouched: they call the same
//!   `routes::auth::{challenge,authenticate,refresh}` functions this module
//!   does not touch, over a transport (a bare fetch with no Trust-Task
//!   header) this spine does not carry.
//! - The REST handlers sniff `auth/authenticate/0.3` and `auth/refresh/0.2`
//!   out of an otherwise-DIDComm-shaped body too; 0.1 (and authenticate 0.2)
//!   are no longer served on either door.
//!
//! # `authenticate/0.3`'s proxied login is not implemented
//!
//! `0.3` adds an optional `principal` + `delegationEvidence` pair for a proxied
//! login (a delegate — typically a VTA — authenticating on a principal's
//! behalf). This service has no delegation-evidence verifier and no proxy
//! metadata store (did-hosting-control's `verify_delegation_evidence` /
//! `store_auth_proxy_meta` have no VTC equivalent), so a proxied request
//! (`principal` present and unequal to the signer) is refused with
//! `delegationNotRecognized` — fail closed, not a silent accept of an
//! unverified claim. `principal` absent, or equal to the signer, is the
//! ordinary case: self-authentication, as every `0.2` document was.

use super::routing::{Routes, on};
use serde_json::Value;
use trust_tasks_rs::{Payload, RejectReason, TrustTask};
use vti_common::auth::{AudienceBinding, AuthenticateInput, ChallengeInput, RefreshInput};
use vti_specs::auth::{
    authenticate::v0_4 as authenticate_v0_4, challenge::v0_1 as challenge, refresh::v0_2 as refresh,
};
// authenticate/0.3 is superseded by 0.4 and still served, under its own bounds
// (a `principal` of at most 2,048 characters, a `sessionKey` of 512).
#[allow(deprecated)]
use vti_specs::auth::authenticate::v0_3 as authenticate_v0_3;

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, extended_code, reject_with, reject_with_code,
    success_response,
};
use super::{JoinAuthCtx, parse_spec_payload};
use crate::server::AppState;

#[cfg(test)]
pub(crate) const CHALLENGE_TYPE: &str = <challenge::Payload as Payload>::TYPE_URI;

#[allow(deprecated)] // 0.3 is superseded by 0.4 and still served.
pub(crate) const AUTHENTICATE_V0_3_TYPE: &str = <authenticate_v0_3::Payload as Payload>::TYPE_URI;
#[allow(deprecated)] // the VTC serves 0.4; 0.5 is a follow-up.
pub(crate) const AUTHENTICATE_V0_4_TYPE: &str = <authenticate_v0_4::Payload as Payload>::TYPE_URI;
pub(crate) const REFRESH_V0_2_TYPE: &str = <refresh::Payload as Payload>::TYPE_URI;

/// Tasks whose response carries a session's access and refresh tokens. The
/// duplicate-execution record keeps no copy of these: a redelivery is answered
/// `204`, never with the tokens. An `authenticate` challenge is single-use, and
/// a `refresh` must run `handle_refresh` (reuse detection, rotation, the audit
/// row) every time it issues a successor, so neither result may be handed out
/// again from the record.
pub(crate) const SECRET_RESPONSES: &[&str] = &[
    AUTHENTICATE_V0_3_TYPE,
    AUTHENTICATE_V0_4_TYPE,
    REFRESH_V0_2_TYPE,
];

// The slug's codes: the same strings at 0.3 and 0.4.
pub(crate) const AUTHENTICATE_ERR_SESSION_KEY_UNSUPPORTED: &str =
    authenticate_v0_4::error_codes::SESSION_KEY_UNSUPPORTED.code;
pub(crate) const AUTHENTICATE_V0_3_ERR_DELEGATION_NOT_RECOGNIZED: &str =
    authenticate_v0_4::error_codes::DELEGATION_NOT_RECOGNIZED.code;

/// Register every task this family serves (#2579).
#[allow(deprecated)] // authenticate/0.3 is registered on purpose.
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, challenge::Payload => |state, _, doc| handle_challenge(state, doc));
    let routes = on!(routes, authenticate_v0_3::Payload => |state, ctx, doc| handle_authenticate(state, ctx, doc));
    let routes = on!(routes, authenticate_v0_4::Payload => |state, ctx, doc| handle_authenticate(state, ctx, doc));
    on!(routes, refresh::Payload => |state, ctx, doc| handle_refresh_v0_2(state, ctx, doc))
}

/// The Ed25519 multikey (`z6Mk…`) inside a `sessionKey` `did:key`, or `None`
/// when it names anything else this service cannot verify a proof from.
/// Mirrors the shallow prefix check `routes::auth::authenticate_siop` already
/// applies to the same field on the SIOP path — this service resolves
/// `did:key` generically (no dedicated multicodec decoder), so the prefix is
/// the check.
fn ed25519_session_key(session_key: &str) -> Option<&str> {
    session_key
        .strip_prefix("did:key:")
        .filter(|mb| mb.starts_with("z6Mk"))
}

async fn handle_challenge(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
    let payload: challenge::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    // The subject the producer intends to authenticate as. Optional in the
    // spec; a challenge naming none still mints a nonce (`did` is what
    // `handle_challenge` ACL-gates on, so an empty subject falls through its
    // "unenrolled subject" branch — the same non-oracle answer an unknown
    // subject gets). Whether the caller is unauthenticated over this
    // transport is irrelevant here: nothing about *this* verb needs the
    // caller's own identity, only the identity they are asking a challenge be
    // bound to.
    let subject = payload
        .subject
        .as_ref()
        .map(|s| s.to_string())
        .unwrap_or_default();
    let backend = match crate::auth::VtcAuthBackend::from_state(state).await {
        Ok(b) => b,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let resp = match vti_common::auth::handlers::handle_challenge(
        &backend,
        ChallengeInput {
            did: subject,
            session_pubkey_b58btc: None,
        },
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    success_response(&doc, resp)
}

/// `handle_authenticate`'s input: the session key
/// (validated + refused before the challenge is spent, same as
/// did-hosting-control) and the framework-verified signer as `signer_did`.
///
/// Every document reaching `dispatch_typed` has already had its recipient
/// bound to this VTC (`dispatch_trust_task_core` SPEC §7.2 item 5b/8), so
/// `AudienceBinding::Transport` is correct here exactly as it is for every
/// other already-verified dispatched task — there is no separate recipient
/// check left for the handler to make.
struct SessionKeyOutcome {
    session_pubkey_b58btc: Option<String>,
}

fn resolve_session_key<P>(
    doc: &TrustTask<P>,
    requested: Option<&str>,
    unsupported_code: &'static str,
) -> Result<SessionKeyOutcome, TrustTaskOutcome> {
    match requested {
        None => Ok(SessionKeyOutcome {
            session_pubkey_b58btc: None,
        }),
        Some(key) => match ed25519_session_key(key) {
            Some(mb) => Ok(SessionKeyOutcome {
                session_pubkey_b58btc: Some(mb.to_string()),
            }),
            None => {
                tracing::warn!(session_key = %key, "authenticate refused: unsupported session key type");
                Err(reject_with_code(
                    doc,
                    extended_code(unsupported_code),
                    "this service binds Ed25519 did:key session keys only",
                    Some(serde_json::json!({ "requested": key })),
                ))
            }
        },
    }
}

/// The members of an `auth/authenticate` payload this service reads, from the
/// version the document names, each under its own schema: 0.3's `principal`
/// of at most 2,048 characters and `sessionKey` of 512, 0.4's of 4,096 each
/// (trust-tasks-tf #1552), so a post-quantum `did:key` principal is read only
/// at 0.4.
pub(crate) struct AuthenticateRequest {
    pub(crate) principal: Option<String>,
    pub(crate) session_key: Option<String>,
    pub(crate) session_id: String,
    pub(crate) challenge: String,
}

impl AuthenticateRequest {
    /// Read `doc`'s payload at its own version.
    pub(crate) fn read(doc: &TrustTask<Value>) -> Result<Self, TrustTaskOutcome> {
        if doc.type_uri.to_string() == AUTHENTICATE_V0_4_TYPE {
            #[allow(deprecated)] // the VTC serves 0.4; 0.5 is a follow-up.
            let p: authenticate_v0_4::Payload = parse_spec_payload(doc)?;
            #[allow(deprecated)]
            return Ok(Self {
                principal: p.principal.map(|d| d.to_string()),
                session_key: p.session_key.map(|k| k.to_string()),
                session_id: p.session_id.to_string(),
                challenge: p.challenge.to_string(),
            });
        }
        #[allow(deprecated)] // 0.3 is read under its own bounds.
        let p: authenticate_v0_3::Payload = parse_spec_payload(doc)?;
        #[allow(deprecated)]
        Ok(Self {
            principal: p.principal.map(|d| d.to_string()),
            session_key: p.session_key.map(|k| k.to_string()),
            session_id: p.session_id.to_string(),
            challenge: p.challenge.to_string(),
        })
    }
}

/// `auth/authenticate/0.3` and `0.4`, answered alike.
async fn handle_authenticate(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let Some(signer_did) = ctx.verified_signer.clone() else {
        return reject_with(&doc, RejectReason::ProofRequired);
    };
    let payload = match AuthenticateRequest::read(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };

    // Proxied login (`principal` present and unequal to the signer): this
    // build has no delegation-evidence verifier, so it fails closed rather
    // than accepting an unverified claim of standing for another VID. See
    // the module doc.
    if let Some(principal) = payload.principal.as_ref()
        && *principal != signer_did
    {
        tracing::warn!(
            principal = %principal,
            delegate = %signer_did,
            "proxied authenticate refused: this build verifies no delegation evidence"
        );
        return reject_with_code(
            &doc,
            extended_code(AUTHENTICATE_V0_3_ERR_DELEGATION_NOT_RECOGNIZED),
            "this service does not verify delegation evidence; authenticate with the \
             principal's own key",
            None,
        );
    }

    let session_key = match resolve_session_key(
        &doc,
        payload.session_key.as_deref(),
        AUTHENTICATE_ERR_SESSION_KEY_UNSUPPORTED,
    ) {
        Ok(k) => k,
        Err(reject) => return reject,
    };
    let backend = match crate::auth::VtcAuthBackend::from_state(state).await {
        Ok(b) => b,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let resp = match vti_common::auth::handlers::handle_authenticate(
        &backend,
        AuthenticateInput {
            session_id: payload.session_id,
            challenge: payload.challenge,
            // Never proxied here (refused above), so the acting party is
            // always the verified signer itself.
            signer_did,
            created_time: None,
            session_pubkey_b58btc: session_key.session_pubkey_b58btc,
            audience: AudienceBinding::Transport,
        },
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    success_response(&doc, resp)
}

/// `auth/refresh/0.2` — the opaque refresh token is the credential (RFC 6749
/// §10.4 rotation); a proof, when present, is an extra binding the canonical
/// handler checks against the session's DID, but its absence is not refused
/// here — matching the REST Trust-Task fallback's `signer_did: None` posture
/// for the same reason (see `routes::auth::try_refresh_trust_task`).
async fn handle_refresh_v0_2(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: refresh::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let backend = match crate::auth::VtcAuthBackend::from_state(state).await {
        Ok(b) => b,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let resp = match vti_common::auth::handlers::handle_refresh(
        &backend,
        RefreshInput {
            refresh_token: payload.refresh_token.to_string(),
            signer_did: ctx.verified_signer.clone(),
        },
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    success_response(&doc, resp)
}
