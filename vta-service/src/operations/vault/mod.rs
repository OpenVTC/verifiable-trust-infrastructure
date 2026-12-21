//! Vault operations layer — primitives the vault trust-task handlers
//! reach for when they need elevated authority (e.g. resolving the
//! signing key referenced by a `did-self-issued` vault entry without
//! re-running the caller-facing ACL gate).
//!
//! M2B.2b ships the SIOP id-token issuance path used by
//! `vault/proxy-login/0.1` when the entry's secret is a
//! `did-self-issued` reference. Password POST + OAuth refresh drivers
//! land in M2B.5 — they'll grow this module rather than the handler's
//! file so the auth-elevated paths stay scoped here.

use affinidi_messaging_didcomm::Message;
use affinidi_tdk::messaging::ATM;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use uuid::Uuid;

use crate::error::AppError;
use crate::operations::internal_authority::InternalAuthority;
use crate::store::KeyspaceHandle;

/// Default policy for wallet sign-in documents (`auth/oob/identify`,
/// `auth/oob/grant`) on `vault/sign-trust-task`.
pub mod oob_sign_in;
/// `vault/proxy-login/0.1` driver dispatch + session-blob sealing.
pub mod proxy_login;
/// `vault/release/0.1` sealing logic.
pub mod release;
/// `vault/sign-trust-task/0.1` envelope validation + signing.
pub mod sign_trust_task;
/// `vault/upsert/0.1` sealed-secret unsealing.
pub mod upsert;

/// DIDComm `Message.typ` for the proxy-login envelope's cleartext (a
/// `SessionBlob` per `vault/_shared/0.1/session-blob`). Workspace-namespaced,
/// same as [`RELEASE_INNER_MSG_TYPE`].
pub const PROXY_LOGIN_INNER_MSG_TYPE: &str =
    "https://openvtc.org/vault/proxy-login/session-envelope/1.0";

/// Human-readable label for a [`vti_common::vault::SecretKind`] — used in
/// error messages so the consumer sees `secretKind password` instead of a
/// numeric discriminant. Shared by the proxy-login + sign-trust-task handlers.
pub fn secret_kind_label(kind: vti_common::vault::SecretKind) -> &'static str {
    use vti_common::vault::SecretKind;
    match kind {
        SecretKind::Password => "password",
        SecretKind::Passkey => "passkey",
        SecretKind::OauthTokens => "oauth-tokens",
        SecretKind::DidSelfIssued => "did-self-issued",
        SecretKind::DidcommPeer => "didcomm-peer",
        SecretKind::BearerToken => "bearer-token",
        SecretKind::SshKey => "ssh-key",
        SecretKind::Custom => "custom",
        // `SecretKind` is `#[non_exhaustive]`.
        _ => "unknown",
    }
}

/// DIDComm `Message.typ` for the release envelope's cleartext. Workspace-
/// namespaced (not a Trust Task URI) — purely transport metadata inside the
/// JWE; the consumer parses the JWE body as `VaultSecret` directly per the
/// `vault/release/0.1` spec.
pub const RELEASE_INNER_MSG_TYPE: &str = "https://openvtc.org/vault/release/secret-envelope/1.0";

/// Authcrypt `body` from the VTA (`vta_did`) to `holder_did`, returning the
/// JWE. Shared by the release + proxy-login flows — both seal a cleartext body
/// (a `VaultSecret` / a `SessionBlob`) to the calling holder, authcrypted as
/// the VTA and never signed first (`vti_common::didcomm_pack`): the holder may
/// be the browser wallet, whose JS DIDComm library binds the plaintext `from`
/// to the authcrypt `skid`. `inner_type` is the inner DIDComm `Message.typ`.
pub async fn authcrypt_to_holder(
    atm: &ATM,
    vta_did: &str,
    holder_did: &str,
    inner_type: &str,
    body: serde_json::Value,
) -> Result<String, AppError> {
    let msg = Message::build(Uuid::new_v4().to_string(), inner_type.to_string(), body)
        .from(vta_did.to_string())
        .to(holder_did.to_string())
        .finalize();
    vti_common::didcomm_pack::pack_authcrypt(atm, &msg, holder_did, vta_did)
        .await
        .map_err(|e| AppError::Internal(format!("pack_authcrypt failed: {e}")))
}

/// HTTP-POST driver for vault/proxy-login/0.1 against
/// `VaultSecret::Password` entries with a populated `loginConfig`.
/// Pulls in `reqwest` + `url`, so it's gated behind `webvh` — every
/// real consumer of vta-service (local binary + enclave) enables that
/// feature already, but the gating keeps `cargo check
/// --no-default-features` honest.
#[cfg(feature = "webvh")]
pub mod password_post;

/// Audit channel tag for the internal authority used by
/// proxy-login key resolution.
const PROXY_LOGIN_CHANNEL: &str = "vault-proxy-login-internal";

/// Audit channel tag for the internal authority used by
/// sign-trust-task key resolution.
const SIGN_TRUST_TASK_CHANNEL: &str = "vault-sign-trust-task-internal";

/// Default SIOP id_token lifetime (seconds). The vault/proxy-login spec
/// recommends a short window; 300 s is a sensible ceiling for a one-shot
/// login token.
pub const PROXY_LOGIN_ID_TOKEN_TTL_SECS: u64 = 300;

/// The key a vault entry names (`signingKeyId`), held in custody, to sign as
/// the entry's DID: the SIOP id_token of `vault/proxy-login` and the envelope
/// proof of `vault/sign-trust-task`. The signer signs; the private key is never
/// read out.
///
/// Auth: gated by `InternalAuthority`. The caller has already validated the
/// capability and the entry's context scope. The key is held to
/// `entry_context_id`'s subtree here (key custody rule 7): `key_id` is the
/// entry's `signingKeyId`, which whoever wrote the entry chose, and
/// `InternalAuthority` skips the ACL, so without this check an entry naming
/// `{vta_did}#key-0` (or another tenant's key) makes the VTA sign as that key
/// for the entry's writer. `purpose` names the door in the audit row.
#[allow(clippy::too_many_arguments)]
pub async fn load_entry_signer<'a>(
    keys_ks: &'a KeyspaceHandle,
    imported_ks: &'a KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &'a crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    key_id: &str,
    entry_context_id: &str,
    purpose: EntrySigningPurpose,
) -> Result<crate::operations::keys::InternalKeySigner<'a>, AppError> {
    let (tag, channel) = match purpose {
        EntrySigningPurpose::ProxyLogin => ("vault-proxy-login", PROXY_LOGIN_CHANNEL),
        EntrySigningPurpose::SignTrustTask => ("vault-sign-trust-task", SIGN_TRUST_TASK_CHANNEL),
    };
    crate::operations::key_custody::require_referenced_key_in_scope(
        keys_ks,
        key_id,
        entry_context_id,
        audit,
        &format!("internal:{tag}"),
        tag,
    )
    .await?;
    // An entry signs as its writer: general signing, which a key bound to an
    // `attestation`, `update` or `messaging` role never does (VTI-KEY-110,
    // VTI-KEY-113, VTI-VTA-009).
    crate::operations::key_custody::require_key_use(
        keys_ks,
        audit,
        &format!("internal:{tag}"),
        key_id,
        vta_key_roles::key_use::KeyUse::GeneralSigning,
        channel,
    )
    .await?;
    let signer = crate::operations::keys::get_key_signer_internal(
        keys_ks,
        imported_ks,
        contexts_ks,
        engine,
        audit,
        InternalAuthority::new(tag),
        key_id,
        channel,
    )
    .await?;
    // The proof's (or the JWS's) key id IS the key record's id.
    Ok(signer.with_verification_method(key_id))
}

/// Which vault door is signing as an entry: what the audit row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntrySigningPurpose {
    /// `vault/proxy-login`'s SIOP id_token.
    ProxyLogin,
    /// `vault/sign-trust-task`'s envelope proof.
    SignTrustTask,
}

/// Build a SIOPv2 id_token (compact Ed25519 JWS) on behalf of a
/// `did-self-issued` vault entry. Header carries the entry's
/// `signing_key_id` as `kid`; payload follows SIOP shape with
/// `iss == sub` (the self-issued DID), `aud` (the relying-party DID or
/// origin), `nonce` (caller-supplied verbatim if `Some`, else a fresh
/// UUIDv4), server-issued `iat`/`exp`.
///
/// Unlike a token where the VTA vouches for someone (`iss = vta_did`,
/// `sub = holder_did`), SIOP has `iss == sub` (the holder self-asserts). The actual signing
/// authority is the VTA — it holds the key — but the wire shape
/// presents the DID as both issuer and subject because the relying
/// party only knows the DID, not who custodies its keys.
///
/// **Nonce handling.** Per `vault/proxy-login/0.1` conformance bullet
/// #5, when the consumer supplies `nonce` the maintainer MUST embed
/// it verbatim. The canonical use is SIOPv2: the RP's authorization-
/// request `nonce` MUST appear as the `nonce` claim in the id_token
/// or the RP's exact-match check fails. We treat the supplied nonce
/// as opaque — no trimming, canonicalisation, or re-encoding. When
/// `None`, the maintainer generates a fresh UUIDv4; that path is
/// appropriate for push-mode flows where the consumer doesn't
/// pre-fetch a challenge.
pub async fn build_siop_id_token(
    siop_did: &str,
    signing_key_id: &str,
    audience: &str,
    nonce: Option<&str>,
    iat: u64,
    ttl_secs: u64,
    signer: &dyn affinidi_data_integrity::signer::Signer,
) -> Result<String, AppError> {
    // The header says EdDSA, so only an Ed25519 key may sign it.
    if signer.key_type() != affinidi_secrets_resolver::secrets::KeyType::Ed25519 {
        return Err(AppError::Validation(format!(
            "a SIOP id_token is EdDSA; key `{signing_key_id}` is not Ed25519"
        )));
    }
    let header = json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": signing_key_id,
    });
    let nonce_claim = match nonce {
        Some(n) => n.to_string(),
        None => uuid::Uuid::new_v4().to_string(),
    };
    let payload = json!({
        "iss": siop_did,
        "sub": siop_did,
        "aud": audience,
        "nonce": nonce_claim,
        "iat": iat,
        "exp": iat.saturating_add(ttl_secs),
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header)
            .map_err(|e| AppError::Internal(format!("serialize SIOP header: {e}")))?,
    );
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&payload)
            .map_err(|e| AppError::Internal(format!("serialize SIOP payload: {e}")))?,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = signer
        .sign(signing_input.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("sign the SIOP id_token: {e}")))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature);

    Ok(format!("{signing_input}.{sig_b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_secrets_resolver::secrets::Secret;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[tokio::test]
    async fn siop_id_token_round_trip_verifies_against_signing_key() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        let verifying_key: VerifyingKey = (&signing_key).into();

        let siop_did = "did:webvh:Q1:proxy.example:persona-work";
        let kid = format!("{siop_did}#key-0");
        let audience = "did:web:rp.example";
        let iat = 1_700_000_000u64;
        let ttl = 300;

        let jws = build_siop_id_token(siop_did, &kid, audience, None, iat, ttl, &signer)
            .await
            .expect("build SIOP id_token");

        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWS = 3 parts");

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig decode");
        let signature = Signature::from_slice(&sig_bytes).expect("sig parse");
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .expect("signature verifies against the signing key's public half");

        // Header carries the right kid + alg.
        let header_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header decode"))
                .expect("header parse");
        assert_eq!(header_json["alg"], "EdDSA");
        assert_eq!(header_json["typ"], "JWT");
        assert_eq!(header_json["kid"], kid);

        // Payload: iss == sub == siop_did; aud, iat, exp as specified;
        // nonce is a non-empty server-generated string.
        let payload_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("payload decode"))
                .expect("payload parse");
        assert_eq!(payload_json["iss"], siop_did);
        assert_eq!(payload_json["sub"], siop_did);
        assert_eq!(payload_json["aud"], audience);
        assert_eq!(payload_json["iat"], iat);
        assert_eq!(payload_json["exp"], iat + ttl);
        assert!(
            payload_json["nonce"]
                .as_str()
                .map(|n| !n.is_empty())
                .unwrap_or(false),
            "nonce is server-generated and non-empty"
        );
    }

    #[tokio::test]
    async fn siop_id_token_different_signing_key_fails_verification() {
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        let wrong_key: VerifyingKey = (&SigningKey::from_bytes(&[99u8; 32])).into();

        let jws = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            None,
            1_700_000_000,
            300,
            &signer,
        )
        .await
        .unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        assert!(
            wrong_key.verify(signing_input.as_bytes(), &sig).is_err(),
            "verification must fail against an unrelated public key"
        );
    }

    #[tokio::test]
    async fn siop_id_token_embeds_caller_nonce_verbatim() {
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        // Pick a nonce that's NOT a UUID and contains characters the
        // server might be tempted to canonicalise — verifies we treat
        // it as opaque per the spec.
        let nonce = "rp-challenge_5e3f-AB cd~!@#$%^&*()";
        let jws = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            Some(nonce),
            1_700_000_000,
            300,
            &signer,
        )
        .await
        .expect("build SIOP id_token with caller nonce");
        let parts: Vec<&str> = jws.split('.').collect();
        let payload_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            payload_json["nonce"], nonce,
            "caller-supplied nonce must appear verbatim in the id_token's nonce claim"
        );
    }

    #[tokio::test]
    async fn siop_id_token_generates_uuid_nonce_when_none_supplied() {
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        let jws = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            None,
            1_700_000_000,
            300,
            &signer,
        )
        .await
        .unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        let payload_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        let n = payload_json["nonce"].as_str().expect("nonce is a string");
        // UUIDv4: 8-4-4-4-12 hex with dashes = 36 chars total.
        assert_eq!(n.len(), 36, "fallback nonce is a UUIDv4 (36 chars)");
        assert!(
            uuid::Uuid::parse_str(n).is_ok(),
            "fallback nonce parses as a UUID"
        );
    }

    /// The header says EdDSA, so a key of any other type is refused before
    /// anything is signed.
    #[tokio::test]
    async fn siop_id_token_refuses_a_key_that_is_not_ed25519() {
        let p256 = Secret::generate_p256(None, None).expect("a P-256 key");
        let err = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            None,
            1_700_000_000,
            300,
            &p256,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }
}
