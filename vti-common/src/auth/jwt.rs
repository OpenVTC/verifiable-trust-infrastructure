use crate::error::AppError;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

/// JWT claims for VTA/VTC access tokens.
///
/// Aligns with the OIDC Core §2 / RFC 8176 vocabulary so the same
/// claim names other identity stacks emit work here unchanged:
///
/// - `amr` — *Authentication Methods References*. Per [RFC 8176]
///   the canonical short strings are `pwd`, `hwk`, `swk`, `iris`,
///   `face`, `sms`, etc.; the VTI vocabulary in current use is
///   `"did"` (challenge-response), `"passkey"` (WebAuthn), `"vta"`
///   (verifiable-trust-agent attestation). Multi-factor sessions
///   list every method that contributed.
/// - `acr` — *Authentication Context Class Reference*. The
///   recommended set is `"aal1"` (single-factor DID), `"aal2"`
///   (a second possession-or-biometric factor confirmed), `"aal3"`
///   (hardware-bound second factor).
///
/// `Default` derives so test fixtures and follow-up constructions can
/// use `Claims { aud: ..., ..Default::default() }` without listing
/// every field — production minters still set the values that
/// matter, but the boilerplate at non-load-bearing call sites
/// (default-empty in tests, mocks, examples) stays out of the way.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Claims {
    pub aud: String,
    pub sub: String,
    pub session_id: String,
    pub role: String,
    #[serde(default)]
    pub contexts: Vec<String>,
    pub exp: u64,
    /// Issued-at, Unix seconds. Mirrors OIDC Core §2 / RFC 7519
    /// §4.1.6. The extractor doesn't gate on it directly — `exp`
    /// is the only mandatory freshness check — but `iat` lets
    /// audit logs and downstream consumers distinguish a re-issued
    /// token from the original mint, and lets clock-skew analysis
    /// detect a stuck issuer.
    ///
    /// `#[serde(default)]` so tokens minted before `iat` landed
    /// deserialise as `iat=0` — never confused with a fresh mint
    /// because `iat==0` is older than any real session.
    #[serde(default)]
    pub iat: u64,
    /// Indicates the service is running inside a Trusted Execution Environment.
    /// Only present (and `true`) when TEE is active; omitted when false to
    /// reduce token size.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tee_attested: bool,
    /// Authentication Methods References per [RFC 8176]. Empty when
    /// the consumer's authentication path did not categorise the
    /// factor (e.g. legacy tokens minted before AAL plumbing landed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// Authentication Context Class Reference per OIDC Core §2.
    /// Empty when not categorised.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub acr: String,
    /// JWT ID (RFC 7519 §4.1.7) — a per-issue nonce that pins this access
    /// token to the session's current `token_id`. The extractor rejects a
    /// token whose `jti` does not match `Session.token_id`, so
    /// minting a fresh token immediately supersedes the prior one for the
    /// same session. Load-bearing once a session_id stops rotating on
    /// refresh; harmless before then (each session already has exactly one live
    /// token). `#[serde(default)]` so pre-`jti` tokens deserialise with an empty
    /// string, which matches no session.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub jti: String,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// HKDF `info` for the HS384 session-token key: a version, so a later key
/// derivation is a new label rather than a silent change to this one.
const HS384_KEY_INFO: &[u8] = b"vti-session-token/hs384/v1";

/// How long after this process started an Ed25519 (`EdDSA`) access token
/// issued before it started is still accepted. Bounds the upgrade window:
/// tokens minted by the previous version stay usable until they expire, and
/// after this nothing signed with EdDSA is accepted at all.
pub const LEGACY_EDDSA_WINDOW_SECS: u64 = 24 * 60 * 60;

/// The keys of a service's own access tokens.
///
/// Tokens are **HS384** (RFC 7518 §3.2): an HMAC-SHA-384 under a 48-byte key
/// derived from the service's 32-byte session secret by HKDF-SHA-384. The
/// service is the only party that ever verifies its own tokens — nothing
/// publishes a verification key — so a MAC is enough, and unlike the Ed25519
/// signature it replaces it does not fall to a quantum-capable forger. It is
/// also cheaper: an HMAC verify is well under a microsecond.
///
/// **Upgrade window.** Tokens issued by a version that signed with Ed25519 are
/// accepted for [`LEGACY_EDDSA_WINDOW_SECS`] after this process started, and
/// only if issued (`iat`) before it started and expiring (`exp`) inside the
/// window. Nothing this process issues is EdDSA, so an EdDSA token claiming a
/// later `iat` is refused outright.
///
/// The algorithm a token is checked under is chosen from this fixed table by
/// its header, and each key is only ever tried under its own algorithm, so a
/// token cannot pick a weaker check (no `none`, no algorithm confusion).
pub struct JwtKeys {
    encoding: EncodingKey,
    decoding: DecodingKey,
    /// Ed25519 verification key for tokens from before the upgrade.
    legacy_eddsa: DecodingKey,
    /// Unix seconds this key set was built (process start, in practice).
    legacy_cutoff: u64,
    /// Audience string used for encoding and validation (e.g., "VTA" or "VTC").
    audience: String,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The 32-byte session-token secret: the one object holding it between where
/// it is read (the VTA's encrypted `KEYS` row, a VTC's config) and the
/// [`JwtKeys`] built from it (post-quantum design note §5.8.4).
///
/// Deliberately not `Clone`, `Debug` or `Serialize`: it cannot be copied into
/// a log line, a config struct or a second owner by accident. Zeroized on drop.
pub struct SessionTokenKey(zeroize::Zeroizing<[u8; 32]>);

impl SessionTokenKey {
    /// Take the secret from its 32 stored bytes. Any other length is
    /// `AppError::Config`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| AppError::Config("session-token key must be exactly 32 bytes".into()))?;
        Ok(Self(zeroize::Zeroizing::new(arr)))
    }

    /// Take the secret from its config encoding: base64url without padding.
    pub fn from_base64(b64: &str) -> Result<Self, AppError> {
        use base64::Engine as _;
        let bytes = zeroize::Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|e| AppError::Config(format!("invalid jwt_signing_key base64: {e}")))?,
        );
        Self::from_bytes(&bytes)
            .map_err(|_| AppError::Config("jwt_signing_key must be exactly 32 bytes".into()))
    }
}

impl JwtKeys {
    /// Build the key set for `audience` from the session-token secret.
    pub fn from_session_key(key: &SessionTokenKey, audience: &str) -> Result<Self, AppError> {
        Self::from_ed25519_bytes(&key.0, audience)
    }

    /// Create JWT keys from the configured `jwt_signing_key`: a base64
    /// (unpadded) 32-byte session secret. A bad encoding or length is
    /// `AppError::Config`. Shared by the VTA and VTC boot paths (#2572).
    pub fn from_base64_seed(b64: &str, audience: &str) -> Result<Self, AppError> {
        let keys = Self::from_session_key(&SessionTokenKey::from_base64(b64)?, audience)?;
        debug!("JWT signing key decoded successfully");
        Ok(keys)
    }

    /// Create JWT keys from the 32-byte session secret.
    ///
    /// `audience` is the expected JWT audience claim (e.g., "VTA" or "VTC").
    ///
    /// The name is historical: the secret was an Ed25519 seed, and still is
    /// for the upgrade window (the legacy verification key is its public
    /// half). New tokens are HS384 under a key derived from it, so the stored
    /// secret, its backups and the TEE fingerprint over it are unchanged.
    pub fn from_ed25519_bytes(private_bytes: &[u8; 32], audience: &str) -> Result<Self, AppError> {
        Self::with_cutoff(private_bytes, audience, now_secs())
    }

    fn with_cutoff(
        private_bytes: &[u8; 32],
        audience: &str,
        legacy_cutoff: u64,
    ) -> Result<Self, AppError> {
        let mut mac_key = zeroize::Zeroizing::new([0u8; 48]);
        hkdf::Hkdf::<sha2::Sha384>::new(None, private_bytes)
            .expand(HS384_KEY_INFO, mac_key.as_mut())
            .map_err(|_| AppError::Internal("HKDF-SHA384 expand of 48 bytes failed".into()))?;

        let public_bytes = ed25519_dalek::SigningKey::from_bytes(private_bytes)
            .verifying_key()
            .to_bytes();

        let key_err = |e: jsonwebtoken::errors::Error| {
            AppError::Internal(format!("HS384 session-token key rejected: {e}"))
        };
        Ok(Self {
            encoding: EncodingKey::from_secret(mac_key.as_ref()).map_err(key_err)?,
            decoding: DecodingKey::from_secret(mac_key.as_ref()).map_err(key_err)?,
            // The aws_lc_rs backend takes the raw 32-byte public key here.
            legacy_eddsa: DecodingKey::from_ed_der(&public_bytes),
            legacy_cutoff,
            audience: audience.to_string(),
        })
    }

    /// The same signing key, bound to a different audience.
    ///
    /// For a service that issues two classes of token which must never be
    /// accepted for one another — the VTC's administrator sessions (`VTC`) and
    /// its member-portal sessions (`VTC-member`). Each instance validates only
    /// its own `aud`, so a token minted by one is refused by the other exactly
    /// as a VTA token is refused by the VTC.
    pub fn for_audience(&self, audience: &str) -> Self {
        Self {
            encoding: self.encoding.clone(),
            decoding: self.decoding.clone(),
            legacy_eddsa: self.legacy_eddsa.clone(),
            legacy_cutoff: self.legacy_cutoff,
            audience: audience.to_string(),
        }
    }

    /// Encode claims into an HS384 access token.
    pub fn encode(&self, claims: &Claims) -> Result<String, AppError> {
        let header = Header::new(Algorithm::HS384);
        jsonwebtoken::encode(&header, claims, &self.encoding)
            .map_err(|e| AppError::Internal(format!("JWT encode failed: {e}")))
    }

    fn validation(&self, alg: Algorithm) -> Validation {
        let mut validation = Validation::new(alg);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "sub", "aud", "session_id", "role"]);
        validation
    }

    /// Decode and validate an access token, returning the claims.
    pub fn decode(&self, token: &str) -> Result<Claims, AppError> {
        self.decode_at(token, now_secs())
    }

    fn decode_at(&self, token: &str, now: u64) -> Result<Claims, AppError> {
        let unauthorized = |e: &dyn std::fmt::Display| {
            debug!(error = %e, "JWT decode failed");
            AppError::Unauthorized(format!("invalid token: {e}"))
        };
        // The header is untrusted: it only selects which fixed (key, alg)
        // pair to try, and each pair validates only its own algorithm.
        let header = jsonwebtoken::decode_header(token).map_err(|e| unauthorized(&e))?;
        match header.alg {
            Algorithm::HS384 => jsonwebtoken::decode::<Claims>(
                token,
                &self.decoding,
                &self.validation(Algorithm::HS384),
            )
            .map(|data| data.claims)
            .map_err(|e| unauthorized(&e)),
            Algorithm::EdDSA => {
                let window_end = self.legacy_cutoff.saturating_add(LEGACY_EDDSA_WINDOW_SECS);
                if now >= window_end {
                    return Err(unauthorized(&"EdDSA tokens are no longer accepted"));
                }
                let claims = jsonwebtoken::decode::<Claims>(
                    token,
                    &self.legacy_eddsa,
                    &self.validation(Algorithm::EdDSA),
                )
                .map(|data| data.claims)
                .map_err(|e| unauthorized(&e))?;
                if claims.iat >= self.legacy_cutoff || claims.exp > window_end {
                    return Err(unauthorized(
                        &"EdDSA token not issued before the upgrade or outlives its window",
                    ));
                }
                Ok(claims)
            }
            other => Err(unauthorized(&format!(
                "unsupported token algorithm {other:?}"
            ))),
        }
    }

    /// Create claims for a new access token that lasts `expiry_secs` from now.
    ///
    /// Where the end was already worked out, for a session row or a response,
    /// use [`Self::new_claims_until`]: this reads the clock again, and the
    /// token can end a second after it.
    pub fn new_claims(
        &self,
        sub: String,
        session_id: String,
        role: String,
        contexts: Vec<String>,
        expiry_secs: u64,
        tee_attested: bool,
    ) -> Claims {
        self.claims(sub, session_id, role, contexts, tee_attested, |now| {
            now + expiry_secs
        })
    }

    /// Create claims for a new access token that expires at `expires_at`
    /// (epoch seconds), whatever the clock reads now.
    pub fn new_claims_until(
        &self,
        sub: String,
        session_id: String,
        role: String,
        contexts: Vec<String>,
        expires_at: u64,
        tee_attested: bool,
    ) -> Claims {
        self.claims(sub, session_id, role, contexts, tee_attested, |_| {
            expires_at
        })
    }

    fn claims(
        &self,
        sub: String,
        session_id: String,
        role: String,
        contexts: Vec<String>,
        tee_attested: bool,
        exp: impl FnOnce(u64) -> u64,
    ) -> Claims {
        // Fall back to 0 if the clock is before UNIX_EPOCH — happens on
        // recovery boots before NTP sync. Token would expire immediately
        // in that (very unusual) state, which is safer than panicking in
        // a hot auth path.
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let exp = exp(now_secs);

        Claims {
            aud: self.audience.clone(),
            sub,
            session_id,
            role,
            contexts,
            exp,
            iat: now_secs,
            tee_attested,
            amr: Vec::new(),
            acr: String::new(),
            jti: String::new(),
        }
    }
}

impl Claims {
    /// Builder-style setter for the `amr` + `acr` claims. Production
    /// minters that know how the session was authenticated call this
    /// after [`JwtKeys::new_claims`] to attach the AAL signal:
    ///
    /// ```ignore
    /// let claims = jwt_keys.new_claims(/* ... */)
    ///     .with_aal(vec!["did".into()], "aal1");
    /// ```
    ///
    /// Step-up flows append a factor and raise the acr:
    ///
    /// ```ignore
    /// claims = claims.with_aal(vec!["did".into(), "passkey".into()], "aal2");
    /// ```
    /// Builder-style setter for the `jti` pin. Minters call this after
    /// [`JwtKeys::new_claims`] with the same value they persist as the
    /// session's `token_id`, so the extractor's pin check matches. Defaults to
    /// empty (no pin) when not called.
    pub fn with_jti(mut self, jti: impl Into<String>) -> Self {
        self.jti = jti.into();
        self
    }

    pub fn with_aal(mut self, amr: Vec<String>, acr: impl Into<String>) -> Self {
        self.amr = amr;
        self.acr = acr.into();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The end the caller worked out is the token's, whatever the clock reads
    /// by the time the token is made.
    #[test]
    fn claims_until_a_time_end_then() {
        let keys = JwtKeys::from_ed25519_bytes(&[7u8; 32], "VTA").unwrap();
        for end in [1, crate::auth::session::now_epoch() + 30] {
            let claims = keys.new_claims_until(
                "did:key:zS".into(),
                "s".into(),
                "reader".into(),
                vec![],
                end,
                false,
            );
            assert_eq!(claims.exp, end);
        }
    }
    use base64::Engine;

    /// Pin jsonwebtoken's default `CryptoProvider` to `aws_lc_rs`
    /// once per process. Required because jsonwebtoken's auto-select
    /// panics when more than one provider is in the feature graph;
    /// `cargo test --workspace` unifies features across crates and
    /// can produce that situation. We compile `jsonwebtoken` with
    /// only the `aws_lc_rs` backend (the `rust_crypto` bundle pulls
    /// in `rsa` which is exposed to RUSTSEC-2023-0071), so this is
    /// also the only backend available at runtime.
    fn init_jwt_provider() {
        use std::sync::Once;
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
        });
    }

    fn test_keys() -> JwtKeys {
        init_jwt_provider();
        JwtKeys::from_ed25519_bytes(&[0x42u8; 32], "VTA").unwrap()
    }

    #[test]
    fn test_jwt_roundtrip() {
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-1".into(),
            "admin".into(),
            vec!["vta".into()],
            900,
            false,
        );
        let token = keys.encode(&claims).unwrap();
        let decoded = keys.decode(&token).unwrap();
        assert_eq!(decoded.sub, "did:key:z6Mk");
        assert_eq!(decoded.role, "admin");
        assert!(!decoded.tee_attested);
    }

    #[test]
    fn jti_defaults_empty_and_round_trips_when_set() {
        let keys = test_keys();
        // Default: no pin.
        let plain = keys.new_claims(
            "did:key:z6Mk".into(),
            "s".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        assert_eq!(plain.jti, "", "jti defaults empty (unpinned)");
        assert!(!keys.encode(&plain).unwrap().is_empty());

        // Pinned via the builder: survives encode → decode.
        let pinned = keys
            .new_claims(
                "did:key:z6Mk".into(),
                "s".into(),
                "admin".into(),
                vec![],
                900,
                false,
            )
            .with_jti("tok-abc123");
        assert_eq!(pinned.jti, "tok-abc123");
        let decoded = keys.decode(&keys.encode(&pinned).unwrap()).unwrap();
        assert_eq!(
            decoded.jti, "tok-abc123",
            "jti must round-trip so the extractor pin can match"
        );
    }

    #[test]
    fn test_jwt_tee_attested_true() {
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-2".into(),
            "admin".into(),
            vec![],
            900,
            true,
        );
        let token = keys.encode(&claims).unwrap();

        // Verify the raw JSON contains tee_attested
        let parts: Vec<&str> = token.split('.').collect();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(json["tee_attested"], true);

        let decoded = keys.decode(&token).unwrap();
        assert!(decoded.tee_attested);
    }

    #[test]
    fn test_jwt_tee_attested_false_omitted() {
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-3".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        let token = keys.encode(&claims).unwrap();

        // Verify tee_attested is NOT in the JSON (skip_serializing_if)
        let parts: Vec<&str> = token.split('.').collect();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert!(json.get("tee_attested").is_none());
    }

    #[test]
    fn for_audience_tokens_are_refused_across_audiences() {
        let admin = JwtKeys::from_ed25519_bytes(&[0x42u8; 32], "VTC").unwrap();
        let member = admin.for_audience("VTC-member");

        let token = member
            .encode(&member.new_claims(
                "did:key:z6Mk".into(),
                "sess-m".into(),
                "reader".into(),
                vec![],
                900,
                false,
            ))
            .unwrap();
        assert_eq!(member.decode(&token).unwrap().aud, "VTC-member");
        // Same key, different audience: the admin instance must refuse it.
        assert!(admin.decode(&token).is_err());

        let admin_token = admin
            .encode(&admin.new_claims(
                "did:key:z6Mk".into(),
                "sess-a".into(),
                "admin".into(),
                vec![],
                900,
                false,
            ))
            .unwrap();
        assert!(member.decode(&admin_token).is_err());
    }

    #[test]
    fn test_jwt_audience_parameterized() {
        let vta_keys = JwtKeys::from_ed25519_bytes(&[0x42u8; 32], "VTA").unwrap();
        let vtc_keys = JwtKeys::from_ed25519_bytes(&[0x42u8; 32], "VTC").unwrap();

        // VTA token should decode with VTA keys
        let claims = vta_keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-1".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        let token = vta_keys.encode(&claims).unwrap();
        assert!(vta_keys.decode(&token).is_ok());
        // VTA token should NOT decode with VTC audience
        assert!(vtc_keys.decode(&token).is_err());

        // VTC token should decode with VTC keys
        let claims = vtc_keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-2".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        let token = vtc_keys.encode(&claims).unwrap();
        assert!(vtc_keys.decode(&token).is_ok());
        assert!(vta_keys.decode(&token).is_err());
    }

    // ── Rejection tests ─────────────────────────────────────────────
    //
    // The textbook JWT bypasses: expired tokens, `alg: none` attacks,
    // tampered signatures, wrong signer, missing required claims.
    // These assert the jsonwebtoken crate's defaults are actually on
    // in our wrapper — a misconfigured Validation would silently
    // accept any of them.

    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

    /// Rewrite a JWT's payload with extra mutations applied, re-signing
    /// with the provided keys so the signature stays valid. Used to
    /// test that decode rejects claim-level issues (expiry, missing
    /// fields) rather than accidentally asserting signature failure.
    fn reencode_with<F: FnOnce(&mut serde_json::Value)>(
        keys: &JwtKeys,
        claims: &Claims,
        mutate: F,
    ) -> String {
        let mut payload = serde_json::to_value(claims).unwrap();
        mutate(&mut payload);
        let header = Header::new(Algorithm::HS384);
        let header_json = serde_json::to_vec(&header).unwrap();
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let signing_input = format!(
            "{}.{}",
            B64URL.encode(&header_json),
            B64URL.encode(&payload_json)
        );
        // Re-sign via the wrapper's own encode path by reconstructing
        // via jsonwebtoken. Simplest: just encode a fresh Claims whose
        // serde repr matches our mutated payload.
        let mutated: Claims = serde_json::from_value(payload).unwrap();
        let _ = signing_input;
        keys.encode(&mutated).unwrap()
    }

    #[test]
    fn decode_rejects_expired_token() {
        let keys = test_keys();
        let expired = keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-expired".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        // Drop exp into the past before signing.
        let past_token = reencode_with(&keys, &expired, |payload| {
            payload["exp"] = serde_json::json!(1);
        });

        let err = keys
            .decode(&past_token)
            .expect_err("expired token must be rejected");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[test]
    fn decode_rejects_tampered_signature() {
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-tamper".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        let token = keys.encode(&claims).unwrap();

        // Flip one byte in the signature segment.
        let mut parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let mut sig_bytes = B64URL.decode(parts[2]).unwrap();
        sig_bytes[0] ^= 0x01;
        let tampered_sig = B64URL.encode(&sig_bytes);
        parts[2] = &tampered_sig;
        let tampered = parts.join(".");

        let err = keys
            .decode(&tampered)
            .expect_err("tampered signature must be rejected");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[test]
    fn decode_rejects_alg_none_header() {
        // Classic JWT bypass: forge a header claiming alg=none and
        // omit the signature. The decoder must reject it — only HS384
        // (and, inside the upgrade window, EdDSA) is accepted, each
        // under its own pinned `Validation`.
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-none".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        let payload = serde_json::to_vec(&claims).unwrap();
        let none_header = r#"{"typ":"JWT","alg":"none"}"#;
        let header_b64 = B64URL.encode(none_header.as_bytes());
        let payload_b64 = B64URL.encode(&payload);
        // No signature — some none-accepting parsers still want the
        // trailing dot. Try both shapes.
        for forged in [
            format!("{header_b64}.{payload_b64}."),
            format!("{header_b64}.{payload_b64}"),
        ] {
            let err = keys.decode(&forged).expect_err("alg=none must be rejected");
            assert!(
                matches!(err, AppError::Unauthorized(_)),
                "got {err:?} for shape {forged:?}"
            );
        }
    }

    #[test]
    fn decode_rejects_foreign_signer() {
        // A token signed by a different JWT key must not decode,
        // regardless of audience match.
        let genuine = test_keys();
        let attacker = JwtKeys::from_ed25519_bytes(&[0xAAu8; 32], "VTA").unwrap();

        let claims = attacker.new_claims(
            "did:key:zForged".into(),
            "sess-forged".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        let forged = attacker.encode(&claims).unwrap();

        let err = genuine
            .decode(&forged)
            .expect_err("token signed by foreign key must be rejected");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[test]
    fn decode_rejects_missing_required_claims() {
        // set_required_spec_claims(["exp","sub","aud","session_id","role"])
        // is load-bearing — a caller that drops any of these shouldn't
        // slip through. Build a JWT manually with no `exp` and confirm
        // decode rejects it.
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "sess-missing".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        // Encode normally, then rewrite the payload without `exp`, MACing
        // it with the SAME key so only the missing-claim check can reject it.
        let mut payload = serde_json::to_value(&claims).unwrap();
        payload.as_object_mut().unwrap().remove("exp");
        let forged =
            jsonwebtoken::encode(&Header::new(Algorithm::HS384), &payload, &keys.encoding).unwrap();

        let err = keys
            .decode(&forged)
            .expect_err("token missing `exp` must be rejected");
        assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
    }

    #[test]
    fn decode_rejects_empty_token() {
        let keys = test_keys();
        assert!(matches!(keys.decode(""), Err(AppError::Unauthorized(_))));
    }

    #[test]
    fn decode_rejects_malformed_structure() {
        let keys = test_keys();
        for bad in ["not-a-jwt", "only.two", "four.dot.separated.parts"] {
            let err = keys
                .decode(bad)
                .expect_err(&format!("{bad:?} must be rejected"));
            assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
        }
    }

    // ── HS384 and the EdDSA upgrade window ──────────────────────────

    fn header_alg(token: &str) -> String {
        let header = B64URL.decode(token.split('.').next().unwrap()).unwrap();
        serde_json::from_slice::<serde_json::Value>(&header).unwrap()["alg"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn issued_tokens_are_hs384() {
        let keys = test_keys();
        let token = keys
            .encode(&keys.new_claims(
                "did:key:z6Mk".into(),
                "s".into(),
                "admin".into(),
                vec![],
                900,
                false,
            ))
            .unwrap();
        assert_eq!(header_alg(&token), "HS384");
    }

    #[test]
    fn other_hmac_algorithms_under_the_same_key_are_refused() {
        // Algorithm confusion: a token MACed with the right key but naming
        // HS256 / HS512 must not be accepted — only HS384 is ever tried.
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "s".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        for alg in [Algorithm::HS256, Algorithm::HS512] {
            let token = jsonwebtoken::encode(&Header::new(alg), &claims, &keys.encoding).unwrap();
            let err = keys
                .decode(&token)
                .expect_err("non-HS384 HMAC must be refused");
            assert!(matches!(err, AppError::Unauthorized(_)), "got {err:?}");
        }
    }

    /// Sign `claims` as the previous version did: EdDSA over the seed.
    fn legacy_eddsa_token(seed: &[u8; 32], claims: &Claims) -> String {
        let mut pkcs8 = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        pkcs8.extend_from_slice(seed);
        jsonwebtoken::encode(
            &Header::new(Algorithm::EdDSA),
            claims,
            &EncodingKey::from_ed_der(&pkcs8),
        )
        .unwrap()
    }

    fn legacy_claims(keys: &JwtKeys, iat: u64, exp: u64) -> Claims {
        let mut claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "s".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        claims.iat = iat;
        claims.exp = exp;
        claims
    }

    #[test]
    fn eddsa_token_from_before_the_upgrade_is_accepted_inside_the_window() {
        init_jwt_provider();
        let now = now_secs();
        let seed = [0x42u8; 32];
        let keys = JwtKeys::with_cutoff(&seed, "VTA", now).unwrap();
        let token = legacy_eddsa_token(&seed, &legacy_claims(&keys, now - 60, now + 840));
        assert_eq!(keys.decode_at(&token, now).unwrap().sub, "did:key:z6Mk");
    }

    #[test]
    fn eddsa_token_issued_after_the_upgrade_is_refused() {
        // Nothing this process issues is EdDSA, so an EdDSA token claiming
        // to be issued after it started was not minted by it.
        init_jwt_provider();
        let now = now_secs();
        let seed = [0x42u8; 32];
        let keys = JwtKeys::with_cutoff(&seed, "VTA", now - 60).unwrap();
        let token = legacy_eddsa_token(&seed, &legacy_claims(&keys, now - 30, now + 840));
        assert!(matches!(
            keys.decode_at(&token, now),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn eddsa_token_outliving_the_window_is_refused() {
        init_jwt_provider();
        let now = now_secs();
        let seed = [0x42u8; 32];
        let keys = JwtKeys::with_cutoff(&seed, "VTA", now).unwrap();
        let exp = now + LEGACY_EDDSA_WINDOW_SECS + 1;
        let token = legacy_eddsa_token(&seed, &legacy_claims(&keys, now - 60, exp));
        assert!(matches!(
            keys.decode_at(&token, now),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn eddsa_is_refused_once_the_window_has_closed() {
        init_jwt_provider();
        let now = now_secs();
        let seed = [0x42u8; 32];
        let cutoff = now - LEGACY_EDDSA_WINDOW_SECS;
        let keys = JwtKeys::with_cutoff(&seed, "VTA", cutoff).unwrap();
        let token = legacy_eddsa_token(&seed, &legacy_claims(&keys, cutoff - 60, now + 840));
        assert!(matches!(
            keys.decode_at(&token, now),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn eddsa_token_from_a_foreign_seed_is_refused_inside_the_window() {
        init_jwt_provider();
        let now = now_secs();
        let keys = JwtKeys::with_cutoff(&[0x42u8; 32], "VTA", now).unwrap();
        let token = legacy_eddsa_token(&[0xAAu8; 32], &legacy_claims(&keys, now - 60, now + 840));
        assert!(matches!(
            keys.decode_at(&token, now),
            Err(AppError::Unauthorized(_))
        ));
    }

    #[test]
    fn hs384_key_is_not_the_raw_secret() {
        // The MAC key is HKDF-derived: a token MACed directly under the
        // 32-byte session secret must not verify.
        let keys = test_keys();
        let claims = keys.new_claims(
            "did:key:z6Mk".into(),
            "s".into(),
            "admin".into(),
            vec![],
            900,
            false,
        );
        let raw = EncodingKey::from_secret(&[0x42u8; 32]).unwrap();
        let token = jsonwebtoken::encode(&Header::new(Algorithm::HS384), &claims, &raw).unwrap();
        assert!(keys.decode(&token).is_err());
    }
}
