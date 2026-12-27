//! ID-token signing and the JWKS (plan task 1c; note §3.8).
//!
//! The two ID-token keys come from the [`ProviderKeyring`] (the VTA minted them
//! with the DID; the provider generates no signing key) and sign through
//! `vta_signing::sign_jws`: the header is checked there, `alg` is written from
//! the key (or the `Ed25519` name by `sign_jws_ed25519_named`), the signing
//! input is built there. This module has no JWS code of its own.
//!
//! One [`TokenSigner`] per algorithm a client may ask for: `ES256` (the P-256
//! key), `EdDSA` and `Ed25519` (both the one Ed25519 key). `RS256` and `none`
//! have no signer.
//!
//! The JWKS lists the public halves of the current keys and of the retired
//! ones whose tokens may still be live. `kid` is the RFC 7638 thumbprint, so it
//! changes when the key does. `use = "sig"` is set on every key; `alg` only on
//! the P-256 one, because the Ed25519 key serves two names (VTI-KEY-012 is met
//! by `crv`).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use vta_signing::jws::{
    ED25519_JOSE_NAME, JwsPayload, refuse_x5c, sign_jws, sign_jws_ed25519_named, verify_jws,
    verify_jws_ed25519_named,
};
use vta_signing::{PublicKey, Signer as _, SigningSecret};
use vti_common::error::AppError;

use crate::keys::{ProviderKeyring, signing_secret};

/// The `alg` of the P-256 key.
pub const ES256: &str = "ES256";
/// The `alg` RFC 8037 gives Ed25519 signatures.
pub const EDDSA: &str = "EdDSA";
/// The `alg` RFC 9864 gives Ed25519 signatures, fully specified.
pub const ED25519: &str = ED25519_JOSE_NAME;

/// Every `alg` the provider can sign with, in the order Discovery lists them.
pub const SIGNING_ALGS: [&str; 3] = [ES256, EDDSA, ED25519];

/// Signs ID tokens with one key under one algorithm name.
#[async_trait::async_trait]
pub trait TokenSigner: Send + Sync {
    /// The key's id in the JWKS: its RFC 7638 thumbprint.
    fn kid(&self) -> &str;
    /// `"ES256"`, `"EdDSA"` or `"Ed25519"`.
    fn alg(&self) -> &'static str;
    /// The compact JWS of `claims` (a JSON object), header `{"typ": "JWT",
    /// "kid": …}` plus the `alg` the key's type fixes.
    async fn sign(&self, claims: &Value) -> Result<String, AppError> {
        self.sign_typed("JWT", claims).await
    }
    /// As [`Self::sign`] with the header's `typ` set to `typ` (a logout token
    /// is `logout+jwt`).
    async fn sign_typed(&self, typ: &str, claims: &Value) -> Result<String, AppError>;
    /// The key's public JWK, with `kid` and `use`.
    fn public_jwk(&self) -> Value;
}

/// One key under one `alg` name.
struct KeySigner {
    secret: Arc<SigningSecret>,
    kid: String,
    alg: &'static str,
    jwk: Value,
}

#[async_trait::async_trait]
impl TokenSigner for KeySigner {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn alg(&self) -> &'static str {
        self.alg
    }

    async fn sign_typed(&self, typ: &str, claims: &Value) -> Result<String, AppError> {
        let Value::Object(claims) = claims else {
            return Err(AppError::Internal(
                "a token's claims must be a JSON object".into(),
            ));
        };
        let mut header = Map::new();
        header.insert("typ".into(), json!(typ));
        header.insert("kid".into(), json!(self.kid));
        let payload = JwsPayload::Json(claims);
        let signed = if self.alg == ED25519 {
            sign_jws_ed25519_named(&*self.secret, &header, payload, refuse_x5c)
        } else {
            sign_jws(&*self.secret, &header, payload, refuse_x5c)
        };
        signed.map_err(|e| AppError::Internal(format!("signing an ID token: {e}")))
    }

    fn public_jwk(&self) -> Value {
        self.jwk.clone()
    }
}

/// A retired key's public JWK and the time it may leave the JWKS.
struct Retired {
    jwk: Value,
    drop_after: u64,
}

/// Every ID-token signer and the JWKS, built from a [`ProviderKeyring`].
///
/// Built again after `keys import` (the keyring replaced everything).
pub struct TokenKeys {
    signers: Vec<KeySigner>,
    retired: Vec<Retired>,
}

impl std::fmt::Debug for TokenKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenKeys")
            .field(
                "signers",
                &self
                    .signers
                    .iter()
                    .map(|s| (s.alg, &s.kid))
                    .collect::<Vec<_>>(),
            )
            .field("retired", &self.retired.len())
            .finish()
    }
}

impl TokenKeys {
    /// The signers for the keyring's two ID-token keys, and the public JWKs of
    /// its retired keys.
    pub fn from_keyring(keyring: &ProviderKeyring) -> anyhow::Result<Self> {
        let es256 = keyring
            .id_token_es256()
            .ok_or_else(|| anyhow::anyhow!("the keyring holds no P-256 ID-token key"))?;
        let eddsa = keyring
            .id_token_eddsa()
            .ok_or_else(|| anyhow::anyhow!("the keyring holds no Ed25519 ID-token key"))?;
        let es256 = Arc::new(signing_secret(es256)?);
        let eddsa = Arc::new(signing_secret(eddsa)?);
        let mut signers = Vec::new();
        for (secret, algs) in [(es256, &[ES256][..]), (eddsa, &[EDDSA, ED25519][..])] {
            let jwk = public_jwk(&secret.public_key())?;
            let kid = jwk["kid"].as_str().unwrap_or_default().to_string();
            for alg in algs {
                signers.push(KeySigner {
                    secret: secret.clone(),
                    kid: kid.clone(),
                    alg,
                    jwk: jwk.clone(),
                });
            }
        }
        let mut retired = Vec::new();
        for r in keyring.retired() {
            let key = PublicKey::from_did_key(&r.public_key_multibase)
                .map_err(|e| anyhow::anyhow!("the retired key {}: {e}", r.key_id))?;
            retired.push(Retired {
                jwk: public_jwk(&key)?,
                drop_after: r.drop_after,
            });
        }
        Ok(Self { signers, retired })
    }

    /// The signer for an `alg` name, or `None`: `RS256`, `none` and every other
    /// name have no signer.
    pub fn signer(&self, alg: &str) -> Option<&dyn TokenSigner> {
        self.signers
            .iter()
            .find(|s| s.alg == alg)
            .map(|s| s as &dyn TokenSigner)
    }

    /// The JWKS document at `now` (Unix seconds): the current keys, then the
    /// retired ones that may still have live tokens.
    pub fn jwks(&self, now: u64) -> Value {
        let mut keys: Vec<Value> = Vec::new();
        for s in &self.signers {
            // The Ed25519 key serves two names and is listed once.
            if !keys.contains(&s.jwk) {
                keys.push(s.jwk.clone());
            }
        }
        for r in &self.retired {
            if r.drop_after > now && !keys.contains(&r.jwk) {
                keys.push(r.jwk.clone());
            }
        }
        json!({ "keys": keys })
    }

    /// The claims of a compact JWS this provider signed, or `None` for anything
    /// else: the one JWT the provider ever verifies is its own `id_token_hint`
    /// (OIDC Core §3.1.2.1). The key is chosen by `kid` from the keys the JWKS
    /// publishes now (current, and retired ones whose tokens may be live), the
    /// `alg` must be one the provider signs with, and the signature is checked
    /// by `vta_signing`. `exp` is not looked at (Core §3.1.2.2 allows an expired
    /// hint).
    pub fn verify_own(&self, token: &str, now: u64) -> Option<Map<String, Value>> {
        let header_b64 = token.split('.').next()?;
        let header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).ok()?).ok()?;
        let alg = header.get("alg")?.as_str()?;
        let kid = header.get("kid")?.as_str()?;
        if !SIGNING_ALGS.contains(&alg) {
            return None;
        }
        let jwks = self.jwks(now);
        let jwk = jwks["keys"]
            .as_array()?
            .iter()
            .find(|k| k["kid"].as_str() == Some(kid))?;
        let key = public_key_of_jwk(jwk)?;
        let verified = if alg == ED25519 {
            verify_jws_ed25519_named(token, &key)
        } else {
            verify_jws(token, &key)
        }
        .ok()?;
        match serde_json::from_slice(&verified.payload).ok()? {
            Value::Object(claims) => Some(claims),
            _ => None,
        }
    }
}

/// The verifying key a published JWK describes (the inverse of [`public_jwk`]).
fn public_key_of_jwk(jwk: &Value) -> Option<PublicKey> {
    let part = |name: &str| URL_SAFE_NO_PAD.decode(jwk.get(name)?.as_str()?).ok();
    match (jwk.get("kty")?.as_str()?, jwk.get("crv")?.as_str()?) {
        ("OKP", "Ed25519") => Some(PublicKey::Ed25519(part("x")?.try_into().ok()?)),
        ("EC", "P-256") => {
            let (x, y) = (part("x")?, part("y")?);
            if x.len() != 32 || y.len() != 32 {
                return None;
            }
            let mut sec1 = vec![2 + (y[31] & 1)];
            sec1.extend_from_slice(&x);
            Some(PublicKey::P256(sec1.try_into().ok()?))
        }
        _ => None,
    }
}

/// The public JWK of `key`: `kty`, `crv`, the coordinates, `kid` (the RFC 7638
/// thumbprint) and `use = "sig"`; `alg` on a P-256 key only.
fn public_jwk(key: &PublicKey) -> anyhow::Result<Value> {
    let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    // The thumbprint input is the required members in lexicographic order with
    // no whitespace (RFC 7638 §3.1), written out so the order never depends on a
    // JSON library's map.
    match key {
        PublicKey::Ed25519(x) => {
            let x = b64(x);
            let kid = thumbprint(&format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#));
            Ok(json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": kid, "use": "sig"}))
        }
        PublicKey::P256(compressed) => {
            use p256::elliptic_curve::sec1::ToSec1Point as _;
            let point = p256::PublicKey::from_sec1_bytes(compressed)
                .map_err(|e| anyhow::anyhow!("a P-256 public key: {e}"))?
                .to_sec1_point(false);
            let (Some(x), Some(y)) = (point.x(), point.y()) else {
                anyhow::bail!("a P-256 public key has no coordinates");
            };
            let (x, y) = (b64(x), b64(y));
            let kid = thumbprint(&format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#
            ));
            Ok(json!({
                "kty": "EC", "crv": "P-256", "x": x, "y": y,
                "kid": kid, "use": "sig", "alg": ES256,
            }))
        }
        _ => anyhow::bail!("not a key the provider signs ID tokens with"),
    }
}

/// RFC 7638 §3: base64url of the SHA-256 of the canonical member text.
fn thumbprint(members: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes()))
}

#[cfg(test)]
mod tests;
