//! Compact-JWS verification over a resolved public key — the one place an
//! SD-JWT-VC issuer signature or holder key-binding JWT is checked.
//!
//! One signature algorithm per key type this workspace verifies:
//!
//! | Key | JWS `alg` |
//! |---|---|
//! | Ed25519 | `EdDSA` (or the fully-specified `Ed25519`, RFC 9864) |
//! | P-256 | `ES256` |
//! | secp256k1 | `ES256K` (RFC 8812) |
//! | ML-DSA-44 / -65 / -87 | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (RFC 9964) |
//!
//! P-256 is what the Swiss swiyu stack and the EU EUDI profiles issue with
//! and bind holders to (#1988); secp256k1 is accepted alongside it so a
//! wallet keyed on that curve is not refused for the curve alone. ML-DSA is
//! verified by `vta_signing` (pure ML-DSA, empty context, as RFC 9964
//! specifies), all three parameter sets, whether or not the VTA mints that set.
//!
//! # The algorithm comes from the key, never from the token
//!
//! A JWS names its own `alg`, and a verifier that believes it can be talked
//! into checking the signature under an algorithm the key was never meant for.
//! Here the key is resolved first — from the issuer's DID document, or from the
//! `cnf.jwk` the issuer signed — and the header's `alg` must be the one that
//! key's curve uses. A mismatch is refused before any signature work, as is a
//! header carrying `crit` (RFC 7515 §4.1.11: an extension this verifier does
//! not understand must not be ignored).
//!
//! Elliptic-curve keys are held as **compressed SEC1 points**, so the same key
//! reaches the same [`JwsKey`] — and the same `did:key` — whether it arrived as
//! a JWK, a `Multikey`, or an uncompressed point. A point is checked to lie on
//! its curve when a signature is verified against it.

use affinidi_data_integrity::ResolvedKey;
use affinidi_secrets_resolver::secrets::KeyType;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

/// Multicodec varint prefixes for the public keys a [`JwsKey`] can hold, as
/// written in a `did:key` (`ed25519-pub` 0xed, `p256-pub` 0x1200,
/// `secp256k1-pub` 0xe7).
const ED25519_PUB: [u8; 2] = [0xed, 0x01];
const P256_PUB: [u8; 2] = [0x80, 0x24];
const SECP256K1_PUB: [u8; 2] = [0xe7, 0x01];
/// `mldsa-44-pub` 0x1210, `mldsa-65-pub` 0x1211, `mldsa-87-pub` 0x1212.
const MLDSA44_PUB: [u8; 2] = [0x90, 0x24];
const MLDSA65_PUB: [u8; 2] = [0x91, 0x24];
const MLDSA87_PUB: [u8; 2] = [0x92, 0x24];

/// Why a JWS, or the key that should verify it, was refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JwsError {
    /// The token is not a well-formed compact JWS with a JSON header and
    /// payload.
    #[error("malformed JWS: {0}")]
    Malformed(String),
    /// The header's `alg` is not the algorithm the verifying key's curve
    /// signs with.
    #[error("JWS alg `{found}` does not match the {curve} key that must verify it (want {want})")]
    AlgMismatch {
        found: String,
        want: &'static str,
        curve: &'static str,
    },
    /// The header marks an extension critical (`crit`), which this verifier
    /// does not implement.
    #[error("JWS header carries `crit`, which this verifier does not support")]
    CriticalHeader,
    /// The key is not one this module verifies with, or is malformed.
    #[error("unsupported or malformed key: {0}")]
    Key(String),
    /// The issuer, or the verification method named for it, cannot be used.
    #[error("{0}")]
    Issuer(String),
    /// The signature did not verify under the key.
    #[error("signature did not verify")]
    BadSignature,
}

/// A public key a compact JWS can be verified against.
///
/// Elliptic-curve points are stored compressed (33 bytes), so equality and
/// [`Self::did_key`] do not depend on how the key was encoded on arrival.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwsKey {
    /// An Ed25519 public key — `alg: EdDSA`.
    Ed25519([u8; 32]),
    /// A P-256 public key as a compressed SEC1 point — `alg: ES256`.
    P256(Vec<u8>),
    /// A secp256k1 public key as a compressed SEC1 point — `alg: ES256K`.
    Secp256k1(Vec<u8>),
    /// An ML-DSA-44 public key, FIPS 204 encoded (1312 bytes) — `alg:
    /// ML-DSA-44`.
    MlDsa44(Vec<u8>),
    /// An ML-DSA-65 public key, FIPS 204 encoded (1952 bytes) — `alg:
    /// ML-DSA-65`.
    MlDsa65(Vec<u8>),
    /// An ML-DSA-87 public key, FIPS 204 encoded (2592 bytes) — `alg:
    /// ML-DSA-87`.
    MlDsa87(Vec<u8>),
}

impl JwsKey {
    /// The key a DID verification method resolved to.
    ///
    /// Refuses any key type this module does not verify with — an X25519
    /// key-agreement key signs no JWS.
    pub fn from_resolved(key: &ResolvedKey) -> Result<Self, JwsError> {
        let bytes = key.public_key_bytes.as_slice();
        match key.key_type {
            KeyType::Ed25519 => {
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    JwsError::Key(format!("Ed25519 key is {} bytes, not 32", bytes.len()))
                })?;
                Ok(Self::Ed25519(arr))
            }
            KeyType::P256 => Ok(Self::P256(compress_sec1(bytes, "P-256")?)),
            KeyType::Secp256k1 => Ok(Self::Secp256k1(compress_sec1(bytes, "secp256k1")?)),
            KeyType::MlDsa44 => Self::ml_dsa(vta_signing::Algorithm::MlDsa44, bytes),
            KeyType::MlDsa65 => Self::ml_dsa(vta_signing::Algorithm::MlDsa65, bytes),
            KeyType::MlDsa87 => Self::ml_dsa(vta_signing::Algorithm::MlDsa87, bytes),
            other => Err(JwsError::Key(format!(
                "a {other:?} key does not verify JWS signatures here (Ed25519, P-256, \
                 secp256k1 and ML-DSA do)"
            ))),
        }
    }

    /// A public JWK — the `cnf.jwk` an issuer binds a holder to (RFC 7800).
    ///
    /// Accepts OKP/Ed25519 (RFC 8037), EC with `crv` `P-256` or `secp256k1`,
    /// and AKP with `alg` `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (RFC 9964).
    /// A JWK carrying a private component (`d`, or an AKP's `priv`) is
    /// refused: a holder-binding key that discloses its private half binds
    /// nobody.
    pub fn from_jwk(jwk: &Value) -> Result<Self, JwsError> {
        if jwk.get("d").is_some() || jwk.get("priv").is_some() {
            return Err(JwsError::Key(
                "the JWK carries a private key (`d`); a binding key must be public".into(),
            ));
        }
        let member = |name: &str| -> Result<Vec<u8>, JwsError> {
            let s = jwk
                .get(name)
                .and_then(Value::as_str)
                .ok_or_else(|| JwsError::Key(format!("the JWK has no `{name}`")))?;
            URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|e| JwsError::Key(format!("the JWK `{name}` is not base64url: {e}")))
        };
        let kty = jwk.get("kty").and_then(Value::as_str);
        if kty == Some("AKP") {
            // RFC 9964 §5: an AKP key names its one algorithm in `alg`.
            let alg = jwk.get("alg").and_then(Value::as_str).unwrap_or_default();
            let algorithm = vta_signing::Algorithm::from_jose_name(alg)
                .filter(|a| a.is_ml_dsa())
                .ok_or_else(|| {
                    JwsError::Key(format!(
                        "an AKP JWK with alg {alg:?} is not supported (ML-DSA-44, ML-DSA-65 \
                         and ML-DSA-87 are)"
                    ))
                })?;
            return Self::ml_dsa(algorithm, &member("pub")?);
        }
        let crv = jwk.get("crv").and_then(Value::as_str);
        match (kty, crv) {
            (Some("OKP"), Some("Ed25519")) => {
                let x = member("x")?;
                let arr: [u8; 32] = x.as_slice().try_into().map_err(|_| {
                    JwsError::Key(format!("the Ed25519 JWK `x` is {} bytes, not 32", x.len()))
                })?;
                Ok(Self::Ed25519(arr))
            }
            (Some("EC"), Some(crv @ ("P-256" | "secp256k1"))) => {
                let (x, y) = (member("x")?, member("y")?);
                if x.len() != 32 || y.len() != 32 {
                    return Err(JwsError::Key(format!(
                        "the {crv} JWK coordinates must be 32 bytes each (x={}, y={})",
                        x.len(),
                        y.len()
                    )));
                }
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                let compressed = compress_sec1(&point, crv)?;
                Ok(if crv == "P-256" {
                    Self::P256(compressed)
                } else {
                    Self::Secp256k1(compressed)
                })
            }
            _ => Err(JwsError::Key(format!(
                "a JWK with kty {kty:?} and crv {crv:?} is not supported (OKP/Ed25519, EC/P-256, \
                 EC/secp256k1 and AKP/ML-DSA are)"
            ))),
        }
    }

    /// The key a `did:key` (or a `Multikey`'s `publicKeyMultibase`, with the
    /// `did:key:` in front) names: Ed25519 (`z6Mk…`), P-256 (`zDn…`),
    /// secp256k1 (`zQ3s…`) or ML-DSA-44/65/87 (multicodec 0x1210 / 0x1211 /
    /// 0x1212). Any fragment is ignored — a `did:key` has one key.
    pub fn from_did_key(did: &str) -> Result<Self, JwsError> {
        let id = did.split('#').next().unwrap_or(did);
        let mb = id
            .strip_prefix("did:key:")
            .ok_or_else(|| JwsError::Key(format!("{id} is not a did:key")))?;
        let (base, bytes) = crate::bounded_multibase::decode(mb)
            .map_err(|e| JwsError::Key(format!("{id} is not valid multibase: {e}")))?;
        // did:key writes an ML-DSA key in base64url (w3c-ccg/did-key-spec#78).
        // The base58btc form is still read for ML-DSA: it is how this VTA
        // stores the public key of every ML-DSA key it has minted. Every
        // other key is base58btc only.
        let ml_dsa = matches!(
            bytes.get(..2),
            Some(p) if p == MLDSA44_PUB || p == MLDSA65_PUB || p == MLDSA87_PUB
        );
        if base != multibase::Base::Base58Btc && !(ml_dsa && base == multibase::Base::Base64Url) {
            return Err(JwsError::Key(format!("{id} is not base58btc")));
        }
        match bytes.split_at_checked(2) {
            Some((p, key)) if p == ED25519_PUB => {
                let arr: [u8; 32] = key.try_into().map_err(|_| {
                    JwsError::Key(format!("{id}: Ed25519 key is {} bytes, not 32", key.len()))
                })?;
                Ok(Self::Ed25519(arr))
            }
            Some((p, key)) if p == P256_PUB => Ok(Self::P256(compress_sec1(key, "P-256")?)),
            Some((p, key)) if p == SECP256K1_PUB => {
                Ok(Self::Secp256k1(compress_sec1(key, "secp256k1")?))
            }
            Some((p, key)) if p == MLDSA44_PUB => {
                Self::ml_dsa(vta_signing::Algorithm::MlDsa44, key)
            }
            Some((p, key)) if p == MLDSA65_PUB => {
                Self::ml_dsa(vta_signing::Algorithm::MlDsa65, key)
            }
            Some((p, key)) if p == MLDSA87_PUB => {
                Self::ml_dsa(vta_signing::Algorithm::MlDsa87, key)
            }
            _ => Err(JwsError::Key(format!(
                "{id} is not an Ed25519, P-256, secp256k1 or ML-DSA did:key"
            ))),
        }
    }

    /// An ML-DSA key of the parameter set `algorithm` names, its length
    /// checked.
    fn ml_dsa(algorithm: vta_signing::Algorithm, bytes: &[u8]) -> Result<Self, JwsError> {
        let key = vta_signing::PublicKey::ml_dsa(algorithm, bytes)
            .map_err(|e| JwsError::Key(e.to_string()))?;
        let bytes = key.as_bytes().to_vec();
        match key.algorithm() {
            vta_signing::Algorithm::MlDsa44 => Ok(Self::MlDsa44(bytes)),
            vta_signing::Algorithm::MlDsa65 => Ok(Self::MlDsa65(bytes)),
            vta_signing::Algorithm::MlDsa87 => Ok(Self::MlDsa87(bytes)),
            other => Err(JwsError::Key(format!(
                "{} is not an ML-DSA algorithm",
                other.jose_name()
            ))),
        }
    }

    /// The curve's (or, for ML-DSA, the parameter set's) name, for messages.
    #[must_use]
    pub fn curve(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "Ed25519",
            Self::P256(_) => "P-256",
            Self::Secp256k1(_) => "secp256k1",
            Self::MlDsa44(_) => "ML-DSA-44",
            Self::MlDsa65(_) => "ML-DSA-65",
            Self::MlDsa87(_) => "ML-DSA-87",
        }
    }

    /// The JWS `alg` this key signs with.
    #[must_use]
    pub fn alg(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "EdDSA",
            Self::P256(_) => "ES256",
            Self::Secp256k1(_) => "ES256K",
            Self::MlDsa44(_) => "ML-DSA-44",
            Self::MlDsa65(_) => "ML-DSA-65",
            Self::MlDsa87(_) => "ML-DSA-87",
        }
    }

    /// Whether `alg` names this key's algorithm. Ed25519 also answers to the
    /// fully-specified `Ed25519` of RFC 9864.
    #[must_use]
    pub fn accepts_alg(&self, alg: &str) -> bool {
        match self {
            Self::Ed25519(_) => matches!(alg, "EdDSA" | "Ed25519"),
            Self::P256(_) => alg == "ES256",
            Self::Secp256k1(_) => alg == "ES256K",
            // One name per parameter set, and never another set's: a key fixes
            // its parameter set (RFC 9964).
            Self::MlDsa44(_) | Self::MlDsa65(_) | Self::MlDsa87(_) => alg == self.alg(),
        }
    }

    /// The `did:key` that names this key.
    #[must_use]
    pub fn did_key(&self) -> String {
        let (prefix, bytes): (&[u8], &[u8]) = match self {
            Self::Ed25519(k) => (&ED25519_PUB, k),
            Self::P256(k) => (&P256_PUB, k),
            Self::Secp256k1(k) => (&SECP256K1_PUB, k),
            Self::MlDsa44(k) => (&MLDSA44_PUB, k),
            Self::MlDsa65(k) => (&MLDSA65_PUB, k),
            Self::MlDsa87(k) => (&MLDSA87_PUB, k),
        };
        // did:key fixes the header per key type (w3c-ccg/did-key-spec#78):
        // base64url for ML-DSA, base58btc for the rest.
        let base = match self {
            Self::MlDsa44(_) | Self::MlDsa65(_) | Self::MlDsa87(_) => multibase::Base::Base64Url,
            _ => multibase::Base::Base58Btc,
        };
        let mb = multibase::encode(base, [prefix, bytes].concat());
        format!("did:key:{mb}")
    }

    /// Verify a compact JWS (`header.payload.signature`) under this key and
    /// return its payload.
    ///
    /// The header's `alg` must be this key's ([`Self::accepts_alg`]) and the
    /// header must not carry `crit`; both are checked before the signature.
    /// Ed25519 verifies strictly (no small-order keys, canonical `S`).
    pub fn verify_compact(&self, jws: &str) -> Result<Value, JwsError> {
        let mut parts = jws.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwsError::Malformed(
                "not three dot-separated segments".into(),
            ));
        };

        let header = decode_json(header_b64, "header")?;
        let alg = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| JwsError::Malformed("header has no `alg`".into()))?;
        if !self.accepts_alg(alg) {
            return Err(JwsError::AlgMismatch {
                found: alg.to_string(),
                want: self.alg(),
                curve: self.curve(),
            });
        }
        if header.get("crit").is_some() {
            return Err(JwsError::CriticalHeader);
        }

        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| JwsError::Malformed(format!("signature is not base64url: {e}")))?;
        self.verify_signature(signing_input.as_bytes(), &sig)?;

        decode_json(payload_b64, "payload")
    }

    /// Verify a raw signature over `data`: 64 bytes for every curve (Ed25519,
    /// or ECDSA `r || s` as JWS encodes it, RFC 7518 §3.4), and the FIPS 204
    /// encoding for ML-DSA (2420 / 3309 / 4627 bytes). ECDSA hashes `data`
    /// with SHA-256 first, as ES256 / ES256K do; Ed25519 signs it directly and
    /// verifies strictly; ML-DSA is pure, with an empty context (RFC 9964).
    ///
    /// For a signature that is not a JWS — a domain-tagged holder signature —
    /// the caller supplies the algorithm-free bytes; the key alone decides how
    /// they are checked.
    pub fn verify_signature(&self, data: &[u8], sig: &[u8]) -> Result<(), JwsError> {
        let fixed = || -> Result<[u8; 64], JwsError> {
            sig.try_into().map_err(|_| {
                JwsError::Malformed(format!(
                    "a {} signature is 64 bytes, this one is {}",
                    self.alg(),
                    sig.len()
                ))
            })
        };
        match self {
            Self::MlDsa44(key) => verify_ml_dsa(vta_signing::Algorithm::MlDsa44, key, data, sig),
            Self::MlDsa65(key) => verify_ml_dsa(vta_signing::Algorithm::MlDsa65, key, data, sig),
            Self::MlDsa87(key) => verify_ml_dsa(vta_signing::Algorithm::MlDsa87, key, data, sig),
            Self::Ed25519(key) => {
                let sig = fixed()?;
                let vk = ed25519_dalek::VerifyingKey::from_bytes(key)
                    .map_err(|e| JwsError::Key(format!("invalid Ed25519 key: {e}")))?;
                vk.verify_strict(data, &ed25519_dalek::Signature::from_bytes(&sig))
                    .map_err(|_| JwsError::BadSignature)
            }
            Self::P256(point) => {
                affinidi_crypto::jose::signing::verify_p256(data, &fixed()?, point)
                    .map_err(|_| JwsError::BadSignature)
            }
            Self::Secp256k1(point) => {
                affinidi_crypto::jose::signing::verify_secp256k1(data, &fixed()?, point)
                    .map_err(|_| JwsError::BadSignature)
            }
        }
    }
}

/// Verify an ML-DSA signature through the signing core: pure ML-DSA with an
/// empty context, the parameter set the key's variant fixes.
fn verify_ml_dsa(
    algorithm: vta_signing::Algorithm,
    key: &[u8],
    data: &[u8],
    sig: &[u8],
) -> Result<(), JwsError> {
    vta_signing::PublicKey::ml_dsa(algorithm, key)
        .map_err(|e| JwsError::Key(e.to_string()))?
        .verify(data, sig)
        .map_err(|_| JwsError::BadSignature)
}

/// The verification method an SD-JWT-VC issuer JWS was signed with, bound to
/// its `iss`.
///
/// - A `kid` must name a method of `iss`: an absolute DID URL under it, or a
///   bare `#fragment` read against it. A key of some *other* DID must not sign
///   a credential claiming this issuer.
/// - A `did:key` issuer has one key, the identifier, and that is the method
///   returned whatever fragment its `kid` carries (issuers here write
///   `{did}#key-0`), or with no `kid` at all.
/// - Any other DID publishes several keys, and the SD-JWT VC specification has
///   a DID issuer name the one that signed with a DID-URL `kid`. Without one
///   the credential is refused; guessing among the keys is not done here.
/// - `iss` must be a DID. An HTTPS issuer (JWT VC Issuer Metadata) is not
///   supported.
pub fn sd_jwt_issuer_method(header: &Value, iss: &str) -> Result<String, JwsError> {
    if !iss.starts_with("did:") || iss.contains('#') {
        return Err(JwsError::Issuer(format!(
            "issuer `{iss}` is not a DID; only DID issuers are supported"
        )));
    }
    let did_key_method = iss
        .strip_prefix("did:key:")
        .filter(|id| !id.is_empty())
        .map(|id| format!("{iss}#{id}"));
    match header.get("kid") {
        Some(Value::String(kid)) => {
            let vm = if kid.starts_with('#') {
                format!("{iss}{kid}")
            } else {
                kid.clone()
            };
            match vm.split_once('#') {
                Some((base, fragment)) if base == iss && !fragment.is_empty() => {
                    Ok(did_key_method.unwrap_or(vm))
                }
                _ => Err(JwsError::Issuer(format!(
                    "issuer kid `{kid}` is not a verification method of `iss` (`{iss}`)"
                ))),
            }
        }
        Some(_) => Err(JwsError::Issuer("issuer kid is not a string".into())),
        None => did_key_method.ok_or_else(|| {
            JwsError::Issuer(format!(
                "the issuer JWS has no `kid`; a `{iss}` issuer must name the verification \
                 method that signed with a DID-URL kid"
            ))
        }),
    }
}

/// Compress an SEC1 point (33-byte compressed or 65-byte uncompressed).
pub(crate) fn compress_sec1(bytes: &[u8], curve: &str) -> Result<Vec<u8>, JwsError> {
    match bytes {
        [0x02 | 0x03, rest @ ..] if rest.len() == 32 => Ok(bytes.to_vec()),
        [0x04, rest @ ..] if rest.len() == 64 => {
            let (x, y) = rest.split_at(32);
            let mut out = Vec::with_capacity(33);
            out.push(if y[31] & 1 == 0 { 0x02 } else { 0x03 });
            out.extend_from_slice(x);
            Ok(out)
        }
        _ => Err(JwsError::Key(format!(
            "a {curve} key must be a 33- or 65-byte SEC1 point, this one is {} bytes",
            bytes.len()
        ))),
    }
}

fn decode_json(segment: &str, what: &str) -> Result<Value, JwsError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|e| JwsError::Malformed(format!("{what} is not base64url: {e}")))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|e| JwsError::Malformed(format!("{what} is not JSON: {e}")))?;
    if !value.is_object() {
        return Err(JwsError::Malformed(format!("{what} is not a JSON object")));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The issuer JWS of the IterationSeal SD-JWT-VC attached to #1988: ES256,
    /// issued by `did:web:validant.ai` with a throwaway P-256 key, published
    /// beside it as a JWK.
    const ISSUE_1988_JWS: &str = "eyJ0eXAiOiJkYytzZC1qd3QiLCJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJkaWQ6d2ViOnZhbGlkYW50LmFpIiwidmN0IjoiaHR0cHM6Ly92YWxpZGFudC5haS9jcmVkZW50aWFscy9JdGVyYXRpb25TZWFsIiwiYXNzZXNzbWVudF9pZCI6IjNmMmE5YzFlLThiNDctNGQyYS05ZTZmLTFjNWI3YTBkNGUyMSIsIml0ZXJhdGlvbl9udW1iZXIiOjIsImNvbnRyYWN0dWFsX21ldHJpYyI6ImRlbW9ncmFwaGljX3Bhcml0eSIsInZlcmRpY3QiOiJwYXNzIiwiYmFuZCI6ImFkZXF1YXRlIiwibGVpIjoiOTg0NTAwOUI2OERONzZJNUY1MTAiLCJwb2ludGluZyI6eyJib2R5IjoiTW9kZWwiLCJwYXRod2F5IjoiaGlyaW5nL0NWLXNjcmVlbmluZyIsImF1ZGllbmNlIjpbInN1YmplY3QiXX0sImFzc3VyYW5jZV9wcm9maWxlIjp7ImFjY2VzcyI6IkEzIiwiZXZpZGVuY2UiOiJFMiIsInZhbGlkaXR5IjoiVjIiLCJhc3N1cmFuY2VfY2xhc3MiOiJyZWFzb25hYmxlIiwiY2VpbGluZyI6InJlYXNvbmFibGUiLCJsaW1pdGluZyI6WyJhY2Nlc3MiLCJldmlkZW5jZSIsInZhbGlkaXR5Il0sIm1pbl9kZXRlY3RhYmxlX2VmZmVjdCI6MC4wNDMsImZyb250aWVyIjp7ImludGVydmVudGlvbmFsIjoibm90X29mZmVyZWQiLCJmdWxsX2xpbmVhZ2UiOiJub3Rfb2ZmZXJlZCIsImNvbnRpbnVvdXMiOiJub3Rfb2ZmZXJlZCJ9LCJjYWxpYnJhdGlvbiI6IjIwMjYtMDgifSwiY29udGVudF9oYXNoIjoiMzEwNTYzNzE4ZTA2ZjdjNzI0ODE2OGUyYjRiZTk1MjZlZDQ2MWExOWU3YjhhYmFjYWJiMWY5ZWYwZTkwYzE4ZCIsImlhdCI6MTc4NTk3NDQwMCwiZXhwIjoxODE3NTEwNDAwLCJfc2QiOlsiU2xfR0ZSRXFuMU9nSEd2Y1lLekNxSVM5SFBiZW01ZzhVaWphWDF3RExZSSJdLCJfc2RfYWxnIjoic2hhLTI1NiJ9.02oW1G8gG29v0lp4vGG3nweHVJ5mjq6guWhQjFmy_lmC69Zup4iYMJNQeOOU21pfq86qqBWjTqjnqCvGi7mL9g";

    fn issue_1988_key() -> JwsKey {
        JwsKey::from_jwk(&json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "4l-EPRfWGZNnax8JVqmG0PQTKTEB-4GNomZXQcWow7E",
            "y": "WZeIPkJVmeEdc8FKcx1OeMt8dDYM59QHVMhVoCQFoNQ",
        }))
        .expect("the vector's issuer JWK")
    }

    fn b64(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    /// Sign `header.payload` with `sign`, returning the compact JWS.
    fn compact(header: &Value, payload: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let input = format!("{}.{}", b64(header), b64(payload));
        let sig = sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    /// #1988: a real ES256 issuer signature from the swiyu-stack signer
    /// verifies, and yields the issuer-protected claims.
    #[test]
    fn the_issue_1988_es256_vector_verifies() {
        let payload = issue_1988_key()
            .verify_compact(ISSUE_1988_JWS)
            .expect("ES256 interop with the reporter's signer");
        assert_eq!(payload["iss"], "did:web:validant.ai");
        assert_eq!(payload["verdict"], "pass");
    }

    #[test]
    fn a_tampered_es256_payload_is_refused() {
        let mut parts: Vec<&str> = ISSUE_1988_JWS.split('.').collect();
        let forged = b64(&json!({"iss": "did:web:validant.ai", "verdict": "fail"}));
        parts[1] = &forged;
        let err = issue_1988_key()
            .verify_compact(&parts.join("."))
            .expect_err("a changed payload must not verify");
        assert!(matches!(err, JwsError::BadSignature), "{err}");
    }

    /// The algorithm comes from the key: an ES256 token never verifies under
    /// an Ed25519 key, nor an EdDSA token under a P-256 key, and the refusal
    /// says which — before any signature work.
    #[test]
    fn the_header_alg_must_be_the_keys() {
        let ed = JwsKey::Ed25519([7; 32]);
        let err = ed.verify_compact(ISSUE_1988_JWS).unwrap_err();
        assert!(
            matches!(err, JwsError::AlgMismatch { want: "EdDSA", .. }),
            "{err}"
        );

        let sk = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let eddsa = compact(&json!({"alg": "EdDSA"}), &json!({"a": 1}), |m| {
            use ed25519_dalek::Signer;
            sk.sign(m).to_bytes().to_vec()
        });
        let err = issue_1988_key().verify_compact(&eddsa).unwrap_err();
        assert!(
            matches!(err, JwsError::AlgMismatch { want: "ES256", .. }),
            "{err}"
        );
        // …and under its own key, it verifies (also as `Ed25519`, RFC 9864).
        JwsKey::Ed25519(sk.verifying_key().to_bytes())
            .verify_compact(&eddsa)
            .expect("EdDSA under its own key");
    }

    #[test]
    fn a_critical_header_is_refused() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let token = compact(
            &json!({"alg": "EdDSA", "crit": ["b64"], "b64": false}),
            &json!({"a": 1}),
            |m| {
                use ed25519_dalek::Signer;
                sk.sign(m).to_bytes().to_vec()
            },
        );
        let err = JwsKey::Ed25519(sk.verifying_key().to_bytes())
            .verify_compact(&token)
            .unwrap_err();
        assert!(matches!(err, JwsError::CriticalHeader), "{err}");
    }

    /// ES256 round trip with a P-256 key minted here, and the same key reached
    /// from a JWK and from an uncompressed point is one key with one did:key.
    #[test]
    fn es256_round_trip_and_one_key_however_encoded() {
        let kp = affinidi_crypto::p256::generate(Some(&[0x31; 32])).unwrap();
        let token = compact(&json!({"alg": "ES256"}), &json!({"a": 1}), |m| {
            affinidi_crypto::p256::sign(&kp.private_bytes, m).unwrap()
        });
        let from_point =
            JwsKey::from_resolved(&ResolvedKey::new(KeyType::P256, kp.public_bytes.clone()))
                .unwrap();
        from_point.verify_compact(&token).expect("ES256 verifies");

        let mut jwk = serde_json::to_value(&kp.jwk).unwrap();
        jwk.as_object_mut().unwrap().remove("d");
        let from_jwk = JwsKey::from_jwk(&jwk).unwrap();
        assert_eq!(from_point, from_jwk);
        assert!(
            from_jwk.did_key().starts_with("did:key:zDn"),
            "{}",
            from_jwk.did_key()
        );
    }

    #[test]
    fn es256k_round_trip() {
        use k256::ecdsa::signature::Signer;
        let seed = [0x41; 32];
        let kp = affinidi_crypto::secp256k1::generate(Some(&seed)).unwrap();
        let sk = k256::ecdsa::SigningKey::from_slice(&seed).unwrap();
        let token = compact(&json!({"alg": "ES256K"}), &json!({"a": 1}), |m| {
            let sig: k256::ecdsa::Signature = sk.sign(m);
            sig.to_bytes().to_vec()
        });
        let mut jwk = serde_json::to_value(&kp.jwk).unwrap();
        jwk.as_object_mut().unwrap().remove("d");
        let key = JwsKey::from_jwk(&jwk).unwrap();
        key.verify_compact(&token).expect("ES256K verifies");
        assert!(
            key.did_key().starts_with("did:key:zQ3s"),
            "{}",
            key.did_key()
        );

        // An ES256 header on the same bytes is refused for its algorithm.
        let err = key
            .verify_compact(&token.replacen(
                &b64(&json!({"alg": "ES256K"})),
                &b64(&json!({"alg": "ES256"})),
                1,
            ))
            .unwrap_err();
        assert!(matches!(err, JwsError::AlgMismatch { .. }), "{err}");
    }

    /// A `did:key` names the same key `did_key()` wrote, for each curve, and a
    /// fragment does not change it.
    #[test]
    fn from_did_key_reads_back_each_curve() {
        let p256 = affinidi_crypto::p256::generate(Some(&[0x31; 32])).unwrap();
        let k1 = affinidi_crypto::secp256k1::generate(Some(&[0x41; 32])).unwrap();
        for key in [
            JwsKey::Ed25519(
                ed25519_dalek::SigningKey::from_bytes(&[9; 32])
                    .verifying_key()
                    .to_bytes(),
            ),
            JwsKey::from_resolved(&ResolvedKey::new(KeyType::P256, p256.public_bytes.clone()))
                .unwrap(),
            JwsKey::from_resolved(&ResolvedKey::new(
                KeyType::Secp256k1,
                k1.public_bytes.clone(),
            ))
            .unwrap(),
        ] {
            let did = key.did_key();
            assert_eq!(JwsKey::from_did_key(&did).unwrap(), key, "{did}");
            assert_eq!(
                JwsKey::from_did_key(&format!("{did}#key-0")).unwrap(),
                key,
                "{did}"
            );
        }
        assert!(JwsKey::from_did_key("did:web:example.com").is_err());
        // An X25519 did:key names a key-agreement key, which signs nothing.
        assert!(
            JwsKey::from_did_key("did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc")
                .is_err()
        );
    }

    #[test]
    fn a_jwk_carrying_a_private_key_is_refused() {
        let kp = affinidi_crypto::p256::generate(Some(&[0x31; 32])).unwrap();
        let err = JwsKey::from_jwk(&serde_json::to_value(&kp.jwk).unwrap()).unwrap_err();
        assert!(err.to_string().contains("private"), "{err}");
    }

    #[test]
    fn unsupported_keys_are_named() {
        let err =
            JwsKey::from_jwk(&json!({"kty": "EC", "crv": "P-384", "x": "", "y": ""})).unwrap_err();
        assert!(err.to_string().contains("not supported"), "{err}");
        let err =
            JwsKey::from_resolved(&ResolvedKey::new(KeyType::X25519, vec![0; 32])).unwrap_err();
        assert!(err.to_string().contains("does not verify"), "{err}");
    }

    /// The issuer method: a `kid` under `iss` (absolute or relative), a
    /// did:key's own key without one, and nothing guessed for a DID that
    /// publishes several keys.
    #[test]
    fn the_issuer_method_is_bound_to_iss() {
        let web = "did:web:validant.ai";
        assert_eq!(
            sd_jwt_issuer_method(&json!({"kid": "did:web:validant.ai#k1"}), web).unwrap(),
            "did:web:validant.ai#k1"
        );
        assert_eq!(
            sd_jwt_issuer_method(&json!({"kid": "#k1"}), web).unwrap(),
            "did:web:validant.ai#k1"
        );
        for bad in [
            json!({"kid": "did:web:evil.example#k1"}),
            json!({"kid": "did:web:validant.ai"}),
            json!({"kid": "did:web:validant.ai#"}),
            json!({"kid": 7}),
        ] {
            assert!(sd_jwt_issuer_method(&bad, web).is_err(), "{bad}");
        }
        // The #1988 vector's header: no kid on a did:web issuer.
        let err =
            sd_jwt_issuer_method(&json!({"typ": "dc+sd-jwt", "alg": "ES256"}), web).unwrap_err();
        assert!(err.to_string().contains("DID-URL kid"), "{err}");

        let dk = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        assert_eq!(
            sd_jwt_issuer_method(&json!({}), dk).unwrap(),
            format!("{dk}#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
        );
        // A did:key's own key whatever the kid's fragment, but still only a
        // kid under that did:key.
        assert_eq!(
            sd_jwt_issuer_method(&json!({"kid": format!("{dk}#key-0")}), dk).unwrap(),
            format!("{dk}#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
        );
        assert!(sd_jwt_issuer_method(&json!({"kid": "did:key:zOther#key-0"}), dk).is_err());
        assert!(sd_jwt_issuer_method(&json!({}), "https://issuer.example").is_err());
    }

    /// A TDK key pair of each ML-DSA parameter set from `seed`, as
    /// `(did:key, sign)`: generated and signed by `affinidi-crypto`, not by
    /// `vta-signing`, so these tests hold the two implementations to each
    /// other.
    fn tdk_ml_dsa(alg: &str, seed: [u8; 32]) -> (String, Box<dyn Fn(&[u8]) -> Vec<u8>>) {
        use affinidi_crypto::ml_dsa;
        let (pair, codec, sign): (_, [u8; 2], fn(&[u8], &[u8]) -> _) = match alg {
            "ML-DSA-44" => (
                ml_dsa::generate_ml_dsa_44(Some(&seed)),
                MLDSA44_PUB,
                ml_dsa::sign_ml_dsa_44,
            ),
            "ML-DSA-65" => (
                ml_dsa::generate_ml_dsa_65(Some(&seed)),
                MLDSA65_PUB,
                ml_dsa::sign_ml_dsa_65,
            ),
            "ML-DSA-87" => (
                ml_dsa::generate_ml_dsa_87(Some(&seed)),
                MLDSA87_PUB,
                ml_dsa::sign_ml_dsa_87,
            ),
            other => panic!("{other}"),
        };
        // An ML-DSA did:key is base64url (w3c-ccg/did-key-spec#78).
        let did = format!(
            "did:key:{}",
            multibase::encode(
                multibase::Base::Base64Url,
                [&codec[..], &pair.public_bytes].concat()
            )
        );
        (
            did,
            Box::new(move |data| sign(&seed, data).expect("TDK ML-DSA signs")),
        )
    }

    /// An ML-DSA-87 JWS signed by the TDK verifies by the key its `did:key`
    /// names (multicodec 0x1212), and yields its payload; so do ML-DSA-44 and
    /// ML-DSA-65 (0x1210, 0x1211). RFC 9964: pure ML-DSA, empty context.
    #[test]
    fn a_tdk_ml_dsa_jws_verifies_by_its_did_key_for_every_parameter_set() {
        for (alg, len) in [
            ("ML-DSA-44", 1312),
            ("ML-DSA-65", 1952),
            ("ML-DSA-87", 2592),
        ] {
            let (did, sign) = tdk_ml_dsa(alg, [0x87; 32]);
            let key = JwsKey::from_did_key(&did).unwrap();
            assert_eq!(key.alg(), alg);
            assert_eq!(key.did_key(), did, "{alg}: the did:key reads back");
            assert!(did.starts_with("did:key:u"), "{alg}: base64url");
            // The same key in base58btc, as the VTA stores it, reads to the
            // same key.
            let (_, raw) = multibase::decode(&did["did:key:".len()..]).unwrap();
            let z = format!(
                "did:key:{}",
                multibase::encode(multibase::Base::Base58Btc, raw)
            );
            assert_eq!(JwsKey::from_did_key(&z).unwrap(), key, "{alg}: stored form");
            let (JwsKey::MlDsa44(bytes) | JwsKey::MlDsa65(bytes) | JwsKey::MlDsa87(bytes)) = &key
            else {
                panic!("{alg} is not an ML-DSA key");
            };
            assert_eq!(bytes.len(), len);

            let jws = compact(
                &json!({ "alg": alg, "typ": "JWT" }),
                &json!({ "sub": "pq" }),
                &sign,
            );
            assert_eq!(
                key.verify_compact(&jws).unwrap(),
                json!({ "sub": "pq" }),
                "{alg}"
            );

            // The same key, as `vta-signing` derives it from the same seed.
            let core = vta_signing::SigningSecret::ml_dsa_from_seed(
                vta_signing::Algorithm::from_jose_name(alg).unwrap(),
                &[0x87; 32],
            )
            .unwrap();
            use vta_signing::Signer as _;
            assert_eq!(
                core.public_key().to_did_key(),
                did,
                "{alg}: one key from one seed"
            );
        }
    }

    /// RFC 8725 §2.1 / RFC 9964: an ML-DSA key verifies only a header naming
    /// its own parameter set. Another set, another family, or `none` is
    /// refused before any signature work, even over the key's own signature.
    #[test]
    fn an_ml_dsa_jws_whose_alg_disagrees_with_the_key_is_refused() {
        for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] {
            let (did, sign) = tdk_ml_dsa(alg, [3; 32]);
            let key = JwsKey::from_did_key(&did).unwrap();
            for named in [
                "ML-DSA-44",
                "ML-DSA-65",
                "ML-DSA-87",
                "EdDSA",
                "ES256",
                "none",
            ] {
                if named == alg {
                    continue;
                }
                let jws = compact(&json!({ "alg": named }), &json!({}), &sign);
                assert!(
                    matches!(
                        key.verify_compact(&jws),
                        Err(JwsError::AlgMismatch { ref found, want, .. })
                            if found == named && want == alg
                    ),
                    "{alg} key, header alg {named}"
                );
            }
        }
    }

    #[test]
    fn an_ml_dsa_signature_from_another_key_or_tampered_does_not_verify() {
        let (did, sign) = tdk_ml_dsa("ML-DSA-87", [4; 32]);
        let key = JwsKey::from_did_key(&did).unwrap();
        let (_, other) = tdk_ml_dsa("ML-DSA-87", [5; 32]);
        let jws = compact(&json!({ "alg": "ML-DSA-87" }), &json!({}), &other);
        assert!(matches!(
            key.verify_compact(&jws),
            Err(JwsError::BadSignature)
        ));

        let jws = compact(&json!({ "alg": "ML-DSA-87" }), &json!({ "a": 1 }), &sign);
        let mut parts: Vec<&str> = jws.split('.').collect();
        let changed = b64(&json!({ "a": 2 }));
        parts[1] = &changed;
        assert!(matches!(
            key.verify_compact(&parts.join(".")),
            Err(JwsError::BadSignature)
        ));
        assert!(matches!(
            key.verify_signature(b"x", &[0; 64]),
            Err(JwsError::BadSignature)
        ));
    }

    /// RFC 9964 §5: an `AKP` JWK names its parameter set in `alg` and carries
    /// the key in `pub`; one carrying `priv` is refused, as is an `alg` that
    /// is not ML-DSA or a key of another set's length.
    #[test]
    fn an_akp_jwk_reads_as_its_ml_dsa_key() {
        let (did, _) = tdk_ml_dsa("ML-DSA-65", [6; 32]);
        let key = JwsKey::from_did_key(&did).unwrap();
        let JwsKey::MlDsa65(bytes) = &key else {
            panic!("not ML-DSA-65");
        };
        let public = URL_SAFE_NO_PAD.encode(bytes);
        assert_eq!(
            JwsKey::from_jwk(&json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": public })).unwrap(),
            key
        );
        for refused in [
            json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": public, "priv": "AAAA" }),
            json!({ "kty": "AKP", "alg": "ML-DSA-44", "pub": public }),
            json!({ "kty": "AKP", "alg": "EdDSA", "pub": public }),
            json!({ "kty": "AKP", "pub": public }),
        ] {
            assert!(
                matches!(JwsKey::from_jwk(&refused), Err(JwsError::Key(_))),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_resolved_ml_dsa_key_verifies_as_its_parameter_set() {
        let (did, sign) = tdk_ml_dsa("ML-DSA-87", [7; 32]);
        let JwsKey::MlDsa87(bytes) = JwsKey::from_did_key(&did).unwrap() else {
            panic!("not ML-DSA-87");
        };
        let resolved = ResolvedKey::new(KeyType::MlDsa87, bytes);
        let key = JwsKey::from_resolved(&resolved).unwrap();
        let jws = compact(&json!({ "alg": "ML-DSA-87" }), &json!({ "n": 87 }), &sign);
        assert_eq!(key.verify_compact(&jws).unwrap(), json!({ "n": 87 }));
    }
}
