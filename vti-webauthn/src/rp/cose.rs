//! COSE public keys (RFC 9052 §7, RFC 9053) for the three algorithms a
//! passkey here may use, and signature verification with each through
//! aws-lc-rs.
//!
//! | COSE alg | Name  | kty      | Curve / params       | Signature form (WebAuthn L3 §6.5.6) |
//! |----------|-------|----------|----------------------|-------------------------------------|
//! | -8       | EdDSA | OKP (1)  | Ed25519 (6), `x`     | 64-byte raw (RFC 8032)              |
//! | -7       | ES256 | EC2 (2)  | P-256 (1), `x`, `y`  | ASN.1 DER `Ecdsa-Sig-Value`         |
//! | -257     | RS256 | RSA (3)  | `n`, `e`             | RSASSA-PKCS1-v1_5 / SHA-256         |
//!
//! RS256 is here because the creation options offered it (beside ES256)
//! until it was dropped from them, and Windows Hello creates RS256
//! credentials, so credentials of that algorithm may already be registered.
//! It is verified, and offered to no new credential.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use ciborium::Value;

use super::cbor::{as_i64, get_int, map_entries};
use super::error::WebauthnError;

/// A COSE signature algorithm a credential may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CoseAlgorithm {
    /// EdDSA over Ed25519 (COSE -8).
    EdDsa,
    /// ECDSA over P-256 with SHA-256 (COSE -7).
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (COSE -257).
    Rs256,
}

impl CoseAlgorithm {
    /// The COSE algorithm identifier.
    pub const fn id(self) -> i64 {
        match self {
            Self::EdDsa => -8,
            Self::Es256 => -7,
            Self::Rs256 => -257,
        }
    }

    /// The algorithm with COSE identifier `id`, if it is one supported here.
    pub const fn from_id(id: i64) -> Option<Self> {
        match id {
            -8 => Some(Self::EdDsa),
            -7 => Some(Self::Es256),
            -257 => Some(Self::Rs256),
            _ => None,
        }
    }
}

/// A credential public key.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoseKey {
    /// An Ed25519 key: the 32-byte encoded point.
    Ed25519 {
        /// RFC 8032 public key encoding.
        x: [u8; 32],
    },
    /// A P-256 key: the affine coordinates, validated on the curve.
    P256 {
        /// Big-endian x coordinate.
        x: [u8; 32],
        /// Big-endian y coordinate.
        y: [u8; 32],
    },
    /// An RSA key.
    Rsa {
        /// Big-endian modulus, without leading zero bytes.
        n: Vec<u8>,
        /// Big-endian public exponent.
        e: Vec<u8>,
    },
}

impl std::fmt::Debug for CoseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519 { .. } => f.write_str("CoseKey::Ed25519"),
            Self::P256 { .. } => f.write_str("CoseKey::P256"),
            Self::Rsa { n, .. } => write!(f, "CoseKey::Rsa({} bits)", n.len() * 8),
        }
    }
}

/// RSA moduli accepted: 2048 to 8192 bits, aws-lc-rs's range for
/// verification. A smaller key is refused at registration rather than
/// registered and then never verifiable.
const RSA_MIN_MODULUS_BITS: usize = 2048;
const RSA_MAX_MODULUS_BITS: usize = 8192;
/// RSA public exponents of up to 32 bits (65537 is three bytes).
const RSA_MAX_EXPONENT_BYTES: usize = 4;

fn bytes_of<'a>(v: Option<&'a Value>, what: &'static str) -> Result<&'a [u8], WebauthnError> {
    match v {
        Some(Value::Bytes(b)) => Ok(b),
        _ => Err(WebauthnError::InvalidCoseKey(what)),
    }
}

fn fixed32(b: &[u8], what: &'static str) -> Result<[u8; 32], WebauthnError> {
    b.try_into()
        .map_err(|_| WebauthnError::InvalidCoseKey(what))
}

impl CoseKey {
    /// Parse a decoded `COSE_Key` map, requiring `kty`, `alg` and the curve to
    /// agree. Returns the key and its algorithm.
    pub(crate) fn from_cbor(v: &Value) -> Result<(Self, CoseAlgorithm), WebauthnError> {
        let m = map_entries(v).ok_or(WebauthnError::InvalidCoseKey(
            "COSE_Key is not a map with unique labels",
        ))?;
        let kty = get_int(m, 1)
            .and_then(as_i64)
            .ok_or(WebauthnError::InvalidCoseKey("kty missing"))?;
        let alg_id = get_int(m, 3)
            .and_then(as_i64)
            .ok_or(WebauthnError::InvalidCoseKey("alg missing"))?;
        let alg = CoseAlgorithm::from_id(alg_id).ok_or(WebauthnError::UnsupportedAlgorithm)?;
        let key = match (alg, kty) {
            (CoseAlgorithm::EdDsa, 1) => {
                if get_int(m, -1).and_then(as_i64) != Some(6) {
                    // Ed448 (crv 7) and X25519 are not Ed25519.
                    return Err(WebauthnError::UnsupportedAlgorithm);
                }
                let x = bytes_of(get_int(m, -2), "Ed25519 x missing")?;
                let x = fixed32(x, "Ed25519 x is not 32 bytes")?;
                let key = Self::Ed25519 { x };
                key.validate()?;
                key
            }
            (CoseAlgorithm::Es256, 2) => {
                if get_int(m, -1).and_then(as_i64) != Some(1) {
                    return Err(WebauthnError::InvalidCoseKey("ES256 key is not on P-256"));
                }
                let x = fixed32(
                    bytes_of(get_int(m, -2), "P-256 x missing")?,
                    "P-256 x is not 32 bytes",
                )?;
                let y = fixed32(
                    bytes_of(get_int(m, -3), "P-256 y missing")?,
                    "P-256 y is not 32 bytes",
                )?;
                let key = Self::P256 { x, y };
                key.validate()?;
                key
            }
            (CoseAlgorithm::Rs256, 3) => {
                let n = bytes_of(get_int(m, -1), "RSA n missing")?;
                let e = bytes_of(get_int(m, -2), "RSA e missing")?;
                let key = Self::Rsa {
                    n: strip_leading_zeros(n).to_vec(),
                    e: strip_leading_zeros(e).to_vec(),
                };
                key.validate()?;
                key
            }
            _ => return Err(WebauthnError::InvalidCoseKey("kty does not match alg")),
        };
        Ok((key, alg))
    }

    /// The algorithm this key verifies.
    pub fn algorithm(&self) -> CoseAlgorithm {
        match self {
            Self::Ed25519 { .. } => CoseAlgorithm::EdDsa,
            Self::P256 { .. } => CoseAlgorithm::Es256,
            Self::Rsa { .. } => CoseAlgorithm::Rs256,
        }
    }

    /// Check the key is usable: an Ed25519 point canonically encoded, on
    /// the curve and not of small order; a P-256 point on the curve; an RSA
    /// modulus of 2048 to 8192 bits and an exponent of 1 to 4 bytes.
    ///
    /// A small-order Ed25519 key (the identity, or any of the 8-torsion
    /// points) accepts forged signatures — `R` the identity and `S = 0`
    /// verify for every message — so such a key is never registered,
    /// loaded or verified against.
    pub fn validate(&self) -> Result<(), WebauthnError> {
        match self {
            Self::Ed25519 { x } => {
                let point = curve25519_dalek::edwards::CompressedEdwardsY(*x)
                    .decompress()
                    .ok_or(WebauthnError::InvalidCoseKey(
                        "Ed25519 key is not a point on the curve",
                    ))?;
                if point.compress().as_bytes() != x {
                    return Err(WebauthnError::InvalidCoseKey(
                        "Ed25519 key is not canonically encoded",
                    ));
                }
                if point.is_small_order() {
                    return Err(WebauthnError::InvalidCoseKey(
                        "Ed25519 key is of small order",
                    ));
                }
                Ok(())
            }
            Self::P256 { x, y } => {
                let sec1 = [&[0x04][..], x, y].concat();
                p256::PublicKey::from_sec1_bytes(&sec1)
                    .map(|_| ())
                    .map_err(|_| WebauthnError::InvalidCoseKey("P-256 point is not on the curve"))
            }
            Self::Rsa { n, e } => {
                if !(RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS).contains(&bit_len(n)) {
                    return Err(WebauthnError::InvalidCoseKey(
                        "RSA modulus is not 2048 to 8192 bits",
                    ));
                }
                let e = strip_leading_zeros(e);
                if e.is_empty() || e.len() > RSA_MAX_EXPONENT_BYTES {
                    return Err(WebauthnError::InvalidCoseKey("RSA exponent out of range"));
                }
                Ok(())
            }
        }
    }

    /// Verify `signature` over `message` (WebAuthn L3 §6.5.6 signature forms).
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), WebauthnError> {
        let ok = match self {
            Self::Ed25519 { x } => UnparsedPublicKey::new(&ED25519, x)
                .verify(message, signature)
                .is_ok(),
            Self::P256 { x, y } => {
                let sec1 = [&[0x04][..], x, y].concat();
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &sec1)
                    .verify(message, signature)
                    .is_ok()
            }
            Self::Rsa { n, e } => RsaPublicKeyComponents {
                n: strip_leading_zeros(n),
                e: strip_leading_zeros(e),
            }
            .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            .is_ok(),
        };
        if ok {
            Ok(())
        } else {
            Err(WebauthnError::AuthenticationFailure)
        }
    }
}

/// The length in bits of a big-endian unsigned integer, ignoring leading
/// zero bytes and bits.
fn bit_len(b: &[u8]) -> usize {
    let b = strip_leading_zeros(b);
    match b.first() {
        None => 0,
        Some(top) => (b.len() - 1) * 8 + (8 - top.leading_zeros() as usize),
    }
}

fn strip_leading_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}
