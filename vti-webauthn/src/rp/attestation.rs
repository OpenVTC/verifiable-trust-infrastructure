//! The attestation object (WebAuthn L3 §6.5.4) and which statements are
//! accepted.
//!
//! ## Policy
//!
//! Every registration here asks for attestation `"none"`, and this relying
//! party holds no attestation trust anchors: it never decides anything on
//! the authenticator's make or model. Under that conveyance a conforming
//! client sends either `"none"` or, when the authenticator self-attests,
//! `"packed"` with no certificate (WebAuthn L3 §5.1.3, `[[Create]]`: under
//! conveyance `"none"` any other statement is replaced with `"none"`).
//!
//! - **`none`** — accepted with an empty statement (§8.7); a `none`
//!   statement with members is refused.
//! - **`packed` without `x5c`** (self attestation) — verified: its `alg`
//!   must be the credential's, and its `sig` must verify under the
//!   credential's own key over `authenticatorData ‖ SHA-256(clientDataJSON)`
//!   (§8.2, self-attestation). A statement
//!   that does not verify fails the registration.
//! - **Full attestation** — `packed` with `x5c`, `fido-u2f`, `tpm`,
//!   `android-key`, `android-safetynet`, `apple` — accepted with the
//!   statement **not verified**, recorded as no attestation. A certificate
//!   chain with no trust anchor to end in proves nothing (anyone can make a
//!   self-signed attestation certificate), so verifying it would add no
//!   assurance; refusing it would break a non-conforming client that sends
//!   one despite `"none"`. Every check that does carry weight — the client
//!   data, the RP ID hash, the flags, the algorithm, the credential key —
//!   runs on the authenticator data whatever the format.
//! - **Any other format** — refused ([`WebauthnError::AttestationNotSupported`]).

use ciborium::Value;
use serde_json::json;

use super::authenticator_data::AuthenticatorData;
use super::cbor::{as_i64, get_text, map_entries, read_exact};
use super::error::WebauthnError;

/// The largest attestation object accepted (certificate chains included).
pub const MAX_ATTESTATION_OBJECT_LEN: usize = 64 * 1024;

/// A parsed attestation object.
pub(crate) struct AttestationObject {
    pub fmt: String,
    pub att_stmt: Value,
    pub auth_data_bytes: Vec<u8>,
}

impl AttestationObject {
    pub fn parse(bytes: &[u8]) -> Result<Self, WebauthnError> {
        if bytes.len() > MAX_ATTESTATION_OBJECT_LEN {
            return Err(WebauthnError::Malformed("attestationObject too large"));
        }
        let v = read_exact(bytes)
            .map_err(|_| WebauthnError::Malformed("attestationObject is not one CBOR item"))?;
        let m = map_entries(&v).ok_or(WebauthnError::Malformed(
            "attestationObject is not a map with unique keys",
        ))?;
        let fmt = match get_text(m, "fmt") {
            Some(Value::Text(t)) => t.clone(),
            _ => return Err(WebauthnError::Malformed("attestationObject.fmt missing")),
        };
        let att_stmt = match get_text(m, "attStmt") {
            Some(s @ Value::Map(_)) => s.clone(),
            _ => {
                return Err(WebauthnError::Malformed(
                    "attestationObject.attStmt missing",
                ));
            }
        };
        if map_entries(&att_stmt).is_none() {
            return Err(WebauthnError::Malformed("attStmt has duplicate keys"));
        }
        let auth_data_bytes = match get_text(m, "authData") {
            Some(Value::Bytes(b)) => b.clone(),
            _ => {
                return Err(WebauthnError::Malformed(
                    "attestationObject.authData missing",
                ));
            }
        };
        Ok(Self {
            fmt,
            att_stmt,
            auth_data_bytes,
        })
    }
}

/// Full-attestation formats accepted unverified (see the module docs).
const UNVERIFIED_FORMATS: &[&str] = &[
    "fido-u2f",
    "tpm",
    "android-key",
    "android-safetynet",
    "apple",
];

/// Apply the policy to `att`, whose authenticator data parsed as `auth_data`.
/// Returns the attestation member to record on the credential.
pub(crate) fn verify(
    att: &AttestationObject,
    auth_data: &AuthenticatorData,
    client_data_hash: &[u8],
) -> Result<serde_json::Value, WebauthnError> {
    let none = json!({ "data": "None", "metadata": "None" });
    let m = map_entries(&att.att_stmt).unwrap_or(&[]);
    match att.fmt.as_str() {
        "none" if m.is_empty() => Ok(none),
        "none" => Err(WebauthnError::AttestationStatementInvalid(
            "a none attestation statement must be empty",
        )),
        "packed" if get_text(m, "x5c").is_some() => Ok(none),
        "packed" => {
            if get_text(m, "ecdaaKeyId").is_some() {
                return Err(WebauthnError::AttestationNotSupported);
            }
            let cred = auth_data
                .attested
                .as_ref()
                .ok_or(WebauthnError::MissingAttestedCredentialData)?;
            let alg = get_text(m, "alg")
                .and_then(as_i64)
                .ok_or(WebauthnError::AttestationStatementInvalid("alg missing"))?;
            if alg != cred.algorithm.id() {
                return Err(WebauthnError::AttestationStatementInvalid(
                    "alg is not the credential's",
                ));
            }
            let sig = match get_text(m, "sig") {
                Some(Value::Bytes(b)) => b,
                _ => return Err(WebauthnError::AttestationStatementInvalid("sig missing")),
            };
            let signed = [att.auth_data_bytes.as_slice(), client_data_hash].concat();
            cred.key.verify(&signed, sig).map_err(|_| {
                WebauthnError::AttestationStatementInvalid("self-attestation signature")
            })?;
            Ok(json!({ "data": "Self_", "metadata": "None" }))
        }
        f if UNVERIFIED_FORMATS.contains(&f) => Ok(none),
        _ => Err(WebauthnError::AttestationNotSupported),
    }
}
