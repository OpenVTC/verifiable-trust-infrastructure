//! The attestation object (WebAuthn L3 §6.5.4), its statement formats
//! (§8), and what a registration records about them.
//!
//! ## Two kinds of failure
//!
//! Every statement is checked in two stages, and they fail differently:
//!
//! **(a) The statement is invalid — the registration is refused**
//! ([`WebauthnError::AttestationStatementInvalid`], or
//! [`WebauthnError::AttestationNotSupported`] for an unknown format or ECDAA).
//! The statement is cryptographically wrong or inconsistent with the
//! authenticator data: its signature does not verify, its certificate's key
//! is not the credential's, the AAGUID in its certificate is not the one in
//! the authenticator data, a TPM `certInfo` does not hash what it must, a
//! nonce or challenge does not match, or a member is missing or malformed.
//! Each is a tampered or broken response, and §7.1 step 21 fails the
//! ceremony on it. These run whether or not the relying party holds any
//! trust anchors.
//!
//! **(b) The statement is valid but its provenance is not established — the
//! registration goes ahead, recorded unverified.** The chain does not reach
//! a trusted root, there is no metadata for the authenticator, metadata is
//! disabled, unavailable or stale, the attestation certificate departs from
//! the format's certificate profile (§8.2.1 / §8.3.1: a missing or extra
//! subject attribute, not version 3, a CA leaf, a critical or malformed
//! AAGUID extension, a TPM AIK without its TCG names or EKU —
//! `nonConformingCertificate`, reported only once every cryptographic check
//! has passed), the statement's signature algorithm is one not verified
//! here (SHA-1 RSA from older TPMs; any `alg` not recognised, whose
//! signature is then not checked), or the format is deprecated
//! (`android-safetynet`) or unknown (`unsupportedFormat`; nothing in such
//! a statement is checked). The metadata reporting the authenticator
//! revoked or compromised is (b) as well: recorded
//! [`Untrusted`](AttestationTrust::Untrusted), and logged. This is the
//! policy: attestation records what is known about an authenticator, it does
//! not decide who may register.
//!
//! ## Formats
//!
//! | `fmt`               | (a) checks                                                                  | recorded type  |
//! |---------------------|-----------------------------------------------------------------------------|----------------|
//! | `none`              | statement empty                                                             | none           |
//! | `packed`, no `x5c`  | `alg` is the credential's; `sig` under the credential key                   | self           |
//! | `packed`, `x5c`     | AAGUID extension equal; `sig`. §8.2.1 profile (v3, C/O/CN, `OU=Authenticator Attestation`, CA=false, AAGUID extension non-critical) is (b) | basic / AttCA |
//! | `fido-u2f`          | one P-256 certificate; credential key P-256; `sig` over the U2F data        | basic / AttCA  |
//! | `tpm`               | `ver` 2.0; `pubArea` key is the credential's; `certInfo` magic, type, `extraData`, `attested.name`; AAGUID extension equal; `sig`. §8.3.1 AIK profile (v3, empty subject, TPM SAN, EKU `2.23.133.8.3`, CA=false) is (b) | basic / AttCA |
//! | `android-key`       | certificate key is the credential's; key description: challenge, no `allApplications`, origin generated, purpose sign; `sig` | basic / AttCA |
//! | `apple`             | nonce extension = SHA-256(authData ‖ clientDataHash); certificate key is the credential's | anonCA |
//! | `android-safetynet` | none — deprecated; recorded unverified (`deprecatedFormat`)                 | unknown        |
//! | other (`compound`, …) | none — recorded unverified (`unsupportedFormat`)                          | unknown        |
//! | ECDAA (`ecdaaKeyId`) | refused                                                                    | —              |
//!
//! Once a chain's statement passes, [`AttestationTrustStore`] decides (b):
//! see [`super::trust`].

pub(crate) mod der;
pub(crate) mod x509;

mod android_key;
mod apple;
mod fido_u2f;
pub(crate) mod info;
mod packed;
pub(crate) mod requirement;
mod tpm;

use ciborium::Value;
use serde_json::json;

use super::authenticator_data::{AttestedCredential, AuthenticatorData};
use super::cbor::{as_i64, get_text, map_entries, read_exact};
use super::error::WebauthnError;
use super::trust::{AttestationTrustStore, Evidence};
use info::{AttestationInfo, AttestationTrust, AttestationType, UnverifiedReason};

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

/// What one format's checks established.
pub(crate) enum Outcome {
    /// `none`.
    None,
    /// Self attestation, verified.
    SelfAttested,
    /// A valid statement with a certificate chain, for the trust store.
    Chain {
        attestation_type: AttestationType,
        chain: Vec<Vec<u8>>,
        aaguid: Option<[u8; 16]>,
        key_identifiers: Vec<String>,
    },
    /// Valid as far as it could be checked, but not verifiable here.
    Unverifiable {
        attestation_type: AttestationType,
        reason: UnverifiedReason,
        chain: Vec<Vec<u8>>,
    },
}

/// What the format verifiers read.
pub(crate) struct Ctx<'a> {
    pub stmt: &'a [(Value, Value)],
    pub auth_data_bytes: &'a [u8],
    pub cred: &'a AttestedCredential,
    pub client_data_hash: &'a [u8],
}

impl Ctx<'_> {
    /// `authenticatorData ‖ clientDataHash`, what most formats sign.
    pub fn signed_data(&self) -> Vec<u8> {
        [self.auth_data_bytes, self.client_data_hash].concat()
    }
}

/// A class-(a) refusal.
pub(crate) fn invalid(why: &'static str) -> WebauthnError {
    WebauthnError::AttestationStatementInvalid(why)
}

pub(crate) fn get_alg(m: &[(Value, Value)]) -> Result<i64, WebauthnError> {
    get_text(m, "alg")
        .and_then(as_i64)
        .ok_or(invalid("alg missing"))
}

pub(crate) fn get_bytes<'a>(
    m: &'a [(Value, Value)],
    key: &str,
    missing: &'static str,
) -> Result<&'a [u8], WebauthnError> {
    match get_text(m, key) {
        Some(Value::Bytes(b)) => Ok(b),
        _ => Err(invalid(missing)),
    }
}

/// `x5c`: absent is `None`; present, it must be one to
/// [`x509::MAX_CHAIN_LEN`] byte strings of at most [`x509::MAX_CERT_LEN`].
pub(crate) fn get_x5c(m: &[(Value, Value)]) -> Result<Option<Vec<Vec<u8>>>, WebauthnError> {
    let Some(v) = get_text(m, "x5c") else {
        return Ok(None);
    };
    let Value::Array(items) = v else {
        return Err(invalid("x5c is not an array"));
    };
    if items.is_empty() || items.len() > x509::MAX_CHAIN_LEN {
        return Err(invalid("x5c is empty or too long"));
    }
    items
        .iter()
        .map(|c| match c {
            Value::Bytes(b) if !b.is_empty() && b.len() <= x509::MAX_CERT_LEN => Ok(b.clone()),
            _ => Err(invalid("x5c member is not a certificate within bounds")),
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Verify a statement's `sig` under the leaf key. `Ok(false)` when the
/// algorithm is not one verified here (class (b)); `Err` when it is and the
/// signature is wrong, or the algorithm does not fit the key (class (a)).
pub(crate) fn statement_signature(
    leaf: &x509::Spki,
    alg: i64,
    msg: &[u8],
    sig: &[u8],
) -> Result<bool, WebauthnError> {
    match leaf.verify_cose(alg, msg, sig) {
        Ok(()) => Ok(true),
        Err(x509::SigError::Unsupported) => Ok(false),
        Err(x509::SigError::KeyMismatch) => Err(invalid(
            "alg does not fit the attestation certificate's key",
        )),
        Err(x509::SigError::Invalid) => Err(invalid("signature does not verify")),
    }
}

/// id-fido-gen-ce-aaguid (1.3.6.1.4.1.45724.1.1.4).
pub(crate) const FIDO_AAGUID_EXT: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];

/// A way an attestation certificate departs from its format's profile:
/// class (b), recorded [`UnverifiedReason::NonConformingCertificate`].
pub(crate) type ProfileDeviation = Option<&'static str>;

/// The AAGUID extension, if present, should be non-critical and must hold
/// the authenticator data's AAGUID (§8.2.1, §8.3.1). A different AAGUID is
/// class (a) — the certificate vouches for another model than the
/// authenticator data claims; a duplicated, critical or malformed extension
/// is a profile deviation, class (b).
pub(crate) fn check_aaguid_extension(
    cert: &x509_parser::certificate::X509Certificate<'_>,
    aaguid: &[u8; 16],
) -> Result<ProfileDeviation, WebauthnError> {
    match x509::extension(cert, FIDO_AAGUID_EXT) {
        Err(()) => Ok(Some("AAGUID extension appears twice")),
        Ok(None) => Ok(None),
        Ok(Some((value, critical))) => {
            let Some(inner) = der::read_exact(value).filter(|t| t.is_universal(der::OCTET_STRING))
            else {
                return Ok(Some("AAGUID extension is not an OCTET STRING"));
            };
            if inner.value != aaguid {
                return Err(invalid(
                    "AAGUID in the certificate is not the authenticator data's",
                ));
            }
            Ok(critical.then_some("AAGUID extension is critical"))
        }
    }
}

/// The outcome for a statement that verified but whose certificate departs
/// from the profile.
pub(crate) fn nonconforming(
    format: &str,
    why: &'static str,
    attestation_type: AttestationType,
    chain: Vec<Vec<u8>>,
) -> Outcome {
    tracing::debug!(
        format,
        deviation = why,
        "attestation verifies but its certificate is off-profile; recorded unverified"
    );
    Outcome::Unverifiable {
        attestation_type,
        reason: UnverifiedReason::NonConformingCertificate,
        chain,
    }
}

/// The legacy `attestation` member stored records carry (the shape records
/// written before this crate have). Verified chains are recorded in
/// [`AttestationInfo`], not here.
fn legacy_member(outcome: &Outcome) -> serde_json::Value {
    match outcome {
        Outcome::SelfAttested => json!({ "data": "Self_", "metadata": "None" }),
        _ => json!({ "data": "None", "metadata": "None" }),
    }
}

/// Check the statement (class (a): an error refuses the registration), then
/// evaluate its provenance against `trust` at `now` (class (b): recorded,
/// never refused). Returns the legacy `attestation` member and the
/// [`AttestationInfo`] to store.
pub(crate) fn verify(
    att: &AttestationObject,
    auth_data: &AuthenticatorData,
    client_data_hash: &[u8],
    trust: Option<&AttestationTrustStore>,
    now: u64,
) -> Result<(serde_json::Value, AttestationInfo), WebauthnError> {
    let cred = auth_data
        .attested
        .as_ref()
        .ok_or(WebauthnError::MissingAttestedCredentialData)?;
    let stmt = map_entries(&att.att_stmt).unwrap_or(&[]);
    let ctx = Ctx {
        stmt,
        auth_data_bytes: &att.auth_data_bytes,
        cred,
        client_data_hash,
    };
    let fmt = att.fmt.as_str();
    let outcome = match fmt {
        "none" if stmt.is_empty() => Outcome::None,
        "none" => return Err(invalid("a none attestation statement must be empty")),
        "packed" => packed::verify(&ctx)?,
        "fido-u2f" => fido_u2f::verify(&ctx)?,
        "tpm" => tpm::verify(&ctx)?,
        "android-key" => android_key::verify(&ctx)?,
        "apple" => apple::verify(&ctx)?,
        // Deprecated (WebAuthn L3 §8.5 notes Google's deprecation of the
        // SafetyNet API); not verified, recorded as such.
        "android-safetynet" => Outcome::Unverifiable {
            attestation_type: AttestationType::Unknown,
            reason: UnverifiedReason::DeprecatedFormat,
            chain: vec![],
        },
        // A format this relying party does not know (a later one, such as
        // `compound`): registered, recorded unverified, nothing checked.
        _ => Outcome::Unverifiable {
            attestation_type: AttestationType::Unknown,
            reason: UnverifiedReason::UnsupportedFormat,
            chain: vec![],
        },
    };
    let legacy = legacy_member(&outcome);
    let aaguid = Some(cred.aaguid).filter(|a| *a != [0; 16]);
    let fmt_uuid = |a: [u8; 16]| uuid::Uuid::from_bytes(a).hyphenated().to_string();
    let info = match outcome {
        Outcome::None => {
            AttestationInfo::new(AttestationTrust::None, fmt, AttestationType::None, now)
        }
        Outcome::SelfAttested => {
            let mut i = AttestationInfo::new(
                AttestationTrust::SelfAttested,
                fmt,
                AttestationType::SelfAttestation,
                now,
            );
            i.aaguid = aaguid.map(fmt_uuid);
            i
        }
        Outcome::Unverifiable {
            attestation_type,
            reason,
            chain,
        } => {
            let mut i =
                AttestationInfo::new(AttestationTrust::Unverified, fmt, attestation_type, now);
            i.reason = Some(reason);
            i.aaguid = aaguid.map(fmt_uuid);
            i.certificate_sha256 = chain.first().map(|c| x509::fingerprint(c));
            i
        }
        Outcome::Chain {
            attestation_type,
            chain,
            aaguid: chain_aaguid,
            key_identifiers,
        } => {
            let ev = Evidence {
                format: fmt,
                attestation_type,
                chain: &chain,
                aaguid: chain_aaguid,
                key_identifiers,
            };
            match trust {
                Some(t) => t.evaluate(&ev, now),
                None => {
                    let mut i = AttestationInfo::new(
                        AttestationTrust::Unverified,
                        fmt,
                        attestation_type,
                        now,
                    );
                    i.reason = Some(UnverifiedReason::TrustNotConfigured);
                    i.aaguid = chain_aaguid.filter(|a| *a != [0; 16]).map(fmt_uuid);
                    i.certificate_sha256 = chain.first().map(|c| x509::fingerprint(c));
                    i
                }
            }
        }
    };
    Ok((legacy, info))
}
