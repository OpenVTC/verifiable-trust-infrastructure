//! `android-key` (WebAuthn L3 §8.4).
//!
//! The leaf's key attestation extension (`1.3.6.1.4.1.11129.2.1.17`,
//! `KeyDescription`) is read for what §8.4 checks: `attestationChallenge`,
//! and in the authorization lists `allApplications` [600], `origin` [702]
//! and `purpose` [1]. The union of `softwareEnforced` and `teeEnforced` is
//! used (the spec's choice for a relying party that does not insist on a
//! TEE-resident key).

use super::info::{AttestationType, UnverifiedReason};
use super::{Ctx, Outcome, der, get_alg, get_bytes, get_x5c, invalid, statement_signature, x509};
use crate::rp::error::WebauthnError;

const KEY_DESCRIPTION_EXT: &[u64] = &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17];
const TAG_PURPOSE: u32 = 1;
const TAG_ALL_APPLICATIONS: u32 = 600;
const TAG_ORIGIN: u32 = 702;
const KM_ORIGIN_GENERATED: u64 = 0;
const KM_PURPOSE_SIGN: u64 = 2;

pub(super) fn verify(ctx: &Ctx<'_>) -> Result<Outcome, WebauthnError> {
    let alg = get_alg(ctx.stmt)?;
    let sig = get_bytes(ctx.stmt, "sig", "sig missing")?;
    let chain = get_x5c(ctx.stmt)?.ok_or(invalid("x5c missing"))?;
    let leaf = x509::parse(&chain[0]).ok_or(invalid("attestation certificate does not parse"))?;
    let key = x509::spki(&leaf).ok_or(invalid("attestation certificate key does not parse"))?;
    if !key.is_credential_key(&ctx.cred.key) {
        return Err(invalid(
            "attestation certificate key is not the credential key",
        ));
    }
    let (value, _) = x509::extension(&leaf, KEY_DESCRIPTION_EXT)
        .map_err(|_| invalid("key description extension appears twice"))?
        .ok_or(invalid("key description extension missing"))?;
    check_key_description(value, ctx.client_data_hash)?;
    if !statement_signature(&key, alg, &ctx.signed_data(), sig)? {
        return Ok(Outcome::Unverifiable {
            attestation_type: AttestationType::BasicOrAttCa,
            reason: UnverifiedReason::UnsupportedAlgorithm,
            chain,
        });
    }
    Ok(Outcome::Chain {
        attestation_type: AttestationType::BasicOrAttCa,
        chain,
        aaguid: Some(ctx.cred.aaguid),
        key_identifiers: vec![],
    })
}

fn malformed() -> WebauthnError {
    invalid("key description malformed")
}

pub(crate) fn check_key_description(value: &[u8], cdh: &[u8]) -> Result<(), WebauthnError> {
    let seq = der::read_exact(value)
        .filter(|t| t.is_universal(der::SEQUENCE))
        .ok_or_else(malformed)?;
    let fields = der::elements(seq.value, 16).ok_or_else(malformed)?;
    if fields.len() < 8 {
        return Err(malformed());
    }
    let challenge = fields[4];
    if !challenge.is_universal(der::OCTET_STRING) {
        return Err(malformed());
    }
    if challenge.value != cdh {
        return Err(invalid("attestationChallenge is not the client data hash"));
    }
    let mut origin_seen = false;
    let mut sign_seen = false;
    for list in [fields[6], fields[7]] {
        if !list.is_universal(der::SEQUENCE) {
            return Err(malformed());
        }
        for item in der::elements(list.value, 128).ok_or_else(malformed)? {
            if item.class != der::Class::Context || !item.constructed {
                return Err(malformed());
            }
            match item.number {
                TAG_ALL_APPLICATIONS => {
                    return Err(invalid("key is bound to all applications"));
                }
                TAG_ORIGIN => {
                    let v = der::read_exact(item.value)
                        .and_then(|t| t.small_uint())
                        .ok_or_else(malformed)?;
                    if v != KM_ORIGIN_GENERATED {
                        return Err(invalid("key was not generated in the authenticator"));
                    }
                    origin_seen = true;
                }
                TAG_PURPOSE => {
                    let set = der::read_exact(item.value)
                        .filter(|t| t.is_universal(der::SET))
                        .ok_or_else(malformed)?;
                    for p in der::elements(set.value, 16).ok_or_else(malformed)? {
                        if p.small_uint().ok_or_else(malformed)? == KM_PURPOSE_SIGN {
                            sign_seen = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if !origin_seen {
        return Err(invalid("key description has no origin"));
    }
    if !sign_seen {
        return Err(invalid("key purpose does not include sign"));
    }
    Ok(())
}
