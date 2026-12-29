//! `apple` (WebAuthn L3 §8.8), Apple anonymous attestation.

use super::info::AttestationType;
use super::{Ctx, Outcome, der, get_x5c, invalid, x509};
use crate::rp::error::WebauthnError;

/// The nonce extension (1.2.840.113635.100.8.2).
const APPLE_NONCE_EXT: &[u64] = &[1, 2, 840, 113635, 100, 8, 2];

pub(super) fn verify(ctx: &Ctx<'_>) -> Result<Outcome, WebauthnError> {
    let chain = get_x5c(ctx.stmt)?.ok_or(invalid("x5c missing"))?;
    let leaf = x509::parse(&chain[0]).ok_or(invalid("attestation certificate does not parse"))?;
    let nonce = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &ctx.signed_data());
    let (value, _) = x509::extension(&leaf, APPLE_NONCE_EXT)
        .map_err(|_| invalid("nonce extension appears twice"))?
        .ok_or(invalid("nonce extension missing"))?;
    // SEQUENCE { [1] EXPLICIT OCTET STRING nonce }
    let got = der::read_exact(value)
        .filter(|t| t.is_universal(der::SEQUENCE))
        .and_then(|seq| der::read_exact(seq.value))
        .filter(|t| t.class == der::Class::Context && t.number == 1 && t.constructed)
        .and_then(|tagged| der::read_exact(tagged.value))
        .filter(|t| t.is_universal(der::OCTET_STRING))
        .ok_or(invalid("nonce extension malformed"))?;
    if got.value != nonce.as_ref() {
        return Err(invalid(
            "nonce is not SHA-256(authenticatorData ‖ clientDataHash)",
        ));
    }
    let key = x509::spki(&leaf).ok_or(invalid("attestation certificate key does not parse"))?;
    if !key.is_credential_key(&ctx.cred.key) {
        return Err(invalid(
            "attestation certificate key is not the credential key",
        ));
    }
    Ok(Outcome::Chain {
        attestation_type: AttestationType::AnonCa,
        chain,
        aaguid: Some(ctx.cred.aaguid),
        key_identifiers: vec![],
    })
}
