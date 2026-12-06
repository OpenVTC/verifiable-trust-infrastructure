//! `fido-u2f` (WebAuthn L3 §8.6).

use super::info::AttestationType;
use super::{Ctx, Outcome, get_bytes, get_x5c, invalid, x509};
use crate::rp::cose::CoseKey;
use crate::rp::error::WebauthnError;

pub(super) fn verify(ctx: &Ctx<'_>) -> Result<Outcome, WebauthnError> {
    let sig = get_bytes(ctx.stmt, "sig", "sig missing")?;
    let chain = get_x5c(ctx.stmt)?.ok_or(invalid("x5c missing"))?;
    if chain.len() != 1 {
        return Err(invalid("fido-u2f x5c must hold exactly one certificate"));
    }
    let leaf = x509::parse(&chain[0]).ok_or(invalid("attestation certificate does not parse"))?;
    let key = x509::spki(&leaf).ok_or(invalid("attestation certificate key does not parse"))?;
    if !matches!(
        key,
        x509::Spki::Ec {
            curve: x509::Curve::P256,
            ..
        }
    ) {
        return Err(invalid("fido-u2f attestation key is not on P-256"));
    }
    let CoseKey::P256 { x, y } = &ctx.cred.key else {
        return Err(invalid("fido-u2f credential key is not P-256"));
    };
    let rp_id_hash = ctx
        .auth_data_bytes
        .get(..32)
        .ok_or(WebauthnError::Malformed("authenticatorData truncated"))?;
    // verificationData = 0x00 ‖ rpIdHash ‖ clientDataHash ‖ credentialId ‖ publicKeyU2F
    let data = [
        &[0x00][..],
        rp_id_hash,
        ctx.client_data_hash,
        &ctx.cred.credential_id,
        &[0x04],
        x,
        y,
    ]
    .concat();
    key.verify_cose(-7, &data, sig)
        .map_err(|_| invalid("signature does not verify"))?;
    Ok(Outcome::Chain {
        attestation_type: AttestationType::BasicOrAttCa,
        key_identifiers: x509::key_identifiers(&leaf),
        chain,
        aaguid: None,
    })
}
