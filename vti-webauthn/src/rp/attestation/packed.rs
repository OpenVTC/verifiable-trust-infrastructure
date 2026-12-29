//! `packed` (WebAuthn L3 §8.2).

use super::info::{AttestationType, UnverifiedReason};
use super::{
    Ctx, Outcome, ProfileDeviation, check_aaguid_extension, get_alg, get_bytes, get_x5c, invalid,
    nonconforming, statement_signature, x509,
};
use crate::rp::cbor::get_text;
use crate::rp::error::WebauthnError;

/// `OU` an attestation certificate's subject must carry (§8.2.1).
pub(crate) const ATTESTATION_OU: &str = "Authenticator Attestation";

pub(super) fn verify(ctx: &Ctx<'_>) -> Result<Outcome, WebauthnError> {
    if get_text(ctx.stmt, "ecdaaKeyId").is_some() {
        return Err(WebauthnError::AttestationNotSupported);
    }
    let alg = get_alg(ctx.stmt)?;
    let sig = get_bytes(ctx.stmt, "sig", "sig missing")?;
    let signed = ctx.signed_data();

    let Some(chain) = get_x5c(ctx.stmt)? else {
        // Self attestation: the credential key signs, with its own alg.
        if alg != ctx.cred.algorithm.id() {
            return Err(invalid("alg is not the credential's"));
        }
        ctx.cred
            .key
            .verify(&signed, sig)
            .map_err(|_| invalid("self-attestation signature"))?;
        return Ok(Outcome::SelfAttested);
    };

    let leaf = x509::parse(&chain[0]).ok_or(invalid("attestation certificate does not parse"))?;
    let deviation = check_certificate(&leaf, &ctx.cred.aaguid)?;
    let key = x509::spki(&leaf).ok_or(invalid("attestation certificate key does not parse"))?;
    if !statement_signature(&key, alg, &signed, sig)? {
        return Ok(Outcome::Unverifiable {
            attestation_type: AttestationType::BasicOrAttCa,
            reason: UnverifiedReason::UnsupportedAlgorithm,
            chain,
        });
    }
    if let Some(why) = deviation {
        return Ok(nonconforming(
            "packed",
            why,
            AttestationType::BasicOrAttCa,
            chain,
        ));
    }
    Ok(Outcome::Chain {
        attestation_type: AttestationType::BasicOrAttCa,
        chain,
        aaguid: Some(ctx.cred.aaguid),
        key_identifiers: vec![],
    })
}

/// §8.2.1: version 3; subject C, O, `OU=Authenticator Attestation`, CN;
/// the AAGUID extension, if present, non-critical and the authenticator
/// data's; basic constraints CA=false.
///
/// Only an AAGUID that is not the authenticator data's refuses (class (a));
/// every other departure is returned as a [`ProfileDeviation`] (class (b)).
fn check_certificate(
    leaf: &x509_parser::certificate::X509Certificate<'_>,
    aaguid: &[u8; 16],
) -> Result<ProfileDeviation, WebauthnError> {
    let aaguid_deviation = check_aaguid_extension(leaf, aaguid)?;
    if leaf.version().0 != 2 {
        return Ok(Some("attestation certificate is not version 3"));
    }
    let subject = leaf.subject();
    if subject.iter_country().count() != 1 {
        return Ok(Some("attestation certificate subject has no single C"));
    }
    if subject.iter_organization().count() != 1 {
        return Ok(Some("attestation certificate subject has no single O"));
    }
    if subject.iter_common_name().count() != 1 {
        return Ok(Some("attestation certificate subject has no single CN"));
    }
    let mut ou = subject.iter_organizational_unit();
    match (ou.next().map(|a| a.as_str()), ou.next()) {
        (Some(Ok(ATTESTATION_OU)), None) => {}
        _ => {
            return Ok(Some(
                "attestation certificate subject OU is not \"Authenticator Attestation\"",
            ));
        }
    }
    if !x509::is_not_ca(leaf) {
        return Ok(Some("attestation certificate is a CA"));
    }
    Ok(aaguid_deviation)
}
