//! `tpm` (WebAuthn L3 §8.3), TPM 2.0 attestation.
//!
//! `pubArea` is a `TPMT_PUBLIC` and `certInfo` a `TPMS_ATTEST` (TPM 2.0
//! Library, Part 2), both big-endian and read here with a bounded cursor
//! that refuses trailing bytes.

use aws_lc_rs::digest;

use super::info::{AttestationType, UnverifiedReason};
use super::{
    Ctx, Outcome, ProfileDeviation, check_aaguid_extension, get_alg, get_bytes, get_x5c, invalid,
    nonconforming, statement_signature, x509,
};
use crate::rp::cbor::get_text;
use crate::rp::cose::CoseKey;
use crate::rp::error::WebauthnError;
use ciborium::Value;

const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ECC_NIST_P256: u16 = 0x0003;

/// tcg-kp-AIKCertificate (2.23.133.8.3).
const TCG_KP_AIK_CERTIFICATE: &[u64] = &[2, 23, 133, 8, 3];
/// tcg-at-tpmManufacturer, tpmModel, tpmVersion (2.23.133.2.1–3).
const TCG_AT: [&[u64]; 3] = [
    &[2, 23, 133, 2, 1],
    &[2, 23, 133, 2, 2],
    &[2, 23, 133, 2, 3],
];

/// COSE RS1 (RSASSA-PKCS1-v1_5 with SHA-1), which older TPMs use.
const COSE_RS1: i64 = -65535;

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn tpm2b(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
    /// A `TPMT_*_SCHEME` / `TPMT_SYM_DEF_OBJECT`: an algorithm and, unless
    /// it is NULL, `extra` further bytes.
    fn alg_with(&mut self, extra: usize) -> Option<u16> {
        let alg = self.u16()?;
        if alg != TPM_ALG_NULL {
            self.take(extra)?;
        }
        Some(alg)
    }
}

/// The public key a `TPMT_PUBLIC` carries.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TpmKey<'a> {
    Rsa {
        n: &'a [u8],
        e: u32,
    },
    Ecc {
        curve: u16,
        x: &'a [u8],
        y: &'a [u8],
    },
}

/// Parse a `TPMT_PUBLIC`: `(nameAlg, key)`.
pub(crate) fn parse_pub_area(b: &[u8]) -> Option<(u16, TpmKey<'_>)> {
    let mut c = Cursor(b);
    let kind = c.u16()?;
    let name_alg = c.u16()?;
    let _attributes = c.u32()?;
    let _auth_policy = c.tpm2b()?;
    let key = match kind {
        TPM_ALG_RSA => {
            c.alg_with(4)?; // symmetric: keyBits, mode
            c.alg_with(2)?; // scheme: hashAlg
            let _key_bits = c.u16()?;
            let e = c.u32()?;
            TpmKey::Rsa { n: c.tpm2b()?, e }
        }
        TPM_ALG_ECC => {
            c.alg_with(4)?;
            c.alg_with(2)?;
            let curve = c.u16()?;
            c.alg_with(2)?; // kdf
            let x = c.tpm2b()?;
            let y = c.tpm2b()?;
            TpmKey::Ecc { curve, x, y }
        }
        _ => return None,
    };
    c.0.is_empty().then_some((name_alg, key))
}

/// What a `TPMS_ATTEST` of type certify says.
pub(crate) struct CertInfo<'a> {
    pub magic: u32,
    pub kind: u16,
    pub extra_data: &'a [u8],
    pub attested_name: &'a [u8],
}

pub(crate) fn parse_cert_info(b: &[u8]) -> Option<CertInfo<'_>> {
    let mut c = Cursor(b);
    let magic = c.u32()?;
    let kind = c.u16()?;
    let _qualified_signer = c.tpm2b()?;
    let extra_data = c.tpm2b()?;
    c.take(8 + 4 + 4 + 1)?; // clockInfo
    c.take(8)?; // firmwareVersion
    let attested_name = c.tpm2b()?;
    let _qualified_name = c.tpm2b()?;
    c.0.is_empty().then_some(CertInfo {
        magic,
        kind,
        extra_data,
        attested_name,
    })
}

fn tpm_hash(alg: u16) -> Option<&'static digest::Algorithm> {
    Some(match alg {
        0x0004 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        0x000B => &digest::SHA256,
        0x000C => &digest::SHA384,
        0x000D => &digest::SHA512,
        _ => return None,
    })
}

fn cose_hash(alg: i64) -> Option<&'static digest::Algorithm> {
    Some(match alg {
        COSE_RS1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        -7 | -257 | -37 => &digest::SHA256,
        -35 | -258 => &digest::SHA384,
        -36 | -259 => &digest::SHA512,
        _ => return None,
    })
}

fn strip(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}

fn key_matches(tpm: &TpmKey<'_>, cred: &CoseKey) -> bool {
    match (tpm, cred) {
        (TpmKey::Rsa { n, e }, CoseKey::Rsa { n: cn, e: ce }) => {
            // An exponent of zero means the default, 65537.
            let e = if *e == 0 { 65_537 } else { *e };
            strip(n) == strip(cn) && strip(&e.to_be_bytes()) == strip(ce)
        }
        (TpmKey::Ecc { curve, x, y }, CoseKey::P256 { x: cx, y: cy }) => {
            *curve == TPM_ECC_NIST_P256 && strip(x) == strip(cx) && strip(y) == strip(cy)
        }
        _ => false,
    }
}

pub(super) fn verify(ctx: &Ctx<'_>) -> Result<Outcome, WebauthnError> {
    match get_text(ctx.stmt, "ver") {
        Some(Value::Text(v)) if v == "2.0" => {}
        _ => return Err(invalid("tpm ver is not 2.0")),
    }
    if get_text(ctx.stmt, "ecdaaKeyId").is_some() {
        return Err(WebauthnError::AttestationNotSupported);
    }
    let alg = get_alg(ctx.stmt)?;
    let sig = get_bytes(ctx.stmt, "sig", "sig missing")?;
    let chain = get_x5c(ctx.stmt)?.ok_or(invalid("x5c missing"))?;
    let cert_info_bytes = get_bytes(ctx.stmt, "certInfo", "certInfo missing")?;
    let pub_area = get_bytes(ctx.stmt, "pubArea", "pubArea missing")?;

    let (name_alg, tpm_key) = parse_pub_area(pub_area).ok_or(invalid("pubArea malformed"))?;
    if !key_matches(&tpm_key, &ctx.cred.key) {
        return Err(invalid("pubArea key is not the credential key"));
    }
    let info = parse_cert_info(cert_info_bytes).ok_or(invalid("certInfo malformed"))?;
    if info.magic != TPM_GENERATED_VALUE {
        return Err(invalid("certInfo magic is not TPM_GENERATED_VALUE"));
    }
    if info.kind != TPM_ST_ATTEST_CERTIFY {
        return Err(invalid("certInfo type is not TPM_ST_ATTEST_CERTIFY"));
    }
    let name_hash = tpm_hash(name_alg).ok_or(invalid("pubArea nameAlg not supported"))?;
    let name = [
        &name_alg.to_be_bytes()[..],
        digest::digest(name_hash, pub_area).as_ref(),
    ]
    .concat();
    if info.attested_name != name.as_slice() {
        return Err(invalid("certInfo attested name is not pubArea's"));
    }

    let leaf = x509::parse(&chain[0]).ok_or(invalid("AIK certificate does not parse"))?;
    let deviation = check_aik_certificate(&leaf, &ctx.cred.aaguid)?;
    let key = x509::spki(&leaf).ok_or(invalid("AIK certificate key does not parse"))?;

    let Some(hash) = cose_hash(alg) else {
        return Ok(unverifiable(chain));
    };
    if info.extra_data != digest::digest(hash, &ctx.signed_data()).as_ref() {
        return Err(invalid(
            "certInfo extraData is not the hash of the signed data",
        ));
    }
    // SHA-1 (RS1) is checked as far as extraData, but its signature is not
    // verified here: what it would prove rests on SHA-1.
    if alg == COSE_RS1 || !statement_signature(&key, alg, cert_info_bytes, sig)? {
        return Ok(unverifiable(chain));
    }
    if let Some(why) = deviation {
        return Ok(nonconforming(
            "tpm",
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

fn unverifiable(chain: Vec<Vec<u8>>) -> Outcome {
    Outcome::Unverifiable {
        attestation_type: AttestationType::BasicOrAttCa,
        reason: UnverifiedReason::UnsupportedAlgorithm,
        chain,
    }
}

/// §8.3.1: version 3, an empty subject, a subject alternative name naming
/// the TPM (manufacturer, model, version), extended key usage
/// `tcg-kp-AIKCertificate`, CA=false, and the AAGUID extension if present.
///
/// Only an AAGUID that is not the authenticator data's refuses (class (a));
/// every other departure is returned as a [`ProfileDeviation`] (class (b)).
fn check_aik_certificate(
    leaf: &x509_parser::certificate::X509Certificate<'_>,
    aaguid: &[u8; 16],
) -> Result<ProfileDeviation, WebauthnError> {
    let aaguid_deviation = check_aaguid_extension(leaf, aaguid)?;
    if leaf.version().0 != 2 {
        return Ok(Some("AIK certificate is not version 3"));
    }
    if leaf.subject().iter_attributes().next().is_some() {
        return Ok(Some("AIK certificate subject is not empty"));
    }
    let san = match leaf.subject_alternative_name() {
        Ok(Some(san)) => san,
        Ok(None) => return Ok(Some("AIK certificate has no subject alternative name")),
        Err(_) => return Ok(Some("AIK certificate subject alternative name malformed")),
    };
    let has = |arcs: &[u64]| {
        let want = super::der::oid_bytes(arcs);
        san.value.general_names.iter().any(|g| match g {
            x509_parser::extensions::GeneralName::DirectoryName(n) => n
                .iter_attributes()
                .any(|a| a.attr_type().as_bytes() == want.as_slice()),
            _ => false,
        })
    };
    if !TCG_AT.iter().all(|a| has(a)) {
        return Ok(Some(
            "AIK certificate subject alternative name does not name the TPM",
        ));
    }
    let aik = super::der::oid_bytes(TCG_KP_AIK_CERTIFICATE);
    match leaf.extended_key_usage() {
        Ok(Some(eku))
            if eku
                .value
                .other
                .iter()
                .any(|o| o.as_bytes() == aik.as_slice()) => {}
        _ => return Ok(Some("AIK certificate lacks tcg-kp-AIKCertificate")),
    }
    if !x509::is_not_ca(leaf) {
        return Ok(Some("AIK certificate is a CA"));
    }
    Ok(aaguid_deviation)
}
