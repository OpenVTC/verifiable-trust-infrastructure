//! X.509 for attestation: parsing a certificate within bounds, verifying a
//! signature under a certificate's key, and validating a chain to a set of
//! trust anchors (RFC 5280 §6, the parts that apply).
//!
//! Certificates are parsed by `x509-parser`; every signature is verified
//! here, with aws-lc-rs, against an explicit allowlist — never "whatever
//! the parser supports".
//!
//! ## Signature algorithms accepted
//!
//! On a **certificate** (the issuer's key signing a certificate):
//!
//! | `signatureAlgorithm`            | issuer key                          |
//! |---------------------------------|-------------------------------------|
//! | `ecdsa-with-SHA256/384/512`     | EC on P-256, P-384 or P-521         |
//! | `sha256/384/512WithRSAEncryption` | RSA, 2048–8192-bit modulus        |
//! | `id-Ed25519`                    | Ed25519                             |
//!
//! On an **attestation statement** (`sig` under the leaf's key, by its
//! COSE `alg`): ES256 (P-256), ES384 (P-384), ES512 (P-521), RS256, RS384,
//! RS512, PS256 (RSA 2048–8192) and EdDSA (Ed25519).
//!
//! Anything else — SHA-1 in any form, RSASSA-PSS on a certificate, DSA,
//! RSA below 2048 bits — is not accepted. A certificate signed so does not
//! chain; a statement signed so cannot be verified, which the caller records
//! as unverified rather than refusing (it proves nothing either way).
//!
//! ## Chain validation
//!
//! [`validate_chain`] walks `x5c` from the leaf. Each certificate must be
//! inside its validity period at `now`, carry no critical extension this
//! module does not process, and be signed by the next one — or by a trust
//! anchor, which ends the walk. Every issuing certificate (intermediate or
//! anchor) must be a CA by basic constraints (an anchor without the
//! extension is accepted as one, as old roots lack it), must allow
//! `keyCertSign` if it carries key usage, and must allow the number of
//! intermediates below it by `pathLenConstraint`. Names are matched by their
//! encoded bytes. A certificate in `x5c` that is byte-for-byte an anchor
//! ends the walk too (FIDO metadata lists some attestation certificates
//! themselves as roots). Trust anchors are not checked for validity — an
//! anchor is a name and a key (RFC 5280 §6.1.1(d)). Revocation (CRLs, OCSP)
//! of an attestation chain is not checked: it would mean fetching from URLs
//! the certificates name. The MDS BLOB's signing chain is checked by CRL,
//! in [`crate::rp::crl`].

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::time::ASN1Time;

use super::der;

/// The largest certificate accepted (an RSA-8192 certificate with a few
/// extensions is about 2 KiB).
pub(crate) const MAX_CERT_LEN: usize = 8 * 1024;

/// The longest chain accepted, anchors not counted (`x5c` of a leaf and at
/// most four intermediates).
pub(crate) const MAX_CHAIN_LEN: usize = 5;

// Object identifiers, as DER content octets.
fn oid(arcs: &[u64]) -> Vec<u8> {
    der::oid_bytes(arcs)
}

const EC_PUBLIC_KEY: &[u64] = &[1, 2, 840, 10045, 2, 1];
const P256: &[u64] = &[1, 2, 840, 10045, 3, 1, 7];
const P384: &[u64] = &[1, 3, 132, 0, 34];
const P521: &[u64] = &[1, 3, 132, 0, 35];
const RSA_ENCRYPTION: &[u64] = &[1, 2, 840, 113549, 1, 1, 1];
const ED25519: &[u64] = &[1, 3, 101, 112];
const ECDSA_SHA256: &[u64] = &[1, 2, 840, 10045, 4, 3, 2];
const ECDSA_SHA384: &[u64] = &[1, 2, 840, 10045, 4, 3, 3];
const ECDSA_SHA512: &[u64] = &[1, 2, 840, 10045, 4, 3, 4];
const RSA_SHA256: &[u64] = &[1, 2, 840, 113549, 1, 1, 11];
const RSA_SHA384: &[u64] = &[1, 2, 840, 113549, 1, 1, 12];
const RSA_SHA512: &[u64] = &[1, 2, 840, 113549, 1, 1, 13];

/// Extensions [`validate_chain`] processes or knows to be informational;
/// a critical extension not listed here fails the chain.
const KNOWN_EXTENSIONS: &[&[u64]] = &[
    &[2, 5, 29, 14], // subjectKeyIdentifier
    &[2, 5, 29, 15], // keyUsage
    &[2, 5, 29, 17], // subjectAltName (TPM AIK certificates mark it critical)
    &[2, 5, 29, 19], // basicConstraints
    &[2, 5, 29, 32], // certificatePolicies
    &[2, 5, 29, 35], // authorityKeyIdentifier
    &[2, 5, 29, 37], // extKeyUsage
];

/// Parse one DER certificate filling `der`, within [`MAX_CERT_LEN`].
pub(crate) fn parse(der: &[u8]) -> Option<X509Certificate<'_>> {
    if der.is_empty() || der.len() > MAX_CERT_LEN {
        return None;
    }
    match X509Certificate::from_der(der) {
        Ok(([], cert)) => Some(cert),
        _ => None,
    }
}

/// A subject public key, read from the DER of its `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Spki {
    /// An EC key: its named curve and the SEC1 point.
    Ec { curve: Curve, point: Vec<u8> },
    /// An RSA key: the DER `RSAPublicKey` and its modulus and exponent.
    Rsa {
        der: Vec<u8>,
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// An Ed25519 key.
    Ed25519([u8; 32]),
    /// Any other key.
    Other,
}

/// The EC curves recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Curve {
    P256,
    P384,
    P521,
}

impl Spki {
    /// Read a `SubjectPublicKeyInfo`'s DER.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let outer = der::read_exact(raw)?;
        if !outer.is_universal(der::SEQUENCE) {
            return None;
        }
        let parts = der::elements(outer.value, 2)?;
        let [alg, bits] = parts.as_slice() else {
            return None;
        };
        if !alg.is_universal(der::SEQUENCE) || !bits.is_universal(3) {
            return None;
        }
        let alg_parts = der::elements(alg.value, 2)?;
        let alg_oid = alg_parts.first().filter(|t| t.is_universal(der::OID))?;
        // A BIT STRING whose first octet (the unused-bit count) is zero.
        let (&unused, key) = bits.value.split_first()?;
        if unused != 0 {
            return None;
        }
        Some(if alg_oid.value == oid(EC_PUBLIC_KEY) {
            let param = alg_parts.get(1).filter(|t| t.is_universal(der::OID))?;
            let curve = if param.value == oid(P256) {
                Curve::P256
            } else if param.value == oid(P384) {
                Curve::P384
            } else if param.value == oid(P521) {
                Curve::P521
            } else {
                return Some(Self::Other);
            };
            Self::Ec {
                curve,
                point: key.to_vec(),
            }
        } else if alg_oid.value == oid(RSA_ENCRYPTION) {
            let seq = der::read_exact(key).filter(|t| t.is_universal(der::SEQUENCE))?;
            let ints = der::elements(seq.value, 2)?;
            let [n, e] = ints.as_slice() else {
                return None;
            };
            if !n.is_universal(der::INTEGER) || !e.is_universal(der::INTEGER) {
                return None;
            }
            Self::Rsa {
                der: key.to_vec(),
                n: strip_zeros(n.value).to_vec(),
                e: strip_zeros(e.value).to_vec(),
            }
        } else if alg_oid.value == oid(ED25519) {
            Self::Ed25519(key.try_into().ok()?)
        } else {
            Self::Other
        })
    }

    /// Whether this is the credential key `key` (WebAuthn L3 §8.3, §8.4,
    /// §8.8: the certificate's key must be the credential's).
    pub fn is_credential_key(&self, key: &super::super::cose::CoseKey) -> bool {
        use super::super::cose::CoseKey;
        match (self, key) {
            (
                Self::Ec {
                    curve: Curve::P256,
                    point,
                },
                CoseKey::P256 { x, y },
            ) => point.as_slice() == [&[0x04][..], x, y].concat(),
            (Self::Rsa { n: sn, e: se, .. }, CoseKey::Rsa { n, e }) => {
                sn.as_slice() == strip_zeros(n) && se.as_slice() == strip_zeros(e)
            }
            (Self::Ed25519(k), CoseKey::Ed25519 { x }) => k == x,
            _ => false,
        }
    }

    /// Verify `sig` over `msg` under this key with the COSE algorithm
    /// `alg` (an attestation statement's `sig`).
    pub fn verify_cose(&self, alg: i64, msg: &[u8], sig: &[u8]) -> Result<(), SigError> {
        let algorithm: &dyn VerificationAlgorithm = match (alg, self) {
            (
                -7,
                Self::Ec {
                    curve: Curve::P256, ..
                },
            ) => &signature::ECDSA_P256_SHA256_ASN1,
            (
                -35,
                Self::Ec {
                    curve: Curve::P384, ..
                },
            ) => &signature::ECDSA_P384_SHA384_ASN1,
            (
                -36,
                Self::Ec {
                    curve: Curve::P521, ..
                },
            ) => &signature::ECDSA_P521_SHA512_ASN1,
            (-257, Self::Rsa { .. }) => &signature::RSA_PKCS1_2048_8192_SHA256,
            (-258, Self::Rsa { .. }) => &signature::RSA_PKCS1_2048_8192_SHA384,
            (-259, Self::Rsa { .. }) => &signature::RSA_PKCS1_2048_8192_SHA512,
            (-37, Self::Rsa { .. }) => &signature::RSA_PSS_2048_8192_SHA256,
            (-8, Self::Ed25519(_)) => &signature::ED25519,
            // A known algorithm on the wrong kind of key is a statement that
            // cannot be right; an algorithm outside the list is one this
            // relying party does not verify.
            (-7 | -35 | -36 | -257 | -258 | -259 | -37 | -8, _) => {
                return Err(SigError::KeyMismatch);
            }
            _ => return Err(SigError::Unsupported),
        };
        self.verify_with(algorithm, msg, sig)
    }

    pub(crate) fn verify_with(
        &self,
        algorithm: &'static dyn VerificationAlgorithm,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), SigError> {
        let key: &[u8] = match self {
            Self::Ec { point, .. } => point,
            Self::Rsa { der, .. } => der,
            Self::Ed25519(k) => k,
            Self::Other => return Err(SigError::Unsupported),
        };
        UnparsedPublicKey::new(algorithm, key)
            .verify(msg, sig)
            .map_err(|_| SigError::Invalid)
    }
}

/// Why a signature did not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigError {
    /// The algorithm is not one accepted here.
    Unsupported,
    /// The algorithm does not fit the key (an ES256 `alg` on an RSA key).
    KeyMismatch,
    /// The signature does not verify.
    Invalid,
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}

/// The subject public key of `cert`.
pub(crate) fn spki(cert: &X509Certificate<'_>) -> Option<Spki> {
    Spki::parse(cert.public_key().raw)
}

/// Verify `cert`'s own signature under `issuer`'s key.
pub(crate) fn verify_issued_by(cert: &X509Certificate<'_>, issuer: &Spki) -> Result<(), SigError> {
    verify_signed(
        cert.tbs_certificate.as_ref(),
        &cert.tbs_certificate.signature,
        &cert.signature_algorithm,
        &cert.signature_value,
        issuer,
    )
}

/// Verify a signed X.509 structure (a certificate or a CRL): `sig` over the
/// DER `tbs` under `issuer`'s key, by `outer_alg`, which must equal the
/// algorithm the TBS names (`tbs_alg`; RFC 5280 §4.1.1.2, §5.1.1.2). The
/// algorithms of the table in this module's documentation, nothing else.
pub(crate) fn verify_signed(
    tbs: &[u8],
    tbs_alg: &x509_parser::x509::AlgorithmIdentifier<'_>,
    outer_alg: &x509_parser::x509::AlgorithmIdentifier<'_>,
    sig: &x509_parser::asn1_rs::BitString<'_>,
    issuer: &Spki,
) -> Result<(), SigError> {
    if tbs_alg != outer_alg {
        return Err(SigError::Invalid);
    }
    let alg = outer_alg.algorithm.as_bytes();
    let hash = if alg == oid(ECDSA_SHA256) || alg == oid(RSA_SHA256) {
        256
    } else if alg == oid(ECDSA_SHA384) || alg == oid(RSA_SHA384) {
        384
    } else if alg == oid(ECDSA_SHA512) || alg == oid(RSA_SHA512) {
        512
    } else if alg == oid(ED25519) {
        0
    } else {
        return Err(SigError::Unsupported);
    };
    let is_ecdsa = alg.starts_with(&oid(&[1, 2, 840, 10045, 4, 3]));
    let algorithm: &'static dyn VerificationAlgorithm = match (issuer, hash, is_ecdsa) {
        (Spki::Ec { curve, .. }, h, true) => match (curve, h) {
            (Curve::P256, 256) => &signature::ECDSA_P256_SHA256_ASN1,
            (Curve::P256, 384) => &signature::ECDSA_P256_SHA384_ASN1,
            (Curve::P256, 512) => &signature::ECDSA_P256_SHA512_ASN1,
            (Curve::P384, 256) => &signature::ECDSA_P384_SHA256_ASN1,
            (Curve::P384, 384) => &signature::ECDSA_P384_SHA384_ASN1,
            (Curve::P384, 512) => &signature::ECDSA_P384_SHA512_ASN1,
            (Curve::P521, 256) => &signature::ECDSA_P521_SHA256_ASN1,
            (Curve::P521, 384) => &signature::ECDSA_P521_SHA384_ASN1,
            (Curve::P521, 512) => &signature::ECDSA_P521_SHA512_ASN1,
            _ => return Err(SigError::Unsupported),
        },
        (Spki::Rsa { .. }, 256, false) => &signature::RSA_PKCS1_2048_8192_SHA256,
        (Spki::Rsa { .. }, 384, false) => &signature::RSA_PKCS1_2048_8192_SHA384,
        (Spki::Rsa { .. }, 512, false) => &signature::RSA_PKCS1_2048_8192_SHA512,
        (Spki::Ed25519(_), 0, false) => &signature::ED25519,
        _ => return Err(SigError::KeyMismatch),
    };
    if sig.unused_bits != 0 {
        return Err(SigError::Invalid);
    }
    issuer.verify_with(algorithm, tbs, &sig.data)
}

/// Why a chain did not validate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainError {
    /// Empty, longer than [`MAX_CHAIN_LEN`], or a certificate that does not
    /// parse.
    Malformed,
    /// A certificate outside its validity period.
    NotValidNow,
    /// A critical extension this module does not process.
    UnknownCriticalExtension,
    /// An issuing certificate that is not a CA, may not sign certificates,
    /// or allows fewer intermediates below it than there are.
    IssuerConstraints,
    /// A signature that does not verify, or uses an algorithm not accepted.
    Signature,
    /// The chain ends without reaching an anchor.
    NoAnchor,
}

/// Validate `chain` (leaf first) to one of `anchors` at `now` (Unix
/// seconds). Returns the index of the anchor reached.
pub(crate) fn validate_chain(
    chain: &[Vec<u8>],
    anchors: &[&[u8]],
    now: i64,
) -> Result<usize, ChainError> {
    validate_chain_path(chain, anchors, now).map(|(a, _)| a)
}

/// [`validate_chain`], also returning how many of `chain`'s certificates
/// the path runs through below the anchor: `chain[..n]`, each issued by the
/// next and the last by the anchor. Certificates after them are not part of
/// the path.
pub(crate) fn validate_chain_path(
    chain: &[Vec<u8>],
    anchors: &[&[u8]],
    now: i64,
) -> Result<(usize, usize), ChainError> {
    if chain.is_empty() || chain.len() > MAX_CHAIN_LEN {
        return Err(ChainError::Malformed);
    }
    let certs = chain
        .iter()
        .map(|d| parse(d))
        .collect::<Option<Vec<_>>>()
        .ok_or(ChainError::Malformed)?;
    let now = ASN1Time::from_timestamp(now).map_err(|_| ChainError::NotValidNow)?;
    // Anchors that parse, with their keys; one that does not is skipped.
    let parsed_anchors: Vec<(usize, X509Certificate<'_>, Spki)> = anchors
        .iter()
        .enumerate()
        .filter_map(|(i, a)| {
            let c = parse(a)?;
            let k = spki(&c)?;
            Some((i, c, k))
        })
        .collect();

    for (i, cert) in certs.iter().enumerate() {
        if let Some(a) = anchors.iter().position(|a| *a == chain[i].as_slice()) {
            return Ok((a, i));
        }
        if !cert.validity().is_valid_at(now) {
            return Err(ChainError::NotValidNow);
        }
        check_critical(cert)?;
        if i > 0 {
            // `cert` issued certs[i - 1]; i - 1 intermediates lie below it.
            check_issuer(cert, i - 1, false)?;
        }
        for (ai, anchor, key) in &parsed_anchors {
            if anchor.subject().as_raw() == cert.issuer().as_raw()
                && check_issuer(anchor, i, true).is_ok()
                && verify_issued_by(cert, key).is_ok()
            {
                return Ok((*ai, i + 1));
            }
        }
        let Some(next) = certs.get(i + 1) else {
            return Err(ChainError::NoAnchor);
        };
        if next.subject().as_raw() != cert.issuer().as_raw() {
            return Err(ChainError::NoAnchor);
        }
        let key = spki(next).ok_or(ChainError::Signature)?;
        verify_issued_by(cert, &key).map_err(|_| ChainError::Signature)?;
    }
    Err(ChainError::NoAnchor)
}

fn check_critical(cert: &X509Certificate<'_>) -> Result<(), ChainError> {
    let known: Vec<Vec<u8>> = KNOWN_EXTENSIONS.iter().map(|a| oid(a)).collect();
    if cert
        .extensions()
        .iter()
        .any(|e| e.critical && !known.iter().any(|k| k.as_slice() == e.oid.as_bytes()))
    {
        return Err(ChainError::UnknownCriticalExtension);
    }
    Ok(())
}

/// `cert` may issue a certificate with `below` intermediates under it.
fn check_issuer(
    cert: &X509Certificate<'_>,
    below: usize,
    is_anchor: bool,
) -> Result<(), ChainError> {
    match cert.basic_constraints() {
        Ok(Some(bc)) => {
            if !bc.value.ca {
                return Err(ChainError::IssuerConstraints);
            }
            if let Some(len) = bc.value.path_len_constraint
                && below > len as usize
            {
                return Err(ChainError::IssuerConstraints);
            }
        }
        Ok(None) if is_anchor => {}
        _ => return Err(ChainError::IssuerConstraints),
    }
    match cert.key_usage() {
        Ok(Some(ku)) if !ku.value.key_cert_sign() => Err(ChainError::IssuerConstraints),
        Ok(_) => Ok(()),
        Err(_) => Err(ChainError::IssuerConstraints),
    }
}

/// `cert`'s basic constraints say CA = false (absent counts as false).
pub(crate) fn is_not_ca(cert: &X509Certificate<'_>) -> bool {
    matches!(cert.basic_constraints(), Ok(None))
        || matches!(cert.basic_constraints(), Ok(Some(bc)) if !bc.value.ca)
}

/// The value of the extension `arcs` on `cert`, with its criticality.
/// `Err` when it appears more than once.
pub(crate) fn extension<'a>(
    cert: &'a X509Certificate<'_>,
    arcs: &[u64],
) -> Result<Option<(&'a [u8], bool)>, ()> {
    let want = oid(arcs);
    let mut found = cert
        .extensions()
        .iter()
        .filter(|e| e.oid.as_bytes() == want.as_slice());
    let first = found.next().map(|e| (e.value, e.critical));
    if found.next().is_some() {
        return Err(());
    }
    Ok(first)
}

/// The FIDO metadata key identifier of `cert` (MDS v3
/// `attestationCertificateKeyIdentifiers`): the hex SHA-1 of the subject
/// public key's bits (RFC 5280 §4.2.1.2 method 1), and the
/// subjectKeyIdentifier the certificate carries, when it differs.
pub(crate) fn key_identifiers(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut out = Vec::new();
    let bits = &cert.public_key().subject_public_key.data;
    let sha1 = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, bits);
    out.push(hex_lower(sha1.as_ref()));
    if let Ok(Some((v, _))) = extension(cert, &[2, 5, 29, 14])
        && let Some(t) = der::read_exact(v).filter(|t| t.is_universal(der::OCTET_STRING))
    {
        let ski = hex_lower(t.value);
        if !out.contains(&ski) {
            out.push(ski);
        }
    }
    out
}

pub(crate) fn hex_lower(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// The SHA-256 fingerprint of a certificate, lower-case hex.
pub(crate) fn fingerprint(der: &[u8]) -> String {
    hex_lower(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der).as_ref())
}
