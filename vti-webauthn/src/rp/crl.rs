//! Revocation of the FIDO MDS3 BLOB's signing chain, by CRL (FIDO Metadata
//! Service v3.0 §3.1.7 step 4; RFC 5280 §5 and §6.3, the parts that apply).
//!
//! This module judges; it does not fetch. The host reads the chain of a
//! verified BLOB
//! ([`VerifiedMdsBlob::signing_chain`](super::VerifiedMdsBlob::signing_chain)),
//! obtains the CRLs its certificates name ([`SigningChain::crl_urls`]) or
//! that an operator supplied, and asks [`SigningChain::check_revocation`]
//! before it holds the BLOB
//! ([`AttestationTrustStore::hold_blob`](super::AttestationTrustStore::hold_blob)).
//!
//! ## What is checked
//!
//! Every certificate of the path below the trust anchor (the leaf and each
//! intermediate; the anchor is a name and a key, and is not checked) must be
//! covered by a CRL that:
//!
//! 1. is at most [`MAX_CRL_LEN`] bytes of DER, parsed whole by `x509-parser`;
//! 2. is issued by the certificate's issuer: the CRL's issuer name is the
//!    issuer certificate's subject, byte for byte, and that certificate may
//!    sign CRLs (`cRLSign`, when it carries key usage);
//! 3. verifies under the issuer's key, with aws-lc-rs, by an algorithm of the
//!    table in `attestation::x509` (the same allowlist as a certificate
//!    signature: no SHA-1, no RSA below 2048 bits);
//! 4. is current: `thisUpdate` no later than now (plus
//!    [`MAX_CLOCK_SKEW_SECS`]), and `nextUpdate` present, after
//!    `thisUpdate`, and not yet passed;
//! 5. carries no critical extension other than an issuing distribution point,
//!    and no critical entry extension: a delta CRL, an indirect CRL
//!    (`certificateIssuer`), or one partitioned by reason is not used;
//! 6. covers the certificate: an issuing distribution point's scope (user or
//!    CA certificates only) fits it, and a distribution point name it gives
//!    is one of the certificate's own.
//!
//! Of several such CRLs, the one with the latest `thisUpdate` decides. A
//! certificate whose serial number it lists is **revoked**
//! ([`RevocationError::Revoked`]; a `certificateHold` counts). A certificate
//! no such CRL covers has an **undetermined** status
//! ([`RevocationError::Undetermined`]). Either way the BLOB is not used.
//!
//! Judge only the chain of a BLOB that has fully verified
//! ([`AttestationTrustStore::verify_blob`](super::AttestationTrustStore::verify_blob)):
//! the MDS root is a public WebPKI root, so a chain reaching it proves
//! nothing about the bytes it came with. `vti_passkey` refuses a revoked
//! BLOB, and drops the BLOB it holds only when that BLOB's own chain is
//! revoked.
//!
//! The CRLs are fetched over plain HTTP, as published; what makes them
//! trustworthy is the issuer's signature, not the transport.

use std::collections::HashSet;

use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;
use x509_parser::revocation_list::CertificateRevocationList;

use super::attestation::x509;
use super::mds::{MdsError, header_x5c};

/// The largest CRL accepted, DER. The CRLs of the live MDS signing chain
/// are 1–10 KiB (2026-12); a TLS CA's CRL of a few hundred thousand entries
/// would still fit.
pub const MAX_CRL_LEN: usize = 4 * 1024 * 1024;

/// The most CRL distribution point URLs used per certificate.
pub const MAX_CRL_URLS: usize = 4;

/// The most CRLs [`SigningChain::check_revocation`] considers.
pub const MAX_CRLS: usize = 32;

/// How far a CRL's `thisUpdate` may be ahead of the local clock.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// `id-ce-issuingDistributionPoint`.
const IDP: &str = "2.5.29.28";

/// Why a CRL was not used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CrlError {
    /// Larger than [`MAX_CRL_LEN`].
    #[error("CRL larger than {MAX_CRL_LEN} bytes")]
    TooLarge,
    /// Not a DER CRL (or PEM `X509 CRL` blocks).
    #[error("CRL malformed: {0}")]
    Malformed(&'static str),
    /// Issued by another name than the certificate's issuer.
    #[error("CRL is not issued by the certificate's issuer")]
    WrongIssuer,
    /// The issuer's key usage does not allow `cRLSign`.
    #[error("CRL issuer may not sign CRLs")]
    IssuerNotCrlSigner,
    /// The signature does not verify, or uses an algorithm not accepted.
    #[error("CRL signature does not verify")]
    BadSignature,
    /// `thisUpdate` is in the future.
    #[error("CRL thisUpdate is in the future")]
    NotYetValid,
    /// No `nextUpdate`.
    #[error("CRL has no nextUpdate")]
    NoNextUpdate,
    /// `nextUpdate` has passed.
    #[error("CRL is past its nextUpdate")]
    Expired,
    /// A critical extension (of the CRL or an entry) that is not processed
    /// here, or an issuing distribution point this module does not use.
    #[error("CRL carries an extension not supported: {0}")]
    Unsupported(String),
    /// Valid, but not a CRL for this certificate (its scope, or another
    /// distribution point).
    #[error("CRL does not cover the certificate: {0}")]
    OutOfScope(&'static str),
}

/// Why a signing chain is not usable on revocation grounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RevocationError {
    /// A certificate of the chain is listed on its issuer's CRL.
    #[error("metadata BLOB signing certificate {position} (0 is the signer) is revoked")]
    Revoked {
        /// Its position in `x5c`, the signer first.
        position: usize,
    },
    /// No usable CRL covers a certificate of the chain.
    #[error(
        "revocation status of metadata BLOB signing certificate {position} (0 is the signer) \
         could not be determined: {reason}"
    )]
    Undetermined {
        /// Its position in `x5c`, the signer first.
        position: usize,
        /// Why (the most telling CRL failure, or that there was none).
        reason: String,
    },
}

/// Which certificates a CRL lists (its issuing distribution point's scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    All,
    UsersOnly,
    CasOnly,
}

/// A CRL that verified under its issuer and is current.
#[derive(Clone)]
pub struct VerifiedCrl {
    this_update: u64,
    next_update: u64,
    revoked: HashSet<Vec<u8>>,
    scope: Scope,
    /// The issuing distribution point's full-name URIs, when it gives any.
    idp_uris: Option<Vec<String>>,
}

impl std::fmt::Debug for VerifiedCrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedCrl")
            .field("this_update", &self.this_update)
            .field("next_update", &self.next_update)
            .field("revoked", &self.revoked.len())
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl VerifiedCrl {
    /// `thisUpdate`, Unix seconds.
    pub fn this_update(&self) -> u64 {
        self.this_update
    }

    /// `nextUpdate`, Unix seconds: when the CRL stops being usable.
    pub fn next_update(&self) -> u64 {
        self.next_update
    }

    /// How many certificates it lists.
    pub fn revoked_count(&self) -> usize {
        self.revoked.len()
    }

    /// Whether it lists the certificate whose serial number is `raw_serial`
    /// (its DER INTEGER content).
    pub fn lists(&self, raw_serial: &[u8]) -> bool {
        self.revoked.contains(strip_zeros(raw_serial))
    }

    /// Whether this CRL's scope covers `cert`, whose distribution point URIs
    /// are `cert_uris`.
    fn covers(&self, cert: &X509Certificate<'_>, cert_uris: &[String]) -> Result<(), CrlError> {
        let is_ca = !x509::is_not_ca(cert);
        match self.scope {
            Scope::UsersOnly if is_ca => {
                return Err(CrlError::OutOfScope(
                    "it lists end-entity certificates only",
                ));
            }
            Scope::CasOnly if !is_ca => {
                return Err(CrlError::OutOfScope("it lists CA certificates only"));
            }
            _ => {}
        }
        if let Some(idp) = &self.idp_uris
            && !idp.iter().any(|u| cert_uris.contains(u))
        {
            return Err(CrlError::OutOfScope("it is another distribution point's"));
        }
        Ok(())
    }
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    &b[i..]
}

fn unix(t: x509_parser::time::ASN1Time) -> Option<u64> {
    u64::try_from(t.timestamp()).ok()
}

/// Parse `der` as a CRL issued by the certificate `issuer` (DER), verify
/// it, and check it is current at `now` (Unix seconds): steps 1–5 of this
/// module's list. Whether it covers a given certificate is
/// [`SigningChain::verify_crl`]'s question.
pub fn verify_crl(der: &[u8], issuer: &[u8], now: u64) -> Result<VerifiedCrl, CrlError> {
    if der.len() > MAX_CRL_LEN {
        return Err(CrlError::TooLarge);
    }
    let crl = match CertificateRevocationList::from_der(der) {
        Ok(([], crl)) => crl,
        Ok(_) => return Err(CrlError::Malformed("trailing bytes after the CRL")),
        Err(_) => return Err(CrlError::Malformed("not a DER CRL")),
    };
    let issuer = x509::parse(issuer).ok_or(CrlError::Malformed("issuer is not a certificate"))?;
    if crl.issuer().as_raw() != issuer.subject().as_raw() {
        return Err(CrlError::WrongIssuer);
    }
    match issuer.key_usage() {
        Ok(Some(ku)) if !ku.value.crl_sign() => return Err(CrlError::IssuerNotCrlSigner),
        Ok(_) => {}
        Err(_) => return Err(CrlError::IssuerNotCrlSigner),
    }
    let key = x509::spki(&issuer).ok_or(CrlError::BadSignature)?;
    x509::verify_signed(
        crl.tbs_cert_list.as_ref(),
        &crl.tbs_cert_list.signature,
        &crl.signature_algorithm,
        &crl.signature_value,
        &key,
    )
    .map_err(|_| CrlError::BadSignature)?;

    let this_update = unix(crl.last_update()).ok_or(CrlError::Malformed("thisUpdate"))?;
    if this_update > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err(CrlError::NotYetValid);
    }
    let next_update = crl
        .next_update()
        .ok_or(CrlError::NoNextUpdate)
        .and_then(|t| unix(t).ok_or(CrlError::Malformed("nextUpdate")))?;
    if this_update >= next_update {
        return Err(CrlError::Malformed("thisUpdate is not before nextUpdate"));
    }
    if now >= next_update {
        return Err(CrlError::Expired);
    }

    let mut scope = Scope::All;
    let mut idp_uris = None;
    for e in crl.extensions() {
        if e.oid.to_id_string() == IDP {
            let ParsedExtension::IssuingDistributionPoint(idp) = e.parsed_extension() else {
                return Err(CrlError::Malformed("issuing distribution point"));
            };
            if idp.indirect_crl {
                return Err(CrlError::Unsupported("an indirect CRL".into()));
            }
            if idp.only_some_reasons.is_some() {
                return Err(CrlError::Unsupported("a CRL partitioned by reason".into()));
            }
            if idp.only_contains_attribute_certs {
                return Err(CrlError::Unsupported("an attribute-certificate CRL".into()));
            }
            scope = match (idp.only_contains_user_certs, idp.only_contains_ca_certs) {
                (false, false) => Scope::All,
                (true, false) => Scope::UsersOnly,
                (false, true) => Scope::CasOnly,
                (true, true) => return Err(CrlError::Malformed("issuing distribution point")),
            };
            match &idp.distribution_point {
                None => {}
                Some(DistributionPointName::FullName(names)) => {
                    idp_uris = Some(uris(names));
                }
                Some(DistributionPointName::NameRelativeToCRLIssuer(_)) => {
                    return Err(CrlError::Unsupported(
                        "a distribution point named relative to the issuer".into(),
                    ));
                }
            }
        } else if e.critical {
            return Err(CrlError::Unsupported(e.oid.to_id_string()));
        }
    }

    let mut revoked = HashSet::new();
    for r in crl.iter_revoked_certificates() {
        if let Some(e) = r.extensions().iter().find(|e| e.critical) {
            return Err(CrlError::Unsupported(format!(
                "entry extension {}",
                e.oid.to_id_string()
            )));
        }
        revoked.insert(strip_zeros(r.raw_serial()).to_vec());
    }
    Ok(VerifiedCrl {
        this_update,
        next_update,
        revoked,
        scope,
        idp_uris,
    })
}

fn uris(names: &[GeneralName<'_>]) -> Vec<String> {
    names
        .iter()
        .filter_map(|g| match g {
            GeneralName::URI(u) => Some((*u).to_string()),
            _ => None,
        })
        .collect()
}

/// A certificate's CRL distribution points: every full-name URI, and those
/// of them usable to fetch a complete CRL from (`http`, from a point with no
/// `reasons` and no `cRLIssuer`), at most [`MAX_CRL_URLS`].
fn distribution_points(cert: &X509Certificate<'_>) -> (Vec<String>, Vec<String>) {
    let mut all = Vec::new();
    let mut fetchable = Vec::new();
    for e in cert.extensions() {
        let ParsedExtension::CRLDistributionPoints(points) = e.parsed_extension() else {
            continue;
        };
        for p in points.iter() {
            let Some(DistributionPointName::FullName(names)) = &p.distribution_point else {
                continue;
            };
            let found = uris(names);
            if p.reasons.is_none() && p.crl_issuer.is_none() {
                fetchable.extend(
                    found
                        .iter()
                        .filter(|u| {
                            u.get(..7)
                                .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
                        })
                        .cloned(),
                );
            }
            all.extend(found);
        }
    }
    fetchable.dedup();
    fetchable.truncate(MAX_CRL_URLS);
    (all, fetchable)
}

/// Every CRL in `bytes`: one DER CRL, or PEM text of `X509 CRL` blocks (at
/// most [`MAX_CRLS`]). Each is only split out here, not verified.
pub fn crls_from_bytes(bytes: &[u8]) -> Result<Vec<Vec<u8>>, CrlError> {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    if !bytes[start..].starts_with(b"-----BEGIN") {
        if bytes.len() > MAX_CRL_LEN {
            return Err(CrlError::TooLarge);
        }
        if bytes.is_empty() {
            return Err(CrlError::Malformed("empty"));
        }
        return Ok(vec![bytes.to_vec()]);
    }
    let mut out = Vec::new();
    let mut rest = &bytes[start..];
    while let Ok((r, p)) = x509_parser::pem::parse_x509_pem(rest) {
        if p.label != "X509 CRL" {
            return Err(CrlError::Malformed("a PEM block that is not an X509 CRL"));
        }
        if p.contents.len() > MAX_CRL_LEN {
            return Err(CrlError::TooLarge);
        }
        out.push(p.contents);
        if out.len() > MAX_CRLS {
            return Err(CrlError::Malformed("too many CRLs"));
        }
        rest = r;
    }
    if out.is_empty() {
        return Err(CrlError::Malformed("no PEM X509 CRL block"));
    }
    Ok(out)
}

/// A BLOB's signing chain, validated to a trust anchor: the certificates
/// whose revocation is checked, the signer first, and the anchor that
/// issued the last of them.
#[derive(Clone)]
pub struct SigningChain {
    certs: Vec<Vec<u8>>,
    anchor: Vec<u8>,
}

impl std::fmt::Debug for SigningChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningChain")
            .field("certificates", &self.certs.len())
            .finish_non_exhaustive()
    }
}

impl SigningChain {
    /// Read `jws`'s `x5c` and validate it to one of `anchors` at `now`
    /// (Unix seconds), as [`MdsBlob::verify`](super::mds::MdsBlob::verify)
    /// does. The signature and payload are not looked at: verify the BLOB
    /// itself as well.
    pub fn from_jws(jws: &[u8], anchors: &[&[u8]], now: u64) -> Result<Self, MdsError> {
        Self::from_chain(header_x5c(jws)?, anchors, now)
    }

    /// Validate `chain` (DER, the signer first, as `x5c` lists it) to one
    /// of `anchors` at `now` (Unix seconds).
    pub fn from_chain(
        mut chain: Vec<Vec<u8>>,
        anchors: &[&[u8]],
        now: u64,
    ) -> Result<Self, MdsError> {
        let now_i = i64::try_from(now).map_err(|_| MdsError::UntrustedChain)?;
        let (anchor, below) = x509::validate_chain_path(&chain, anchors, now_i)
            .map_err(|_| MdsError::UntrustedChain)?;
        chain.truncate(below);
        Ok(Self {
            certs: chain,
            anchor: anchors[anchor].to_vec(),
        })
    }

    /// How many certificates are checked (the anchor not counted).
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Whether there are none (`x5c` is the anchor itself).
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    /// Certificate `i` (0 is the signer), DER.
    pub fn certificate(&self, i: usize) -> Option<&[u8]> {
        self.certs.get(i).map(Vec::as_slice)
    }

    /// The issuer of certificate `i`: the next one, or the anchor.
    fn issuer(&self, i: usize) -> &[u8] {
        self.certs.get(i + 1).unwrap_or(&self.anchor)
    }

    /// The URLs certificate `i`'s CRL can be fetched from: its CRL
    /// distribution points' `http` URIs (at most [`MAX_CRL_URLS`]). Empty
    /// when it names none.
    pub fn crl_urls(&self, i: usize) -> Vec<String> {
        self.certs
            .get(i)
            .and_then(|c| x509::parse(c))
            .map(|c| distribution_points(&c).1)
            .unwrap_or_default()
    }

    /// [`verify_crl`] against certificate `i`'s issuer, and check it covers
    /// certificate `i`.
    pub fn verify_crl(&self, i: usize, der: &[u8], now: u64) -> Result<VerifiedCrl, CrlError> {
        let cert = self
            .certs
            .get(i)
            .and_then(|c| x509::parse(c))
            .ok_or(CrlError::Malformed("no such certificate"))?;
        let crl = verify_crl(der, self.issuer(i), now)?;
        crl.covers(&cert, &distribution_points(&cert).0)?;
        Ok(crl)
    }

    /// Whether `crl` (verified for certificate `i`) lists certificate `i`.
    pub fn is_listed(&self, i: usize, crl: &VerifiedCrl) -> bool {
        self.certs
            .get(i)
            .and_then(|c| x509::parse(c))
            .is_some_and(|c| crl.lists(c.raw_serial()))
    }

    /// Judge every certificate against `crls` (DER, any order; each is tried
    /// for each certificate) at `now`, by the usable CRL with the latest
    /// `thisUpdate`. A revoked certificate anywhere wins over an
    /// undetermined one.
    pub fn check_revocation(&self, crls: &[Vec<u8>], now: u64) -> Result<(), RevocationError> {
        let mut undetermined = None;
        for i in 0..self.certs.len() {
            let mut found = None;
            let mut why: Option<CrlError> = None;
            for der in crls.iter().take(MAX_CRLS) {
                match self.verify_crl(i, der, now) {
                    // The newest usable CRL decides (a later one may list a
                    // revocation an earlier one predates).
                    Ok(v) => {
                        if found
                            .as_ref()
                            .is_none_or(|f: &VerifiedCrl| v.this_update > f.this_update)
                        {
                            found = Some(v);
                        }
                    }
                    // Another issuer's CRL says nothing about this
                    // certificate; keep the more telling failure.
                    Err(CrlError::WrongIssuer) if why.is_some() => {}
                    Err(e) => why = Some(e),
                }
            }
            match found {
                Some(crl) if self.is_listed(i, &crl) => {
                    return Err(RevocationError::Revoked { position: i });
                }
                Some(_) => {}
                None => {
                    if undetermined.is_none() {
                        undetermined = Some(RevocationError::Undetermined {
                            position: i,
                            reason: match why {
                                None | Some(CrlError::WrongIssuer) => {
                                    "no CRL from its issuer".to_string()
                                }
                                Some(e) => e.to_string(),
                            },
                        });
                    }
                }
            }
        }
        undetermined.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_what_is_not_a_crl() {
        let root = super::super::mds::FIDO_MDS_ROOT_DER;
        assert_eq!(
            verify_crl(b"", root, 0).unwrap_err(),
            CrlError::Malformed("not a DER CRL")
        );
        assert_eq!(
            verify_crl(&vec![0x30; MAX_CRL_LEN + 1], root, 0).unwrap_err(),
            CrlError::TooLarge
        );
        assert!(crls_from_bytes(b"").is_err());
        assert!(
            crls_from_bytes(b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
                .is_err()
        );
        assert_eq!(crls_from_bytes(b"\x30\x00").unwrap(), vec![vec![0x30, 0]]);
    }

    #[test]
    fn serials_compare_without_leading_zeros() {
        assert_eq!(strip_zeros(&[0, 0, 1, 0]), &[1, 0]);
        assert_eq!(strip_zeros(&[0]), &[] as &[u8]);
    }
}
