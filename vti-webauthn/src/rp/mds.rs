//! The FIDO Metadata Service v3 BLOB: verify it, and read what attestation
//! trust needs from it.
//!
//! The BLOB is a JWS (compact serialization) whose protected header carries
//! the signing certificate chain in `x5c` (FIDO Metadata Service v3.0 §3.1.7
//! "Metadata BLOB object processing rules"). [`MdsBlob::verify`]:
//!
//! 1. caps the input at [`MAX_BLOB_LEN`] bytes and splits the three parts;
//! 2. reads the header: `alg` must be one of RS256, RS384, RS512, PS256,
//!    ES256, ES384 (anything else — `none` included — is refused), `crit`
//!    must be absent, `x5c` must hold one to five certificates;
//! 3. validates `x5c` to a trust anchor at `now` — by default only
//!    [`FIDO_MDS_ROOT_DER`], the root the FIDO Alliance names for MDS3;
//! 4. requires the leaf to be the expected signer: not a CA, and named
//!    `signer` (by default [`DEFAULT_MDS_SIGNER`]) — one of its subject
//!    alternative name `dNSName`s, or its subject CN when it has none,
//!    compared exactly (no wildcards). The root is a public WebPKI root, so
//!    a chain to it alone says only that *some* GlobalSign customer signed;
//!    the name is what makes it the FIDO Alliance;
//! 5. verifies the signature over `header.payload` under the leaf's key;
//! 6. parses the payload: `no` (the serial number), `nextUpdate`, and the
//!    entries, each capped (see the `MAX_*` constants).
//!
//! The issuing CA is not pinned: the live chain runs through a dated
//! GlobalSign intermediate (`GlobalSign GCC R46 EV TLS CA 2025`), and a pin
//! would silently switch metadata off at its next rotation. The name check
//! above is what binds the BLOB to its publisher.
//!
//! Whether the BLOB is still current (`nextUpdate`) and newer than the one
//! held (`no`) is the holder's question: see
//! [`AttestationTrustStore::load_blob`](super::AttestationTrustStore::load_blob).
//!
//! The signing chain's revocation (MDS3 §3.1.7 step 4: its CRLs) is checked
//! by the host between verifying a BLOB and holding it: [`super::crl`] reads
//! the chain of the verified BLOB
//! ([`AttestationTrustStore::verify_blob`](super::AttestationTrustStore::verify_blob))
//! and judges each certificate against its issuer's CRL.
//!
//! ## The embedded root
//!
//! [`FIDO_MDS_ROOT_DER`] is **GlobalSign Root CA - R3**
//! (`CN=GlobalSign, O=GlobalSign, OU=GlobalSign Root CA - R3`), the MDS3
//! BLOB's trust anchor as published by the FIDO Alliance
//! (<https://fidoalliance.org/metadata/>, the "MDS3 root certificate" link to
//! <https://secure.globalsign.com/cacert/root-r3.crt>). SHA-256 fingerprint
//! [`FIDO_MDS_ROOT_SHA256`]
//! (`CB:B5:22:D7:B7:F1:27:AD:6A:01:13:86:5B:DF:1C:D4:10:2E:7D:07:59:AF:63:5A:7C:F4:72:0D:C9:63:C5:3B`).
//! It is valid until 2029-03-18; the FIDO Alliance will name its successor
//! before then, and the constant must follow.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;

use super::attestation::x509::{self, Spki};

/// The FIDO MDS3 BLOB's root certificate (GlobalSign Root CA - R3), DER.
pub const FIDO_MDS_ROOT_DER: &[u8] = include_bytes!("../../roots/fido-mds-root-globalsign-r3.der");

/// SHA-256 of [`FIDO_MDS_ROOT_DER`], lower-case hex.
pub const FIDO_MDS_ROOT_SHA256: &str =
    "cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b";

/// The official MDS3 BLOB endpoint.
pub const DEFAULT_MDS_URL: &str = "https://mds3.fidoalliance.org/";

/// The name the official BLOB's signing certificate carries (its SAN
/// `dNSName` and CN). The BLOB is fetched from `mds3.`, but signed as
/// `mds.`.
pub const DEFAULT_MDS_SIGNER: &str = "mds.fidoalliance.org";

/// How far past `now` a BLOB's `nextUpdate` may be: 90 days. The BLOB is
/// published about monthly; one claiming to stay current for longer is
/// refused, so a single bad BLOB cannot hold its place (and the serial floor)
/// for long.
pub const MAX_NEXT_UPDATE_AHEAD_SECS: u64 = 90 * 86_400;

/// The largest BLOB accepted. The live BLOB is about 11.5 MB (2026-12).
pub const MAX_BLOB_LEN: usize = 32 * 1024 * 1024;

/// The most entries a BLOB may hold (the live one has about 550).
pub const MAX_ENTRIES: usize = 20_000;

/// The most attestation roots read per entry (the most in the live BLOB is
/// 45); further ones are ignored.
pub const MAX_ROOTS_PER_ENTRY: usize = 64;

/// The most status reports kept per entry: the newest ones by
/// `effectiveDate`. Reports with a [`COMPROMISE_STATUSES`] status are kept
/// in addition (up to as many again), so a late `REVOKED` is never cut.
pub const MAX_STATUS_REPORTS: usize = 64;

/// The most attestation key identifiers read per entry.
pub const MAX_KEY_IDS_PER_ENTRY: usize = 256;

/// Why a BLOB was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MdsError {
    /// Larger than [`MAX_BLOB_LEN`].
    #[error("metadata BLOB larger than {MAX_BLOB_LEN} bytes")]
    TooLarge,
    /// Not a JWS, or a header or payload that does not parse.
    #[error("metadata BLOB malformed: {0}")]
    Malformed(&'static str),
    /// A JWS `alg` not accepted.
    #[error("metadata BLOB signed with an algorithm not accepted")]
    UnsupportedAlgorithm,
    /// The signing chain does not validate to a configured root.
    #[error("metadata BLOB signing chain does not reach the MDS root")]
    UntrustedChain,
    /// The signing certificate is not the expected signer's (another name,
    /// or a CA).
    #[error("metadata BLOB is not signed by the expected publisher")]
    WrongSigner,
    /// The signature does not verify.
    #[error("metadata BLOB signature does not verify")]
    BadSignature,
    /// `nextUpdate` has passed.
    #[error("metadata BLOB is past its nextUpdate ({0})")]
    Expired(String),
    /// `nextUpdate` is further ahead than [`MAX_NEXT_UPDATE_AHEAD_SECS`].
    #[error("metadata BLOB nextUpdate ({0}) is implausibly far ahead")]
    TooFarAhead(String),
    /// Its serial number is lower than the BLOB held.
    #[error("metadata BLOB no {got} is older than the {held} held")]
    NotNewer {
        /// The BLOB offered.
        got: u64,
        /// The BLOB held.
        held: u64,
    },
}

/// One status report of a metadata entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StatusReport {
    /// `status` (`FIDO_CERTIFIED_L1`, `REVOKED`, …).
    pub status: String,
    /// `effectiveDate`, `YYYY-MM-DD`.
    pub effective_date: Option<String>,
    /// `certificate`: the attestation certificate a compromise applies to,
    /// DER, when the report names one.
    pub certificate: Option<Vec<u8>>,
}

/// Statuses under which an attestation is recorded untrusted.
pub const COMPROMISE_STATUSES: &[&str] = &[
    "REVOKED",
    "ATTESTATION_KEY_COMPROMISE",
    "USER_VERIFICATION_BYPASS",
    "USER_KEY_REMOTE_COMPROMISE",
    "USER_KEY_PHYSICAL_COMPROMISE",
];

/// What attestation trust reads from one metadata entry.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MdsEntry {
    /// The AAGUID (FIDO2 authenticators).
    pub aaguid: Option<[u8; 16]>,
    /// `attestationCertificateKeyIdentifiers` (U2F authenticators), lower-
    /// case hex.
    pub key_identifiers: Vec<String>,
    /// The metadata statement's `description`.
    pub description: Option<String>,
    /// `attestationRootCertificates`, DER.
    pub roots: Vec<Vec<u8>>,
    /// `statusReports`.
    pub status_reports: Vec<StatusReport>,
}

// By hand to keep a large entry's DER roots and identifier list out of logs
// (and out of the workspace's secret-`Debug` census, whose name match takes
// `key_identifiers` — public-key hashes — for key material).
impl std::fmt::Debug for MdsEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MdsEntry")
            .field("aaguid", &self.aaguid)
            .field("key_identifiers", &self.key_identifiers.len())
            .field("description", &self.description)
            .field("roots", &self.roots.len())
            .field("status_reports", &self.status_reports)
            .finish()
    }
}

impl MdsEntry {
    /// The latest report (by `effectiveDate`; a later one in the list wins
    /// a tie) whose status satisfies `pick`.
    fn latest(&self, pick: impl Fn(&str) -> bool) -> Option<&StatusReport> {
        self.status_reports.iter().filter(|r| pick(&r.status)).fold(
            None,
            |best: Option<&StatusReport>, r| match best {
                Some(b) if b.effective_date > r.effective_date => Some(b),
                _ => Some(r),
            },
        )
    }

    /// The latest certification status (`FIDO_CERTIFIED_L2`, `REVOKED`, …).
    pub fn certification_status(&self) -> Option<&str> {
        self.latest(|s| {
            super::attestation::info::CertificationLevel::from_status(s).is_some() || s == "REVOKED"
        })
        .map(|r| r.status.as_str())
    }

    /// The latest status report of any kind.
    pub fn latest_status(&self) -> Option<&str> {
        self.latest(|_| true).map(|r| r.status.as_str())
    }

    /// The compromise status that applies to an attestation whose chain is
    /// `chain`, if any: any [`COMPROMISE_STATUSES`] report, except an
    /// `ATTESTATION_KEY_COMPROMISE` naming a certificate not in `chain`.
    ///
    /// A later `UPDATE_AVAILABLE` does not lift one: the relying party cannot
    /// tell whether this authenticator was updated.
    pub fn compromise(&self, chain: &[Vec<u8>]) -> Option<&str> {
        self.status_reports
            .iter()
            .filter(|r| COMPROMISE_STATUSES.contains(&r.status.as_str()))
            .find(|r| match (&r.status[..], &r.certificate) {
                ("ATTESTATION_KEY_COMPROMISE", Some(c)) => chain.iter().any(|x| x == c),
                _ => true,
            })
            .map(|r| r.status.as_str())
    }
}

impl MdsEntry {
    /// The compromise status that applies, now, to an attestation recorded
    /// earlier, of which only the leaf certificate's SHA-256 (hex) is known:
    /// [`Self::compromise`], except that an `ATTESTATION_KEY_COMPROMISE`
    /// naming a certificate applies only when it is that leaf. With no leaf
    /// known, every compromise report applies (fail closed).
    ///
    /// A compromise report naming an **intermediate** of the recorded chain
    /// is not seen here (the record keeps only the leaf's fingerprint); one
    /// naming the model (no certificate), or `REVOKED`, always is.
    pub fn compromise_of_leaf(&self, leaf_sha256: Option<&str>) -> Option<&str> {
        self.status_reports
            .iter()
            .filter(|r| COMPROMISE_STATUSES.contains(&r.status.as_str()))
            .find(|r| match (&r.status[..], &r.certificate, leaf_sha256) {
                ("ATTESTATION_KEY_COMPROMISE", Some(c), Some(leaf)) => {
                    super::attestation::x509::fingerprint(c).eq_ignore_ascii_case(leaf)
                }
                _ => true,
            })
            .map(|r| r.status.as_str())
    }
}

/// A verified MDS3 BLOB.
#[derive(Debug, Clone)]
pub struct MdsBlob {
    no: u64,
    next_update: String,
    next_update_end: u64,
    entries: Vec<Arc<MdsEntry>>,
    by_aaguid: HashMap<[u8; 16], usize>,
    by_key_id: HashMap<String, usize>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    x5c: Vec<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPayload {
    no: u64,
    next_update: String,
    entries: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEntry {
    #[serde(default)]
    aaguid: Option<String>,
    #[serde(default)]
    attestation_certificate_key_identifiers: Vec<String>,
    #[serde(default)]
    metadata_statement: Option<RawStatement>,
    #[serde(default)]
    status_reports: Vec<RawStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStatement {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    attestation_root_certificates: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStatus {
    status: String,
    #[serde(default)]
    effective_date: Option<String>,
    #[serde(default)]
    certificate: Option<String>,
}

/// Parse an AAGUID in its hyphenated form (or 32 hex digits).
pub(crate) fn parse_aaguid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || s.len() > 36 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `YYYY-MM-DD` as days since 1970-01-01.
pub(crate) fn days_from_date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil (H. Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// The status reports kept of an entry's: the newest
/// [`MAX_STATUS_REPORTS`] by `effectiveDate`, and as many compromise reports
/// again, in list order.
fn keep_reports(raw: Vec<RawStatus>) -> Vec<StatusReport> {
    let mut order: Vec<usize> = (0..raw.len()).collect();
    // Newest first; on a tie the later one in the list first.
    order.sort_by(|&a, &b| {
        raw[b]
            .effective_date
            .cmp(&raw[a].effective_date)
            .then(b.cmp(&a))
    });
    let mut keep = vec![false; raw.len()];
    for &i in order.iter().take(MAX_STATUS_REPORTS) {
        keep[i] = true;
    }
    for &i in order
        .iter()
        .filter(|&&i| COMPROMISE_STATUSES.contains(&raw[i].status.as_str()))
        .take(MAX_STATUS_REPORTS)
    {
        keep[i] = true;
    }
    raw.into_iter()
        .zip(keep)
        .filter(|(_, k)| *k)
        .map(|(r, _)| StatusReport {
            status: r.status,
            effective_date: r.effective_date,
            certificate: r.certificate.as_deref().and_then(decode_cert),
        })
        .collect()
}

/// Whether `leaf` names `signer`: one of its SAN `dNSName`s, or — only when
/// it has none — a subject CN, compared case-insensitively, a trailing dot
/// ignored, no wildcards.
fn names_signer(leaf: &x509_parser::certificate::X509Certificate<'_>, signer: &str) -> bool {
    let want = signer.trim_end_matches('.');
    if want.is_empty() {
        return false;
    }
    let is = |n: &str| n.trim_end_matches('.').eq_ignore_ascii_case(want);
    let san = match leaf.subject_alternative_name() {
        Ok(san) => san,
        Err(_) => return false,
    };
    let dns: Vec<&str> = san
        .iter()
        .flat_map(|s| s.value.general_names.iter())
        .filter_map(|g| match g {
            x509_parser::extensions::GeneralName::DNSName(d) => Some(*d),
            _ => None,
        })
        .collect();
    if !dns.is_empty() {
        return dns.into_iter().any(is);
    }
    leaf.subject()
        .iter_common_name()
        .filter_map(|c| c.as_str().ok())
        .any(is)
}

/// The `x5c` chain of a BLOB's protected header, decoded (leaf first), and
/// nothing else of it: the header is checked as [`MdsBlob::verify`] checks
/// it, but neither the chain nor the signature is verified here.
pub(crate) fn header_x5c(jws: &[u8]) -> Result<Vec<Vec<u8>>, MdsError> {
    if jws.len() > MAX_BLOB_LEN {
        return Err(MdsError::TooLarge);
    }
    let start = jws
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(jws.len());
    let rest = &jws[start..];
    let end = rest
        .iter()
        .position(|b| *b == b'.')
        .ok_or(MdsError::Malformed("not a compact JWS"))?;
    let header_bytes = URL_SAFE_NO_PAD
        .decode(&rest[..end])
        .map_err(|_| MdsError::Malformed("header is not base64url"))?;
    let header: Header = serde_json::from_slice(&header_bytes)
        .map_err(|_| MdsError::Malformed("header is not the expected JSON"))?;
    if header.crit.is_some() {
        return Err(MdsError::Malformed("header carries crit"));
    }
    if header.x5c.is_empty() || header.x5c.len() > x509::MAX_CHAIN_LEN {
        return Err(MdsError::Malformed("header x5c missing or too long"));
    }
    header
        .x5c
        .iter()
        .map(|c| decode_cert(c))
        .collect::<Option<Vec<_>>>()
        .ok_or(MdsError::Malformed("x5c certificate is not base64 DER"))
}

fn decode_cert(s: &str) -> Option<Vec<u8>> {
    // Standard base64; tolerate the URL-safe alphabet some tools emit.
    let der = STANDARD
        .decode(s)
        .ok()
        .or_else(|| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok())?;
    (!der.is_empty() && der.len() <= x509::MAX_CERT_LEN).then_some(der)
}

impl MdsBlob {
    /// Verify a BLOB (the JWS bytes as fetched) against `anchors` at `now`
    /// (Unix seconds), signed by `signer` (a DNS name, normally
    /// [`DEFAULT_MDS_SIGNER`]), and read it. `nextUpdate` and the serial
    /// number are read but not judged here.
    pub fn verify(jws: &[u8], anchors: &[&[u8]], signer: &str, now: u64) -> Result<Self, MdsError> {
        if jws.len() > MAX_BLOB_LEN {
            return Err(MdsError::TooLarge);
        }
        let text = std::str::from_utf8(jws).map_err(|_| MdsError::Malformed("not UTF-8"))?;
        let text = text.trim();
        let mut parts = text.split('.');
        let (Some(h64), Some(p64), Some(s64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(MdsError::Malformed("not a compact JWS"));
        };
        let header_bytes = URL_SAFE_NO_PAD
            .decode(h64)
            .map_err(|_| MdsError::Malformed("header is not base64url"))?;
        let header: Header = serde_json::from_slice(&header_bytes)
            .map_err(|_| MdsError::Malformed("header is not the expected JSON"))?;
        if header.crit.is_some() {
            return Err(MdsError::Malformed("header carries crit"));
        }
        if header.x5c.is_empty() || header.x5c.len() > x509::MAX_CHAIN_LEN {
            return Err(MdsError::Malformed("header x5c missing or too long"));
        }
        let chain = header
            .x5c
            .iter()
            .map(|c| decode_cert(c))
            .collect::<Option<Vec<_>>>()
            .ok_or(MdsError::Malformed("x5c certificate is not base64 DER"))?;
        let now_i = i64::try_from(now).map_err(|_| MdsError::UntrustedChain)?;
        x509::validate_chain(&chain, anchors, now_i).map_err(|_| MdsError::UntrustedChain)?;
        let leaf = x509::parse(&chain[0]).ok_or(MdsError::UntrustedChain)?;
        if !x509::is_not_ca(&leaf) || !names_signer(&leaf, signer) {
            return Err(MdsError::WrongSigner);
        }
        let key = x509::spki(&leaf).ok_or(MdsError::UntrustedChain)?;

        use aws_lc_rs::signature as s;
        let alg: &'static dyn s::VerificationAlgorithm = match (header.alg.as_str(), &key) {
            ("RS256", Spki::Rsa { .. }) => &s::RSA_PKCS1_2048_8192_SHA256,
            ("RS384", Spki::Rsa { .. }) => &s::RSA_PKCS1_2048_8192_SHA384,
            ("RS512", Spki::Rsa { .. }) => &s::RSA_PKCS1_2048_8192_SHA512,
            ("PS256", Spki::Rsa { .. }) => &s::RSA_PSS_2048_8192_SHA256,
            (
                "ES256",
                Spki::Ec {
                    curve: x509::Curve::P256,
                    ..
                },
            ) => &s::ECDSA_P256_SHA256_FIXED,
            (
                "ES384",
                Spki::Ec {
                    curve: x509::Curve::P384,
                    ..
                },
            ) => &s::ECDSA_P384_SHA384_FIXED,
            _ => return Err(MdsError::UnsupportedAlgorithm),
        };
        let sig = URL_SAFE_NO_PAD
            .decode(s64)
            .map_err(|_| MdsError::Malformed("signature is not base64url"))?;
        let signing_input = &text.as_bytes()[..h64.len() + 1 + p64.len()];
        key.verify_with(alg, signing_input, &sig)
            .map_err(|_| MdsError::BadSignature)?;

        let payload = URL_SAFE_NO_PAD
            .decode(p64)
            .map_err(|_| MdsError::Malformed("payload is not base64url"))?;
        let raw: RawPayload = serde_json::from_slice(&payload)
            .map_err(|_| MdsError::Malformed("payload is not the expected JSON"))?;
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawPayload) -> Result<Self, MdsError> {
        if raw.entries.len() > MAX_ENTRIES {
            return Err(MdsError::Malformed("too many entries"));
        }
        let next_update_end = days_from_date(&raw.next_update)
            .and_then(|d| u64::try_from(d + 1).ok())
            .map(|d| d * 86_400)
            .ok_or(MdsError::Malformed("nextUpdate is not a date"))?;
        let mut blob = Self {
            no: raw.no,
            next_update: raw.next_update,
            next_update_end,
            entries: Vec::with_capacity(raw.entries.len()),
            by_aaguid: HashMap::new(),
            by_key_id: HashMap::new(),
        };
        for e in raw.entries {
            let statement = e.metadata_statement;
            let entry = MdsEntry {
                aaguid: e.aaguid.as_deref().and_then(parse_aaguid),
                key_identifiers: e
                    .attestation_certificate_key_identifiers
                    .iter()
                    .take(MAX_KEY_IDS_PER_ENTRY)
                    .map(|k| k.to_ascii_lowercase())
                    .collect(),
                description: statement.as_ref().and_then(|s| s.description.clone()),
                roots: statement
                    .iter()
                    .flat_map(|s| s.attestation_root_certificates.iter())
                    .take(MAX_ROOTS_PER_ENTRY)
                    .filter_map(|c| decode_cert(c))
                    .collect(),
                status_reports: keep_reports(e.status_reports),
            };
            let i = blob.entries.len();
            if let Some(a) = entry.aaguid {
                blob.by_aaguid.entry(a).or_insert(i);
            }
            for k in &entry.key_identifiers {
                blob.by_key_id.entry(k.clone()).or_insert(i);
            }
            blob.entries.push(Arc::new(entry));
        }
        Ok(blob)
    }

    /// The serial number, `no`.
    pub fn serial(&self) -> u64 {
        self.no
    }

    /// `nextUpdate` as published (`YYYY-MM-DD`).
    pub fn next_update(&self) -> &str {
        &self.next_update
    }

    /// The end of the `nextUpdate` day (UTC), Unix seconds.
    pub(crate) fn next_update_end(&self) -> u64 {
        self.next_update_end
    }

    /// Whether `now` (Unix seconds) is no later than the end of the
    /// `nextUpdate` day (UTC).
    pub fn is_current(&self, now: u64) -> bool {
        now < self.next_update_end
    }

    /// Whether `nextUpdate` is further past `now` than
    /// [`MAX_NEXT_UPDATE_AHEAD_SECS`].
    pub fn is_too_far_ahead(&self, now: u64) -> bool {
        self.next_update_end > now.saturating_add(MAX_NEXT_UPDATE_AHEAD_SECS)
    }

    /// How many entries it holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry for `aaguid`.
    pub fn by_aaguid(&self, aaguid: &[u8; 16]) -> Option<&Arc<MdsEntry>> {
        self.by_aaguid.get(aaguid).map(|i| &self.entries[*i])
    }

    /// The entry for an attestation key identifier (hex).
    pub fn by_key_identifier(&self, id: &str) -> Option<&Arc<MdsEntry>> {
        self.by_key_id
            .get(&id.to_ascii_lowercase())
            .map(|i| &self.entries[*i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_root_is_the_documented_one() {
        assert_eq!(x509::fingerprint(FIDO_MDS_ROOT_DER), FIDO_MDS_ROOT_SHA256);
        let c = x509::parse(FIDO_MDS_ROOT_DER).expect("root parses");
        assert_eq!(c.subject(), c.issuer());
        assert!(
            c.subject()
                .iter_organizational_unit()
                .any(|ou| ou.as_str() == Ok("GlobalSign Root CA - R3"))
        );
    }

    #[test]
    fn dates() {
        assert_eq!(days_from_date("1970-01-01"), Some(0));
        assert_eq!(days_from_date("2000-03-01"), Some(11_017));
        assert_eq!(days_from_date("2027-01-01"), Some(20_819));
        for bad in [
            "2027-13-01",
            "2027-1-01",
            "20270101",
            "2027-01-32",
            "abcd-01-01",
        ] {
            assert_eq!(days_from_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn aaguids() {
        assert_eq!(
            parse_aaguid("0b4f3699-4016-4fa5-8e32-9948e0dce59c").unwrap()[0],
            0x0b
        );
        assert!(parse_aaguid("0b4f3699-4016-4fa5-8e32-9948e0dce5").is_none());
        assert!(parse_aaguid("zz4f3699-4016-4fa5-8e32-9948e0dce59c").is_none());
    }

    #[test]
    fn refuses_what_is_not_a_jws() {
        for bad in [&b""[..], b"a.b", b"a.b.c.d", b"\xff.\xff.\xff"] {
            assert!(matches!(
                MdsBlob::verify(bad, &[FIDO_MDS_ROOT_DER], DEFAULT_MDS_SIGNER, 0),
                Err(MdsError::Malformed(_))
            ));
        }
        let big = vec![b'a'; MAX_BLOB_LEN + 1];
        assert_eq!(
            MdsBlob::verify(&big, &[FIDO_MDS_ROOT_DER], DEFAULT_MDS_SIGNER, 0).unwrap_err(),
            MdsError::TooLarge
        );
    }

    #[test]
    fn status_choice() {
        let r = |s: &str, d: &str| StatusReport {
            status: s.into(),
            effective_date: Some(d.into()),
            certificate: None,
        };
        let e = MdsEntry {
            aaguid: None,
            key_identifiers: vec![],
            description: None,
            roots: vec![],
            status_reports: vec![
                r("FIDO_CERTIFIED_L2", "2024-01-01"),
                r("UPDATE_AVAILABLE", "2025-01-01"),
                r("FIDO_CERTIFIED_L1", "2020-01-01"),
            ],
        };
        assert_eq!(e.certification_status(), Some("FIDO_CERTIFIED_L2"));
        assert_eq!(e.latest_status(), Some("UPDATE_AVAILABLE"));
        assert_eq!(e.compromise(&[]), None);
        let mut c = e.clone();
        c.status_reports.push(StatusReport {
            status: "ATTESTATION_KEY_COMPROMISE".into(),
            effective_date: None,
            certificate: Some(vec![1, 2, 3]),
        });
        assert_eq!(c.compromise(&[vec![9]]), None);
        assert_eq!(
            c.compromise(&[vec![9], vec![1, 2, 3]]),
            Some("ATTESTATION_KEY_COMPROMISE")
        );
        c.status_reports.push(r("REVOKED", "2026-01-01"));
        assert_eq!(c.compromise(&[]), Some("REVOKED"));
        assert_eq!(c.certification_status(), Some("REVOKED"));
    }
}
