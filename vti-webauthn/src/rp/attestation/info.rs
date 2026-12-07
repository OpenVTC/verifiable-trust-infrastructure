//! What a registration recorded about its attestation: [`AttestationInfo`].
//!
//! Stored on the credential record (the `fido_attestation` member of a
//! [`Passkey`](super::super::Passkey)) and returned to listings as is. It is
//! data, not log text, so a later policy — "administrators must use
//! certified hardware keys" — is one check:
//!
//! ```
//! # use vti_webauthn::rp::{AttestationInfo, CertificationLevel};
//! fn admin_key_ok(info: Option<&AttestationInfo>) -> bool {
//!     info.is_some_and(|i| i.meets_certification(CertificationLevel::L1))
//! }
//! # assert!(!admin_key_ok(None));
//! ```
//!
//! Its JSON is camelCase. Every enum reads an unknown value as `unknown`
//! rather than failing, so a record a later release writes still loads.

use serde::{Deserialize, Serialize};

/// How far an attestation was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AttestationTrust {
    /// No attestation (`none`).
    None,
    /// Self attestation: the credential's own key signed the statement.
    /// Verified, but it says nothing about the authenticator.
    SelfAttested,
    /// The statement is valid and its certificate chain reaches a trusted
    /// root, and the authenticator's metadata reports no compromise.
    Verified,
    /// The statement is valid but its provenance is not established: no
    /// trusted root, no metadata, metadata unavailable, an algorithm not
    /// verified here, or a deprecated format. See [`UnverifiedReason`].
    Unverified,
    /// The chain reaches a trusted root, but the FIDO metadata reports the
    /// authenticator (or its attestation key) revoked or compromised.
    Untrusted,
    /// A value written by a later release.
    #[serde(other)]
    Unknown,
}

/// The attestation type (WebAuthn L3 §6.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AttestationType {
    /// No attestation.
    None,
    /// Self attestation.
    #[serde(rename = "self")]
    SelfAttestation,
    /// Basic or AttCA attestation (a relying party cannot tell them apart
    /// from the statement).
    BasicOrAttCa,
    /// Anonymization CA (`apple`).
    AnonCa,
    /// Not determined (a format accepted without verification).
    #[serde(other)]
    Unknown,
}

/// Why an attestation is [`AttestationTrust::Unverified`] or
/// [`AttestationTrust::Untrusted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum UnverifiedReason {
    /// No trusted root applies: no metadata for the authenticator and no
    /// configured root.
    NoTrustAnchor,
    /// Roots apply, but the chain does not validate to any of them (an
    /// unknown issuer, an expired certificate, an algorithm not accepted).
    ChainNotTrusted,
    /// FIDO metadata is enabled but not loaded, or past its `nextUpdate`.
    MetadataUnavailable,
    /// The statement's signature algorithm is not one verified here.
    UnsupportedAlgorithm,
    /// The format is deprecated and not verified (`android-safetynet`).
    DeprecatedFormat,
    /// The metadata reports the authenticator revoked, its attestation key
    /// compromised, or its user keys or user verification compromised.
    StatusCompromised,
    /// The relying party holds no attestation trust at all.
    TrustNotConfigured,
    /// The statement verifies, but its attestation certificate does not
    /// meet the format's certificate profile (WebAuthn §8.2.1, §8.3.1: a
    /// missing or extra subject attribute, not version 3, a CA leaf, a
    /// critical or malformed AAGUID extension, a TPM AIK without its TCG
    /// names). Not evaluated against any root.
    NonConformingCertificate,
    /// The statement format is not one this relying party verifies (a
    /// format later than WebAuthn L3, such as `compound`). Nothing in the
    /// statement was checked.
    UnsupportedFormat,
    /// A value written by a later release.
    #[serde(other)]
    Unknown,
}

/// Where the root a verified chain reached came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum TrustSource {
    /// The FIDO Metadata Service BLOB.
    FidoMds,
    /// A root the operator configured.
    Configured,
    /// A value written by a later release.
    #[serde(other)]
    Unknown,
}

/// FIDO certification levels, ordered (a higher level meets a lower one).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum CertificationLevel {
    /// `NOT_FIDO_CERTIFIED` or `SELF_ASSERTION_SUBMITTED`.
    NotCertified,
    /// `FIDO_CERTIFIED` (no level given) or `FIDO_CERTIFIED_L1`.
    L1,
    /// `FIDO_CERTIFIED_L1plus`.
    L1Plus,
    /// `FIDO_CERTIFIED_L2`.
    L2,
    /// `FIDO_CERTIFIED_L2plus`.
    L2Plus,
    /// `FIDO_CERTIFIED_L3`.
    L3,
    /// `FIDO_CERTIFIED_L3plus`.
    L3Plus,
}

impl CertificationLevel {
    /// The level a metadata status names, if it names one.
    pub fn from_status(status: &str) -> Option<Self> {
        Some(match status {
            "NOT_FIDO_CERTIFIED" | "SELF_ASSERTION_SUBMITTED" => Self::NotCertified,
            "FIDO_CERTIFIED" | "FIDO_CERTIFIED_L1" => Self::L1,
            "FIDO_CERTIFIED_L1plus" => Self::L1Plus,
            "FIDO_CERTIFIED_L2" => Self::L2,
            "FIDO_CERTIFIED_L2plus" => Self::L2Plus,
            "FIDO_CERTIFIED_L3" => Self::L3,
            "FIDO_CERTIFIED_L3plus" => Self::L3Plus,
            _ => return None,
        })
    }
}

/// What a registration recorded about its attestation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct AttestationInfo {
    /// How far it was verified.
    pub trust: AttestationTrust,
    /// Why it is not [`AttestationTrust::Verified`], when it is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<UnverifiedReason>,
    /// The attestation statement format (`packed`, `tpm`, …).
    pub format: String,
    /// The attestation type.
    #[serde(rename = "type")]
    pub attestation_type: AttestationType,
    /// The authenticator's AAGUID, when it has one (not all zero).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<String>,
    /// The metadata statement's `description` (the authenticator's model).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The authenticator's current FIDO certification status
    /// (`FIDO_CERTIFIED_L2`, …): the latest certification status report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certification_status: Option<String>,
    /// The latest status report of any kind (`UPDATE_AVAILABLE`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_status: Option<String>,
    /// Where the root came from, when the chain reached one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_source: Option<TrustSource>,
    /// The serial number (`no`) of the metadata BLOB consulted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mds_serial: Option<u64>,
    /// SHA-256 of the attestation (leaf) certificate, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// SHA-256 of the configured root the chain reached, hex, when
    /// [`Self::trust_source`] is [`TrustSource::Configured`]. A requirement
    /// counts the record only while that root is still configured. Absent
    /// from records made before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_root_sha256: Option<String>,
    /// The attestation certificate's key identifiers (hex SHA-1 of its
    /// public key, as FIDO metadata's `attestationCertificateKeyIdentifiers`
    /// names it), for an authenticator without an AAGUID (`fido-u2f`): how
    /// the metadata is asked about it again later. Empty otherwise, and in
    /// records made before it was kept.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_identifiers: Vec<String>,
    /// When this was evaluated, Unix seconds.
    pub evaluated_at: u64,
}

// Hand-written so `key_identifiers` (hashes of the attestation
// certificate's public key, matched against FIDO metadata) never reach a
// log line; the census in `vta-sdk/tests/secret_debug_census.rs` treats
// key identifiers as key material. Reported as a count, like `MdsEntry`.
impl std::fmt::Debug for AttestationInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestationInfo")
            .field("trust", &self.trust)
            .field("reason", &self.reason)
            .field("format", &self.format)
            .field("attestation_type", &self.attestation_type)
            .field("aaguid", &self.aaguid)
            .field("description", &self.description)
            .field("certification_status", &self.certification_status)
            .field("latest_status", &self.latest_status)
            .field("trust_source", &self.trust_source)
            .field("mds_serial", &self.mds_serial)
            .field("certificate_sha256", &self.certificate_sha256)
            .field("configured_root_sha256", &self.configured_root_sha256)
            .field("key_identifiers", &self.key_identifiers.len())
            .field("evaluated_at", &self.evaluated_at)
            .finish()
    }
}

impl AttestationInfo {
    pub(crate) fn new(
        trust: AttestationTrust,
        format: &str,
        attestation_type: AttestationType,
        evaluated_at: u64,
    ) -> Self {
        Self {
            trust,
            reason: None,
            format: format.to_string(),
            attestation_type,
            aaguid: None,
            description: None,
            certification_status: None,
            latest_status: None,
            trust_source: None,
            mds_serial: None,
            certificate_sha256: None,
            configured_root_sha256: None,
            key_identifiers: Vec::new(),
            evaluated_at,
        }
    }

    /// Whether the chain reached a trusted root with no compromise reported.
    pub fn is_verified(&self) -> bool {
        self.trust == AttestationTrust::Verified
    }

    /// The certification level the metadata reported, if any.
    pub fn certification_level(&self) -> Option<CertificationLevel> {
        self.certification_status
            .as_deref()
            .and_then(CertificationLevel::from_status)
    }

    /// Verified, and certified at `min` or above.
    pub fn meets_certification(&self, min: CertificationLevel) -> bool {
        self.is_verified() && self.certification_level().is_some_and(|l| l >= min)
    }
}
