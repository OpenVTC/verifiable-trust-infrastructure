//! The OpenAPI description of a passkey's attestation record, as the passkey
//! listings publish it.
//!
//! The record is [`vti_passkey::AttestationInfo`], serialised as is
//! ([`crate::webauthn::attestation_ext`], the member portal's
//! `GET /v1/member/passkeys`). That type lives in `vti-webauthn`, which has no
//! OpenAPI dependency, so the listings described it as a bare object and the
//! console had no generated type to read it with. These types are its
//! **schema only**: nothing serialises them onto the wire. The tests below
//! hold them to the real type, so a member added there and not here fails a
//! test instead of quietly going untyped in the console.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// `ext` on a passkey listing (`auth/passkey/list`, `auth/passkey/admin-list`).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyListingExt {
    /// This service's WebAuthn extension (`ATTESTATION_EXT`).
    #[serde(rename = "org.openvtc.webauthn", default)]
    pub webauthn: Option<PasskeyListingWebauthnExt>,
}

/// `ext["org.openvtc.webauthn"]` on a passkey listing.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PasskeyListingWebauthnExt {
    /// What each listed credential's registration recorded about its
    /// attestation, keyed by credential id (hex). A credential registered
    /// before attestation was recorded has no entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<BTreeMap<String, PasskeyAttestation>>,
    /// The role's attestation requirement and whether each listed credential
    /// meets it now ([`crate::webauthn::attestation_ext_with`]). Absent when
    /// the role requires nothing (`any`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<PasskeyRequirementStatus>,
}

/// `ext["org.openvtc.webauthn"].requirement` on a passkey listing.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRequirementStatus {
    /// Whose passkeys the requirement is for.
    pub role: PasskeyRequirementRole,
    /// What they must establish.
    pub level: PasskeyRequirementLevel,
    /// Whether each listed credential meets it now, keyed by credential id
    /// (hex). Every listed credential appears, one with no record as `false`.
    pub met: BTreeMap<String, bool>,
}

/// [`crate::config::PasskeyRole::key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyRequirementRole {
    Admin,
    StepUp,
    Member,
}

/// [`vti_passkey::AttestationRequirement::as_str`] for a level above `any`
/// (`any` is never listed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum PasskeyRequirementLevel {
    Attested,
    Configured,
    Certified,
}

/// What a passkey's registration recorded about its attestation
/// ([`vti_passkey::AttestationInfo`]). Data only: it decides nothing.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasskeyAttestation {
    /// How far the attestation was verified.
    pub trust: PasskeyAttestationTrust,
    /// Why it is `unverified` or `untrusted`, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<PasskeyAttestationReason>,
    /// The attestation statement format (`packed`, `tpm`, `none`, …).
    pub format: String,
    /// The attestation type.
    #[serde(rename = "type")]
    pub attestation_type: PasskeyAttestationType,
    /// The authenticator model's AAGUID, when it sent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<String>,
    /// The model's name, from FIDO metadata or the configured root; only when
    /// verified. Third-party text: display it as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The FIDO certification status (`FIDO_CERTIFIED_L2`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certification_status: Option<String>,
    /// The latest FIDO metadata status report of any kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_status: Option<String>,
    /// Which root the chain reached, when it reached one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_source: Option<PasskeyAttestationTrustSource>,
    /// The serial number of the FIDO metadata BLOB consulted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mds_serial: Option<u64>,
    /// SHA-256 of the attestation certificate, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// When this was evaluated, Unix seconds.
    pub evaluated_at: u64,
}

/// [`vti_passkey::AttestationTrust`]: `none` (no attestation sent),
/// `selfAttested`, `verified`, `unverified`, `untrusted` (revoked or
/// compromised), or `unknown` (a value a later release wrote).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum PasskeyAttestationTrust {
    None,
    SelfAttested,
    Verified,
    Unverified,
    Untrusted,
    Unknown,
}

/// [`vti_passkey::webauthn::UnverifiedReason`]: why an attestation is
/// `unverified` or `untrusted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum PasskeyAttestationReason {
    NoTrustAnchor,
    ChainNotTrusted,
    MetadataUnavailable,
    UnsupportedAlgorithm,
    DeprecatedFormat,
    StatusCompromised,
    TrustNotConfigured,
    NonConformingCertificate,
    UnsupportedFormat,
    Unknown,
}

/// The attestation type (WebAuthn L3 §6.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum PasskeyAttestationType {
    None,
    #[serde(rename = "self")]
    SelfAttestation,
    BasicOrAttCa,
    AnonCa,
    Unknown,
}

/// Where the root a verified chain reached came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum PasskeyAttestationTrustSource {
    FidoMds,
    Configured,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use vti_passkey::AttestationInfo;

    /// Every member the real record carries, each set.
    fn full_record() -> Value {
        json!({
            "trust": "verified",
            "reason": "noTrustAnchor",
            "format": "packed",
            "type": "basicOrAttCa",
            "aaguid": "cb69481e-8ff7-4039-93ec-0a2729a154a8",
            "description": "YubiKey 5 Series",
            "certificationStatus": "FIDO_CERTIFIED_L1",
            "latestStatus": "FIDO_CERTIFIED_L1",
            "trustSource": "fidoMds",
            "mdsSerial": 74,
            "certificateSha256": "00".repeat(32),
            "evaluatedAt": 1_790_000_000u64,
        })
    }

    /// What the real type writes for `v`: it reads an unknown enum value as
    /// `unknown`, so a value it does not know comes back changed.
    fn through_real(v: Value) -> Value {
        let info: AttestationInfo = serde_json::from_value(v).expect("AttestationInfo reads it");
        serde_json::to_value(info).expect("AttestationInfo writes")
    }

    #[test]
    fn the_schema_reads_every_member_the_record_writes() {
        let written = through_real(full_record());
        assert_eq!(written, full_record(), "the real record dropped a member");
        // `deny_unknown_fields`: a member the record writes and the schema
        // lacks fails here.
        let schema: PasskeyAttestation =
            serde_json::from_value(written.clone()).expect("the schema reads the record");
        assert_eq!(serde_json::to_value(schema).unwrap(), written);
    }

    #[test]
    fn every_enum_value_the_schema_names_is_one_the_record_keeps() {
        let trusts = [
            "none",
            "selfAttested",
            "verified",
            "unverified",
            "untrusted",
            "unknown",
        ];
        let reasons = [
            "noTrustAnchor",
            "chainNotTrusted",
            "metadataUnavailable",
            "unsupportedAlgorithm",
            "deprecatedFormat",
            "statusCompromised",
            "trustNotConfigured",
            "nonConformingCertificate",
            "unsupportedFormat",
            "unknown",
        ];
        let types = ["none", "self", "basicOrAttCa", "anonCa", "unknown"];
        let sources = ["fidoMds", "configured", "unknown"];
        let cases = trusts
            .iter()
            .map(|v| ("trust", *v))
            .chain(reasons.iter().map(|v| ("reason", *v)))
            .chain(types.iter().map(|v| ("type", *v)))
            .chain(sources.iter().map(|v| ("trustSource", *v)));
        for (member, value) in cases {
            let mut record = full_record();
            record[member] = json!(value);
            let written = through_real(record.clone());
            assert_eq!(
                written[member],
                json!(value),
                "{member} = {value} is not the record's"
            );
            let schema: PasskeyAttestation = serde_json::from_value(written)
                .unwrap_or_else(|e| panic!("{member} = {value}: {e}"));
            assert_eq!(serde_json::to_value(schema).unwrap()[member], json!(value));
        }
    }

    #[test]
    fn a_minimal_record_reads_too() {
        let minimal = json!({"trust": "none", "format": "none", "type": "none", "evaluatedAt": 1});
        let written = through_real(minimal.clone());
        assert_eq!(written, minimal);
        let _: PasskeyAttestation = serde_json::from_value(written).unwrap();
    }

    #[test]
    fn every_role_and_level_the_schema_names_is_one_the_daemon_writes() {
        use crate::config::PasskeyRole;
        for role in [PasskeyRole::Admin, PasskeyRole::StepUp, PasskeyRole::Member] {
            let named: PasskeyRequirementRole = serde_json::from_value(json!(role.key()))
                .unwrap_or_else(|e| panic!("{}: {e}", role.key()));
            assert_eq!(serde_json::to_value(named).unwrap(), json!(role.key()));
        }
        for level in ["attested", "configured", "certified"] {
            let real: vti_passkey::AttestationRequirement =
                serde_json::from_value(json!(level)).expect("a configured level");
            assert!(real.is_required());
            assert_eq!(real.as_str(), level);
            let named: PasskeyRequirementLevel = serde_json::from_value(json!(level)).unwrap();
            assert_eq!(serde_json::to_value(named).unwrap(), json!(level));
        }
    }

    #[test]
    fn the_listing_ext_reads_the_requirement_attestation_ext_with_writes() {
        use crate::config::{PasskeyRole, WebauthnAttestationConfig};
        for (role, key) in [
            (PasskeyRole::Admin, "admin"),
            (PasskeyRole::StepUp, "step_up"),
            (PasskeyRole::Member, "member"),
        ] {
            let mut cfg = WebauthnAttestationConfig::default();
            let certified: vti_passkey::AttestationRequirement =
                serde_json::from_value(json!("certified")).unwrap();
            cfg.require.admin = certified;
            cfg.require.step_up = certified;
            cfg.require.member = certified;
            let requirement = crate::webauthn::RoleRequirement::new(&cfg, role, None);
            let ext = crate::webauthn::attestation_ext_with(std::iter::empty(), Some(&requirement))
                .expect("a requirement is listed");
            let schema: PasskeyListingExt =
                serde_json::from_value(ext.clone()).unwrap_or_else(|e| panic!("{key}: {e}"));
            assert_eq!(serde_json::to_value(schema).unwrap(), ext);
            assert_eq!(
                ext[crate::webauthn::ATTESTATION_EXT]["requirement"]["role"],
                json!(key)
            );
        }
    }

    #[test]
    fn the_listing_ext_reads_what_attestation_ext_writes() {
        let ext = json!({
            crate::webauthn::ATTESTATION_EXT: {
                "attestation": { "abcd": through_real(full_record()) }
            }
        });
        let schema: PasskeyListingExt = serde_json::from_value(ext.clone()).unwrap();
        assert_eq!(serde_json::to_value(schema).unwrap(), ext);
    }
}
