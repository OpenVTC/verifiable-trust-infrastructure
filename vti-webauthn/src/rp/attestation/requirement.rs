//! Whether a recorded attestation meets an operator's requirement:
//! [`AttestationRequirement`] and [`check_requirement`].
//!
//! The relying party records attestation and never refuses a registration
//! for its provenance ([`super`]'s class (b)). A host that wants to — "the
//! community's administrators must use a FIDO-certified hardware key" —
//! reads the stored [`AttestationInfo`] here, at registration and again at
//! every sign-in.
//!
//! ## Levels
//!
//! | level        | met by a record that is …                                                          |
//! |--------------|-------------------------------------------------------------------------------------|
//! | `any`        | anything, or nothing recorded (no requirement)                                      |
//! | `attested`   | `verified`: its chain reached a FIDO metadata root or a configured root            |
//! | `configured` | `verified` through a root the operator configured (corporate-issued keys)           |
//! | `certified`  | `verified` through FIDO metadata, certified at or above the floor (`L1` default)    |
//!
//! Above `any`, a credential with no record (registered before attestation
//! was recorded) never qualifies, and neither does one recorded
//! `untrusted`, `unverified`, `selfAttested` or `none`.
//!
//! ## Re-checked against the metadata held now
//!
//! A record says what was true at registration. [`check_requirement`] also
//! asks the trust store what the FIDO metadata held **now** says about the
//! record's AAGUID ([`AttestationTrustStore::recheck`]):
//!
//! - a compromise status reported since (the model revoked, its attestation
//!   key compromised) fails every level above `any`, whichever root the
//!   chain reached;
//! - for `certified`, the current certification status replaces the
//!   recorded one, so a model whose certification was withdrawn stops
//!   qualifying.
//!
//! The metadata is asked by AAGUID, or — for `fido-u2f`, which has none — by
//! the attestation certificate's key identifier the record kept. When it
//! cannot answer — disabled, not loaded, past its `nextUpdate`, no entry, or
//! a record that kept neither (U2F records made before key identifiers were
//! kept) — the stored record decides. This is deliberate: metadata being unreachable
//! must not lock out every holder of a verified key, and "no current
//! revocation information" is not evidence of a revocation.
//!
//! ## Configured roots are re-checked too
//!
//! A record verified through a configured root names that root
//! ([`AttestationInfo::configured_root_sha256`]). It meets `attested` or
//! `configured` only while a root with that fingerprint is still configured:
//! removing a root withdraws every key it vouched for. A configured-root
//! record that does not name its root (made before the fingerprint was kept),
//! or a check made with no trust store, does not qualify.

use serde::{Deserialize, Serialize};

use super::info::{AttestationInfo, AttestationTrust, CertificationLevel, TrustSource};
use crate::rp::trust::{AttestationTrustStore, MetadataRecheck};

/// What a credential's attestation must establish for a role. Ordered as
/// documented in the [module](self) docs; `configured` and `certified` are
/// alternatives, neither implies the other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttestationRequirement {
    /// No requirement (the default).
    #[default]
    Any,
    /// Verified to a FIDO metadata root or a configured root.
    Attested,
    /// Verified to a root the operator configured.
    Configured,
    /// Verified through FIDO metadata and FIDO-certified at or above a floor.
    Certified,
}

impl AttestationRequirement {
    /// The level's configuration name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Attested => "attested",
            Self::Configured => "configured",
            Self::Certified => "certified",
        }
    }

    /// Whether anything is required (above `any`). A ceremony for a role
    /// with a requirement must ask for `direct` attestation, or no
    /// authenticator can meet it.
    pub fn is_required(self) -> bool {
        self != Self::Any
    }
}

impl std::fmt::Display for AttestationRequirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The lowest FIDO certification level `certified` accepts, as configured
/// (`"L1"` … `"L3plus"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertificationFloor {
    /// `FIDO_CERTIFIED` or `FIDO_CERTIFIED_L1` (the default).
    #[default]
    L1,
    /// `FIDO_CERTIFIED_L1plus`.
    #[serde(rename = "L1plus")]
    L1Plus,
    /// `FIDO_CERTIFIED_L2`.
    L2,
    /// `FIDO_CERTIFIED_L2plus`.
    #[serde(rename = "L2plus")]
    L2Plus,
    /// `FIDO_CERTIFIED_L3`.
    L3,
    /// `FIDO_CERTIFIED_L3plus`.
    #[serde(rename = "L3plus")]
    L3Plus,
}

impl CertificationFloor {
    /// The [`CertificationLevel`] it names.
    pub fn level(self) -> CertificationLevel {
        match self {
            Self::L1 => CertificationLevel::L1,
            Self::L1Plus => CertificationLevel::L1Plus,
            Self::L2 => CertificationLevel::L2,
            Self::L2Plus => CertificationLevel::L2Plus,
            Self::L3 => CertificationLevel::L3,
            Self::L3Plus => CertificationLevel::L3Plus,
        }
    }
}

/// Why a credential does not meet a requirement. For the host's log only:
/// a refusal told to a caller names the requirement, never which check
/// failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Unmet {
    /// No attestation was recorded (a credential registered before it was).
    NotRecorded,
    /// The attestation was not verified to a trusted root.
    NotVerified,
    /// FIDO metadata reports the authenticator revoked or compromised, at
    /// registration or since.
    Compromised,
    /// Verified, but through the wrong kind of root for the level.
    WrongTrustSource,
    /// Not FIDO-certified at or above the floor (now, when the metadata
    /// held can say).
    NotCertified,
    /// Verified through a configured root that is no longer configured (or
    /// a record that does not say which root it was).
    RootNotConfigured,
}

impl Unmet {
    /// A short machine-readable name, for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotRecorded => "notRecorded",
            Self::NotVerified => "notVerified",
            Self::Compromised => "compromised",
            Self::WrongTrustSource => "wrongTrustSource",
            Self::NotCertified => "notCertified",
            Self::RootNotConfigured => "rootNotConfigured",
        }
    }
}

impl std::fmt::Display for Unmet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether `info` (a credential's stored record; `None` when it has none)
/// meets `requirement` at `now`, re-checked against the metadata `trust`
/// holds (see the [module](self) docs). `floor` is the lowest certification
/// `certified` accepts.
///
/// Fails closed: anything not positively established is [`Unmet`].
pub fn check_requirement(
    requirement: AttestationRequirement,
    floor: CertificationLevel,
    info: Option<&AttestationInfo>,
    trust: Option<&AttestationTrustStore>,
    now: u64,
) -> Result<(), Unmet> {
    if requirement == AttestationRequirement::Any {
        return Ok(());
    }
    let info = info.ok_or(Unmet::NotRecorded)?;
    match info.trust {
        AttestationTrust::Verified => {}
        AttestationTrust::Untrusted => return Err(Unmet::Compromised),
        _ => return Err(Unmet::NotVerified),
    }
    let now_says = trust.map_or(MetadataRecheck::NoInformation, |t| t.recheck(info, now));
    if matches!(now_says, MetadataRecheck::Compromised(_)) {
        return Err(Unmet::Compromised);
    }
    let source = info.trust_source;
    // A configured root counts only while the operator still configures it:
    // removing a root withdraws the keys it vouched for. A record that does
    // not name its root, or a check with no trust store to ask, fails closed.
    if source == Some(TrustSource::Configured)
        && !info
            .configured_root_sha256
            .as_deref()
            .is_some_and(|fp| trust.is_some_and(|t| t.has_configured_root(fp)))
    {
        return Err(match requirement {
            AttestationRequirement::Certified => Unmet::WrongTrustSource,
            _ => Unmet::RootNotConfigured,
        });
    }
    match requirement {
        AttestationRequirement::Any => Ok(()),
        AttestationRequirement::Attested => match source {
            Some(TrustSource::FidoMds | TrustSource::Configured) => Ok(()),
            _ => Err(Unmet::WrongTrustSource),
        },
        AttestationRequirement::Configured => match source {
            Some(TrustSource::Configured) => Ok(()),
            _ => Err(Unmet::WrongTrustSource),
        },
        AttestationRequirement::Certified => {
            if source != Some(TrustSource::FidoMds) {
                return Err(Unmet::WrongTrustSource);
            }
            let status = match &now_says {
                MetadataRecheck::Clear {
                    certification_status,
                } => certification_status.as_deref(),
                _ => info.certification_status.as_deref(),
            };
            match status.and_then(CertificationLevel::from_status) {
                // Never `NotCertified`, whatever floor a caller passes.
                Some(level) if level >= floor && level > CertificationLevel::NotCertified => Ok(()),
                _ => Err(Unmet::NotCertified),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn info(v: serde_json::Value) -> AttestationInfo {
        serde_json::from_value(v).unwrap()
    }

    fn verified(source: &str, cert: Option<&str>) -> AttestationInfo {
        let mut v = json!({
            "trust": "verified", "format": "packed", "type": "basicOrAttCa",
            "aaguid": "0b4f3699-4016-4fa5-8e32-9948e0dce59c",
            "trustSource": source, "evaluatedAt": 1,
        });
        if source == "configured" {
            v["configuredRootSha256"] = json!(root_fp());
        }
        if let Some(c) = cert {
            v["certificationStatus"] = json!(c);
        }
        info(v)
    }

    fn check(r: AttestationRequirement, i: Option<&AttestationInfo>) -> Result<(), Unmet> {
        check_requirement(r, CertificationLevel::L1, i, Some(&store()), 0)
    }

    /// A store configuring one root (the FIDO MDS root's DER stands in for
    /// any certificate); MDS disabled, so the re-check has no information.
    fn store() -> AttestationTrustStore {
        let root = crate::rp::trust::ConfiguredRoot::from_der(
            crate::rp::mds::FIDO_MDS_ROOT_DER.to_vec(),
            None,
            &[],
        )
        .unwrap();
        AttestationTrustStore::new(false, vec![root])
    }

    fn root_fp() -> String {
        crate::rp::attestation::x509::fingerprint(crate::rp::mds::FIDO_MDS_ROOT_DER)
    }

    use AttestationRequirement as R;

    #[test]
    fn any_is_met_by_anything_and_nothing() {
        assert_eq!(check(R::Any, None), Ok(()));
        let none =
            info(json!({"trust": "none", "format": "none", "type": "none", "evaluatedAt": 1}));
        assert_eq!(check(R::Any, Some(&none)), Ok(()));
    }

    #[test]
    fn a_credential_without_a_record_meets_nothing_above_any() {
        for r in [R::Attested, R::Configured, R::Certified] {
            assert_eq!(check(r, None), Err(Unmet::NotRecorded), "{r}");
        }
    }

    #[test]
    fn only_verified_records_meet_a_requirement() {
        for (trust, why) in [
            ("none", Unmet::NotVerified),
            ("selfAttested", Unmet::NotVerified),
            ("unverified", Unmet::NotVerified),
            ("somethingLater", Unmet::NotVerified),
            ("untrusted", Unmet::Compromised),
        ] {
            let i = info(json!({
                "trust": trust, "format": "packed", "type": "basicOrAttCa",
                "trustSource": "fidoMds", "certificationStatus": "FIDO_CERTIFIED_L3",
                "evaluatedAt": 1,
            }));
            for r in [R::Attested, R::Configured, R::Certified] {
                assert_eq!(check(r, Some(&i)), Err(why), "{trust} for {r}");
            }
        }
    }

    #[test]
    fn attested_accepts_either_root() {
        assert_eq!(check(R::Attested, Some(&verified("fidoMds", None))), Ok(()));
        assert_eq!(
            check(R::Attested, Some(&verified("configured", None))),
            Ok(())
        );
    }

    #[test]
    fn configured_accepts_only_an_operator_root() {
        assert_eq!(
            check(R::Configured, Some(&verified("configured", None))),
            Ok(())
        );
        assert_eq!(
            check(
                R::Configured,
                Some(&verified("fidoMds", Some("FIDO_CERTIFIED_L2")))
            ),
            Err(Unmet::WrongTrustSource)
        );
    }

    #[test]
    fn a_configured_root_counts_only_while_it_is_configured() {
        let mine = verified("configured", None);
        for r in [R::Attested, R::Configured] {
            assert_eq!(check(r, Some(&mine)), Ok(()), "{r}");
            // The root removed: the same record no longer counts.
            let none = AttestationTrustStore::new(false, vec![]);
            assert_eq!(
                check_requirement(r, CertificationLevel::L1, Some(&mine), Some(&none), 0),
                Err(Unmet::RootNotConfigured),
                "{r}"
            );
            // No trust store to ask: fails closed.
            assert_eq!(
                check_requirement(r, CertificationLevel::L1, Some(&mine), None, 0),
                Err(Unmet::RootNotConfigured),
                "{r}"
            );
            // A record that does not name its root (made before it was kept).
            let mut old = mine.clone();
            old.configured_root_sha256 = None;
            assert_eq!(check(r, Some(&old)), Err(Unmet::RootNotConfigured), "{r}");
            // Another root's fingerprint.
            let mut other = mine.clone();
            other.configured_root_sha256 = Some("00".repeat(32));
            assert_eq!(check(r, Some(&other)), Err(Unmet::RootNotConfigured), "{r}");
        }
    }

    #[test]
    fn certified_needs_metadata_and_the_floor() {
        let l2 = verified("fidoMds", Some("FIDO_CERTIFIED_L2"));
        assert_eq!(check(R::Certified, Some(&l2)), Ok(()));
        assert_eq!(
            check_requirement(
                R::Certified,
                CertificationLevel::L3,
                Some(&l2),
                Some(&store()),
                0
            ),
            Err(Unmet::NotCertified)
        );
        for status in [None, Some("NOT_FIDO_CERTIFIED"), Some("REVOKED")] {
            assert_eq!(
                check(R::Certified, Some(&verified("fidoMds", status))),
                Err(Unmet::NotCertified),
                "{status:?}"
            );
        }
        // A configured root does not carry a certification.
        assert_eq!(
            check(
                R::Certified,
                Some(&verified("configured", Some("FIDO_CERTIFIED_L3")))
            ),
            Err(Unmet::WrongTrustSource)
        );
    }

    #[test]
    fn levels_parse_and_unknown_ones_fail() {
        #[derive(Deserialize)]
        struct C {
            r: AttestationRequirement,
            f: CertificationFloor,
        }
        let c: C = serde_json::from_value(json!({"r": "certified", "f": "L2plus"})).unwrap();
        assert_eq!(c.r, R::Certified);
        assert_eq!(c.f.level(), CertificationLevel::L2Plus);
        assert!(serde_json::from_value::<C>(json!({"r": "strong", "f": "L1"})).is_err());
        assert!(serde_json::from_value::<C>(json!({"r": "any", "f": "L4"})).is_err());
        assert!(serde_json::from_value::<C>(json!({"r": "Certified", "f": "L1"})).is_err());
    }
}
