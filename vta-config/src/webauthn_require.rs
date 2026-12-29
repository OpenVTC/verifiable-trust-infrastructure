//! `[webauthn.require]`: the attestation a passkey must establish to sign
//! in to this VTA, by the signer's ACL role.
//!
//! Kept in its own module and its own table — not under
//! `[webauthn.attestation]`, which is the trust configuration the VTA shares
//! with the VTC (`vti_passkey::attestation::AttestationTrustConfig`).
//!
//! Enforced where a passkey verification method authenticates: passkey login
//! (`/auth/passkey-login/finish`) and the `webauthn` gate of
//! `auth/step-up/approve-response`. The method's stored attestation record
//! (written when it was enrolled here) is checked against the signer's
//! role — at the step-up gate, against the subject's role as well (a
//! delegated approver's passkey must meet both) — and re-checked against the
//! FIDO metadata held now. A method with
//! no record — enrolled before records were kept, restored from a backup
//! (records are not backed up), or one this VTA did not enrol — meets
//! nothing above `any`.
//!
//! Not enforced at enrolment: what a wallet's authenticator sends is the
//! wallet's choice (`vta/passkey-vms/enroll-challenge` carries no
//! conveyance), and a method that does not qualify simply cannot sign in
//! for a role that requires one. A VTA has no passkey lockout: every ACL
//! subject can still authenticate with its DID key, and a subject none of
//! whose passkey methods qualifies is offered `didSigned` step-up as if it
//! had none.

use serde::{Deserialize, Serialize};
use vti_common::acl::Role;
use vti_passkey::{AttestationRequirement, CertificationFloor};

/// `[webauthn.require]`. Every role defaults to `"any"` (nothing required).
/// Levels: `"any"`, `"attested"`, `"configured"`, `"certified"`; an unknown
/// one fails startup. See `docs/04-reference/passkey-attestation.md`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct PasskeyRequirements {
    /// Subjects whose ACL role is `admin`.
    pub admin: AttestationRequirement,
    /// `initiator`.
    pub initiator: AttestationRequirement,
    /// `application`.
    pub application: AttestationRequirement,
    /// `reader`.
    pub reader: AttestationRequirement,
    /// `monitor`.
    pub monitor: AttestationRequirement,
    /// The lowest FIDO certification `"certified"` accepts (`"L1"` default).
    pub certification_level: CertificationFloor,
}

impl PasskeyRequirements {
    /// What a passkey must establish for a subject holding `role`.
    pub fn for_role(&self, role: &Role) -> AttestationRequirement {
        match role {
            Role::Admin => self.admin,
            Role::Initiator => self.initiator,
            Role::Application => self.application,
            Role::Reader => self.reader,
            Role::Monitor => self.monitor,
        }
    }

    /// Whether any role has a requirement.
    pub fn any_required(&self) -> bool {
        [
            self.admin,
            self.initiator,
            self.application,
            self.reader,
            self.monitor,
        ]
        .iter()
        .any(|r| r.is_required())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_any_and_maps_each_role() {
        let r = PasskeyRequirements::default();
        assert!(!r.any_required());
        let r: PasskeyRequirements = toml::from_str(
            "admin = \"certified\"\ninitiator = \"attested\"\ncertification_level = \"L2\"\n",
        )
        .unwrap();
        assert_eq!(r.for_role(&Role::Admin), AttestationRequirement::Certified);
        assert_eq!(
            r.for_role(&Role::Initiator),
            AttestationRequirement::Attested
        );
        assert_eq!(r.for_role(&Role::Reader), AttestationRequirement::Any);
        assert_eq!(r.certification_level, CertificationFloor::L2);
        assert!(r.any_required());
    }

    #[test]
    fn unknown_levels_and_roles_fail() {
        for bad in [
            "admin = \"strong\"\n",
            "moderator = \"attested\"\n",
            "certification_level = \"L9\"\n",
        ] {
            assert!(toml::from_str::<PasskeyRequirements>(bad).is_err(), "{bad}");
        }
    }
}
