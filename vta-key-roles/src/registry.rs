//! The key-role registry (VTI-KEY-072; CONVENTIONS §2.1, §2.2).
//!
//! One [`RoleRegistration`] per registered role, saying what the role may be
//! listed in, which algorithms suit it, where its keys come from at each level
//! and who may hold them. A role this build does not know has no registration,
//! and the answer to "what may it do" is then nothing (VTI-KEY-074): there is
//! no default registration to fall back on.

use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{
    DidVerificationRelationship, IdentityKeyRole, KeyType,
};

/// Where a role's keys come from (CONVENTIONS §2.1, *Origin*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Origin {
    /// Derived from the VTA's seed on a path of its own.
    Derived,
    /// Generated inside the VTA from fresh randomness.
    Generated,
    /// Enrolled by a ceremony; the VTA never holds the private half.
    Enrolled,
}

/// Who may hold a role's private half (VTI-KEY-072, *Custody*).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Custody {
    /// The VTA only, through its signing service (`attestation`).
    VtaOnly,
    /// The VTA, and the node's service process may hold it too
    /// (`operational`, `messaging`; VTI-KEY-114).
    VtaOrServiceProcess,
    /// The VTA for the routine key; at level 3 a recovery custodian outside
    /// the VTA's protection boundary for the recovery key (`update`).
    VtaAndRecoveryCustodian,
    /// The person's own authenticator; never a VTA (`authenticator`).
    PersonsAuthenticator,
}

/// What a role permits (VTI-KEY-072).
#[derive(Debug)]
pub struct RoleRegistration {
    role: IdentityKeyRole,
    relationship: Option<DidVerificationRelationship>,
    key_types: &'static [KeyType],
    custody: Custody,
    on_service_identity: bool,
}

impl RoleRegistration {
    /// The role.
    pub fn role(&self) -> IdentityKeyRole {
        self.role
    }

    /// The one verification relationship the role's methods are listed in
    /// (VTI-KEY-091), or `None` for `update`, which is never a verification
    /// method (VTI-KEY-093). Never `capabilityInvocation` or
    /// `capabilityDelegation` (VTI-KEY-075).
    pub fn relationship(&self) -> Option<DidVerificationRelationship> {
        self.relationship
    }

    /// The member name of [`Self::relationship`].
    pub fn relationship_name(&self) -> Option<&'static str> {
        self.relationship.and_then(relationship_name)
    }

    /// Whether the role is a key of `keyRoles`: every role with a
    /// relationship. `update` is not (VTI-KEY-093).
    pub fn in_key_roles(&self) -> bool {
        self.relationship_name().is_some()
    }

    /// The algorithms that suit the role (CONVENTIONS §2.2). Any other is
    /// `vta/dids:unsupportedKeyType`. `authenticator` keys are WebAuthn
    /// credentials, which these tasks never mint, so none is listed for it.
    pub fn key_types(&self) -> &'static [KeyType] {
        self.key_types
    }

    /// Whether `key_type` suits the role.
    pub fn accepts(&self, key_type: KeyType) -> bool {
        self.key_types.contains(&key_type)
    }

    /// Who may hold the role's private half.
    pub fn custody(&self) -> Custody {
        self.custody
    }

    /// Whether the role may appear on the durable identity of a VTA, VTC, VTN
    /// or integration. `authenticator` may not (VTI-KEY-154; CONVENTIONS §16).
    pub fn on_service_identity(&self) -> bool {
        self.on_service_identity
    }

    /// Where the role's keys may come from at `level` (CONVENTIONS §2.1). The
    /// first entry is what the VTA mints by default. Empty at level 1, which
    /// binds no role (VTI-KEY-070).
    pub fn origins(&self, level: KeyAssuranceLevel) -> &'static [Origin] {
        if level < KeyAssuranceLevel::RoleSeparated {
            return &[];
        }
        match self.role {
            IdentityKeyRole::Attestation | IdentityKeyRole::Update => {
                if level >= KeyAssuranceLevel::Recoverable {
                    &[Origin::Generated]
                } else {
                    &[Origin::Derived, Origin::Generated]
                }
            }
            IdentityKeyRole::Operational | IdentityKeyRole::Messaging => &[Origin::Derived],
            IdentityKeyRole::Authenticator => &[Origin::Enrolled],
            _ => &[],
        }
    }
}

/// The algorithms that sign (`vta/dids/_shared/0.3` CONVENTIONS §2.2), for
/// every signing role. Each ML-DSA set has a Data Integrity suite VTI accepts
/// (`mldsa44-jcs-2024`, `mldsa65-jcs-2024`, `mldsa87-jcs-2024`, in
/// `vta_sdk::data_integrity_suites`), so `attestation` takes all three
/// (VTI-KEY-223: no key whose suite the node cannot use); `mldsa87` also signs
/// `keys/sign-document/0.3`. TSP binds ML-DSA-65 only, so an `mldsa87` key
/// signs no TSP message.
const SIGNING: &[KeyType] = &[
    KeyType::Ed25519,
    KeyType::P256,
    KeyType::Mldsa44,
    KeyType::Mldsa65,
    KeyType::Mldsa87,
];

static ATTESTATION: RoleRegistration = RoleRegistration {
    role: IdentityKeyRole::Attestation,
    relationship: Some(DidVerificationRelationship::AssertionMethod),
    key_types: SIGNING,
    custody: Custody::VtaOnly,
    on_service_identity: true,
};

static OPERATIONAL: RoleRegistration = RoleRegistration {
    role: IdentityKeyRole::Operational,
    relationship: Some(DidVerificationRelationship::Authentication),
    key_types: SIGNING,
    custody: Custody::VtaOrServiceProcess,
    on_service_identity: true,
};

/// The key-agreement algorithms (`vta/dids/_shared/0.4` CONVENTIONS §2.2):
/// X25519, ML-KEM-1024 beside it for the hybrid DIDComm envelope, and the
/// `MLKEM768-X25519` TSP key (`keys/_shared/0.5` §10; `vta/dids/_shared/0.5`
/// §21.3, §21.6).
const KEY_AGREEMENT: &[KeyType] = &[KeyType::X25519, KeyType::Mlkem1024, KeyType::Mlkem768x25519];

static MESSAGING: RoleRegistration = RoleRegistration {
    role: IdentityKeyRole::Messaging,
    relationship: Some(DidVerificationRelationship::KeyAgreement),
    key_types: KEY_AGREEMENT,
    custody: Custody::VtaOrServiceProcess,
    on_service_identity: true,
};

static UPDATE: RoleRegistration = RoleRegistration {
    role: IdentityKeyRole::Update,
    relationship: None,
    key_types: SIGNING,
    custody: Custody::VtaAndRecoveryCustodian,
    on_service_identity: true,
};

static AUTHENTICATOR: RoleRegistration = RoleRegistration {
    role: IdentityKeyRole::Authenticator,
    relationship: Some(DidVerificationRelationship::Authentication),
    key_types: &[],
    custody: Custody::PersonsAuthenticator,
    on_service_identity: false,
};

/// Every registered role, in the registry's order.
pub const ROLES: [IdentityKeyRole; 5] = [
    IdentityKeyRole::Attestation,
    IdentityKeyRole::Operational,
    IdentityKeyRole::Messaging,
    IdentityKeyRole::Update,
    IdentityKeyRole::Authenticator,
];

/// The registration of `role`, or `None` for a role this build does not
/// implement, which is relied on for nothing (VTI-KEY-074).
pub fn registration(role: IdentityKeyRole) -> Option<&'static RoleRegistration> {
    match role {
        IdentityKeyRole::Attestation => Some(&ATTESTATION),
        IdentityKeyRole::Operational => Some(&OPERATIONAL),
        IdentityKeyRole::Messaging => Some(&MESSAGING),
        IdentityKeyRole::Update => Some(&UPDATE),
        IdentityKeyRole::Authenticator => Some(&AUTHENTICATOR),
        _ => None,
    }
}

/// The registration of a role named as `keyRoles` names it — an index key
/// compared as a string (VTI-KEY-096) — or `None` for a name this build does
/// not register.
pub fn registration_by_name(name: &str) -> Option<&'static RoleRegistration> {
    ROLES
        .iter()
        .find(|r| r.to_string() == name)
        .and_then(|r| registration(*r))
}

/// A relationship's member name in a DID document, or `None` for one this
/// build does not know.
pub fn relationship_name(relationship: DidVerificationRelationship) -> Option<&'static str> {
    Some(match relationship {
        DidVerificationRelationship::Authentication => "authentication",
        DidVerificationRelationship::AssertionMethod => "assertionMethod",
        DidVerificationRelationship::KeyAgreement => "keyAgreement",
        DidVerificationRelationship::CapabilityInvocation => "capabilityInvocation",
        DidVerificationRelationship::CapabilityDelegation => "capabilityDelegation",
        _ => return None,
    })
}

/// The five DID Core verification relationships, by member name.
pub const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];
