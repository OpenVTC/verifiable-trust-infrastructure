//! Key roles for the VTA's durable identities — the method-neutral, pure part
//! of the `vta/dids/*` family (VTI specification, *Key roles*;
//! `vta/dids/_shared/0.1` CONVENTIONS).
//!
//! This first slice holds the **method profiles** and the eligibility gate in
//! front of every key-role identity (VTI-KEY-170 – 173):
//!
//! - [`profile_for`] names the profile that governs a `DidMethodName`, or none;
//! - [`require_eligible`] is the gate: a method this VTA holds an eligible
//!   profile for passes, and every other method is refused with
//!   `vta/dids:methodNotEligible`, carrying in `details.missing` the criteria
//!   of CONVENTIONS §3.2 it does not meet;
//! - [`MethodProfile::validate_create_parameters`] and
//!   [`MethodProfile::validate_update_parameters`] check `methodParameters`
//!   against the profile's own schema and refuse any member it does not define
//!   with `vta/dids:methodParameterUnsupported` (CONVENTIONS §3.3).
//!
//! The **role model and the document** (step 3):
//!
//! - [`registry`] is the registry of CONVENTIONS §2.1 and §2.2: for each role,
//!   its one relationship, the algorithms that suit it, its origin at each
//!   level and its custody (VTI-KEY-072 – 075);
//! - [`render()`] writes role keys into a document as `verificationMethod`, the
//!   relationships, top-level `keyRoles` and `keyAssurance`, with the
//!   VTI-KEY-096 and VTI-KEY-198 terms in `@context`, CID `revoked` for a key
//!   revoked for compromise, and fragments derived from the key (VTI-KEY-150);
//! - [`check_key_role_identity`] says whether a document is a key-role
//!   identity, refusing every other with `vta/dids:notKeyRoleIdentity` and
//!   never guessing a role; [`is_single_key_identity`] is the line the
//!   method-specific level-1 tasks stay behind (CONVENTIONS §3.1).
//!
//! **Preview plans** (step 4): [`plan`] holds what a preview is (CONVENTIONS
//! §6.1), the digest it binds the request by, whether an apply request may
//! spend it (`vta/dids:previewStale` otherwise), the `boundTo` of a step-up
//! bound to it (§6.2), who may approve it (§6.3) and the approval floor of
//! §6.5 (VTI-KEY-180).
//!
//! **Role keys by level** (step 5, level 2): [`role_keys`] says which keys a
//! change may mint at a level and from where (`plan_mint`: level 2 derives
//! every role; level 3 is refused until its generated keys land), what a
//! pending key is while its plan waits, and the custodian record and export
//! policy a key gets when its plan is applied (CONVENTIONS §2.1 item 6, §5.5).
//!
//! **Listing** (step 8): [`listing`] is the public projection of an
//! identity's keys that `vta/dids/keys/list` answers with, read from its
//! verified history (CONVENTIONS §8, §11).
//!
//! **Update** (step 8b): [`update`] says what `vta/dids/update` may change of a
//! key-role identity's document — everything but its key members
//! (`vta/dids/update:keyMembersManaged`).
//!
//! **Rotation** (step 9): [`rotate`] plans a rotation of one role — the
//! `update` authority moved in one change, every other role in the phases of
//! CONVENTIONS §10.2 — and the schedule that keeps a `staged` key and a
//! `retiring` one from use (VTI-KEY-122).
//!
//! Level-3 role keys and the recovery commitment follow in later steps
//! (`docs/05-design-notes/key-roles-implementation.md` §3). Orchestration, and
//! the store plans are kept in, stay in `vta-service`; this crate does no I/O.

use serde_json::{Map, Value, json};

pub mod add;
mod identity;
pub mod key_use;
pub mod listing;
pub mod plan;
pub mod posture;
pub mod registry;
mod render;
pub mod retire;
pub mod revoke;
pub mod role_keys;
pub mod rotate;
pub mod rotation_record;
mod time_fmt;
pub mod update;

pub use identity::{
    KeyRoleIdentity, NotKeyRoleIdentity, RoleViolation, check_key_role_identity,
    is_single_key_identity,
};
pub use render::{
    Assurance, MULTIKEY_CONTEXT, RenderError, RevokedKey, RoleKey, fragment_for,
    key_assurance_term, key_roles_term, key_type_of_multikey, public_key_multibase, render,
    sdk_key_type,
};

/// `vta/dids:methodNotEligible` (CONVENTIONS §17).
pub const METHOD_NOT_ELIGIBLE: &str = "vta/dids:methodNotEligible";
/// `vta/dids:methodParameterUnsupported` (CONVENTIONS §17).
pub const METHOD_PARAMETER_UNSUPPORTED: &str = "vta/dids:methodParameterUnsupported";
/// `vta/dids:notKeyRoleIdentity` (CONVENTIONS §3.1, §17).
pub const NOT_KEY_ROLE_IDENTITY: &str = "vta/dids:notKeyRoleIdentity";
/// `vta/dids:unsupportedKeyType` (CONVENTIONS §2.2, §17).
pub const UNSUPPORTED_KEY_TYPE: &str = "vta/dids:unsupportedKeyType";

/// The six eligibility criteria of CONVENTIONS §3.2, by number (VTI-KEY-170).
///
/// 1. a verifiable history with a change authority;
/// 2. commitment to more than one successor of the change authority;
/// 3. rotation without changing the identifier, and deactivation;
/// 4. verification relationships the controller chooses, with the change
///    authority in none of them;
/// 5. resolution of a past version;
/// 6. a place for `keyRoles` and `revoked` in the document.
pub const ALL_CRITERIA: [u8; 6] = [1, 2, 3, 4, 5, 6];

/// The webvh profile's parameter schemas, verbatim from
/// `specs/vta/dids/_shared/0.1/method-profiles/webvh-parameters.schema.json`
/// in dtgwg-trust-tasks-tf. The task bundles do not carry it (their
/// `methodParameters` is an open object), so it is vendored here unchanged and
/// its digest is pinned by a test; a change arrives as a new copy, never as an
/// edit.
const WEBVH_PARAMETERS_SCHEMA: &str =
    include_str!("../method-profiles/webvh-parameters.schema.json");

/// Whether a profile admits key-role identities, as this VTA holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Eligibility {
    /// The method meets every criterion and this VTA implements the profile.
    Eligible,
    /// The method does not meet the listed criteria of CONVENTIONS §3.2, as
    /// this VTA holds it. For a method the specification calls eligible but
    /// whose creation this VTA has not implemented yet (`webs`), these are the
    /// criteria the method misses without what the VTA lacks (VTI-KEY-171).
    Ineligible { missing: &'static [u8] },
}

/// Which `methodParameters` schema a profile validates against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parameters {
    /// `webvh-parameters.schema.json`.
    Webvh,
    /// The profile defines no parameters, so every member is unsupported.
    None,
}

/// A method profile (CONVENTIONS §3.3, §18), as this VTA holds it.
#[derive(Debug)]
pub struct MethodProfile {
    names: &'static [&'static str],
    eligibility: Eligibility,
    parameters: Parameters,
}

impl MethodProfile {
    /// The `DidMethodName`s this profile covers.
    pub fn names(&self) -> &'static [&'static str] {
        self.names
    }

    /// Whether the profile admits key-role identities here.
    pub fn eligibility(&self) -> Eligibility {
        self.eligibility
    }

    /// Validate `methodParameters` for `vta/dids/create` against the profile's
    /// `CreateParameters` (CONVENTIONS §3.3: a member it does not define is
    /// `methodParameterUnsupported`). Absent parameters are an empty object.
    pub fn validate_create_parameters(&self, params: Option<&Value>) -> Result<(), KeyRoleRefusal> {
        self.validate(params, "CreateParameters")
    }

    /// Validate `methodParameters` for `vta/dids/update` against the profile's
    /// `UpdateParameters`, which leaves out what is fixed at creation.
    pub fn validate_update_parameters(&self, params: Option<&Value>) -> Result<(), KeyRoleRefusal> {
        self.validate(params, "UpdateParameters")
    }

    fn validate(&self, params: Option<&Value>, def: &str) -> Result<(), KeyRoleRefusal> {
        let empty = Value::Object(Map::new());
        let params = params.unwrap_or(&empty);
        let Value::Object(members) = params else {
            return Err(KeyRoleRefusal::MethodParameterUnsupported {
                reason: "`methodParameters` must be an object".into(),
            });
        };
        match self.parameters {
            Parameters::None => match members.keys().next() {
                None => Ok(()),
                Some(member) => Err(KeyRoleRefusal::MethodParameterUnsupported {
                    reason: format!(
                        "`{member}`: this method's profile defines no method parameters"
                    ),
                }),
            },
            Parameters::Webvh => {
                let mut schema: Value = serde_json::from_str(WEBVH_PARAMETERS_SCHEMA)
                    .expect("the vendored webvh parameters schema is JSON");
                schema["$ref"] = Value::String(format!("#/$defs/{def}"));
                let validator = jsonschema::validator_for(&schema)
                    .expect("the vendored webvh parameters schema compiles");
                let errors: Vec<String> = validator
                    .iter_errors(params)
                    .map(|e| {
                        let at = e.instance_path().to_string();
                        if at.is_empty() {
                            e.to_string()
                        } else {
                            format!("{at}: {e}")
                        }
                    })
                    .collect();
                if errors.is_empty() {
                    Ok(())
                } else {
                    Err(KeyRoleRefusal::MethodParameterUnsupported {
                        reason: errors.join("; "),
                    })
                }
            }
        }
    }
}

/// What this crate refuses, as the family's error codes (CONVENTIONS §17).
///
/// A handler renders it with [`KeyRoleRefusal::code`] and
/// [`KeyRoleRefusal::details`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyRoleRefusal {
    /// `vta/dids:methodNotEligible`: no profile, or an ineligible one.
    #[error("{method}: {}", not_eligible_message(*missing))]
    MethodNotEligible {
        /// The `DidMethodName` refused.
        method: String,
        /// The CONVENTIONS §3.2 criteria it does not meet; `None` when this
        /// VTA holds no profile for it and so cannot say which.
        missing: Option<&'static [u8]>,
    },
    /// `vta/dids:methodParameterUnsupported`.
    #[error("method parameters refused: {reason}")]
    MethodParameterUnsupported {
        /// Which member, and why.
        reason: String,
    },
    /// `vta/dids:notKeyRoleIdentity` (CONVENTIONS §3.1).
    #[error("{0}")]
    NotKeyRoleIdentity(NotKeyRoleIdentity),
}

impl From<NotKeyRoleIdentity> for KeyRoleRefusal {
    fn from(reason: NotKeyRoleIdentity) -> Self {
        Self::NotKeyRoleIdentity(reason)
    }
}

fn not_eligible_message(missing: Option<&'static [u8]>) -> String {
    match missing {
        None => "no method profile is held for this DID method, so it cannot carry a key-role \
                 identity"
            .into(),
        Some(m) => format!(
            "this DID method cannot carry a key-role identity: it does not meet criteria {m:?} of \
             the vta/dids conventions §3.2"
        ),
    }
}

impl KeyRoleRefusal {
    /// The wire error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MethodNotEligible { .. } => METHOD_NOT_ELIGIBLE,
            Self::MethodParameterUnsupported { .. } => METHOD_PARAMETER_UNSUPPORTED,
            Self::NotKeyRoleIdentity(_) => NOT_KEY_ROLE_IDENTITY,
        }
    }

    /// The error's `details`, if it has any: `{ "missing": [..] }` for an
    /// ineligible method (CONVENTIONS §3.2).
    pub fn details(&self) -> Option<Value> {
        match self {
            Self::MethodNotEligible {
                missing: Some(m), ..
            } => Some(json!({ "missing": m })),
            _ => None,
        }
    }
}

/// `did:webvh` and its `did:scid:vh:1` form: eligible (VTI-KEY-173).
static WEBVH: MethodProfile = MethodProfile {
    names: &["webvh", "scid:vh"],
    eligibility: Eligibility::Eligible,
    parameters: Parameters::Webvh,
};

/// `did:webs`: eligible in the specification only with the key-role
/// designation extension (VTI-KEY-173). This VTA does not create key-role
/// identities under it yet, so it refuses it (VTI-KEY-171) with the two
/// criteria the method misses without that extension.
static WEBS: MethodProfile = MethodProfile {
    names: &["webs"],
    eligibility: Eligibility::Ineligible { missing: &[4, 6] },
    parameters: Parameters::None,
};

/// `did:key` and `did:jwk`: the identifier is the key; nothing can rotate.
static KEY_JWK: MethodProfile = MethodProfile {
    names: &["key", "jwk"],
    eligibility: Eligibility::Ineligible {
        missing: &ALL_CRITERIA,
    },
    parameters: Parameters::None,
};

/// `did:peer:0`: as `did:key`.
static PEER_0: MethodProfile = MethodProfile {
    names: &["peer:0"],
    eligibility: Eligibility::Ineligible {
        missing: &ALL_CRITERIA,
    },
    parameters: Parameters::None,
};

/// `did:peer:2`, `did:peer:4`, and `did:peer` named without its numalgo: no
/// update at all. The bare name is given the criteria every numalgo misses.
static PEER: MethodProfile = MethodProfile {
    names: &["peer", "peer:2", "peer:4"],
    eligibility: Eligibility::Ineligible {
        missing: &[1, 2, 3, 5],
    },
    parameters: Parameters::None,
};

/// `did:web`: a document anyone holding the host can rewrite, with no
/// history and no commitment.
static WEB: MethodProfile = MethodProfile {
    names: &["web"],
    eligibility: Eligibility::Ineligible {
        missing: &[1, 2, 5],
    },
    parameters: Parameters::None,
};

static PROFILES: [&MethodProfile; 6] = [&WEBVH, &WEBS, &KEY_JWK, &PEER_0, &PEER, &WEB];

/// The profile governing `method` (a `DidMethodName`), or `None` when this VTA
/// holds none — which the gate refuses as well (VTI-KEY-171).
pub fn profile_for(method: &str) -> Option<&'static MethodProfile> {
    PROFILES.iter().copied().find(|p| p.names.contains(&method))
}

/// The eligibility gate (VTI-KEY-171): the profile of an eligible method, or
/// `vta/dids:methodNotEligible`.
pub fn require_eligible(method: &str) -> Result<&'static MethodProfile, KeyRoleRefusal> {
    match profile_for(method) {
        Some(p) if p.eligibility == Eligibility::Eligible => Ok(p),
        Some(MethodProfile {
            eligibility: Eligibility::Ineligible { missing },
            ..
        }) => Err(KeyRoleRefusal::MethodNotEligible {
            method: method.to_string(),
            missing: Some(missing),
        }),
        _ => Err(KeyRoleRefusal::MethodNotEligible {
            method: method.to_string(),
            missing: None,
        }),
    }
}

#[cfg(test)]
mod roles_tests;
#[cfg(test)]
mod tests;
