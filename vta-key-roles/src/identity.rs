//! The key-role-identity check (CONVENTIONS §3.1; VTI-KEY-070 – 075,
//! 090 – 095, 150, 154, 197).
//!
//! A **key-role identity** is a service DID at level 2 or 3 whose every
//! published verification method is bound to exactly one role, with `keyRoles`
//! in agreement. The `vta/dids/*` tasks operate only on one;
//! [`check_key_role_identity`] says whether a document is one and refuses
//! every other document with `vta/dids:notKeyRoleIdentity`. It never guesses a
//! role for a key and never repairs a document: a level-1 identity is refused
//! as level 1, and a document that declares level 2 or 3 but breaks §2 is
//! refused naming what it breaks.
//!
//! [`is_single_key_identity`] is the other side of the same line, for the
//! method-specific level-1 tasks (`vta/webvh/dids/update/1.x`,
//! `rotate-keys/1.0`), which must refuse a key-role identity.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};
use vta_sdk::key_assurance::{DeclarationError, KeyAssuranceLevel, read_declaration};

use crate::registry::{self, RELATIONSHIPS};
use crate::render::key_type_of_multikey;

/// One way a document that claims key roles breaks CONVENTIONS §2.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoleViolation {
    /// No `keyRoles` member (VTI-KEY-090).
    KeyRolesMissing,
    /// `keyRoles` is not a map from role to a non-empty array of method
    /// identifiers (VTI-KEY-090, VTI-KEY-150).
    KeyRolesMalformed,
    /// A role this build does not register (VTI-KEY-074, VTI-KEY-150): the VTA
    /// cannot manage a key it would have to rely on for nothing.
    UnregisteredRole(String),
    /// `update` listed in `keyRoles` (VTI-KEY-093).
    UpdateListed,
    /// A role not permitted on a service identity: `authenticator`
    /// (VTI-KEY-154).
    RoleNotOnServiceIdentity(String),
    /// A method listed under more than one role, or twice (VTI-KEY-071,
    /// VTI-KEY-090).
    InTwoRoles(String),
    /// A method in a relationship but not in `keyRoles` (VTI-KEY-090).
    NotInKeyRoles(String),
    /// A method in a relationship its role does not permit (VTI-KEY-091).
    WrongRelationship {
        /// The method.
        method: String,
        /// The relationship.
        relationship: String,
    },
    /// A method in `keyRoles` but not in its role's relationship
    /// (VTI-KEY-091).
    NotInRoleRelationship(String),
    /// A method in `capabilityInvocation` or `capabilityDelegation`
    /// (VTI-KEY-075).
    ReservedRelationship(String),
    /// A method `keyRoles` or a relationship names that the document does not
    /// define.
    UndefinedMethod(String),
    /// A method with `revoked` still bound to a role or relationship
    /// (CONVENTIONS §9.1).
    RevokedStillBound(String),
    /// A method whose key does not suit its role (CONVENTIONS §2.2), or that
    /// is not a `Multikey` of one of the registered algorithms.
    UnsuitableKey(String),
}

/// Why a document is not a key-role identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotKeyRoleIdentity {
    /// Level 1: no `keyRoles` and no level-2 or level-3 declaration. Managed by
    /// the method's own tasks until raised with `dids upgrade`.
    SingleKey,
    /// The document is not an object with a string `id`.
    NotADocument,
    /// `keyAssurance` cannot be read (VTI-KEY-197).
    MalformedDeclaration(DeclarationError),
    /// `keyRoles` without a level-2 or level-3 declaration (VTI-KEY-197): the
    /// document's level is 1 and its roles would be a guess.
    KeyRolesWithoutDeclaration,
    /// Declares level 2 or 3 and breaks CONVENTIONS §2.
    Violations(Vec<RoleViolation>),
}

impl std::fmt::Display for NotKeyRoleIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // CONVENTIONS §3.1 fixes how a client words this one: an
            // instruction, not a failure to retry.
            Self::SingleKey => f.write_str(
                "This DID has a single key (level 1). Raise it to level 2 with `dids upgrade`, \
                 or create a new identity",
            ),
            Self::NotADocument => f.write_str("the identifier document is not a DID document"),
            Self::MalformedDeclaration(e) => write!(f, "{e}"),
            Self::KeyRolesWithoutDeclaration => f.write_str(
                "the document lists keyRoles but declares no key assurance level of 2 or 3",
            ),
            Self::Violations(v) => write!(
                f,
                "the document declares key roles but breaks them in {} place(s): {v:?}",
                v.len()
            ),
        }
    }
}

/// A document that passed [`check_key_role_identity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRoleIdentity {
    level: KeyAssuranceLevel,
    roles: BTreeMap<String, Vec<String>>,
}

impl KeyRoleIdentity {
    /// The declared level: 2 or 3. What a verifier may rely on is
    /// `vta_sdk::key_assurance::establish_levels`'s answer over the history.
    pub fn declared_level(&self) -> KeyAssuranceLevel {
        self.level
    }

    /// The absolute method identifiers bound to `role`, in document order.
    pub fn methods(&self, role: &str) -> &[String] {
        self.roles.get(role).map(Vec::as_slice).unwrap_or(&[])
    }
}

/// Whether the document is a level-1 identity, which the method-specific
/// level-1 tasks may change: no `keyRoles`, and a `keyAssurance` that is absent
/// or a well-formed `{ "level": 1 }`. Anything else — a declaration of 2 or 3,
/// a malformed declaration, `keyRoles` at all — claims key roles, and those
/// tasks must not touch it (CONVENTIONS §3.1).
pub fn is_single_key_identity(document: &Value) -> bool {
    document.get("keyRoles").is_none()
        && read_declaration(document).is_ok_and(|d| d.level == KeyAssuranceLevel::SingleKey)
}

/// A method id made absolute against the document's DID.
fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// Record a method a document defines, in `verificationMethod` or embedded in
/// a relationship.
fn define<'a>(did: &str, defined: &mut BTreeMap<String, &'a Map<String, Value>>, entry: &'a Value) {
    if let Some(o) = entry.as_object()
        && let Some(id) = o.get("id").and_then(Value::as_str)
    {
        defined.insert(absolute(did, id), o);
    }
}

/// Check that `document` is a key-role identity (CONVENTIONS §3.1).
pub fn check_key_role_identity(document: &Value) -> Result<KeyRoleIdentity, NotKeyRoleIdentity> {
    let Some(doc) = document.as_object() else {
        return Err(NotKeyRoleIdentity::NotADocument);
    };
    let Some(did) = doc.get("id").and_then(Value::as_str) else {
        return Err(NotKeyRoleIdentity::NotADocument);
    };
    let declaration =
        read_declaration(document).map_err(NotKeyRoleIdentity::MalformedDeclaration)?;
    if declaration.level < KeyAssuranceLevel::RoleSeparated {
        return Err(if doc.contains_key("keyRoles") {
            NotKeyRoleIdentity::KeyRolesWithoutDeclaration
        } else {
            NotKeyRoleIdentity::SingleKey
        });
    }

    let mut violations = Vec::new();

    // Methods the document defines, by absolute id, with whether `revoked`.
    let mut defined: BTreeMap<String, &Map<String, Value>> = BTreeMap::new();
    if let Some(vms) = doc.get("verificationMethod").and_then(Value::as_array) {
        for vm in vms {
            define(did, &mut defined, vm);
        }
    }
    // Relationships: absolute id → the relationships listing it.
    let mut listed_in: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    for rel in RELATIONSHIPS {
        let Some(entries) = doc.get(rel).and_then(Value::as_array) else {
            continue;
        };
        for e in entries {
            define(did, &mut defined, e);
            let id = match e {
                Value::String(s) => Some(absolute(did, s)),
                Value::Object(o) => o
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|s| absolute(did, s)),
                _ => None,
            };
            if let Some(id) = id {
                listed_in.entry(id).or_default().insert(rel);
            }
        }
    }

    // keyRoles: role → ids; id → role.
    let mut roles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut role_of: BTreeMap<String, &'static registry::RoleRegistration> = BTreeMap::new();
    match doc.get("keyRoles") {
        None => violations.push(RoleViolation::KeyRolesMissing),
        Some(Value::Object(map)) => {
            for (name, ids) in map {
                let Some(ids) = ids.as_array().filter(|a| !a.is_empty()) else {
                    violations.push(RoleViolation::KeyRolesMalformed);
                    continue;
                };
                let reg = registry::registration_by_name(name);
                match reg {
                    None => violations.push(RoleViolation::UnregisteredRole(name.clone())),
                    Some(r) if !r.in_key_roles() => violations.push(RoleViolation::UpdateListed),
                    Some(r) if !r.on_service_identity() => {
                        violations.push(RoleViolation::RoleNotOnServiceIdentity(name.clone()))
                    }
                    Some(_) => {}
                }
                for id in ids {
                    let Some(id) = id.as_str() else {
                        violations.push(RoleViolation::KeyRolesMalformed);
                        continue;
                    };
                    let id = absolute(did, id);
                    if role_of.contains_key(&id) || roles.values().any(|v| v.contains(&id)) {
                        violations.push(RoleViolation::InTwoRoles(id.clone()));
                    }
                    if let Some(r) = reg {
                        role_of.insert(id.clone(), r);
                    }
                    roles.entry(name.clone()).or_default().push(id);
                }
            }
        }
        Some(_) => violations.push(RoleViolation::KeyRolesMalformed),
    }

    // Every listed method is defined, in keyRoles, and in its role's
    // relationship only; nothing is in a reserved relationship.
    for (id, rels) in &listed_in {
        if !defined.contains_key(id) {
            violations.push(RoleViolation::UndefinedMethod(id.clone()));
        }
        for rel in rels {
            if matches!(*rel, "capabilityInvocation" | "capabilityDelegation") {
                violations.push(RoleViolation::ReservedRelationship(id.clone()));
            }
        }
        let bound = roles.values().any(|v| v.contains(id));
        if !bound {
            violations.push(RoleViolation::NotInKeyRoles(id.clone()));
            continue;
        }
        if let Some(reg) = role_of.get(id) {
            for rel in rels {
                if Some(*rel) != reg.relationship_name() {
                    violations.push(RoleViolation::WrongRelationship {
                        method: id.clone(),
                        relationship: (*rel).to_string(),
                    });
                }
            }
        }
    }
    for (id, reg) in &role_of {
        let Some(vm) = defined.get(id) else {
            violations.push(RoleViolation::UndefinedMethod(id.clone()));
            continue;
        };
        if vm.contains_key("revoked") {
            violations.push(RoleViolation::RevokedStillBound(id.clone()));
        }
        let in_relationship = reg
            .relationship_name()
            .is_some_and(|rel| listed_in.get(id).is_some_and(|r| r.contains(rel)));
        if !in_relationship {
            violations.push(RoleViolation::NotInRoleRelationship(id.clone()));
        }
        let suits = vm.get("type").and_then(Value::as_str) == Some("Multikey")
            && vm
                .get("publicKeyMultibase")
                .and_then(Value::as_str)
                .and_then(key_type_of_multikey)
                .is_some_and(|kt| reg.accepts(kt));
        if !suits {
            violations.push(RoleViolation::UnsuitableKey(id.clone()));
        }
    }
    // A revoked method bound to no role is what §9.1 asks for; one still in a
    // relationship is not.
    for (id, vm) in &defined {
        if vm.contains_key("revoked") && listed_in.contains_key(id) && !role_of.contains_key(id) {
            violations.push(RoleViolation::RevokedStillBound(id.clone()));
        }
    }

    if violations.is_empty() {
        Ok(KeyRoleIdentity {
            level: declaration.level,
            roles,
        })
    } else {
        violations.dedup();
        Err(NotKeyRoleIdentity::Violations(violations))
    }
}
