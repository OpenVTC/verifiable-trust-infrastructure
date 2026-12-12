//! Adding a key to a role of an existing key-role identity — the document half
//! of `vta/dids/keys/add` (CONVENTIONS §2.1, §14, §15; VTI-KEY-071,
//! VTI-KEY-103, VTI-KEY-150).
//!
//! The renderer is the only writer of a document's key members (§15), so an
//! addition is a re-render: [`held_keys`] reads the keys the document binds,
//! role by role, and [`add_key`] renders them again with the new key after its
//! role's last. Before anything is added, the document must re-render to
//! itself: a document this VTA did not render — a key in no role, a member the
//! renderer would rewrite — is refused rather than normalised under the cover of
//! an addition, because the approver would be shown a document that changes more
//! than the key they were asked about (VTI-KEY-180).

use chrono::{DateTime, Utc};
use serde_json::Value;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};

use crate::identity::{NotKeyRoleIdentity, check_key_role_identity};
use crate::registry::{ROLES, registration};
use crate::render::{Assurance, RenderError, RevokedKey, RoleKey, key_type_of_multikey, render};
use crate::role_keys::raw_public_key;

/// Why a key cannot be added to a document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AddKeyError {
    /// `update` keys move by rotation and `authenticator` keys are enrolled:
    /// neither is added (`vta/dids:notApplicableToRole`).
    #[error("`{0}` keys are not added by vta/dids/keys/add")]
    NotApplicableToRole(IdentityKeyRole),
    /// The document is not a key-role identity (CONVENTIONS §3.1).
    #[error("{0}")]
    NotKeyRoleIdentity(NotKeyRoleIdentity),
    /// The document declares a level this function does not render: level 3
    /// carries a recovery commitment the caller would have to restate.
    #[error("the identity declares key assurance level {0}; only level 2 is rendered here")]
    Level(u8),
    /// The document is not one the renderer would write for the keys it binds:
    /// re-rendered, it changes. Refused rather than repaired (CONVENTIONS §3.1).
    #[error("the document is not as this VTA renders it: {0}")]
    NotRenderedHere(String),
    /// The renderer refused the result (a reused key, an algorithm that does
    /// not suit the role).
    #[error(transparent)]
    Render(#[from] RenderError),
}

impl AddKeyError {
    /// The family error code, where the refusal has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NotApplicableToRole(_) => Some(crate::role_keys::NOT_APPLICABLE_TO_ROLE),
            Self::NotKeyRoleIdentity(_) => Some(crate::NOT_KEY_ROLE_IDENTITY),
            Self::Level(_) => Some(crate::role_keys::ASSURANCE_LEVEL_MISMATCH),
            Self::Render(e) => e.code(),
            Self::NotRenderedHere(_) => None,
        }
    }
}

/// Whether `keys/add` adds keys to `role`: `attestation`, `operational` and
/// `messaging` (`vta/dids/keys/add/1.2`, `role`). Any other is
/// `vta/dids:notApplicableToRole`.
pub fn addable(role: IdentityKeyRole) -> Result<(), AddKeyError> {
    match role {
        IdentityKeyRole::Attestation
        | IdentityKeyRole::Operational
        | IdentityKeyRole::Messaging => Ok(()),
        other => Err(AddKeyError::NotApplicableToRole(other)),
    }
}

/// The keys `document` binds, role by role in `verificationMethod` order, and
/// the keys it keeps revoked — what [`render`] would be given to write it.
pub fn held_keys(document: &Value) -> Result<(Vec<RoleKey>, Vec<RevokedKey>), AddKeyError> {
    let identity = check_key_role_identity(document).map_err(AddKeyError::NotKeyRoleIdentity)?;
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(AddKeyError::Render(RenderError::NotADocument))?;
    let mut keys = Vec::new();
    let mut revoked = Vec::new();
    for vm in document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = vm.get("id").and_then(Value::as_str).unwrap_or_default();
        let id = if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        };
        let mb = vm
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AddKeyError::NotRenderedHere(format!("{id} has no publicKeyMultibase"))
            })?;
        let key_type = key_type_of_multikey(mb)
            .ok_or_else(|| AddKeyError::NotRenderedHere(format!("{id} is not a known Multikey")))?;
        let public_key = raw_public_key(key_type, mb)?;
        if let Some(at) = vm.get("revoked") {
            let at = at
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .ok_or_else(|| {
                    AddKeyError::NotRenderedHere(format!("{id}'s `revoked` is not a date-time"))
                })?;
            revoked.push(RevokedKey {
                key_type,
                public_key,
                compromised_since: at.with_timezone(&Utc),
            });
            continue;
        }
        let role = ROLES
            .iter()
            .find(|r| identity.methods(&r.to_string()).contains(&id))
            .ok_or_else(|| AddKeyError::NotRenderedHere(format!("{id} is bound to no role")))?;
        keys.push(RoleKey {
            role: *role,
            key_type,
            public_key,
        });
    }
    Ok((keys, revoked))
}

/// `document` with a `key_type` key `public_key` (raw, as [`RoleKey`] holds
/// it) added to `role`, after the role's last key: the new verification
/// method, its one relationship and `keyRoles` (CONVENTIONS §2.1), its fragment
/// derived from the key (VTI-KEY-150). Every other member is as the document
/// has it, which the re-render check proves.
///
/// Refused for a role `keys/add` does not add to, an algorithm that does not
/// suit the role, a key the document already holds in any role or revoked
/// (VTI-KEY-071), a level other than 2, and a document that does not re-render
/// to itself.
pub fn add_key(
    document: &Value,
    role: IdentityKeyRole,
    key_type: KeyType,
    public_key: &[u8],
) -> Result<Value, AddKeyError> {
    addable(role)?;
    let level = check_key_role_identity(document)
        .map_err(AddKeyError::NotKeyRoleIdentity)?
        .declared_level();
    if level != KeyAssuranceLevel::RoleSeparated {
        return Err(AddKeyError::Level(level.number()));
    }
    let (mut keys, revoked) = held_keys(document)?;
    let again = render(document, &keys, &revoked, &Assurance::RoleSeparated)?;
    if &again != document {
        return Err(AddKeyError::NotRenderedHere(
            "re-rendered from the keys it binds, it changes".into(),
        ));
    }
    if registration(role).is_none_or(|r| !r.accepts(key_type)) {
        return Err(RenderError::UnsupportedKeyType { role, key_type }.into());
    }
    let at = keys
        .iter()
        .rposition(|k| k.role == role)
        .map_or(keys.len(), |i| i + 1);
    keys.insert(
        at,
        RoleKey {
            role,
            key_type,
            public_key: public_key.to_vec(),
        },
    );
    Ok(render(
        document,
        &keys,
        &revoked,
        &Assurance::RoleSeparated,
    )?)
}

#[cfg(test)]
#[path = "add_tests.rs"]
mod tests;
