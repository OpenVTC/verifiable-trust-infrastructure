//! Reading a persona DID's keys (VTI-KEY-191).
//!
//! A persona DID has no key assurance level. It may list passkeys under the
//! `authenticator` role, and then its `keyRoles` lists every such key there and
//! nothing else. A method under `authenticator` is accepted only for a WebAuthn
//! assertion, never for a Data Integrity proof (VTI-KEY-155; vta/dids
//! CONVENTIONS §16 item 3); every other method is read through its
//! verification relationships alone.

use serde_json::Value;

use super::{RELATIONSHIPS, absolute, relationship_ids};

/// How a verifier may use one method of a persona DID.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PersonaKeyUse {
    /// The person's own authenticator: a WebAuthn assertion only, never a Data
    /// Integrity proof.
    Authenticator,
    /// Any other method: the verification relationships that list it, and
    /// nothing more.
    ByRelationships(Vec<&'static str>),
}

impl PersonaKeyUse {
    /// Whether a Data Integrity proof under this method may be accepted for a
    /// proof purpose (`assertionMethod`, `authentication`, …).
    pub fn accepts_data_integrity(&self, proof_purpose: &str) -> bool {
        match self {
            Self::Authenticator => false,
            Self::ByRelationships(rels) => rels.contains(&proof_purpose),
        }
    }

    /// Whether a WebAuthn assertion under this method may be accepted.
    pub fn accepts_webauthn(&self) -> bool {
        matches!(self, Self::Authenticator)
    }
}

/// A persona document that VTI-KEY-191 does not allow.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PersonaDocumentError {
    /// `keyRoles` binds a role other than `authenticator`.
    #[error("a persona DID's keyRoles binds `{0}`; it may bind only `authenticator`")]
    OtherRole(String),
    /// `keyRoles` is not an object of arrays of method ids.
    #[error("keyRoles is not a map from role to method ids")]
    MalformedKeyRoles,
    /// A key under `authenticator` is not in `authentication`.
    #[error("`{0}` is under keyRoles.authenticator but not in authentication")]
    AuthenticatorNotInAuthentication(String),
    /// The method is not published by the document.
    #[error("the document publishes no method `{0}`")]
    UnknownMethod(String),
}

/// How a verifier may use the method `method_id` (absolute) of a persona DID's
/// document (VTI-KEY-191).
pub fn persona_key_use(
    document: &Value,
    method_id: &str,
) -> Result<PersonaKeyUse, PersonaDocumentError> {
    let did = document.get("id").and_then(Value::as_str).unwrap_or("");
    let authenticators = match document.get("keyRoles") {
        None => Vec::new(),
        Some(Value::Object(roles)) => {
            if let Some(other) = roles.keys().find(|r| r.as_str() != "authenticator") {
                return Err(PersonaDocumentError::OtherRole(other.clone()));
            }
            match roles.get("authenticator") {
                None => Vec::new(),
                Some(Value::Array(ids)) => ids
                    .iter()
                    .map(|v| v.as_str().map(|s| absolute(did, s)))
                    .collect::<Option<Vec<_>>>()
                    .ok_or(PersonaDocumentError::MalformedKeyRoles)?,
                Some(_) => return Err(PersonaDocumentError::MalformedKeyRoles),
            }
        }
        Some(_) => return Err(PersonaDocumentError::MalformedKeyRoles),
    };
    if authenticators.iter().any(|a| a == method_id) {
        if !relationship_ids(document, did, "authentication").contains(&method_id.to_string()) {
            return Err(PersonaDocumentError::AuthenticatorNotInAuthentication(
                method_id.to_string(),
            ));
        }
        return Ok(PersonaKeyUse::Authenticator);
    }
    let rels: Vec<&'static str> = RELATIONSHIPS
        .iter()
        .copied()
        .filter(|rel| relationship_ids(document, did, rel).contains(&method_id.to_string()))
        .collect();
    let published = !rels.is_empty()
        || document
            .get("verificationMethod")
            .and_then(Value::as_array)
            .is_some_and(|vms| {
                vms.iter().any(|v| {
                    v.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| absolute(did, id) == method_id)
                })
            });
    if !published {
        return Err(PersonaDocumentError::UnknownMethod(method_id.to_string()));
    }
    Ok(PersonaKeyUse::ByRelationships(rels))
}
