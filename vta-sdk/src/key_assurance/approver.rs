//! Which of an approver's methods may sign its decision (VTI-KEY-089,
//! VTI-KEY-101, VTI-KEY-234).
//!
//! A sign-in grant (`auth/oob/grant`), a step-up approval
//! (`auth/step-up/approve-response`) and a task-consent decision
//! (`task-consent/decision`) are the approver's own decision, addressed to the
//! party that asked for it. VTI-KEY-089 makes them operational material: an
//! approver at key level 2 or 3 signs them with its `operational` key, never
//! an `attestation` key. VTI-KEY-234 binds the receiver to the same rule — it
//! accepts such a document from a level-2 or level-3 approver only under a
//! method bound to `operational` (VTI-KEY-101) — whatever version of the task
//! and whatever relationship the proof names. At level 2 `assertionMethod`
//! lists only `attestation` keys, so an approval of a version signed for
//! `assertionMethod` is refused from such an approver here: it can only ever
//! have been made by an `attestation` key.
//!
//! A document that binds key roles, or declares level 2 or 3, is judged by
//! role, never as level 1 because a member is missing (VTI-KEY-101): the
//! declaration is not taken on trust as a raise, but neither is its absence
//! taken as a waiver. A persona DID binds only `authenticator` (VTI-KEY-191),
//! and a method under `authenticator` — a passkey — signs no Data Integrity
//! proof at all (VTI-KEY-155; `auth/oob/grant/0.5` consumer item 2).
//!
//! What this cannot judge is whether a key *acts for* the approver — a
//! sign-in starter key, a console signing key, a session key. Those are
//! `did:key`s with no roles, and only the receiver records them
//! (VTI-KEY-235); it refuses them itself, before this check.

use serde_json::Value;

use super::{RoleSeparationError, absolute, read_declaration, separates_keys_by_role};

/// Why an approver's method may not sign its decision.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApproverMethodError {
    /// The approver binds key roles, or declares level 2 or 3, and the method
    /// is not bound to `operational` (VTI-KEY-089, VTI-KEY-101, VTI-KEY-234).
    #[error(
        "the approver separates its keys by role, and its decision is accepted only under a \
         method bound to `operational` (VTI-KEY-234)"
    )]
    NotOperational,
    /// The method is bound to `authenticator`: a passkey, which signs no Data
    /// Integrity proof (VTI-KEY-155).
    #[error("a method bound to `authenticator` signs no Data Integrity proof (VTI-KEY-155)")]
    Authenticator,
    /// The document's `keyRoles` or `keyAssurance` cannot be read, so the
    /// method's role cannot be judged.
    #[error("the approver's DID document has a malformed `{0}`")]
    Malformed(&'static str),
}

/// Check that `method_id` (absolute) of the approver whose current DID
/// document is `document` may sign the approver's own decision (see the
/// module documentation).
///
/// A document that binds no key roles and declares level 1 (or nothing) is a
/// level-1 identity: VTI-KEY-022 is the check there, and this returns `Ok`.
///
/// # Errors
/// [`ApproverMethodError`] naming the rule the method fails.
pub fn require_approver_method(
    document: &Value,
    method_id: &str,
) -> Result<(), ApproverMethodError> {
    let did = document.get("id").and_then(Value::as_str).unwrap_or("");
    read_declaration(document).map_err(|_| ApproverMethodError::Malformed("keyAssurance"))?;
    let roles = match document.get("keyRoles") {
        None => None,
        Some(Value::Object(roles)) => Some(roles),
        Some(_) => return Err(ApproverMethodError::Malformed("keyRoles")),
    };
    let role_ids = |role: &str| -> Result<Vec<String>, ApproverMethodError> {
        match roles.and_then(|r| r.get(role)) {
            None => Ok(Vec::new()),
            Some(Value::Array(entries)) => entries
                .iter()
                .map(|e| match e {
                    Value::String(s) => Some(absolute(did, s)),
                    Value::Object(o) => o
                        .get("id")
                        .and_then(Value::as_str)
                        .map(|s| absolute(did, s)),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .ok_or(ApproverMethodError::Malformed("keyRoles")),
            Some(_) => Err(ApproverMethodError::Malformed("keyRoles")),
        }
    };

    if role_ids("authenticator")?.iter().any(|id| id == method_id) {
        return Err(ApproverMethodError::Authenticator);
    }
    // A persona DID's `keyRoles` binds `authenticator` alone (VTI-KEY-191): it
    // separates nothing else, and its other methods are judged by their
    // relationships (VTI-KEY-022).
    let separates_by_role = separates_keys_by_role(document).map_err(|e| match e {
        RoleSeparationError::MalformedKeyRoles => ApproverMethodError::Malformed("keyRoles"),
        _ => ApproverMethodError::Malformed("keyAssurance"),
    })?;
    if !separates_by_role {
        return Ok(());
    }
    if role_ids("operational")?.iter().any(|id| id == method_id) {
        Ok(())
    } else {
        Err(ApproverMethodError::NotOperational)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:Qm:example.com:approver";

    fn level2() -> Value {
        json!({
            "id": DID,
            "keyAssurance": { "level": 2 },
            "authentication": ["#op-0"],
            "assertionMethod": ["#att-0"],
            "keyRoles": { "operational": ["#op-0"], "attestation": ["#att-0"] }
        })
    }

    #[test]
    fn a_level_2_approver_signs_only_with_its_operational_key() {
        let doc = level2();
        assert_eq!(
            require_approver_method(&doc, &format!("{DID}#op-0")),
            Ok(())
        );
        assert_eq!(
            require_approver_method(&doc, &format!("{DID}#att-0")),
            Err(ApproverMethodError::NotOperational)
        );
    }

    #[test]
    fn a_declared_level_without_roles_is_judged_by_role() {
        let doc = json!({ "id": DID, "keyAssurance": { "level": 2 }, "authentication": ["#k"] });
        assert_eq!(
            require_approver_method(&doc, &format!("{DID}#k")),
            Err(ApproverMethodError::NotOperational)
        );
    }

    #[test]
    fn a_level_1_approver_is_judged_by_relationship_alone() {
        let doc = json!({ "id": DID, "authentication": ["#key-0"], "assertionMethod": ["#key-0"] });
        assert_eq!(
            require_approver_method(&doc, &format!("{DID}#key-0")),
            Ok(())
        );
    }

    #[test]
    fn a_persona_passkey_never_signs_and_its_other_keys_do() {
        let doc = json!({
            "id": DID,
            "authentication": ["#key-0", "#passkey-1"],
            "keyRoles": { "authenticator": ["#passkey-1"] }
        });
        assert_eq!(
            require_approver_method(&doc, &format!("{DID}#key-0")),
            Ok(())
        );
        assert_eq!(
            require_approver_method(&doc, &format!("{DID}#passkey-1")),
            Err(ApproverMethodError::Authenticator)
        );
    }

    #[test]
    fn malformed_roles_are_refused_not_read_as_absent() {
        let doc = json!({ "id": DID, "keyRoles": ["#op-0"] });
        assert_eq!(
            require_approver_method(&doc, &format!("{DID}#op-0")),
            Err(ApproverMethodError::Malformed("keyRoles"))
        );
    }
}
