//! What `vta/dids/update` may change in a key-role identity's document — the
//! pure half (`vta/dids/update/1.2`, *Conformance* items 1 and 2; CONVENTIONS
//! §2.1, §15).
//!
//! An update changes everything but keys: services, `alsoKnownAs`, the method's
//! own parameters. The members that say which keys the identity has and what
//! each may do — `verificationMethod`, the five verification relationships,
//! `keyRoles` and `keyAssurance` — change only through the key-role tasks,
//! whose authority and approval rules are stricter (anyone allowed to add a
//! service endpoint could otherwise add a key to `assertionMethod`), and the
//! level only through `vta/dids/upgrade`. [`check_non_key_change`] holds a
//! proposed document to that, naming every member it would change.
//!
//! The JSON-LD terms the renderer adds for those members (`keyRoles`,
//! `keyAssurance`, and the Multikey context that defines CID `revoked`) are
//! part of them: a document that kept `keyRoles` but dropped its term would
//! leave the member undefined to a JSON-LD processor, so dropping a term is
//! changing the member it defines.
//!
//! What this module does not decide is the method's own: whether a document is
//! written by the controller at all (`vta/dids/update:documentNotWritable`),
//! and which `methodParameters` the profile admits
//! ([`crate::MethodProfile::validate_update_parameters`]).

use serde_json::Value;

use crate::render::{MULTIKEY_CONTEXT, key_assurance_term, key_roles_term};

/// `vta/dids/update:keyMembersManaged`.
pub const KEY_MEMBERS_MANAGED: &str = "vta/dids/update:keyMembersManaged";

/// `vta/dids/update:documentNotWritable`.
pub const DOCUMENT_NOT_WRITABLE: &str = "vta/dids/update:documentNotWritable";

/// The members a `vta/dids/update` document must carry unchanged.
pub const KEY_MEMBERS: [&str; 8] = [
    "verificationMethod",
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
    "keyRoles",
    "keyAssurance",
];

/// A proposed document changes members only the key-role tasks change.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the document changes {}: keys change only through the key-role tasks \
     (vta/dids/keys/*), the level only through vta/dids/upgrade, and the posture only \
     through vta/dids/posture/set",
    changed.join(", ")
)]
pub struct KeyMembersManaged {
    /// Every member it changes, in [`KEY_MEMBERS`] order, then `@context`
    /// when it drops a term one of them needs.
    pub changed: Vec<String>,
}

impl KeyMembersManaged {
    /// The wire error code.
    pub fn code(&self) -> &'static str {
        KEY_MEMBERS_MANAGED
    }
}

/// Whether `proposed` changes only what `vta/dids/update` may change of
/// `current` (`vta/dids/update/1.2` item 2). A member absent from both is
/// unchanged; a member present in one and absent from the other, or present
/// in both with different values, is changed. Nothing is normalised: a
/// relationship that names the same method by a relative identifier instead of
/// an absolute one is a change, because a verifier comparing them does not
/// normalise either.
pub fn check_non_key_change(current: &Value, proposed: &Value) -> Result<(), KeyMembersManaged> {
    let mut changed: Vec<String> = KEY_MEMBERS
        .iter()
        .filter(|m| current.get(**m) != proposed.get(**m))
        .map(|m| (*m).to_string())
        .collect();
    // The declared posture is written only by vta/dids/posture/set, in the
    // version that holds its full suite (CONVENTIONS §21.1 item 2).
    if current.get("cryptoPosture") != proposed.get("cryptoPosture") {
        changed.push("cryptoPosture".to_string());
    }
    let terms = [
        Value::String(MULTIKEY_CONTEXT.to_string()),
        serde_json::json!({ "keyRoles": key_roles_term() }),
        serde_json::json!({ "keyAssurance": key_assurance_term() }),
    ];
    let held = |doc: &Value, term: &Value| -> bool { context_holds(doc, term) };
    if terms.iter().any(|t| held(current, t) && !held(proposed, t)) {
        changed.push("@context".to_string());
    }
    if changed.is_empty() {
        Ok(())
    } else {
        Err(KeyMembersManaged { changed })
    }
}

/// Whether `doc`'s `@context` carries `term`: a context URI as an entry, or a
/// term definition in any object entry.
fn context_holds(doc: &Value, term: &Value) -> bool {
    let entries: Vec<&Value> = match doc.get("@context") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v) => vec![v],
        None => Vec::new(),
    };
    match term {
        Value::String(_) => entries.contains(&term),
        Value::Object(defs) => defs.iter().all(|(name, def)| {
            entries
                .iter()
                .any(|e| e.get(name).is_some_and(|d| d == def))
        }),
        _ => false,
    }
}

#[cfg(test)]
#[path = "update_tests.rs"]
mod tests;
