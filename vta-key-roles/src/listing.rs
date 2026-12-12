//! What `vta/dids/keys/list` answers about a key-role identity, read from its
//! verified history (CONVENTIONS §8, §11; key-roles plan, step 8).
//!
//! [`list`] is the **public projection**: only what the published history
//! already tells anyone who resolves the identity — each published key's
//! verification method, role, algorithm, public half, `active` or `revoked`
//! state with `compromisedSince`, the update keys the method reveals and the
//! commitments it publishes, and the version identifiers. It never states a
//! `pending`, `staged` or `retiring` key, a deadline, custody or a label
//! (CONVENTIONS §11): the custody projection is the caller's, which adds custody
//! records to these keys and nothing to what they say.
//!
//! Roles are read from `keyRoles` and never guessed (CONVENTIONS §3.1): the
//! latest version must pass [`check_key_role_identity`], and an earlier
//! version contributes a key to a role only where it passes too. A revoked
//! method the document still lists is always included (`keys/list` item 4),
//! under the role the history last bound it to; one the history never bound is
//! left out rather than given a role.
//!
//! The method's encoding of an update-key commitment (a did:webvh
//! `nextKeyHashes` entry) is the adapter's: a [`Version`] carries each update
//! key beside its commitment, so this module compares commitments and never
//! computes one.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use vta_sdk::key_assurance::read_declaration;
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};

use crate::identity::{KeyRoleIdentity, NotKeyRoleIdentity, check_key_role_identity};
use crate::registry::registration;
use crate::render::key_type_of_multikey;

/// One update key a version names, as its method reveals it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateKey {
    /// The public key, multibase-encoded as the method publishes it.
    pub public_key_multibase: String,
    /// The commitment that revealed it, in the method's own encoding (what a
    /// predecessor's next-key commitment names).
    pub commitment: String,
}

/// One version of an identifier, as the method adapter read it from a
/// **verified** history.
#[derive(Debug, Clone)]
pub struct Version<'a> {
    /// The method's version identifier.
    pub version_id: &'a str,
    /// The version's document.
    pub document: &'a Value,
    /// The update keys in force for the version, in the method's order.
    pub update_keys: Vec<UpdateKey>,
    /// The version's next-key commitments, in the method's order.
    pub next_key_hashes: Vec<String>,
}

/// A key's state as the public projection states it (CONVENTIONS §8, §11).
/// `pending`, `staged` and `retiring` are custody-only and never appear here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ListedState {
    /// Published and in its role.
    Active,
    /// Left its role on a planned change.
    Retired,
    /// Withdrawn for compromise (CONVENTIONS §9.1).
    Revoked,
    /// An update key the identifier has committed to and not yet revealed.
    Committed,
}

/// Which change authority an update key is (CONVENTIONS §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum UpdateKeyClass {
    /// The routine authority, held by the VTA.
    Routine,
    /// The recovery key, held by a recovery custodian (level 3).
    Recovery,
}

/// One key, as `IdentityRoleKey` states it in the public projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListedKey {
    /// `did#fragment`; absent for an `update` key (VTI-KEY-093).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_method: Option<String>,
    /// The role.
    pub role: IdentityKeyRole,
    /// The role's one relationship for a published role key; empty for
    /// `update`, `retired` and `revoked` keys.
    pub relationships: Vec<&'static str>,
    /// The algorithm.
    pub key_type: KeyType,
    /// The public half as published; absent for a `committed` update key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_multibase: Option<String>,
    /// A `committed` update key's commitment, in the method's encoding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commitment: Option<String>,
    /// The state.
    pub state: ListedState,
    /// The version that first published the key or its commitment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_in_version_id: Option<String>,
    /// The version that retired or revoked it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed_in_version_id: Option<String>,
    /// A `revoked` key's published `revoked` value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compromised_since: Option<String>,
    /// `update` keys only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_key_class: Option<UpdateKeyClass>,
}

/// One role, as `KeyRoleSummary` states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleListing {
    /// The role.
    pub role: IdentityKeyRole,
    /// The relationship it owns; empty for `update`.
    pub relationships: Vec<&'static str>,
    /// Its keys, in the order the document publishes them, ended keys after.
    pub keys: Vec<ListedKey>,
    /// `update` only: whether the latest version commits to a recovery key
    /// (CONVENTIONS §5.3), stated truthfully — `false` at level 2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_committed: Option<bool>,
}

/// Why a history cannot be listed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ListingError {
    /// The history has no version.
    #[error("the identifier's history has no version")]
    Empty,
    /// The latest version is not a key-role identity (CONVENTIONS §3.1).
    #[error("{0}")]
    NotKeyRoleIdentity(NotKeyRoleIdentity),
    /// A published key's algorithm could not be read: a document the identity
    /// check let through, with a key this build cannot name.
    #[error("the key `{0}` is not a Multikey of a registered algorithm")]
    UnreadableKey(String),
}

impl From<NotKeyRoleIdentity> for ListingError {
    fn from(e: NotKeyRoleIdentity) -> Self {
        Self::NotKeyRoleIdentity(e)
    }
}

/// The roles a request names, or every registered role in the registry's order
/// when it names none (`vta/dids/keys/list`: absent returns every role).
pub fn roles_asked(roles: Option<&[IdentityKeyRole]>) -> Vec<IdentityKeyRole> {
    match roles {
        Some(r) => {
            let mut out: Vec<IdentityKeyRole> = Vec::with_capacity(r.len());
            for role in r {
                if !out.contains(role) {
                    out.push(*role);
                }
            }
            out
        }
        None => crate::registry::ROLES.to_vec(),
    }
}

/// The public projection of `history`'s keys (oldest version first), one
/// [`RoleListing`] per role in `roles`, including roles with no keys.
///
/// `include_ended` adds `retired` keys; a `revoked` key the latest document
/// still lists is included either way. `committed_key_type` is the algorithm
/// the method profile fixes for its update keys, which a commitment does not
/// reveal.
pub fn list(
    history: &[Version<'_>],
    roles: &[IdentityKeyRole],
    include_ended: bool,
    committed_key_type: KeyType,
) -> Result<Vec<RoleListing>, ListingError> {
    let latest = history.last().ok_or(ListingError::Empty)?;
    let identity = check_key_role_identity(latest.document)?;
    // Each version's roles, where it is a key-role identity; a level-1 version
    // before a raise binds no key to a role.
    let identities: Vec<Option<KeyRoleIdentity>> = history
        .iter()
        .map(|v| check_key_role_identity(v.document).ok())
        .collect();
    let mut out = Vec::with_capacity(roles.len());
    for role in roles {
        let relationships: Vec<&'static str> = registration(*role)
            .and_then(|r| r.relationship_name())
            .into_iter()
            .collect();
        if *role == IdentityKeyRole::Update {
            out.push(RoleListing {
                role: *role,
                relationships: Vec::new(),
                keys: update_keys(history, include_ended, committed_key_type)?,
                recovery_committed: Some(recovery_committed(latest)),
            });
            continue;
        }
        out.push(RoleListing {
            role: *role,
            keys: role_keys(
                history,
                &identities,
                &identity,
                *role,
                &relationships,
                include_ended,
            )?,
            relationships,
            recovery_committed: None,
        });
    }
    Ok(out)
}

/// The verification method `id` as `document` defines it, in
/// `verificationMethod` or embedded in a relationship.
fn method<'a>(document: &'a Value, id: &str) -> Option<&'a serde_json::Map<String, Value>> {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let matches = |o: &&serde_json::Map<String, Value>| {
        o.get("id")
            .and_then(Value::as_str)
            .is_some_and(|m| m == id || (m.starts_with('#') && format!("{did}{m}") == id))
    };
    let mut candidates = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            crate::registry::RELATIONSHIPS
                .iter()
                .filter_map(|r| document.get(*r).and_then(Value::as_array))
                .flatten(),
        )
        .filter_map(Value::as_object);
    candidates.find(|o| matches(o))
}

fn multibase_of(document: &Value, id: &str) -> Result<(String, KeyType), ListingError> {
    let mb = method(document, id)
        .and_then(|m| m.get("publicKeyMultibase"))
        .and_then(Value::as_str)
        .ok_or_else(|| ListingError::UnreadableKey(id.to_string()))?;
    let key_type =
        key_type_of_multikey(mb).ok_or_else(|| ListingError::UnreadableKey(id.to_string()))?;
    Ok((mb.to_string(), key_type))
}

/// A role's published keys: those the latest version binds, in its order, then
/// those earlier versions bound and the latest does not.
fn role_keys(
    history: &[Version<'_>],
    identities: &[Option<KeyRoleIdentity>],
    latest: &KeyRoleIdentity,
    role: IdentityKeyRole,
    relationships: &[&'static str],
    include_ended: bool,
) -> Result<Vec<ListedKey>, ListingError> {
    let name = role.to_string();
    // Method id → (first version binding it, last version index binding it).
    let mut seen: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut order: Vec<&str> = Vec::new();
    for (i, identity) in identities.iter().enumerate() {
        let Some(identity) = identity else { continue };
        for id in identity.methods(&name) {
            seen.entry(id.as_str())
                .and_modify(|e| e.1 = i)
                .or_insert_with(|| {
                    order.push(id.as_str());
                    (i, i)
                });
        }
    }
    let last = history.len() - 1;
    let latest_doc = history[last].document;
    let mut keys = Vec::new();
    for id in latest.methods(&name) {
        let (mb, key_type) = multibase_of(latest_doc, id)?;
        let first = seen.get(id.as_str()).map(|e| e.0).unwrap_or(last);
        keys.push(ListedKey {
            verification_method: Some(id.clone()),
            role,
            relationships: relationships.to_vec(),
            key_type,
            public_key_multibase: Some(mb),
            commitment: None,
            state: ListedState::Active,
            published_in_version_id: Some(history[first].version_id.to_string()),
            removed_in_version_id: None,
            compromised_since: None,
            update_key_class: None,
        });
    }
    for id in order {
        if latest.methods(&name).iter().any(|m| m == id) {
            continue;
        }
        let (first, last_bound) = seen[id];
        let revoked = method(latest_doc, id)
            .and_then(|m| m.get("revoked"))
            .and_then(Value::as_str);
        if revoked.is_none() && !include_ended {
            continue;
        }
        // The key as the last version that bound it published it.
        let (mb, key_type) = multibase_of(history[last_bound].document, id)?;
        let removed_in = history
            .get(last_bound + 1)
            .map(|v| v.version_id.to_string());
        keys.push(ListedKey {
            verification_method: Some(id.to_string()),
            role,
            relationships: Vec::new(),
            key_type,
            public_key_multibase: Some(mb),
            commitment: None,
            state: if revoked.is_some() {
                ListedState::Revoked
            } else {
                ListedState::Retired
            },
            published_in_version_id: Some(history[first].version_id.to_string()),
            removed_in_version_id: removed_in,
            compromised_since: revoked.map(str::to_string),
            update_key_class: None,
        });
    }
    Ok(keys)
}

/// The commitments `version` declares as recovery commitments.
fn recovery_commitments(version: &Version<'_>) -> Vec<String> {
    read_declaration(version.document)
        .ok()
        .and_then(|d| d.recovery_commitment)
        .map(|c| c.commitments().into_iter().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Whether the version commits to a recovery key: it declares a recovery
/// commitment, and every commitment it names is among its next-key
/// commitments (CONVENTIONS §3.4.2, §5.3).
fn recovery_committed(version: &Version<'_>) -> bool {
    let named = recovery_commitments(version);
    !named.is_empty() && named.iter().all(|c| version.next_key_hashes.contains(c))
}

/// The `update` role: the update keys in force (`active`), the commitments
/// the latest version publishes (`committed`), and with `include_ended` the
/// update keys earlier versions revealed (`retired`).
fn update_keys(
    history: &[Version<'_>],
    include_ended: bool,
    committed_key_type: KeyType,
) -> Result<Vec<ListedKey>, ListingError> {
    let last = history.len() - 1;
    let latest = &history[last];
    let mut keys = Vec::new();
    // A key revealed by a version is a recovery key where the version before
    // it named that key's commitment as its recovery commitment.
    let class_at = |i: usize, key: &UpdateKey| {
        let recovery = i > 0 && recovery_commitments(&history[i - 1]).contains(&key.commitment);
        if recovery {
            UpdateKeyClass::Recovery
        } else {
            UpdateKeyClass::Routine
        }
    };
    let first_revealing = |key: &UpdateKey| {
        history
            .iter()
            .position(|v| {
                v.update_keys
                    .iter()
                    .any(|k| k.public_key_multibase == key.public_key_multibase)
            })
            .unwrap_or(last)
    };
    let read_type = |mb: &str| {
        key_type_of_multikey(mb).ok_or_else(|| ListingError::UnreadableKey(mb.to_string()))
    };
    for key in &latest.update_keys {
        let first = first_revealing(key);
        keys.push(ListedKey {
            verification_method: None,
            role: IdentityKeyRole::Update,
            relationships: Vec::new(),
            key_type: read_type(&key.public_key_multibase)?,
            public_key_multibase: Some(key.public_key_multibase.clone()),
            commitment: None,
            state: ListedState::Active,
            published_in_version_id: Some(history[first].version_id.to_string()),
            removed_in_version_id: None,
            compromised_since: None,
            update_key_class: Some(class_at(first, key)),
        });
    }
    let recovery = recovery_commitments(latest);
    for hash in &latest.next_key_hashes {
        let first = history
            .iter()
            .position(|v| v.next_key_hashes.contains(hash))
            .unwrap_or(last);
        keys.push(ListedKey {
            verification_method: None,
            role: IdentityKeyRole::Update,
            relationships: Vec::new(),
            key_type: committed_key_type,
            public_key_multibase: None,
            commitment: Some(hash.clone()),
            state: ListedState::Committed,
            published_in_version_id: Some(history[first].version_id.to_string()),
            removed_in_version_id: None,
            compromised_since: None,
            update_key_class: Some(if recovery.contains(hash) {
                UpdateKeyClass::Recovery
            } else {
                UpdateKeyClass::Routine
            }),
        });
    }
    if include_ended {
        let mut done: Vec<&str> = latest
            .update_keys
            .iter()
            .map(|k| k.public_key_multibase.as_str())
            .collect();
        for (i, version) in history.iter().enumerate().take(last) {
            for key in &version.update_keys {
                if done.contains(&key.public_key_multibase.as_str()) {
                    continue;
                }
                done.push(key.public_key_multibase.as_str());
                let last_in_force = history
                    .iter()
                    .rposition(|v| {
                        v.update_keys
                            .iter()
                            .any(|k| k.public_key_multibase == key.public_key_multibase)
                    })
                    .unwrap_or(i);
                keys.push(ListedKey {
                    verification_method: None,
                    role: IdentityKeyRole::Update,
                    relationships: Vec::new(),
                    key_type: read_type(&key.public_key_multibase)?,
                    public_key_multibase: Some(key.public_key_multibase.clone()),
                    commitment: None,
                    state: ListedState::Retired,
                    published_in_version_id: Some(version.version_id.to_string()),
                    removed_in_version_id: history
                        .get(last_in_force + 1)
                        .map(|v| v.version_id.to_string()),
                    compromised_since: None,
                    update_key_class: Some(class_at(i, key)),
                });
            }
        }
    }
    Ok(keys)
}

/// What kind of change a [`RotationRecord`] is (`KeyChangeKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ChangeKind {
    /// Keys left the role and others joined it, on the operator's schedule.
    Planned,
    /// A key was revoked (CONVENTIONS §9.1).
    Compromise,
    /// Keys joined the role and none left it.
    Addition,
    /// The update authority moved to the committed recovery key.
    Recovery,
}

/// Where a [`RotationRecord`] is (`KeyChangeState`). A change read from the
/// history is published, so it is `completed`; the custody projection adds
/// the plans still awaiting their approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ChangeState {
    /// Published.
    Completed,
}

/// One change to a role's key set as the history shows it
/// (`KeyChangeRecord`, public projection: kind, state and version
/// identifiers, and the keys that left and joined — CONVENTIONS §11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RotationRecord {
    /// `<versionId>/<role>`: a version changes a role at most once.
    pub rotation_id: String,
    /// The role.
    pub role: IdentityKeyRole,
    /// The kind of change.
    pub kind: ChangeKind,
    /// Its state.
    pub state: ChangeState,
    /// The version that published it.
    pub started_in_version_id: String,
    /// The version that completed it: the same, as nothing read from the
    /// history is staged.
    pub ended_in_version_id: String,
    /// The verification methods (for `update`, public keys) leaving the role.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub predecessors: Vec<String>,
    /// The verification methods (for `update`, public keys) entering it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub successors: Vec<String>,
}

/// Keys in `after` and not in `before`, in `after`'s order.
fn entering(before: &[String], after: &[String]) -> Vec<String> {
    after
        .iter()
        .filter(|k| !before.contains(k))
        .cloned()
        .collect()
}

/// The changes `history` (oldest first) made to `roles`, newest first: one
/// record per version and role whose keys moved. The creating version moves
/// nothing: it is where every key starts. A version before a raise binds no
/// role, so the raise reads as additions to every role it fills.
pub fn rotations(history: &[Version<'_>], roles: &[IdentityKeyRole]) -> Vec<RotationRecord> {
    let identities: Vec<Option<KeyRoleIdentity>> = history
        .iter()
        .map(|v| check_key_role_identity(v.document).ok())
        .collect();
    let mut out = Vec::new();
    for i in 1..history.len() {
        let version = &history[i];
        let record = |role, kind, predecessors, successors| RotationRecord {
            rotation_id: format!("{}/{role}", version.version_id),
            role,
            kind,
            state: ChangeState::Completed,
            started_in_version_id: version.version_id.to_string(),
            ended_in_version_id: version.version_id.to_string(),
            predecessors,
            successors,
        };
        for role in roles {
            if *role == IdentityKeyRole::Update {
                let keys = |v: &Version<'_>| -> Vec<String> {
                    v.update_keys
                        .iter()
                        .map(|k| k.public_key_multibase.clone())
                        .collect()
                };
                let (before, after) = (keys(&history[i - 1]), keys(version));
                let successors = entering(&before, &after);
                if successors.is_empty() {
                    continue;
                }
                let predecessors = entering(&after, &before);
                let recovery = recovery_commitments(&history[i - 1]);
                let kind = if version.update_keys.iter().any(|k| {
                    successors.contains(&k.public_key_multibase) && recovery.contains(&k.commitment)
                }) {
                    ChangeKind::Recovery
                } else {
                    ChangeKind::Planned
                };
                out.push(record(*role, kind, predecessors, successors));
                continue;
            }
            let name = role.to_string();
            let methods = |identity: &Option<KeyRoleIdentity>| -> Vec<String> {
                identity
                    .as_ref()
                    .map(|i| i.methods(&name).to_vec())
                    .unwrap_or_default()
            };
            let (before, after) = (methods(&identities[i - 1]), methods(&identities[i]));
            let successors = entering(&before, &after);
            let predecessors = entering(&after, &before);
            if successors.is_empty() && predecessors.is_empty() {
                continue;
            }
            let revoked = predecessors
                .iter()
                .any(|id| method(version.document, id).is_some_and(|m| m.contains_key("revoked")));
            let kind = if revoked {
                ChangeKind::Compromise
            } else if predecessors.is_empty() {
                ChangeKind::Addition
            } else {
                ChangeKind::Planned
            };
            out.push(record(*role, kind, predecessors, successors));
        }
    }
    out.reverse();
    out
}

#[cfg(test)]
#[path = "listing_tests.rs"]
mod tests;
