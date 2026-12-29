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
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use crate::identity::{KeyRoleIdentity, NotKeyRoleIdentity, check_key_role_identity};
use crate::registry::registration;
use crate::render::key_type_of_multikey;
use crate::rotate::{KeySchedule, ScheduleSide};
use crate::rotation_record::{KeyRotationRecord, RotationEnd};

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
    /// A time (Unix seconds) no date can state.
    #[error("the time {0} is out of range")]
    TimeOutOfRange(i64),
    /// Not one `versionTime` per version.
    #[error("{times} version times for {versions} versions")]
    VersionTimesMisaligned {
        /// Versions in the history.
        versions: usize,
        /// Times given.
        times: usize,
    },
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

/// Where a change is (`KeyChangeState`). A change read from the history alone
/// is published, so it is `completed`; a planned rotation read from the
/// VTA's schedules ([`planned_rotations`], custody projection only) is
/// `staged`, `overlapping`, `completed` or `aborted`; the custody projection
/// adds the plans still awaiting their approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ChangeState {
    /// Published, and every predecessor retired or any overlap it began
    /// ended.
    Completed,
    /// A planned rotation's successor is published and not yet used.
    Staged,
    /// A planned rotation's successor is the key in use; its predecessor is
    /// `retiring`, still published.
    Overlapping,
    /// A planned rotation's successor left the role instead of its
    /// predecessor before the overlap ended, or a revocation superseded the
    /// rotation.
    Aborted,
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

/// One planned rotation (`keys/rotate`) as the VTA records it
/// (`KeyChangeRecord`, **custody projection only**: CONVENTIONS §11 keeps
/// deadlines and the `staged` / `retiring` distinction out of the public
/// projection, and `staged` / `overlapping` would state it).
///
/// Read from the rotation's durable record ([`KeyRotationRecord`], step 10f)
/// where the VTA holds one, and otherwise from the `role_schedule:` rows the
/// activation of the phase-1 entry wrote ([`KeySchedule`], one per key on
/// either side); with the verified history (each version's `versionTime`)
/// and the clock for a rotation the record does not show ended. The record
/// gives the exact `startedAt` and, once closed, the exact end; the rows give
/// no publication time, so a rotation read from them has no `startedAt`.
/// Nothing is stated that neither records: no `reason` (never stored), no
/// `approvals` (the plan that held them is gone once applied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PlannedRotation {
    /// The rotation's plan, as `keys/rotate` answered it.
    pub rotation_id: String,
    /// The role.
    pub role: IdentityKeyRole,
    /// Always [`ChangeKind::Planned`].
    pub kind: ChangeKind,
    /// Its state when it was read.
    pub state: ChangeState,
    /// When the successors were published, RFC 3339: the phase-1 entry's
    /// `versionTime`, which only the rotation's record keeps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// The version that published the successors.
    pub started_in_version_id: String,
    /// The version that ended it (`completed` or `aborted`), where the record
    /// or the history shows one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_in_version_id: Option<String>,
    /// When it ended, RFC 3339: the ending version's `versionTime`, or
    /// `overlapUntil` for a rotation completed by its overlap ending.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<String>,
    /// The phase-1 entry's cache horizon (CONVENTIONS §10.1), RFC 3339.
    pub cache_horizon_at: String,
    /// The switch, RFC 3339.
    pub activates_at: String,
    /// The end of the overlap, RFC 3339.
    pub overlap_until: String,
    /// Whether the VTA retires the predecessors itself at `overlapUntil`.
    pub auto_retire: bool,
    /// The administrator whose request started it; absent on rows an
    /// earlier build wrote, which recorded none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<String>,
    /// The verification methods leaving the role.
    pub predecessors: Vec<String>,
    /// The verification methods entering it.
    pub successors: Vec<String>,
    /// Whether its end was read from its closed record, which names the
    /// entry that ended it exactly ([`Self::absorbs`]).
    #[serde(skip)]
    recorded_end: bool,
}

impl PlannedRotation {
    /// Whether `record` — a change [`rotations`] read from the history — is
    /// this rotation's phase-1 entry for its role: the addition, at the
    /// version the rotation started in, of keys that are all its successors.
    /// The custody projection states the rotation in its place.
    pub fn supersedes(&self, record: &RotationRecord) -> bool {
        record.role == self.role
            && record.started_in_version_id == self.started_in_version_id
            && record.kind == ChangeKind::Addition
            && !record.successors.is_empty()
            && record
                .successors
                .iter()
                .all(|s| self.successors.contains(s))
    }

    /// Whether `record` — a change [`rotations`] read from the history — is
    /// the retirement that ended this rotation, as its closed record names
    /// it: at the ending version, in its role, a planned change that only
    /// takes keys of the rotation out. The custody projection states the
    /// ended rotation as one record, so this one is not stated beside it.
    /// Never a revocation for compromise (`kind: compromise`), which stays
    /// its own record (VTI-KEY-120), and never for an end read from the
    /// history, whose ending version may not be the first to show it.
    pub fn absorbs(&self, record: &RotationRecord) -> bool {
        self.recorded_end
            && record.role == self.role
            && self.ended_in_version_id.as_deref() == Some(record.started_in_version_id.as_str())
            && record.kind == ChangeKind::Planned
            && record.successors.is_empty()
            && !record.predecessors.is_empty()
            && record
                .predecessors
                .iter()
                .all(|p| self.predecessors.contains(p) || self.successors.contains(p))
    }
}

fn rfc3339(secs: i64) -> Result<String, ListingError> {
    crate::time_fmt::unix_rfc3339_secs(secs).ok_or(ListingError::TimeOutOfRange(secs))
}

/// What one version shows of a planned rotation's keys: its successors all
/// still in the role, a predecessor revoked, every predecessor out of it.
struct Sides {
    successor_left: bool,
    predecessor_revoked: bool,
    predecessors_left: bool,
}

fn sides(
    identity: &KeyRoleIdentity,
    document: &Value,
    role: &str,
    predecessors: &[String],
    successors: &[String],
) -> Sides {
    let in_role = |id: &String| identity.methods(role).contains(id);
    Sides {
        successor_left: !successors.iter().all(in_role),
        predecessor_revoked: predecessors
            .iter()
            .any(|id| method(document, id).is_some_and(|m| m.contains_key("revoked"))),
        predecessors_left: !predecessors.iter().any(in_role),
    }
}

/// How a planned rotation ended: its state, the version that ended it where
/// one did, and when.
struct Ending {
    state: ChangeState,
    version: Option<usize>,
    at: i64,
}

/// What a planned rotation is, whichever of its record or its schedule rows
/// it was read from.
struct Basis<'a> {
    rotation_id: &'a str,
    role: &'a str,
    started_in_version_id: &'a str,
    started_at: Option<i64>,
    cache_horizon_at: i64,
    switch_at: i64,
    overlap_until: i64,
    auto_retire: bool,
    initiated_by: Option<&'a String>,
    predecessors: Vec<String>,
    successors: Vec<String>,
    ended: Option<&'a RotationEnd>,
}

/// Where the history (oldest first, each version at its `versionTime`) shows
/// the rotation ended, reading only `candidates` — the versions after its
/// start — and skipping any that is not a key-role identity, which shows no
/// key in any role and so nothing about this rotation (CONVENTIONS §3.1).
///
/// `KeyChangeState` decides it:
/// - **`aborted`** — "the successor was retired instead of the predecessor,
///   or a revocation superseded the change": a successor leaving the role,
///   or a predecessor revoked, in a version before `overlapUntil`. A
///   successor that leaves at or after `overlapUntil` was the key in use
///   for the whole overlap and was replaced later (a second rotation of the
///   role, which `rotationInProgress` admits only after `overlapUntil`); it
///   ends nothing of this rotation.
/// - **`completed`** — "every predecessor retired, or the change is
///   published and any overlap it began has ended": every predecessor out of
///   the role in a version before `overlapUntil` (ended there and then), or
///   `overlapUntil` reached (ended then; the version that removed the
///   predecessors, if one has, is named).
fn ending(
    history: &[Version<'_>],
    identities: &[Option<KeyRoleIdentity>],
    times: &[i64],
    candidates: std::ops::Range<usize>,
    basis: &Basis<'_>,
    now: i64,
) -> Option<Ending> {
    let mut overlap_ended = false;
    for i in candidates {
        let Some(identity) = identities[i].as_ref() else {
            continue;
        };
        let s = sides(
            identity,
            history[i].document,
            basis.role,
            &basis.predecessors,
            &basis.successors,
        );
        if times[i] < basis.overlap_until {
            if s.successor_left || s.predecessor_revoked {
                return Some(Ending {
                    state: ChangeState::Aborted,
                    version: Some(i),
                    at: times[i],
                });
            }
            if s.predecessors_left {
                return Some(Ending {
                    state: ChangeState::Completed,
                    version: Some(i),
                    at: times[i],
                });
            }
            continue;
        }
        overlap_ended = true;
        if s.predecessors_left {
            return Some(Ending {
                state: ChangeState::Completed,
                version: Some(i),
                at: basis.overlap_until,
            });
        }
    }
    (overlap_ended || now >= basis.overlap_until).then_some(Ending {
        state: ChangeState::Completed,
        version: None,
        at: basis.overlap_until,
    })
}

/// [`planned_rotations_recorded`] with no rotation records: every rotation
/// read from its schedule rows.
pub fn planned_rotations(
    history: &[Version<'_>],
    version_times: &[i64],
    roles: &[IdentityKeyRole],
    schedules: &[KeySchedule],
    now: i64,
) -> Result<Vec<PlannedRotation>, ListingError> {
    planned_rotations_recorded(history, version_times, roles, schedules, &[], now)
}

/// The planned rotations of `roles` that `records` — the identity's
/// rotation records (step 10f) — and `schedules` — the `role_schedule:` rows
/// of its own keys — record, newest first, each read against `history`
/// (oldest first; `version_times[i]` is `history[i]`'s `versionTime`, Unix
/// seconds) at `now`.
///
/// **A record wins.** A rotation with a record is read from it alone, its
/// rows ignored: its keys, times and `startedAt`, and, once it is closed,
/// its exact end ([`RotationEnd::state`], [`RotationEnd::ended_at`], the
/// ending version). A record still open is read as rows are.
///
/// **Rows are the fallback** for a rotation with no record — one a VTA
/// activated before it kept records. A rotation's rows are written by one
/// activation from one request, so they carry the same version and times;
/// the row of the lowest key id is read. The rows of a rotation do not all go
/// when it ends (`end_schedules` keeps a predecessor's row past an abort
/// after the switch, and any row whose key stays active), so the state is
/// read from the history and the clock, as [`ending`] says; while it has not
/// ended, `staged` before the switch and `overlapping` from it. A rotation
/// with neither record nor row left is not stated here: the history reads it
/// as its addition and its retirement.
///
/// A row no version published yet ([`KeySchedule::is_unpublished`]) is no
/// change of the identity: `vta/dids/changes/list` shows what it belongs to.
///
/// Refused: `version_times` not one per version, or a time no date can
/// state — never stated as some other date.
pub fn planned_rotations_recorded(
    history: &[Version<'_>],
    version_times: &[i64],
    roles: &[IdentityKeyRole],
    schedules: &[KeySchedule],
    records: &[KeyRotationRecord],
    now: i64,
) -> Result<Vec<PlannedRotation>, ListingError> {
    if version_times.len() != history.len() {
        return Err(ListingError::VersionTimesMisaligned {
            versions: history.len(),
            times: version_times.len(),
        });
    }
    let identities: Vec<Option<KeyRoleIdentity>> = history
        .iter()
        .map(|v| check_key_role_identity(v.document).ok())
        .collect();
    let mut bases: Vec<Basis<'_>> = Vec::new();
    for r in records {
        if bases.iter().any(|b| b.rotation_id == r.rotation_id) {
            continue;
        }
        bases.push(Basis {
            rotation_id: &r.rotation_id,
            role: &r.role,
            started_in_version_id: &r.started_in_version_id,
            started_at: r.started_at,
            cache_horizon_at: r.cache_horizon_at,
            switch_at: r.switch_at,
            overlap_until: r.overlap_until,
            auto_retire: r.auto_retire,
            initiated_by: r.initiated_by.as_ref(),
            predecessors: r.predecessors.clone(),
            successors: r.successors.clone(),
            ended: r.ended.as_ref(),
        });
    }
    let mut rows: Vec<&KeySchedule> = schedules
        .iter()
        .filter(|row| {
            !row.is_unpublished() && !records.iter().any(|r| r.rotation_id == row.rotation_id)
        })
        .collect();
    rows.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let mut by_rotation: BTreeMap<&str, Vec<&KeySchedule>> = BTreeMap::new();
    for row in rows {
        by_rotation.entry(&row.rotation_id).or_default().push(row);
    }
    for (rotation_id, rows) in by_rotation {
        let first = rows[0];
        let (mut predecessors, mut successors) = (Vec::new(), Vec::new());
        for row in &rows {
            let (p, s) = match row.side {
                ScheduleSide::Predecessor => (&row.key_id, &row.counterpart),
                ScheduleSide::Successor => (&row.counterpart, &row.key_id),
            };
            if !predecessors.contains(p) {
                predecessors.push(p.clone());
            }
            if !successors.contains(s) {
                successors.push(s.clone());
            }
        }
        bases.push(Basis {
            rotation_id,
            role: &first.role,
            started_in_version_id: &first.started_in_version_id,
            started_at: None,
            cache_horizon_at: first.cache_horizon_at,
            switch_at: first.switch_at,
            overlap_until: first.overlap_until,
            auto_retire: first.auto_retire,
            initiated_by: first.initiated_by.as_ref(),
            predecessors,
            successors,
            ended: None,
        });
    }
    let mut out: Vec<(Option<usize>, PlannedRotation)> = Vec::new();
    for basis in bases {
        let Some(role) = roles.iter().find(|r| r.to_string() == basis.role) else {
            continue;
        };
        let start = history
            .iter()
            .position(|v| v.version_id == basis.started_in_version_id);
        let (state, ended_in_version_id, ended_at) = match basis.ended {
            // The record names the end exactly.
            Some(end) => (
                end.state(basis.overlap_until),
                end.in_version_id.clone(),
                Some(rfc3339(end.ended_at(basis.overlap_until))?),
            ),
            None => {
                // The versions after the start; with no start in the history,
                // the latest alone, and no version named for an end read from
                // it (it may not be the first to show it).
                let candidates = match start {
                    Some(start) => start + 1..history.len(),
                    None => history.len().saturating_sub(1)..history.len(),
                };
                match ending(history, &identities, version_times, candidates, &basis, now) {
                    Some(e) => (
                        e.state,
                        e.version
                            .filter(|_| start.is_some())
                            .map(|i| history[i].version_id.to_string()),
                        Some(rfc3339(e.at)?),
                    ),
                    None if now < basis.switch_at => (ChangeState::Staged, None, None),
                    None => (ChangeState::Overlapping, None, None),
                }
            }
        };
        out.push((
            start,
            PlannedRotation {
                rotation_id: basis.rotation_id.to_string(),
                role: *role,
                kind: ChangeKind::Planned,
                state,
                started_at: basis.started_at.map(rfc3339).transpose()?,
                started_in_version_id: basis.started_in_version_id.to_string(),
                ended_in_version_id,
                ended_at,
                cache_horizon_at: rfc3339(basis.cache_horizon_at)?,
                activates_at: rfc3339(basis.switch_at)?,
                overlap_until: rfc3339(basis.overlap_until)?,
                auto_retire: basis.auto_retire,
                initiated_by: basis.initiated_by.cloned(),
                predecessors: basis.predecessors,
                successors: basis.successors,
                recorded_end: basis.ended.is_some(),
            },
        ));
    }
    // Newest first, by the version that started each; one whose start the
    // history does not hold first of all.
    out.sort_by(|(a, x), (b, y)| {
        b.unwrap_or(usize::MAX)
            .cmp(&a.unwrap_or(usize::MAX))
            .then_with(|| x.rotation_id.cmp(&y.rotation_id))
    });
    Ok(out.into_iter().map(|(_, r)| r).collect())
}

#[cfg(test)]
#[path = "listing_tests.rs"]
mod tests;
