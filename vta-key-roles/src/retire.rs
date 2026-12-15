//! Retiring a key of a key-role identity on schedule — the pure half of
//! `vta/dids/keys/retire` (VTI-KEY-120, VTI-KEY-122, VTI-KEY-125; CONVENTIONS
//! §8, §9.1, §10.2, §10.3).
//!
//! A retirement takes one sound key out of its role: the method leaves its
//! relationship, `keyRoles` and `verificationMethod`, and `revoked` is never
//! set on it, because a verifier reading `revoked` refuses what the key signed
//! (§9.1). It is one of three things, decided from the key's place in a
//! planned rotation ([`decide`]):
//!
//! - **completing** a rotation — the key is its predecessor. Never before the
//!   successor has switched in, which is never before the publishing change's
//!   cache horizon (`vta/dids/keys/retire:notYetActive`, §10.2: a VTA "MUST NOT
//!   end a planned overlap by any means before the horizon has passed and the
//!   successor has switched");
//! - **aborting** one — the key is its successor (§10.2: "MAY abort at any
//!   phase before retirement by retiring the successor");
//! - **plain** — a key `keys/add` added, or one no rotation holds.
//!
//! In every case the role must keep a key in use (`vta/dids:wouldEmptyRole`),
//! which the caller counts ([`would_empty`]) from what the VTA uses at the
//! moment: a successor retired after the switch leaves its predecessor
//! `retiring`, which signs nothing again (VTI-KEY-122), so it does not count.

use serde_json::Value;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_4::{IdentityKeyRole, KeyType};

use crate::add::{AddKeyError, held_keys};
use crate::identity::check_key_role_identity;
use crate::render::{Assurance, RenderError, drop_pq_accept_if_last_ml_kem, fragment_for, render};
use crate::rotate::{KeySchedule, ScheduleSide};

/// `vta/dids:wouldEmptyRole` (CONVENTIONS §17): retiring the key would leave
/// its role with no active key.
pub const WOULD_EMPTY_ROLE: &str = "vta/dids:wouldEmptyRole";

/// `vta/dids/keys/retire:notYetActive`: retiring the predecessor now would end
/// a planned overlap before the cache horizon has passed and the successor has
/// switched in (CONVENTIONS §10.2).
pub const NOT_YET_ACTIVE: &str = "vta/dids/keys/retire:notYetActive";

/// Why a key cannot be retired.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RetireError {
    /// `update` keys move by rotation and `authenticator` keys by the passkey
    /// ceremony; neither is retired here (`vta/dids:notApplicableToRole`).
    #[error("{0}")]
    NotApplicableToRole(String),
    /// The key is not a published key of the identity, not in the stated
    /// role, or not in the named rotation (`vta/dids:keyNotFound`).
    #[error("{0}")]
    KeyNotFound(String),
    /// The predecessor of a rotation whose successor has not switched in
    /// (`vta/dids/keys/retire:notYetActive`).
    #[error("{0}")]
    NotYetActive(String),
    /// The role would be left with no key in use (`vta/dids:wouldEmptyRole`).
    #[error("{0}")]
    WouldEmptyRole(String),
    /// The document half: a document this VTA did not render, a level other
    /// than 2.
    #[error(transparent)]
    Add(#[from] AddKeyError),
}

impl From<RenderError> for RetireError {
    fn from(e: RenderError) -> Self {
        Self::Add(AddKeyError::Render(e))
    }
}

impl RetireError {
    /// The family error code, where the refusal has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NotApplicableToRole(_) => Some(crate::role_keys::NOT_APPLICABLE_TO_ROLE),
            Self::KeyNotFound(_) => Some(crate::rotate::KEY_NOT_FOUND),
            Self::NotYetActive(_) => Some(NOT_YET_ACTIVE),
            Self::WouldEmptyRole(_) => Some(WOULD_EMPTY_ROLE),
            Self::Add(e) => e.code(),
        }
    }
}

/// Whether `keys/retire` retires keys of `role`: `attestation`, `operational`
/// and `messaging`. `update` keys move by rotation and `authenticator` keys by
/// the passkey ceremony (`vta/dids/keys/retire/1.2`, *Conformance* item 1).
pub fn retirable(role: IdentityKeyRole) -> Result<(), RetireError> {
    match role {
        IdentityKeyRole::Attestation
        | IdentityKeyRole::Operational
        | IdentityKeyRole::Messaging => Ok(()),
        IdentityKeyRole::Update => Err(RetireError::NotApplicableToRole(
            "`update` keys are not retired: the authority moves by rotation".into(),
        )),
        other => Err(RetireError::NotApplicableToRole(format!(
            "`{other}` keys are not retired here: a person removes a passkey by the passkey \
             ceremony"
        ))),
    }
}

/// One published key of a role, as a retirement names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedRoleKey {
    /// Its verification method's absolute identifier (its key record id).
    pub verification_method: String,
    /// Its role.
    pub role: IdentityKeyRole,
    /// Its algorithm.
    pub key_type: KeyType,
    /// Its public half, exactly as the document publishes it.
    pub public_key_multibase: String,
}

/// `vm` (absolute, or `#fragment` relative to the document's `id`) resolved
/// against `document`.
pub(crate) fn absolute(document: &Value, vm: &str) -> Option<String> {
    let did = document.get("id").and_then(Value::as_str)?;
    Some(if vm.starts_with('#') {
        format!("{did}{vm}")
    } else {
        vm.to_string()
    })
}

/// The key `vm` names, if it is a key `document` binds to a role. A revoked
/// method (kept in `verificationMethod` with `revoked`, §9.1) is in no role,
/// and is not one.
pub fn published_key(document: &Value, vm: &str) -> Result<Option<PublishedRoleKey>, RetireError> {
    let Some(wanted) = absolute(document, vm) else {
        return Err(RenderError::NotADocument.into());
    };
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(RenderError::NotADocument)?;
    let (keys, _) = held_keys(document)?;
    for key in keys {
        let id = format!("{did}#{}", fragment_for(key.key_type, &key.public_key)?);
        if id != wanted {
            continue;
        }
        let multibase = document
            .get("verificationMethod")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|m| {
                m.get("id")
                    .and_then(Value::as_str)
                    .and_then(|i| absolute(document, i))
                    == Some(id.clone())
            })
            .and_then(|m| m.get("publicKeyMultibase").and_then(Value::as_str))
            .ok_or_else(|| {
                AddKeyError::NotRenderedHere(format!("{id} has no publicKeyMultibase"))
            })?;
        return Ok(Some(PublishedRoleKey {
            verification_method: id,
            role: key.role,
            key_type: key.key_type,
            public_key_multibase: multibase.to_string(),
        }));
    }
    Ok(None)
}

/// What retiring a key does to the rotation it is in, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Retirement {
    /// No planned rotation holds the key: a key `keys/add` added, or the
    /// successor of a rotation whose overlap has ended.
    Plain,
    /// The key is a rotation's predecessor, and the successor has switched in:
    /// the rotation is completed (phase 4 of CONVENTIONS §10.2).
    Completes,
    /// The key is a rotation's successor: the rotation is aborted. Before the
    /// switch the predecessor is the key in use again, never having stopped
    /// being it; after the switch the predecessor stays `retiring`, because
    /// from the first use of the successor it may never sign again
    /// (VTI-KEY-122).
    Aborts {
        /// Whether the successor had not yet switched in.
        before_switch: bool,
    },
}

/// What retiring the key whose schedule is `schedule` (if it is on either side
/// of a planned rotation) does at `now`, for a request naming `rotation_id`.
///
/// - A `rotation_id` the key is not in is `vta/dids:keyNotFound`.
/// - A predecessor before its successor has switched in is
///   `vta/dids/keys/retire:notYetActive` (CONVENTIONS §10.2). The switch is
///   never before the cache horizon, so after the switch both conditions hold.
pub fn decide(
    schedule: Option<&KeySchedule>,
    rotation_id: Option<&str>,
    now: i64,
) -> Result<Retirement, RetireError> {
    if let Some(wanted) = rotation_id {
        match schedule {
            Some(s) if s.rotation_id == wanted => {}
            _ => {
                return Err(RetireError::KeyNotFound(format!(
                    "the key is not in rotation {wanted}"
                )));
            }
        }
    }
    let Some(s) = schedule else {
        return Ok(Retirement::Plain);
    };
    match s.side {
        ScheduleSide::Predecessor if now < s.switch_at => Err(RetireError::NotYetActive(format!(
            "the key is the predecessor in rotation {}, whose successor switches in at {}; \
             retiring it before then would end the overlap before the cache horizon has passed \
             and the successor is in use (CONVENTIONS §10.2). Retire it then, or retire the \
             successor to abort the rotation",
            s.rotation_id,
            rfc3339(s.switch_at)
        ))),
        ScheduleSide::Predecessor => Ok(Retirement::Completes),
        ScheduleSide::Successor if now < s.switch_at => Ok(Retirement::Aborts {
            before_switch: true,
        }),
        ScheduleSide::Successor if now < s.overlap_until => Ok(Retirement::Aborts {
            before_switch: false,
        }),
        ScheduleSide::Successor => Ok(Retirement::Plain),
        #[allow(unreachable_patterns)]
        _ => Err(RetireError::KeyNotFound(
            "the key's place in its rotation is not one this build knows".into(),
        )),
    }
}

/// Refuse a retirement that leaves `role` with no key in use: `remaining` is
/// how many of its keys the VTA would use after it, counted at the moment
/// (`vta/dids:wouldEmptyRole`).
pub fn would_empty(role: IdentityKeyRole, remaining: usize) -> Result<(), RetireError> {
    if remaining == 0 {
        return Err(RetireError::WouldEmptyRole(format!(
            "retiring the key would leave the `{role}` role with no key in use; add or rotate \
             in a successor first, or revoke the key with vta/dids/keys/revoke if it is \
             compromised (a revocation replaces it in the same change)"
        )));
    }
    Ok(())
}

/// `document` with `vm` retired: the method leaves its relationship,
/// `keyRoles` and `verificationMethod`, and `revoked` is never set on it
/// (CONVENTIONS §9.1). Every other member is as the document has it, which the
/// re-render check proves (a document this VTA did not render is refused,
/// never normalised under the cover of a retirement, VTI-KEY-180).
///
/// Refused at a level other than 2 and for a key the document does not bind to
/// a role.
pub fn retire_key(document: &Value, vm: &str) -> Result<Value, RetireError> {
    let level = check_key_role_identity(document)
        .map_err(AddKeyError::NotKeyRoleIdentity)?
        .declared_level();
    if level != KeyAssuranceLevel::RoleSeparated {
        return Err(AddKeyError::Level(level.number()).into());
    }
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(RenderError::NotADocument)?;
    let wanted = absolute(document, vm).ok_or(RenderError::NotADocument)?;
    let (mut keys, revoked) = held_keys(document)?;
    let again = render(document, &keys, &revoked, &Assurance::RoleSeparated)?;
    if &again != document {
        return Err(AddKeyError::NotRenderedHere(
            "re-rendered from the keys it binds, it changes".into(),
        )
        .into());
    }
    let mut at = None;
    for (i, k) in keys.iter().enumerate() {
        if format!("{did}#{}", fragment_for(k.key_type, &k.public_key)?) == wanted {
            at = Some(i);
        }
    }
    let Some(at) = at else {
        return Err(RetireError::KeyNotFound(format!(
            "{wanted} is not a published key of {did} in any role"
        )));
    };
    let removed = keys.remove(at);
    let mut retired = render(document, &keys, &revoked, &Assurance::RoleSeparated)?;
    // CONVENTIONS §14 item 8: the last ML-KEM key takes the post-quantum
    // `accept` profile with it.
    drop_pq_accept_if_last_ml_kem(&mut retired, &[removed.key_type], &keys);
    Ok(retired)
}

fn rfc3339(secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
#[path = "retire_tests.rs"]
mod tests;
