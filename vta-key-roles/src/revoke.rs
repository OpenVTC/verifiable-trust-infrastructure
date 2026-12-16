//! Revoking a key of a key-role identity for compromise — the pure half of
//! `vta/dids/keys/revoke` (VTI-KEY-120, VTI-KEY-121, VTI-KEY-123,
//! VTI-KEY-126, VTI-KEY-127; CONVENTIONS §9).
//!
//! A revocation differs from a retirement in everything a verifier relies on
//! (§9.1): the method leaves its relationship and `keyRoles` but **stays in
//! `verificationMethod`** with `revoked` set to `compromisedSince`, for the
//! identity's life; there is no overlap (VTI-KEY-123); and it is never
//! blocked by another change (§6.4, VTI-KEY-182).
//!
//! What this module decides:
//!
//! - which members a role takes ([`check_members`]): `update` takes `scope`
//!   and never `verificationMethod` or `replacement`; every other role takes
//!   `verificationMethod` and never `scope` or a recovery member
//!   (`vta/dids:notApplicableToRole`);
//! - the compromise time ([`check_compromise_time`]): never later than the
//!   request's `issuedAt` (`vta/dids/keys/revoke:compromiseTimeInFuture`,
//!   §9.2);
//! - `scope: boundary` below level 3 ([`check_scope`]):
//!   `vta/dids:assuranceLevelMismatch`, with the instruction to deactivate the
//!   identity and create a successor (§9.4);
//! - whether an emergency replacement is minted ([`needs_replacement`],
//!   §9.3);
//! - and the document after the change ([`revoke_key`]).

use serde_json::Value;
use std::time::SystemTime;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_4::{IdentityKeyRole, KeyType};

use crate::add::{AddKeyError, held_keys};
use crate::identity::check_key_role_identity;
use crate::render::{
    Assurance, RenderError, RevokedKey, RoleKey, drop_pq_accept_if_last_ml_kem, fragment_for,
    render,
};
use crate::retire::absolute;

/// `vta/dids/keys/revoke:compromiseTimeInFuture`: `compromisedSince` is later
/// than the request's `issuedAt` (§9.2).
pub const COMPROMISE_TIME_IN_FUTURE: &str = "vta/dids/keys/revoke:compromiseTimeInFuture";

/// `vta/dids/keys/revoke:noSoundSuccessor`: `scope: key` was asked for, but no
/// uncompromised routine successor is committed (§9.4).
pub const NO_SOUND_SUCCESSOR: &str = "vta/dids/keys/revoke:noSoundSuccessor";

/// How far a compromise of the `update` role reaches (§9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// One routine update key is exposed; the VTA's boundary is not.
    Key,
    /// The VTA's protection boundary may be compromised: level 3 only.
    Boundary,
}

impl Scope {
    /// The wire value, `None` for anything else.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "key" => Some(Self::Key),
            "boundary" => Some(Self::Boundary),
            _ => None,
        }
    }
}

/// Why a key cannot be revoked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RevokeError {
    /// A member the role does not take, or a role this task does not revoke
    /// (`vta/dids:notApplicableToRole`).
    #[error("{0}")]
    NotApplicableToRole(String),
    /// A member the role requires is absent: the framework's
    /// `malformedRequest`, since the schema cannot say it.
    #[error("{0}")]
    Malformed(String),
    /// `compromisedSince` later than `issuedAt`
    /// (`vta/dids/keys/revoke:compromiseTimeInFuture`).
    #[error("{0}")]
    CompromiseTimeInFuture(String),
    /// `scope: boundary` below level 3 (`vta/dids:assuranceLevelMismatch`).
    #[error("{0}")]
    AssuranceLevelMismatch(String),
    /// The key is not a published key of the identity in the stated role
    /// (`vta/dids:keyNotFound`).
    #[error("{0}")]
    KeyNotFound(String),
    /// The document half: a document this VTA did not render, a level other
    /// than 2.
    #[error(transparent)]
    Add(#[from] AddKeyError),
}

impl From<RenderError> for RevokeError {
    fn from(e: RenderError) -> Self {
        Self::Add(AddKeyError::Render(e))
    }
}

impl RevokeError {
    /// The family error code, where the refusal has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NotApplicableToRole(_) => Some(crate::role_keys::NOT_APPLICABLE_TO_ROLE),
            Self::Malformed(_) => None,
            Self::CompromiseTimeInFuture(_) => Some(COMPROMISE_TIME_IN_FUTURE),
            Self::AssuranceLevelMismatch(_) => Some(crate::role_keys::ASSURANCE_LEVEL_MISMATCH),
            Self::KeyNotFound(_) => Some(crate::rotate::KEY_NOT_FOUND),
            Self::Add(e) => e.code(),
        }
    }
}

/// The members of a request that depend on its role.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Members {
    /// `verificationMethod` is present.
    pub verification_method: bool,
    /// `replacement` is present.
    pub replacement: bool,
    /// `scope` is present.
    pub scope: bool,
    /// `recoveryCommitment`, `thresholdRecoveryCommitment` or
    /// `recoveryProof` is present.
    pub recovery: bool,
}

/// The members `role` takes (`vta/dids/keys/revoke/1.2`, schema and
/// `notApplicableToRole`): `update` requires `scope` and refuses
/// `verificationMethod` and `replacement`; `attestation`, `operational` and
/// `messaging` require `verificationMethod` and refuse `scope` and every
/// recovery member. An `authenticator` key is not revoked here: a person
/// removes a passkey from their own identity, which a service identity never
/// binds (VTI-KEY-154).
pub fn check_members(role: IdentityKeyRole, m: Members) -> Result<(), RevokeError> {
    match role {
        IdentityKeyRole::Update => {
            if m.verification_method || m.replacement {
                return Err(RevokeError::NotApplicableToRole(
                    "`update` takes neither `verificationMethod` nor `replacement`: the \
                     authority moves to its committed successor"
                        .into(),
                ));
            }
            if !m.scope {
                return Err(RevokeError::Malformed(
                    "`scope` is required for `update` (CONVENTIONS §9.4)".into(),
                ));
            }
            Ok(())
        }
        IdentityKeyRole::Attestation
        | IdentityKeyRole::Operational
        | IdentityKeyRole::Messaging => {
            if m.scope || m.recovery {
                return Err(RevokeError::NotApplicableToRole(format!(
                    "`{role}` takes neither `scope` nor a recovery member: they are for `update`"
                )));
            }
            if !m.verification_method {
                return Err(RevokeError::Malformed(format!(
                    "`verificationMethod` is required for `{role}`"
                )));
            }
            Ok(())
        }
        other => Err(RevokeError::NotApplicableToRole(format!(
            "`{other}` keys are not revoked here: a person removes a passkey from their own \
             identity by the passkey ceremony"
        ))),
    }
}

/// §9.2: `compromised_since` no later than `issued_at`.
pub fn check_compromise_time(
    compromised_since: SystemTime,
    issued_at: SystemTime,
) -> Result<(), RevokeError> {
    if compromised_since > issued_at {
        return Err(RevokeError::CompromiseTimeInFuture(format!(
            "compromisedSince {} is later than the request's issuedAt {}",
            crate::time_fmt::rfc3339_offset(compromised_since),
            crate::time_fmt::rfc3339_offset(issued_at)
        )));
    }
    Ok(())
}

/// §9.4: `scope: boundary` needs the recovery key, which only level 3 has.
/// Below it the identity is to be deactivated and a successor created.
pub fn check_scope(scope: Scope, level: KeyAssuranceLevel) -> Result<(), RevokeError> {
    if scope == Scope::Boundary && level != KeyAssuranceLevel::Recoverable {
        return Err(RevokeError::AssuranceLevelMismatch(format!(
            "`scope: boundary` needs a recovery key, which a level-{} identity has not; if this \
             VTA may be compromised, deactivate the identity (for did:webvh, \
             vta/webvh/dids/delete) and create a successor identity (CONVENTIONS §9.4, \
             VTI-KEY-124)",
            level.number()
        )));
    }
    Ok(())
}

/// §9.4: a recovery member (`recoveryCommitment`,
/// `thresholdRecoveryCommitment`, `recoveryProof`) belongs to `scope:
/// boundary`, never dropped beside `scope: key` (#3279 review, L6). Below
/// level 3 there is no recovery key for it to name — `assuranceLevelMismatch`,
/// as a rotation answers a commitment there; at level 3 it is not what
/// `scope: key` takes — `notApplicableToRole`.
pub fn check_recovery_members(
    scope: Scope,
    recovery: bool,
    level: KeyAssuranceLevel,
) -> Result<(), RevokeError> {
    if scope != Scope::Key || !recovery {
        return Ok(());
    }
    if level != KeyAssuranceLevel::Recoverable {
        return Err(RevokeError::AssuranceLevelMismatch(format!(
            "a recovery member names a recovery key, which a level-{} identity has not; \
             `scope: key` takes none (CONVENTIONS §9.4)",
            level.number()
        )));
    }
    Err(RevokeError::NotApplicableToRole(
        "a recovery member is for `scope: boundary`; `scope: key` takes none (CONVENTIONS §9.4)"
            .into(),
    ))
}

/// §9.3: a replacement is minted when the caller asks, or when the role would
/// otherwise have no key in use (`remaining`, counted by the caller from what
/// the VTA uses now, every key of the revoked key's rotation left out).
pub fn needs_replacement(requested: bool, remaining: usize) -> bool {
    requested || remaining == 0
}

/// `document` with the key `vm` revoked at `compromised_since` (§9.1): out of
/// its relationship and `keyRoles`, kept in `verificationMethod` with
/// `revoked`. With `retire`, that key — the staged successor of a rotation
/// the revocation aborts, which must never activate — leaves the document as a
/// retirement does. With `replacement`, a key is added after its role's last
/// key, active at once (§9.3).
///
/// Refused for a key that is not one the document binds to a role
/// (`keyNotFound`; a key already revoked is in no role), a level other than 2,
/// and a document that does not re-render to itself.
pub fn revoke_key(
    document: &Value,
    vm: &str,
    compromised_since: SystemTime,
    retire: Option<&str>,
    replacement: Option<RoleKey>,
) -> Result<Value, RevokeError> {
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
    let (mut keys, mut revoked) = held_keys(document)?;
    let again = render(document, &keys, &revoked, &Assurance::RoleSeparated)?;
    if &again != document {
        return Err(AddKeyError::NotRenderedHere(
            "re-rendered from the keys it binds, it changes".into(),
        )
        .into());
    }
    let id_of = |k: &RoleKey| -> Result<String, RenderError> {
        Ok(format!(
            "{did}#{}",
            fragment_for(k.key_type, &k.public_key)?
        ))
    };
    let wanted = absolute(document, vm).ok_or(RenderError::NotADocument)?;
    let mut at = None;
    for (i, k) in keys.iter().enumerate() {
        if id_of(k)? == wanted {
            at = Some(i);
        }
    }
    let Some(at) = at else {
        return Err(RevokeError::KeyNotFound(format!(
            "{wanted} is not a published key of {did} in any role"
        )));
    };
    let key = keys.remove(at);
    let mut removed = vec![key.key_type];
    revoked.push(RevokedKey {
        key_type: key.key_type,
        public_key: key.public_key,
        compromised_since,
    });
    if let Some(other) = retire {
        let other = absolute(document, other).ok_or(RenderError::NotADocument)?;
        let mut found = None;
        for (i, k) in keys.iter().enumerate() {
            if id_of(k)? == other {
                found = Some(i);
            }
        }
        let Some(i) = found else {
            return Err(RevokeError::KeyNotFound(format!(
                "{other} is not a published key of {did} in any role"
            )));
        };
        removed.push(keys.remove(i).key_type);
    }
    if let Some(added) = replacement {
        let role = added.role;
        let at = keys
            .iter()
            .rposition(|k| k.role == role)
            .map_or(keys.len(), |i| i + 1);
        keys.insert(at, added);
    }
    let mut changed = render(document, &keys, &revoked, &Assurance::RoleSeparated)?;
    // CONVENTIONS §14 item 8: the last ML-KEM key takes the post-quantum
    // `accept` profile with it; an ML-KEM replacement keeps it.
    drop_pq_accept_if_last_ml_kem(&mut changed, &removed, &keys);
    Ok(changed)
}

/// The key type of a replacement: the one asked for, or the revoked key's
/// (`replacement` absent: "with the revoked key's algorithm").
pub fn replacement_type(asked: Option<KeyType>, revoked: KeyType) -> KeyType {
    asked.unwrap_or(revoked)
}

/// An ML-KEM parameter set's rank: ML-KEM-768 below ML-KEM-1024.
fn ml_kem_rank(key_type: KeyType) -> Option<u8> {
    match key_type {
        KeyType::Mlkem768 => Some(1),
        KeyType::Mlkem1024 => Some(2),
        _ => None,
    }
}

/// Whether `replacement` may replace a revoked `revoked` key
/// (`vta/dids/_shared/0.4` CONVENTIONS §14 item 7, `keys/revoke` 1.3
/// *Conformance* item 9): a revoked ML-KEM key only by an ML-KEM key of the
/// same or a higher parameter set, and a key of any other algorithm never by
/// an ML-KEM one. Anything else is the caller's
/// `vta/dids:unsupportedKeyType`. Other pairings are judged where they always
/// were (the role's algorithms, CONVENTIONS §2.2).
pub fn replacement_keeps_family(revoked: KeyType, replacement: KeyType) -> bool {
    match (ml_kem_rank(revoked), ml_kem_rank(replacement)) {
        (Some(was), Some(now)) => now >= was,
        (None, None) => true,
        _ => false,
    }
}

#[cfg(test)]
#[path = "revoke_tests.rs"]
mod tests;
