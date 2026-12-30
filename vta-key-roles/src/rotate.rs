//! A planned rotation of one role of a key-role identity — the pure half of
//! `vta/dids/keys/rotate` (VTI-KEY-120, VTI-KEY-122, VTI-KEY-124, VTI-KEY-134,
//! VTI-KEY-184; CONVENTIONS §8, §10).
//!
//! Two shapes, by role:
//!
//! - **`update`** has no overlap (§10.3): the authority moves to its committed
//!   routine successor in one change, which commits a fresh one
//!   (VTI-KEY-124). The document does not change.
//! - **`attestation`, `operational`, `messaging`** rotate in the phases of
//!   §10.2. The change publishes a successor beside each predecessor
//!   ([`stage_successors`]: phase 1, the successor `staged`); the VTA switches
//!   at `activatesAt`, never before the publishing change's cache horizon
//!   (phase 3, VTI-KEY-122); the predecessor is retired at `overlapUntil`
//!   (phase 4). The switch is not a change to the document: it is the
//!   [`KeySchedule`] each key gets when the change is applied, which
//!   `vta-service`'s use gate reads ([`check_schedule`]): a `staged` key is
//!   used for nothing until it switches in, and from the switch the
//!   predecessor — `retiring` — is used for nothing again (VTI-KEY-122). A
//!   `messaging` key too: a retiring one "MUST NOT be used to encrypt", and
//!   the session that would decrypt with it encrypts with the same secrets.
//!
//! The cache horizon of a change is its publication time plus the longer of
//! the document's validity period and the verifier cache cap
//! ([`VERIFIER_CACHE_CAP_SECS`], VTI-KEY-134; §10.1). The switch time is fixed
//! when the change is applied, never earlier than that horizon
//! ([`Switch::effective_activation`]), so a late apply defers the switch
//! rather than bringing it inside the horizon.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use crate::add::{AddKeyError, add_key, held_keys};
use crate::key_use::{KeyUse, KeyUseRefusal};
use crate::registry::{self, registration};
use crate::render::{RenderError, fragment_for};

/// `vta/dids:keyNotFound` (CONVENTIONS §17): a key named in `replace` is not
/// an active key of the role.
pub const KEY_NOT_FOUND: &str = "vta/dids:keyNotFound";

/// `vta/dids/keys/rotate:overlapTooShort`: `activatesAt` is before the
/// publishing change's cache horizon, or `overlapUntil` is not after
/// `activatesAt` (CONVENTIONS §10.2).
pub const OVERLAP_TOO_SHORT: &str = "vta/dids/keys/rotate:overlapTooShort";

/// The verifier cache cap of VTI-KEY-134: the oldest copy of a document a
/// verifier may rely on, 24 hours. CONVENTIONS §10.1: a VTA MUST use the cap
/// the specification publishes and MUST NOT use a shorter one.
pub const VERIFIER_CACHE_CAP_SECS: i64 = 86_400;

/// The overlap this VTA keeps when the request names no `overlapUntil`: one
/// verifier cache cap after the switch, so a sender holding the last copy
/// that listed only the predecessor still reaches a key the VTA holds.
pub const DEFAULT_OVERLAP_SECS: i64 = VERIFIER_CACHE_CAP_SECS;

/// How long after a change's publication its cache horizon falls: the longer
/// of the document's stated validity period (`ttl`, VTI-KEY-060) and the
/// verifier cache cap (CONVENTIONS §10.1).
pub fn horizon_secs(ttl_secs: Option<u32>) -> i64 {
    i64::from(ttl_secs.unwrap_or(0)).max(VERIFIER_CACHE_CAP_SECS)
}

/// The delivery wait used for a mediator whose message expiry the VTA does not
/// know: 7 days, the least CONVENTIONS §8 allows.
pub const UNKNOWN_DELIVERY_WAIT_SECS: i64 = 7 * 86_400;

/// The longest time a message sent to the DID of `documents` can wait before
/// its holder receives it (CONVENTIONS §8, "The delivery wait").
///
/// Zero only where every document is known and none names a mediator. No task
/// tells a VTA a mediator's message expiry, so any mediator counts as one with
/// an unknown expiry ([`UNKNOWN_DELIVERY_WAIT_SECS`]). So does a document that
/// is not known (`None`) and a messaging service in a form this cannot read:
/// too long keeps a key readable to its holder alone, too short loses messages
/// for good.
pub fn delivery_wait_secs<'a>(documents: impl IntoIterator<Item = Option<&'a Value>>) -> i64 {
    if documents
        .into_iter()
        .any(|d| d.is_none_or(names_a_mediator))
    {
        UNKNOWN_DELIVERY_WAIT_SECS
    } else {
        0
    }
}

/// Whether a DIDComm or TSP service of `document` is reached through another
/// DID: a `did:` endpoint, or routing keys.
fn names_a_mediator(document: &Value) -> bool {
    let is_messaging = |service: &Value| {
        let known = |t: &Value| {
            matches!(
                t.as_str(),
                Some(crate::posture::DIDCOMM_SERVICE_TYPE | crate::posture::TSP_SERVICE_TYPE)
            )
        };
        match service.get("type") {
            Some(Value::Array(types)) => types.iter().any(known),
            Some(t) => known(t),
            None => false,
        }
    };
    match document.get("service") {
        None => false,
        Some(Value::Array(services)) => services
            .iter()
            .filter(|s| is_messaging(s))
            .any(|s| !s.get("serviceEndpoint").is_some_and(is_direct)),
        Some(_) => true,
    }
}

/// Whether a `serviceEndpoint` is read in full and names no DID to route
/// through.
fn is_direct(endpoint: &Value) -> bool {
    match endpoint {
        Value::String(uri) => !uri.is_empty() && !uri.starts_with("did:"),
        Value::Array(all) => !all.is_empty() && all.iter().all(is_direct),
        Value::Object(o) => {
            o.get("uri").is_some_and(|u| u.is_string() && is_direct(u))
                && ["routingKeys", "routing_keys"].iter().all(|k| {
                    o.get(*k)
                        .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
                })
        }
        _ => false,
    }
}

/// Why a rotation cannot be planned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RotateError {
    /// `authenticator` keys are not rotated, and the update-only or
    /// other-roles-only members of the request were given for the wrong role
    /// (`vta/dids:notApplicableToRole`).
    #[error("{0}")]
    NotApplicableToRole(String),
    /// A key named in `replace` is not an active key of the role, or the role
    /// has none (`vta/dids:keyNotFound`).
    #[error("{0}")]
    KeyNotFound(String),
    /// `activatesAt` before the cache horizon, or `overlapUntil` not after it
    /// (`vta/dids/keys/rotate:overlapTooShort`).
    #[error("{0}")]
    OverlapTooShort(String),
    /// `replace` names one key twice, relatively (`#fragment`) and absolutely
    /// or twice alike. The schema's `uniqueItems` compares strings, so it
    /// cannot see the first; a request naming a predecessor twice would mint
    /// two successors for it. A malformed request (`malformedRequest`), with
    /// no family code.
    #[error("{0}")]
    DuplicateReplace(String),
    /// The document half: the successor cannot be added (a level other than
    /// 2, a document not rendered here, an algorithm the role does not take).
    #[error(transparent)]
    Add(#[from] AddKeyError),
}

impl RotateError {
    /// The family error code, where the refusal has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NotApplicableToRole(_) => Some(crate::role_keys::NOT_APPLICABLE_TO_ROLE),
            Self::KeyNotFound(_) => Some(KEY_NOT_FOUND),
            Self::OverlapTooShort(_) => Some(OVERLAP_TOO_SHORT),
            Self::DuplicateReplace(_) => None,
            Self::Add(e) => e.code(),
        }
    }
}

/// Whether `keys/rotate` rotates `role`: every role but `authenticator`, which
/// a person enrols and removes (CONVENTIONS §10.3).
pub fn rotatable(role: IdentityKeyRole) -> Result<(), RotateError> {
    match role {
        IdentityKeyRole::Attestation
        | IdentityKeyRole::Operational
        | IdentityKeyRole::Messaging
        | IdentityKeyRole::Update => Ok(()),
        other => Err(RotateError::NotApplicableToRole(format!(
            "`{other}` keys are not rotated: a person enrols a new passkey and removes the old"
        ))),
    }
}

/// One key of a role as the document publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedKey {
    /// Its verification method's absolute identifier (its key record id).
    pub verification_method: String,
    /// Its algorithm.
    pub key_type: KeyType,
}

/// The keys `document` binds to `role`, in document order. Revoked methods
/// are in no role and are not listed.
pub fn role_keys(
    document: &Value,
    role: IdentityKeyRole,
) -> Result<Vec<PublishedKey>, RotateError> {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(AddKeyError::Render(RenderError::NotADocument))?;
    let (keys, _) = held_keys(document)?;
    keys.into_iter()
        .filter(|k| k.role == role)
        .map(|k| {
            let fragment = fragment_for(k.key_type, &k.public_key).map_err(AddKeyError::from)?;
            Ok(PublishedKey {
                verification_method: format!("{did}#{fragment}"),
                key_type: k.key_type,
            })
        })
        .collect()
}

/// The predecessors a rotation of `role` replaces: the keys `replace` names,
/// each of which must be one of `active` (`vta/dids:keyNotFound` otherwise),
/// or — `replace` absent — every one of `active`. `active` is the role's keys
/// the VTA uses, neither `staged` nor `retiring`.
pub fn choose_predecessors(
    role: IdentityKeyRole,
    active: &[PublishedKey],
    replace: Option<&[String]>,
) -> Result<Vec<PublishedKey>, RotateError> {
    let Some(named) = replace else {
        if active.is_empty() {
            return Err(RotateError::KeyNotFound(format!(
                "the `{role}` role has no active key to rotate"
            )));
        }
        return Ok(active.to_vec());
    };
    let mut out: Vec<PublishedKey> = Vec::with_capacity(named.len());
    for vm in named {
        let key = active
            .iter()
            .find(|k| {
                k.verification_method == *vm
                    || (vm.starts_with('#') && k.verification_method.ends_with(vm.as_str()))
            })
            .cloned()
            .ok_or_else(|| {
                RotateError::KeyNotFound(format!("{vm} is not an active `{role}` key"))
            })?;
        // Compared resolved, so `#k` and `did:…#k` are one key.
        if out
            .iter()
            .any(|k| k.verification_method == key.verification_method)
        {
            return Err(RotateError::DuplicateReplace(format!(
                "`replace` names {} more than once",
                key.verification_method
            )));
        }
        out.push(key);
    }
    Ok(out)
}

/// Each successor's algorithm: `key_type` when the request names one, else
/// its predecessor's (VTI-KEY-184: kept unless named, never substituted). A
/// named algorithm the role does not take is refused
/// (`vta/dids:unsupportedKeyType`), never replaced by one it does.
pub fn successor_types(
    role: IdentityKeyRole,
    predecessors: &[PublishedKey],
    key_type: Option<KeyType>,
) -> Result<Vec<KeyType>, RotateError> {
    predecessors
        .iter()
        .map(|p| {
            let t = key_type.unwrap_or(p.key_type);
            if registration(role).is_none_or(|r| !r.accepts(t)) {
                return Err(AddKeyError::Render(RenderError::UnsupportedKeyType {
                    role,
                    key_type: t,
                })
                .into());
            }
            Ok(t)
        })
        .collect()
}

/// `document` with each successor (`(algorithm, raw public key)`) added to
/// `role` after its last key, the predecessors kept: phase 1 of CONVENTIONS
/// §10.2. Every check of [`add_key`] holds: level 2, a document that
/// re-renders to itself, an algorithm the role takes, a key in no other role.
pub fn stage_successors(
    document: &Value,
    role: IdentityKeyRole,
    successors: &[(KeyType, Vec<u8>)],
) -> Result<Value, RotateError> {
    if role == IdentityKeyRole::Update {
        return Err(RotateError::NotApplicableToRole(
            "the `update` role has no overlap: its authority moves in one change".into(),
        ));
    }
    let mut doc = document.clone();
    for (key_type, public_key) in successors {
        doc = add_key(&doc, role, *key_type, public_key)?;
    }
    Ok(doc)
}

/// The schedule a rotation's request asks for, validated against the earliest
/// moment the change could be published (CONVENTIONS §10.2).
///
/// `now` is when the preview is computed; the switch can be no earlier than
/// `now + horizon` (`vta/dids/keys/rotate:overlapTooShort` if `activates_at`
/// is), and `overlap_until` must be after the switch.
pub fn check_requested_schedule(
    now: i64,
    horizon: i64,
    activates_at: Option<i64>,
    overlap_until: Option<i64>,
) -> Result<(), RotateError> {
    let earliest = now.saturating_add(horizon);
    if let Some(at) = activates_at
        && at < earliest
    {
        return Err(RotateError::OverlapTooShort(format!(
            "activatesAt {} is before the cache horizon of the change that publishes the \
             successor, {} at the earliest ({} s after publication: the document's validity \
             period or the 24 h verifier cache cap of VTI-KEY-134, whichever is longer)",
            rfc3339(at),
            rfc3339(earliest),
            horizon
        )));
    }
    if let Some(until) = overlap_until {
        let switch = activates_at.unwrap_or(earliest);
        if until <= switch {
            return Err(RotateError::OverlapTooShort(format!(
                "overlapUntil {} is not after the switch, {}",
                rfc3339(until),
                rfc3339(switch)
            )));
        }
    }
    Ok(())
}

fn rfc3339(secs: i64) -> String {
    crate::time_fmt::unix_rfc3339_secs(secs).unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}

/// What a successor minted for a planned rotation carries in its plan
/// (`PendingKey::switch`), so whichever path activates the plan — the apply,
/// or the reconciler completing an interrupted one — writes the same
/// [`KeySchedule`]s. Public data only: identifiers and times.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Switch {
    /// The predecessor this successor replaces: its verification method's
    /// absolute identifier, which is its key record id.
    pub replaces: String,
    /// `activatesAt` as the request named it (Unix seconds), or `None` for
    /// the cache horizon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activates_at: Option<i64>,
    /// `overlapUntil` as the request named it (Unix seconds), or `None` for
    /// [`DEFAULT_OVERLAP_SECS`] after the switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap_until: Option<i64>,
    /// [`horizon_secs`] of the document the change publishes.
    pub horizon_secs: i64,
    /// Whether the VTA retires the predecessor itself at `overlapUntil`.
    pub auto_retire: bool,
}

impl Switch {
    /// The switch time for a change published at `published_at`: as
    /// requested, but never before that change's cache horizon (CONVENTIONS
    /// §10.2: "MUST NOT switch before the cache horizon").
    pub fn effective_activation(&self, published_at: i64) -> i64 {
        let horizon = published_at.saturating_add(self.horizon_secs);
        self.activates_at.map_or(horizon, |at| at.max(horizon))
    }

    /// The end of the overlap for a switch at `activates_at`: as requested,
    /// but always after the switch.
    pub fn effective_overlap_until(&self, activates_at: i64) -> i64 {
        let floor = activates_at.saturating_add(1);
        self.overlap_until
            .unwrap_or_else(|| activates_at.saturating_add(DEFAULT_OVERLAP_SECS))
            .max(floor)
    }

    /// [`Self::effective_overlap_until`] where the publication waited for the
    /// holder of the role: a switch the horizon moved past `activates_at`
    /// moves the end of the overlap by as much
    /// (`vta/dids/keys/rotate/1.6`, *A role held outside the VTA*, item 4).
    pub fn moved_overlap_until(&self, activates_at: i64) -> i64 {
        let moved = self
            .activates_at
            .map_or(0, |asked| activates_at.saturating_sub(asked).max(0));
        Self {
            overlap_until: self.overlap_until.map(|at| at.saturating_add(moved)),
            ..self.clone()
        }
        .effective_overlap_until(activates_at)
    }
}

/// The `switch_at` of a successor that no version publishes yet: it was
/// delivered to the service that holds the role, and is published once that
/// service has proved it holds it (CONVENTIONS §22.3). It reads as `staged`
/// for as long as the row says so, and activation replaces the row.
pub const UNPUBLISHED: i64 = i64::MAX;

/// Which side of a planned rotation a key is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ScheduleSide {
    /// The successor: `staged` until `switch_at`, then `active`.
    Successor,
    /// The predecessor: `active` until `switch_at`, then `retiring`.
    Predecessor,
}

/// A key's place in a planned rotation (CONVENTIONS §8, §10.2), written when
/// the change publishing its successor is applied, in the `keys` keyspace
/// beside the key's custodian record (`role_schedule:<key id>`), so it is in
/// the VTA's own backup with the key it governs. Public data and times only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeySchedule {
    /// The key's record id.
    pub key_id: String,
    /// The identity it serves.
    pub did: String,
    /// Its role, by name.
    pub role: String,
    /// The rotation (the plan's `previewId`, the response's `rotationId`).
    pub rotation_id: String,
    /// Which side of the rotation the key is on.
    pub side: ScheduleSide,
    /// The other side: the successor's predecessor, or the predecessor's
    /// successor.
    pub counterpart: String,
    /// The version that published the successor.
    pub started_in_version_id: String,
    /// Unix seconds: the publishing change's cache horizon.
    pub cache_horizon_at: i64,
    /// Unix seconds: the switch, never before `cache_horizon_at`.
    pub switch_at: i64,
    /// Unix seconds: the end of the overlap, after `switch_at`.
    pub overlap_until: i64,
    /// Whether the VTA retires the predecessor itself at `overlap_until`.
    pub auto_retire: bool,
    /// The caller who initiated the rotation (the plan's caller): the VTA
    /// retires the predecessor at `overlap_until` on this authority, and on no
    /// other (CONVENTIONS §7, §12). Absent on a row an earlier build wrote:
    /// no initiator is known, so the VTA retires nothing on its own
    /// ([`KeySchedule::auto_retire_due`] still says so; the caller refuses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiated_by: Option<String>,
}

/// A key's lifecycle state as its schedule makes it at `now` (CONVENTIONS §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScheduledState {
    /// Published, not yet used.
    Staged,
    /// The key the VTA uses.
    Active,
    /// Published, used for nothing again (from the switch).
    Retiring,
    /// Past its `overlapUntil`: retired, whether or not the entry removing it
    /// has been published yet, and used for nothing (VTI-KEY-125).
    Retired,
}

impl ScheduledState {
    /// The `KeyLifecycleState` name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::Retiring => "retiring",
            Self::Retired => "retired",
        }
    }
}

impl KeySchedule {
    /// The row of `key_id`, a successor delivered to its holder and not yet
    /// published ([`UNPUBLISHED`]).
    pub fn unpublished(
        key_id: &str,
        did: &str,
        role: &str,
        rotation_id: &str,
        switch: &Switch,
        initiated_by: &str,
    ) -> Self {
        Self {
            key_id: key_id.to_string(),
            did: did.to_string(),
            role: role.to_string(),
            rotation_id: rotation_id.to_string(),
            side: ScheduleSide::Successor,
            counterpart: switch.replaces.clone(),
            started_in_version_id: String::new(),
            cache_horizon_at: UNPUBLISHED,
            switch_at: UNPUBLISHED,
            overlap_until: UNPUBLISHED,
            auto_retire: switch.auto_retire,
            initiated_by: Some(initiated_by.to_string()),
        }
    }

    /// Whether no version publishes this key yet.
    pub fn is_unpublished(&self) -> bool {
        self.switch_at == UNPUBLISHED
    }

    /// The key's state at `now`.
    pub fn state_at(&self, now: i64) -> ScheduledState {
        match (self.side, now >= self.switch_at) {
            (ScheduleSide::Successor, false) => ScheduledState::Staged,
            (ScheduleSide::Successor, true) => ScheduledState::Active,
            (ScheduleSide::Predecessor, false) => ScheduledState::Active,
            (ScheduleSide::Predecessor, true) if now >= self.overlap_until => {
                ScheduledState::Retired
            }
            (ScheduleSide::Predecessor, true) => ScheduledState::Retiring,
        }
    }

    /// Whether the VTA is to retire this key itself at `now` (CONVENTIONS
    /// §10.2 phase 4, VTI-KEY-125): it is a rotation's predecessor, the
    /// rotation asked for `autoRetire`, and its `overlapUntil` has passed — so
    /// it is already `retired` in the use gate, and only the entry removing
    /// it from the identity is still to be made.
    pub fn auto_retire_due(&self, now: i64) -> bool {
        self.side == ScheduleSide::Predecessor && self.auto_retire && now >= self.overlap_until
    }

    /// Whether the rotation still holds its role at `now`: a second planned
    /// rotation of the role is `vta/dids:rotationInProgress` while the
    /// successor is staged or the overlap has not ended (CONVENTIONS §6.4).
    pub fn holds_role_at(&self, now: i64) -> bool {
        now < self.overlap_until
    }
}

/// Whether a scheduled key may be used for `requested` at `now`, its role's
/// own rule ([`crate::key_use::check_use`]) having passed.
///
/// A `staged` key is used for nothing until it switches in, and a `retiring`
/// one is used for nothing again (VTI-KEY-122; CONVENTIONS §10.2 phase 3).
/// That holds for a `messaging` key too: VTI-KEY-122 says a retiring one
/// "MUST NOT be used to encrypt", and the identity's messaging session holds
/// one secret set it encrypts, authcrypts as the sender and decrypts with, so
/// a key that may not encrypt is not loaded into it at all. What is given up
/// is decrypting a message encrypted to the predecessor *alone* after the
/// switch — one from a sender whose copy of the document predates the
/// successor's publication by more than the cache horizon (VTI-KEY-134); a
/// sender holding the current document encrypts to every `keyAgreement` key,
/// the successor among them. A schedule naming a role this build does not
/// register refuses every use (VTI-KEY-074).
pub fn check_schedule(
    schedule: &KeySchedule,
    // Kept for the gate's shape: outside the active phase every use is
    // refused alike, whatever is asked.
    _requested: KeyUse<'_>,
    now: i64,
) -> Result<(), KeyUseRefusal> {
    if registry::registration_by_name(&schedule.role).is_none() {
        return Err(KeyUseRefusal::Unrecognised);
    }
    let state = schedule.state_at(now);
    if state == ScheduledState::Active {
        return Ok(());
    }
    Err(KeyUseRefusal::NotInUse {
        role: schedule.role.clone(),
        did: schedule.did.clone(),
        state: state.as_str(),
        switch_at: rfc3339(schedule.switch_at),
    })
}

#[cfg(test)]
#[path = "rotate_tests.rs"]
mod tests;
