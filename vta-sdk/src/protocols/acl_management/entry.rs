//! The canonical `AclEntry` — `acl/_shared/0.1/acl-entry`.
//!
//! Every `acl/*` task carries this one shape, which is what let the VTA's
//! private `vta/acl/*` family fold onto the canonical one (#840 phase A).
//!
//! Three things differ from the pre-fold VTA wire form, and each is the
//! canonical spelling rather than a rename for its own sake:
//!
//! - `did` → `subject`, `allowedContexts` → `scopes`. The canonical vocabulary
//!   is deliberately generic: a scope is an opaque identifier, which is what
//!   lets one ACL family serve a VTA's contexts, a hosting service's domains,
//!   and anything else with a containment relation.
//! - `expiresAt` is **RFC 3339**, not Unix epoch seconds. A timestamp that a
//!   human can read in a signed document is worth the conversion; the internal
//!   store keeps epoch seconds.
//! - `stepUpApprover` / `stepUpRequire` and the approve-authority pair are
//!   nested under [`StepUp`] and [`Approve`], grouping each per-entry
//!   sub-concern instead of flattening five loosely-related members.

use serde::{Deserialize, Serialize};

use crate::acl::ApproveScope;

use super::create::CreateAclResultBody;
use serde_json::Value;

/// Where an entry's capability narrowing travels: the `ext` member
/// `org.openvtc.capabilities`, holding the kebab-case capability names.
///
/// It rides `ext` rather than a member of its own because the published
/// `acl/*` schemas are `additionalProperties: false` and declare an extension
/// slot for exactly this — an ecosystem-local concept the framework has no
/// vocabulary for. Same convention as `org.openvtc.vault-session` and the
/// device binding's local capability list.
pub const CAPABILITIES_EXT_MEMBER: &str = "org.openvtc.capabilities";

/// The `ext` member that marks a new entry as a one-time hand-off
/// (VTI-ACL-054): `true` on a grant asks the maintainer to set the marker, and
/// on a read says the entry carries one that has not been exercised.
///
/// Only a grant may carry it. The maintainer refuses it on an update, and a
/// rotation never carries it across.
pub const HANDOFF_EXT_MEMBER: &str = "org.openvtc.handoff";

/// Whether an `ext` object asks for (or reports) the hand-off marker.
///
/// Anything but a boolean is an error rather than a guess: this member widens
/// what the subject may later do, so a malformed value must not read as `true`,
/// and silently reading it as `false` would hide an operator's mistake.
pub fn handoff_from_ext(ext: Option<&Value>) -> Result<bool, String> {
    match ext.and_then(|e| e.get(HANDOFF_EXT_MEMBER)) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(v) => Err(format!(
            "`{HANDOFF_EXT_MEMBER}` must be a boolean, found {v}"
        )),
    }
}

/// Put the hand-off marker into an `ext` object, preserving anything else
/// already there. `false` leaves `ext` as it is.
pub fn handoff_into_ext(ext: Option<Value>, handoff: bool) -> Option<Value> {
    if !handoff {
        return ext;
    }
    let mut base = match ext {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    base.insert(HANDOFF_EXT_MEMBER.to_string(), Value::Bool(true));
    Some(Value::Object(base))
}

/// The `ext` member that carries an entry's bootstrap claim deadline
/// (`claimBy`, VTI-ACL-002, VTI-CLT-014) under the pinned `acl/*` versions,
/// as an RFC 3339 instant.
///
/// AclEntry 0.5 (trust-tasks-tf #1663) makes `claimBy` a member of the entry
/// itself; until that version is published and pinned, the pinned schemas are
/// `additionalProperties: false`, so it rides the extension slot. It narrows
/// authority — past it, unrotated, the entry confers nothing (VTI-ACL-004),
/// and until it is cleared the entry writes for nobody else (VTI-ACL-053) — so
/// carrying it in `ext` confers nothing (VTI-ACL-005).
///
/// Set only on a grant. The maintainer refuses it on an update; only
/// `acl/swap-key` clears it.
pub const CLAIM_BY_EXT_MEMBER: &str = "org.openvtc.claimBy";

/// The claim deadline an `ext` object states, as Unix-epoch seconds.
///
/// Anything but an RFC 3339 string is an error rather than a guess: a deadline
/// read as absent would leave a bootstrap entry with no claim window at all.
pub fn claim_by_from_ext(ext: Option<&Value>) -> Result<Option<u64>, String> {
    match ext.and_then(|e| e.get(CLAIM_BY_EXT_MEMBER)) {
        None => Ok(None),
        Some(Value::String(s)) => affinidi_time::parse_rfc3339(s)
            .ok()
            .map(|t| Some(to_epoch(t)))
            .ok_or_else(|| format!("`{CLAIM_BY_EXT_MEMBER}` is not an RFC 3339 instant: {s}")),
        Some(v) => Err(format!(
            "`{CLAIM_BY_EXT_MEMBER}` must be an RFC 3339 string, found {v}"
        )),
    }
}

/// Put a claim deadline (Unix-epoch seconds) into an `ext` object, preserving
/// anything else already there. `None` leaves `ext` as it is.
pub fn claim_by_into_ext(ext: Option<Value>, claim_by: Option<u64>) -> Option<Value> {
    let Some(rfc) = claim_by.and_then(to_rfc3339).map(until_text) else {
        return ext;
    };
    let mut base = match ext {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    base.insert(CLAIM_BY_EXT_MEMBER.to_string(), Value::String(rfc));
    Some(Value::Object(base))
}

/// Where an entry's room scope travels: the `ext` member `org.openvtc.rooms`,
/// the rooms its subject may present or act in as the person.
///
/// Absent is "every room"; an empty array is "no room", never a wildcard. Each
/// item is a room id, or an object `{ "roomId": "…", "until": "<RFC 3339>" }`
/// naming when the entry's reach into that room ends. A VTA that renders an
/// entry writes a room as a plain string unless it carries an end time, so an
/// entry without end times reads exactly as it did before they existed.
pub const ROOMS_EXT_MEMBER: &str = "org.openvtc.rooms";

/// The rooms an entry names, each with the instant its reach into that room
/// ends (`None`: no end of its own).
pub type RoomScope = std::collections::BTreeMap<String, Option<std::time::SystemTime>>;

/// What an `ext` object says about the entry's room scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomsInExt {
    /// The member is absent: leave whatever is stored alone.
    Absent,
    /// The member is `null`: clear the scope, so every room is allowed again.
    Clear,
    /// The rooms named, each with its end time if it has one; an empty map
    /// allows no room.
    Only(RoomScope),
}

impl RoomsInExt {
    /// The room ids [`RoomsInExt::Only`] names, without their end times.
    pub fn room_ids(&self) -> Option<std::collections::BTreeSet<String>> {
        match self {
            Self::Only(rooms) => Some(rooms.keys().cloned().collect()),
            Self::Absent | Self::Clear => None,
        }
    }
}

/// One item of the room list in its object form.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RoomItem {
    room_id: String,
    #[serde(default)]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    until: Option<std::time::SystemTime>,
}

/// Read a room scope out of an `ext` object. Each item is a room id or an
/// object `{ "roomId", "until"? }`; anything else, an object with a member this
/// build does not know, or one room named twice with different end times is an
/// error, never a guess: this member narrows what the subject may do, and a
/// value read the wrong way would widen it.
pub fn rooms_from_ext(ext: Option<&Value>) -> Result<RoomsInExt, String> {
    let items = match ext.and_then(|e| e.get(ROOMS_EXT_MEMBER)) {
        None => return Ok(RoomsInExt::Absent),
        Some(Value::Null) => return Ok(RoomsInExt::Clear),
        Some(Value::Array(items)) => items,
        Some(v) => {
            return Err(format!(
                "`{ROOMS_EXT_MEMBER}` must be an array of room ids or null, found {v}"
            ));
        }
    };
    let mut rooms = RoomScope::new();
    for v in items {
        let (room_id, until) = match v {
            Value::String(s) => (s.clone(), None),
            Value::Object(_) => {
                let item: RoomItem = serde_json::from_value(v.clone()).map_err(|e| {
                    format!(
                        "`{ROOMS_EXT_MEMBER}` items are a room id or \
                         {{\"roomId\", \"until\"}}, found {v}: {e}"
                    )
                })?;
                (item.room_id, item.until)
            }
            _ => {
                return Err(format!(
                    "`{ROOMS_EXT_MEMBER}` must contain room ids, found {v}"
                ));
            }
        };
        if room_id.is_empty() {
            return Err(format!(
                "`{ROOMS_EXT_MEMBER}` must contain room ids, found {v}"
            ));
        }
        match rooms.get(&room_id) {
            Some(held) if *held != until => {
                return Err(format!(
                    "`{ROOMS_EXT_MEMBER}` names `{room_id}` twice with different end times"
                ));
            }
            _ => {
                rooms.insert(room_id, until);
            }
        }
    }
    Ok(RoomsInExt::Only(rooms))
}

/// Put a room scope into an `ext` object, preserving anything else already
/// there. `None` (every room) says nothing. A room without an end time is
/// written as its id, one with an end time as `{ "roomId", "until" }`, so an
/// entry with no end times renders exactly as before they existed.
pub fn rooms_into_ext(ext: Option<Value>, rooms: Option<&RoomScope>) -> Option<Value> {
    let Some(rooms) = rooms else {
        return ext;
    };
    let mut base = match ext {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    base.insert(
        ROOMS_EXT_MEMBER.to_string(),
        Value::Array(
            rooms
                .iter()
                .map(|(room, until)| match until {
                    None => Value::String(room.clone()),
                    Some(t) => serde_json::json!({
                        "roomId": room,
                        "until": until_text(*t),
                    }),
                })
                .collect(),
        ),
    );
    Some(Value::Object(base))
}

/// Where an entry's cap on the lifetime of the room presentations minted for
/// it travels: the `ext` member `org.openvtc.presentation-lifetime-secs`, a whole
/// number of seconds. It can only shorten the VTA's own lifetime for a
/// presentation leaf (four hours), never lengthen it.
///
/// It sits beside [`ROOMS_EXT_MEMBER`] rather than inside it because it
/// bounds every leaf the entry is minted, whether or not the entry names
/// rooms, and because the room list stays a list an older reader can parse
/// whenever no room carries an end time.
pub const PRESENTATION_LIFETIME_EXT_MEMBER: &str = "org.openvtc.presentation-lifetime-secs";

/// The DIDs of an entry's `sign-attestation` grants that have **no writing
/// entry** and so are never honoured (VTI-ACL-112): the `ext` member
/// `org.openvtc.unbound-attestation-grants`, a list of DIDs, answered by a VTA
/// on the entries it renders and never read from a request. A grant listed
/// here is still listed among the entry's capabilities as
/// `sign-attestation@<did>`, because the pinned AclEntry schema has no member
/// for a grant's standing. Restoring one takes two writes: remove the grant,
/// then grant it again. A grant whose writing entry has since lapsed is not
/// listed here; only a use (`vta/dids/attest`) shows that.
pub const UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER: &str = "org.openvtc.unbound-attestation-grants";

/// Put [`UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER`] into an `ext` object,
/// preserving anything else already there. An empty list says nothing.
pub fn unbound_attestation_grants_into_ext(ext: Option<Value>, dids: &[String]) -> Option<Value> {
    if dids.is_empty() {
        return ext;
    }
    let mut base = match ext {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    base.insert(
        UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER.to_string(),
        Value::Array(dids.iter().cloned().map(Value::String).collect()),
    );
    Some(Value::Object(base))
}

/// Read [`UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER`] out of an `ext` object:
/// empty when absent; anything but strings is skipped.
pub fn unbound_attestation_grants_from_ext(ext: Option<&Value>) -> Vec<String> {
    ext.and_then(|e| e.get(UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Read a presentation lifetime cap out of an `ext` object: `None` when the
/// member is absent (leave what is stored alone), `Some(None)` when it is
/// `null` (clear the cap), `Some(Some(secs))` to set it. Anything but `null` or
/// a positive whole number is an error.
pub fn presentation_lifetime_from_ext(ext: Option<&Value>) -> Result<Option<Option<u64>>, String> {
    match ext.and_then(|e| e.get(PRESENTATION_LIFETIME_EXT_MEMBER)) {
        None => Ok(None),
        Some(Value::Null) => Ok(Some(None)),
        Some(v) => match v.as_u64() {
            Some(secs) if secs > 0 => Ok(Some(Some(secs))),
            _ => Err(format!(
                "`{PRESENTATION_LIFETIME_EXT_MEMBER}` must be a positive whole number of \
                 seconds or null, found {v}"
            )),
        },
    }
}

/// Put a presentation lifetime cap into an `ext` object, preserving anything
/// else already there. `None` (no cap) says nothing.
pub fn presentation_lifetime_into_ext(ext: Option<Value>, secs: Option<u64>) -> Option<Value> {
    let Some(secs) = secs else {
        return ext;
    };
    let mut base = match ext {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    base.insert(
        PRESENTATION_LIFETIME_EXT_MEMBER.to_string(),
        Value::from(secs),
    );
    Some(Value::Object(base))
}

/// Read a capability narrowing out of an `ext` object.
///
/// `None` means the member is absent — leave whatever is stored alone. An empty
/// vec means it was present and empty, which is the spelling for "clear the
/// narrowing": the two are different intentions and a caller that conflated
/// them would silently widen an entry it meant to leave untouched.
///
/// Unknown names are an error rather than a skip. A capability this build has
/// never heard of is precisely the one that must not be quietly dropped: the
/// operator would be told the narrowing succeeded while the entry kept an
/// authority they had just tried to remove.
pub fn capabilities_from_ext(ext: Option<&Value>) -> Result<Option<Vec<String>>, String> {
    let Some(member) = ext.and_then(|e| e.get(CAPABILITIES_EXT_MEMBER)) else {
        return Ok(None);
    };
    let Some(items) = member.as_array() else {
        return Err(format!(
            "`{CAPABILITIES_EXT_MEMBER}` must be an array of capability names"
        ));
    };
    items
        .iter()
        .map(|v| {
            v.as_str().map(str::to_string).ok_or_else(|| {
                format!("`{CAPABILITIES_EXT_MEMBER}` must contain strings, found {v}")
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Put a capability narrowing into an `ext` object, preserving anything else
/// already there.
pub fn capabilities_into_ext(ext: Option<Value>, capabilities: &[String]) -> Option<Value> {
    if capabilities.is_empty() {
        // Nothing to say: an entry with no narrowing holds what its role
        // implies, and an empty array here would read as "narrowed to nothing".
        return ext;
    }
    let mut base = match ext {
        Some(Value::Object(map)) => map,
        // A non-object `ext` is not something to merge into — replace it rather
        // than dropping the narrowing on the floor.
        _ => serde_json::Map::new(),
    };
    base.insert(
        CAPABILITIES_EXT_MEMBER.to_string(),
        Value::Array(
            capabilities
                .iter()
                .map(|c| Value::String(c.clone()))
                .collect(),
        ),
    );
    Some(Value::Object(base))
}

/// Per-entry step-up configuration — canonical `AclEntry.stepUp`.
///
/// **Additive only.** A per-entry setting may raise the assurance required of
/// this subject above the maintainer's system-wide floor; it must never lower
/// it. The effective requirement is the strictest of (floor, entry).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct StepUp {
    /// VID that ratifies step-up for this subject. Absent → the subject is its
    /// own approver, when it holds a usable authenticator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    /// Minimum step-up mode: `self` or `delegated`. Absent → the system floor
    /// applies unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require: Option<String>,
}

impl StepUp {
    fn is_empty(&self) -> bool {
        self.approver.is_none() && self.require.is_none()
    }
}

/// Approve-authority — canonical `AclEntry.approve`.
///
/// What the subject may **confer on others** by ratifying an approval, as
/// distinct from `scopes`, which is what it may **exercise itself**. The two
/// are independent, which is what expresses a least-privilege approver: a party
/// that can authorize an operation in a scope it has no authority to perform.
///
/// Omission confers nothing — absent, `all: false` and an empty `scopes` all
/// mean "may ratify nothing", so a consumer that ignores this member grants
/// *less* than intended.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Approve {
    /// May confer any scope. Takes precedence over `scopes`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
    /// Scopes the subject may confer. Empty confers nothing; not a wildcard.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

impl Approve {
    fn is_empty(&self) -> bool {
        !self.all && self.scopes.is_empty()
    }

    /// The internal [`ApproveScope`] this wire form denotes.
    pub fn to_scope(&self) -> ApproveScope {
        if self.all {
            ApproveScope::All
        } else if self.scopes.is_empty() {
            ApproveScope::None
        } else {
            ApproveScope::Contexts(self.scopes.clone())
        }
    }

    /// The wire form of an internal [`ApproveScope`].
    pub fn from_scope(scope: &ApproveScope) -> Self {
        match scope {
            ApproveScope::None => Self::default(),
            ApproveScope::All => Self {
                all: true,
                scopes: Vec::new(),
            },
            ApproveScope::Contexts(cs) => Self {
                all: false,
                scopes: cs.clone(),
            },
        }
    }
}

/// One access-control entry — canonical `acl/_shared/0.1/acl-entry#AclEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[non_exhaustive]
pub struct AclEntry {
    /// VID of the party in the ACL.
    pub subject: String,
    /// Role identifier, interpreted by the maintainer.
    pub role: String,
    /// Opaque scope identifiers. For a VTA these are trust contexts.
    ///
    /// **Never read emptiness as "unrestricted".** An empty list means
    /// unrestricted only for an admin role and *authorized nowhere* for every
    /// other, so a check that ignores the role gets one of the two backwards.
    /// Resolve through the role, as `AclEntry::act_scope` does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Key ids the subject may invoke the signing oracle on (#818).
    /// Intersects with — never widens — `scopes`.
    ///
    /// **`None` and `Some(∅)` are opposite grants.** Absent = every key the
    /// entry's scopes reach (entries that pre-date the member); present-but-
    /// empty = authorized on **no** keys. That is why the skip is
    /// `Option::is_none`, *not* `Vec::is_empty`: `Some([])` must survive the
    /// wire as `"allowedKeys": []` or the narrowest grant silently becomes
    /// the widest. Mirrors `acl/_shared/0.1/acl-entry#allowedKeys`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = DateTime))]
    pub created_at: Option<std::time::SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = DateTime))]
    pub updated_at: Option<std::time::SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// When the entry stops being effective. RFC 3339 on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = DateTime))]
    pub expires_at: Option<std::time::SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<StepUp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approve: Option<Approve>,
    /// Ecosystem-defined extension members (SPEC §4.5.1).
    ///
    /// Carried explicitly rather than swept up by relaxing
    /// `deny_unknown_fields`: the published payload schemas declare an `ext`
    /// slot, so a conforming producer may send one, and rejecting the whole
    /// document over it would break interop with a peer doing exactly what the
    /// spec allows. Keeping `deny_unknown_fields` alongside it means a *typo*
    /// is still refused rather than silently ignored — which is the guard that
    /// clause was there for.
    ///
    /// The VTA does not interpret the contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<Value>,
}

impl AclEntry {
    /// Build an entry from the three members that carry its authorization.
    ///
    /// `#[non_exhaustive]`, so it cannot be built with a struct literal from
    /// outside this crate — the `ext` member added in #1231 broke every such
    /// literal, and the next schema revision would do it again.
    ///
    /// **`scopes` is an argument rather than a default, and `allowed_keys` is
    /// not one at all.** Both encode a grant whose empty case is not its
    /// neutral case: empty `scopes` means *unrestricted* for an admin role and
    /// *authorized nowhere* for every other, and on `allowed_keys` `None` and
    /// `Some(vec![])` are opposite grants — absent reaches every key the scopes
    /// reach, present-but-empty reaches none. A constructor that defaulted
    /// either would be picking a grant on the caller's behalf, and picking the
    /// wrong one silently. So the caller states `scopes`, and `allowed_keys`
    /// starts absent — the same thing an entry predating the member means — and
    /// must be set deliberately to narrow it.
    pub fn new(subject: String, role: String, scopes: Vec<String>) -> Self {
        Self {
            subject,
            role,
            scopes,
            allowed_keys: None,
            label: None,
            created_at: None,
            created_by: None,
            updated_at: None,
            updated_by: None,
            expires_at: None,
            step_up: None,
            approve: None,
            ext: None,
        }
    }
}

/// Unix epoch seconds → RFC 3339, for the wire.
fn to_rfc3339(epoch: u64) -> Option<std::time::SystemTime> {
    i64::try_from(epoch)
        .ok()
        .and_then(affinidi_time::from_unix_seconds)
}

/// A room's `until` on the wire, whole seconds. One RFC 3339 cannot write (a
/// year past 9999, which nothing parsed can hold) is written as the last
/// instant it can: an end earlier than asked, never none.
fn until_text(until: std::time::SystemTime) -> String {
    crate::tt_time::rfc3339_secs(until).unwrap_or_else(|_| "9999-12-31T23:59:59Z".to_owned())
}

/// RFC 3339 → Unix epoch seconds, for the store. Pre-epoch instants clamp to
/// 0 rather than wrapping, which for an `expiresAt` reads as "already expired"
/// — the safe direction for a timestamp that gates authority.
pub fn to_epoch(ts: std::time::SystemTime) -> u64 {
    u64::try_from(affinidi_time::unix_seconds(ts)).unwrap_or(0)
}

impl AclEntry {
    /// Build the wire form from the internal result body.
    pub fn from_result(r: &CreateAclResultBody) -> Self {
        let step_up = StepUp {
            approver: r.step_up_approver.clone(),
            require: r.step_up_require.clone(),
        };
        let approve = Approve {
            all: r.approve_all_contexts,
            scopes: r.approve_contexts.clone(),
        };
        Self {
            subject: r.did.clone(),
            role: r.role.clone(),
            scopes: r.allowed_contexts.clone(),
            allowed_keys: r.allowed_keys.clone(),
            label: r.label.clone(),
            created_at: to_rfc3339(r.created_at),
            created_by: Some(r.created_by.clone()),
            updated_at: None,
            updated_by: None,
            expires_at: r.expires_at.and_then(to_rfc3339),
            step_up: (!step_up.is_empty()).then_some(step_up),
            approve: (!approve.is_empty()).then_some(approve),
            // One extension member the VTA does author: the capability
            // narrowing. The framework has no vocabulary for it, and an
            // operator who cannot read a restriction back cannot verify it.
            ext: claim_by_into_ext(
                handoff_into_ext(capabilities_into_ext(None, &r.capabilities), r.handoff),
                r.claim_by,
            ),
        }
    }

    /// The step-up approver this entry names, if any.
    pub fn step_up_approver(&self) -> Option<String> {
        self.step_up.as_ref().and_then(|s| s.approver.clone())
    }

    /// The per-entry step-up mode override, if any.
    pub fn step_up_require(&self) -> Option<String> {
        self.step_up.as_ref().and_then(|s| s.require.clone())
    }

    /// The approve-authority this entry carries. Absent → confers nothing.
    pub fn approve_scope(&self) -> ApproveScope {
        self.approve
            .as_ref()
            .map(Approve::to_scope)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VTI-CLT-014: the claim deadline round-trips through `ext` as RFC 3339,
    /// beside what `ext` already holds, and a malformed value is refused
    /// rather than read as no deadline.
    #[test]
    fn vti_clt_014_claim_by_round_trips_through_ext() {
        let ext = claim_by_into_ext(Some(serde_json::json!({"x.y": 1})), Some(1_800_000_000));
        assert_eq!(
            ext.as_ref().unwrap()[CLAIM_BY_EXT_MEMBER],
            "2027-01-15T08:00:00Z"
        );
        assert_eq!(ext.as_ref().unwrap()["x.y"], 1);
        assert_eq!(claim_by_from_ext(ext.as_ref()), Ok(Some(1_800_000_000)));
        assert_eq!(claim_by_into_ext(None, None), None);
        assert_eq!(claim_by_from_ext(None), Ok(None));
        for bad in [
            serde_json::json!(1_800_000_000),
            serde_json::json!("tomorrow"),
        ] {
            let ext = serde_json::json!({ CLAIM_BY_EXT_MEMBER: bad });
            assert!(claim_by_from_ext(Some(&ext)).is_err(), "{ext}");
        }
    }

    #[test]
    fn empty_approve_and_step_up_are_omitted_not_emitted() {
        let e = AclEntry {
            subject: "did:key:z6MkA".into(),
            role: "reader".into(),
            scopes: vec![],
            allowed_keys: None,
            label: None,
            created_at: None,
            created_by: None,
            updated_at: None,
            updated_by: None,
            expires_at: None,
            step_up: None,
            approve: None,
            ext: None,
        };
        let v = serde_json::to_value(&e).unwrap();
        assert!(v.get("approve").is_none(), "{v}");
        assert!(v.get("stepUp").is_none(), "{v}");
        assert!(v.get("scopes").is_none(), "empty scopes are omitted: {v}");
    }

    /// Omission and "confers nothing" must agree, so a consumer that drops the
    /// member grants less rather than more.
    #[test]
    fn absent_approve_confers_nothing() {
        let e: AclEntry =
            serde_json::from_value(serde_json::json!({"subject": "did:key:zA", "role": "admin"}))
                .unwrap();
        assert_eq!(e.approve_scope(), ApproveScope::None);
    }

    #[test]
    fn approve_all_takes_precedence_over_scopes() {
        let a = Approve {
            all: true,
            scopes: vec!["ctx-a".into()],
        };
        assert_eq!(a.to_scope(), ApproveScope::All);
    }

    #[test]
    fn approve_scope_round_trips() {
        for s in [
            ApproveScope::None,
            ApproveScope::All,
            ApproveScope::Contexts(vec!["a".into(), "b".into()]),
        ] {
            assert_eq!(Approve::from_scope(&s).to_scope(), s);
        }
    }

    #[test]
    fn expiry_round_trips_through_rfc3339() {
        let epoch = 1_800_000_000u64;
        let ts = to_rfc3339(epoch).expect("representable");
        assert_eq!(to_epoch(ts), epoch);
        assert_eq!(
            crate::tt_time::rfc3339_offset(ts).unwrap(),
            "2027-01-15T08:00:00+00:00"
        );
    }

    /// `allowedKeys` (#818): absent and empty are opposite grants and both
    /// must survive the wire. `Some([])` emits `"allowedKeys": []`; `None`
    /// emits nothing — collapsing them would turn "may sign with no keys"
    /// into "may sign with every key in scope".
    #[test]
    fn allowed_keys_empty_and_absent_both_survive_the_wire() {
        let mut e: AclEntry =
            serde_json::from_value(serde_json::json!({"subject": "did:key:zA", "role": "reader"}))
                .unwrap();
        assert_eq!(e.allowed_keys, None, "absent decodes to None (no filter)");
        let v = serde_json::to_value(&e).unwrap();
        assert!(
            v.get("allowedKeys").is_none(),
            "no filter emits nothing: {v}"
        );

        e.allowed_keys = Some(vec![]);
        let v = serde_json::to_value(&e).unwrap();
        assert_eq!(
            v.get("allowedKeys"),
            Some(&serde_json::json!([])),
            "the empty filter must be emitted, not skipped: {v}"
        );
        let back: AclEntry = serde_json::from_value(v).unwrap();
        assert_eq!(back.allowed_keys, Some(vec![]));

        // And the wire casing is the canonical camelCase, pinned (#656/#658).
        e.allowed_keys = Some(vec!["key-1".into()]);
        let v = serde_json::to_value(&e).unwrap();
        assert!(v.get("allowedKeys").is_some(), "{v}");
        assert!(v.get("allowed_keys").is_none(), "{v}");
    }

    /// The wire form is camelCase; the pre-fold snake_case names are gone.
    #[test]
    fn wire_form_is_camel_case() {
        let e = AclEntry {
            subject: "did:key:zA".into(),
            role: "admin".into(),
            scopes: vec!["ctx".into()],
            allowed_keys: None,
            label: None,
            created_at: None,
            created_by: None,
            updated_at: None,
            updated_by: None,
            expires_at: to_rfc3339(1_800_000_000),
            step_up: Some(StepUp {
                approver: Some("did:key:zB".into()),
                require: Some("delegated".into()),
            }),
            approve: None,
            ext: None,
        };
        let v = serde_json::to_value(&e).unwrap();
        assert!(v.get("expiresAt").is_some(), "{v}");
        assert!(v.get("stepUp").is_some(), "{v}");
        assert!(v.get("allowed_contexts").is_none(), "{v}");
        assert!(v.get("did").is_none(), "subject, not did: {v}");
    }

    fn rooms(v: Value) -> Result<RoomsInExt, String> {
        rooms_from_ext(Some(&serde_json::json!({ ROOMS_EXT_MEMBER: v })))
    }

    #[test]
    fn rooms_from_ext_reads_strings_objects_and_both() {
        let t = affinidi_time::parse_rfc3339("2026-12-14T00:00:00Z").unwrap();
        assert_eq!(
            rooms(serde_json::json!(["did:key:zA"])).unwrap(),
            RoomsInExt::Only([("did:key:zA".to_string(), None)].into())
        );
        assert_eq!(
            rooms(serde_json::json!([{ "roomId": "did:key:zB", "until": "2026-12-14T00:00:00Z" }]))
                .unwrap(),
            RoomsInExt::Only([("did:key:zB".to_string(), Some(t))].into())
        );
        let both = rooms(serde_json::json!([
            "did:key:zA",
            { "roomId": "did:key:zB", "until": "2026-12-14T00:00:00Z" },
            { "roomId": "did:key:zC" },
        ]))
        .unwrap();
        assert_eq!(
            both,
            RoomsInExt::Only(
                [
                    ("did:key:zA".to_string(), None),
                    ("did:key:zB".to_string(), Some(t)),
                    ("did:key:zC".to_string(), None),
                ]
                .into()
            )
        );
        assert_eq!(
            rooms(serde_json::json!([])).unwrap(),
            RoomsInExt::Only(RoomScope::new())
        );
        assert_eq!(rooms(Value::Null).unwrap(), RoomsInExt::Clear);
        assert_eq!(rooms_from_ext(None).unwrap(), RoomsInExt::Absent);
    }

    #[test]
    fn rooms_from_ext_refuses_what_it_cannot_read_safely() {
        for bad in [
            serde_json::json!("did:key:zA"),
            serde_json::json!([1]),
            serde_json::json!([""]),
            serde_json::json!([{ "roomId": "" }]),
            serde_json::json!([{ "until": "2026-12-14T00:00:00Z" }]),
            serde_json::json!([{ "roomId": "did:key:zA", "until": "tomorrow" }]),
            // A member this build does not know (a later floor, say) is refused,
            // not dropped: it would narrow, and dropping it would widen.
            serde_json::json!([{ "roomId": "did:key:zA", "floor": "2026-12-01T00:00:00Z" }]),
            serde_json::json!([
                "did:key:zA",
                { "roomId": "did:key:zA", "until": "2026-12-14T00:00:00Z" }
            ]),
        ] {
            assert!(rooms(bad.clone()).is_err(), "{bad} must be refused");
        }
        // The same room twice, the same way, is one room.
        assert_eq!(
            rooms(serde_json::json!(["did:key:zA", { "roomId": "did:key:zA" }])).unwrap(),
            RoomsInExt::Only([("did:key:zA".to_string(), None)].into())
        );
    }

    #[test]
    fn rooms_into_ext_writes_strings_unless_a_room_has_an_end_time() {
        let plain: RoomScope = [("did:key:zA".to_string(), None)].into();
        assert_eq!(
            rooms_into_ext(None, Some(&plain)).unwrap(),
            serde_json::json!({ ROOMS_EXT_MEMBER: ["did:key:zA"] })
        );
        let t = affinidi_time::parse_rfc3339("2026-12-14T00:00:00Z").unwrap();
        let mixed: RoomScope = [
            ("did:key:zA".to_string(), None),
            ("did:key:zB".to_string(), Some(t)),
        ]
        .into();
        let ext = rooms_into_ext(None, Some(&mixed)).unwrap();
        assert_eq!(
            ext,
            serde_json::json!({ ROOMS_EXT_MEMBER: [
                "did:key:zA",
                { "roomId": "did:key:zB", "until": "2026-12-14T00:00:00Z" },
            ] })
        );
        assert_eq!(rooms_from_ext(Some(&ext)).unwrap(), RoomsInExt::Only(mixed));
        assert_eq!(rooms_into_ext(None, None), None);
    }

    #[test]
    fn presentation_lifetime_reads_absent_null_and_seconds() {
        let of = |v: Value| {
            presentation_lifetime_from_ext(Some(
                &serde_json::json!({ PRESENTATION_LIFETIME_EXT_MEMBER: v }),
            ))
        };
        assert_eq!(presentation_lifetime_from_ext(None).unwrap(), None);
        assert_eq!(of(Value::Null).unwrap(), Some(None));
        assert_eq!(of(serde_json::json!(3600)).unwrap(), Some(Some(3600)));
        for bad in [
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("3600"),
        ] {
            assert!(of(bad.clone()).is_err(), "{bad} must be refused");
        }
        assert_eq!(
            presentation_lifetime_into_ext(None, Some(3600)).unwrap(),
            serde_json::json!({ PRESENTATION_LIFETIME_EXT_MEMBER: 3600 })
        );
    }
}
