//! Rooms the community **owns** — the owner's half of `vtc/rooms/community/*` and
//! `vtc/rooms/offers/*` (`docs/05-design-notes/data-rooms-files.md` §8.4).
//!
//! # Who holds what
//!
//! The community is the owner of these rooms and **its own VTA is their key holder**: the
//! VTA mints each room's DID from the `room` template, signs the room's credentials and
//! holds the community's place in a sealed room's MLS group. This service holds no room
//! key and no group secret. It acts on a room exactly as any owner's client does — by
//! sending its VTA the `rooms/owner/*` tasks the VTA serves for every owner — over the
//! messaging link it already keeps ([`crate::vta_link`], TSP > DIDComm, the VTA reached
//! through its mediator and never inbound), signed as this community. The VTA applies its
//! own gates to every call: this community's entry there, the context's signing policy.
//!
//! # The owner's record is not the host's
//!
//! The same service also hosts the room. Invariant I5 keeps the **host** from consulting
//! membership: a community room's records are authorized by credential chains exactly as a
//! member's room's are, and nothing on the host path ([`super::handlers`]) reads this
//! module. What lives here — whom the community offered admission to and admitted — is what
//! an owner knows anyway, because it signed their credentials. It is in its own keyspace
//! ([`crate::store::keyspaces::COMMUNITY_ROOMS`]) so the separation is structural.
//!
//! # A room's identity, published
//!
//! A room's DID has to resolve before anyone can verify what it issued — the VTA checks the
//! community's own credentials as it stores them. With `[rooms.community] webvh_server` the
//! VTA publishes each room's log on that hosting server. Without it the room's DID is
//! minted serverless at `<public_url>/room-dids/<id>/did.jsonl`, and this service serves
//! that log ([`serve_room_did_log`]) — the VTA answers a serverless create with the log
//! for the caller to serve (`webvh/dids/create/1.1`).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::community_lifecycle::OwnerStatus;
use super::vta_storage::{PeerError, VtaChannel};
use crate::server::AppState;

/// Which signal delays the community applies, as host, to a room it owns
/// (`vtc/rooms/community/create/0.5` item 10, `update/0.4` item 14). Either, as for the
/// rooms it hosts for others (`rooms/signal-delay/set/0.1`): a community whose governance
/// kept the delay everywhere would refuse `none` with `signalDelayNotPermitted`.
pub(crate) const SIGNAL_DELAY_POLICY: vti_rooms::signal_delay::SignalDelayPolicy =
    vti_rooms::signal_delay::SignalDelayPolicy::Either;

/// The declared codes this module's tasks answer with, named once for the handlers and
/// the error-code census.
pub mod codes {
    use vti_specs::vtc::rooms::community::{
        archive::v0_1 as archive, create::v0_4 as create, create::v0_5 as create_v5,
        get::v0_3 as get, get::v0_4 as get_v4, get::v0_5 as get_v5, members::add::v0_2 as add,
        members::list::v0_1 as members_list, members::list::v0_2 as members_list_v2,
        members::remove::v0_2 as remove, removal::cancel::v0_1 as removal_cancel,
        remove::v0_1 as remove_room, unarchive::v0_1 as unarchive, update::v0_3 as update,
        update::v0_4 as update_v4,
    };
    use vti_specs::vtc::rooms::community::{
        create::v0_6 as create_v6, get::v0_6 as get_v6, update::v0_5 as update_v5,
    };
    use vti_specs::vtc::rooms::memberships::list::v0_1 as memberships_list;
    use vti_specs::vtc::rooms::memberships::list::v0_2 as memberships_list_v2;
    use vti_specs::vtc::rooms::offers::{accept::v0_1 as accept, list::v0_4 as list};

    pub const UPDATE_NOT_FOUND: &str = update::error_codes::NOT_FOUND.code;

    pub const CREATE_VISIBILITY_NOT_PERMITTED: &str =
        create::error_codes::VISIBILITY_NOT_PERMITTED.code;
    pub const CREATE_UNKNOWN_STORAGE_CONFIG: &str =
        create::error_codes::UNKNOWN_STORAGE_CONFIG.code;
    pub const CREATE_NO_KEY_HOLDER: &str = create::error_codes::NO_KEY_HOLDER.code;
    pub const CREATE_KEY_HOLDER_UNAVAILABLE: &str =
        create::error_codes::KEY_HOLDER_UNAVAILABLE.code;
    pub const CREATE_KEY_HOLDER_REFUSED: &str = create::error_codes::KEY_HOLDER_REFUSED.code;
    pub const GET_NOT_FOUND: &str = get::error_codes::NOT_FOUND.code;
    pub const ADD_NOT_FOUND: &str = add::error_codes::NOT_FOUND.code;
    pub const ADD_NOT_A_MEMBER: &str = add::error_codes::NOT_A_MEMBER.code;
    pub const ADD_ALREADY_MEMBER: &str = add::error_codes::ALREADY_MEMBER.code;
    pub const ADD_KEY_HOLDER_UNAVAILABLE: &str = add::error_codes::KEY_HOLDER_UNAVAILABLE.code;
    pub const ADD_KEY_HOLDER_REFUSED: &str = add::error_codes::KEY_HOLDER_REFUSED.code;
    pub const ADD_WRONG_STATE: &str = add::error_codes::WRONG_STATE.code;
    pub const GET_V4_NOT_FOUND: &str = get_v4::error_codes::NOT_FOUND.code;
    pub const GET_V5_NOT_FOUND: &str = get_v5::error_codes::NOT_FOUND.code;
    pub const GET_V6_NOT_FOUND: &str = get_v6::error_codes::NOT_FOUND.code;
    pub const CREATE_V6_SIGNAL_DELAY_NOT_PERMITTED: &str =
        create_v6::error_codes::SIGNAL_DELAY_NOT_PERMITTED.code;
    pub const UPDATE_V5_SIGNAL_DELAY_NOT_PERMITTED: &str =
        update_v5::error_codes::SIGNAL_DELAY_NOT_PERMITTED.code;
    pub const CREATE_SIGNAL_DELAY_NOT_PERMITTED: &str =
        create_v5::error_codes::SIGNAL_DELAY_NOT_PERMITTED.code;
    pub const UPDATE_SIGNAL_DELAY_NOT_PERMITTED: &str =
        update_v4::error_codes::SIGNAL_DELAY_NOT_PERMITTED.code;
    pub const MEMBERS_LIST_V2_NOT_FOUND: &str = members_list_v2::error_codes::NOT_FOUND.code;
    pub const MEMBERSHIPS_LIST_V2_NOT_A_MEMBER: &str =
        memberships_list_v2::error_codes::NOT_A_MEMBER.code;
    pub const ARCHIVE_NOT_FOUND: &str = archive::error_codes::NOT_FOUND.code;
    pub const ARCHIVE_WRONG_STATE: &str = archive::error_codes::WRONG_STATE.code;
    pub const ARCHIVE_KEY_HOLDER_UNAVAILABLE: &str =
        archive::error_codes::KEY_HOLDER_UNAVAILABLE.code;
    pub const ARCHIVE_KEY_HOLDER_REFUSED: &str = archive::error_codes::KEY_HOLDER_REFUSED.code;
    pub const UNARCHIVE_NOT_FOUND: &str = unarchive::error_codes::NOT_FOUND.code;
    pub const UNARCHIVE_WRONG_STATE: &str = unarchive::error_codes::WRONG_STATE.code;
    pub const UNARCHIVE_KEY_HOLDER_UNAVAILABLE: &str =
        unarchive::error_codes::KEY_HOLDER_UNAVAILABLE.code;
    pub const UNARCHIVE_KEY_HOLDER_REFUSED: &str = unarchive::error_codes::KEY_HOLDER_REFUSED.code;
    pub const REMOVE_ROOM_NOT_FOUND: &str = remove_room::error_codes::NOT_FOUND.code;
    pub const REMOVE_ROOM_WRONG_STATE: &str = remove_room::error_codes::WRONG_STATE.code;
    pub const REMOVE_ROOM_KEY_HOLDER_UNAVAILABLE: &str =
        remove_room::error_codes::KEY_HOLDER_UNAVAILABLE.code;
    pub const REMOVE_ROOM_KEY_HOLDER_REFUSED: &str =
        remove_room::error_codes::KEY_HOLDER_REFUSED.code;
    pub const REMOVAL_CANCEL_NOT_FOUND: &str = removal_cancel::error_codes::NOT_FOUND.code;
    pub const REMOVAL_CANCEL_WRONG_STATE: &str = removal_cancel::error_codes::WRONG_STATE.code;
    /// `remove/0.2`: a purge before the community's minimum it will not bring forward.
    pub const REMOVE_ROOM_GRACE_BELOW_MINIMUM: &str =
        vti_specs::vtc::rooms::community::remove::v0_2::error_codes::GRACE_BELOW_MINIMUM.code;
    /// `removal/settings/update/0.1`: a default below the minimum asked for.
    pub const SETTINGS_DEFAULT_BELOW_MINIMUM: &str =
        vti_specs::vtc::rooms::community::removal::settings::update::v0_1::error_codes::DEFAULT_BELOW_MINIMUM.code;
    pub const REMOVE_NOT_FOUND: &str = remove::error_codes::NOT_FOUND.code;
    pub const REMOVE_NOT_IN_ROOM: &str = remove::error_codes::NOT_IN_ROOM.code;
    pub const REMOVE_KEY_HOLDER_UNAVAILABLE: &str =
        remove::error_codes::KEY_HOLDER_UNAVAILABLE.code;
    pub const REMOVE_KEY_HOLDER_REFUSED: &str = remove::error_codes::KEY_HOLDER_REFUSED.code;
    pub const MEMBERS_LIST_NOT_FOUND: &str = members_list::error_codes::NOT_FOUND.code;
    pub const OFFERS_LIST_NOT_A_MEMBER: &str = list::error_codes::NOT_A_MEMBER.code;
    pub const MEMBERSHIPS_LIST_NOT_A_MEMBER: &str =
        memberships_list::error_codes::NOT_A_MEMBER.code;
    pub const ACCEPT_NOT_FOUND: &str = accept::error_codes::NOT_FOUND.code;
    pub const ACCEPT_NOT_A_MEMBER: &str = accept::error_codes::NOT_A_MEMBER.code;
    pub const ACCEPT_OFFER_EXPIRED: &str = accept::error_codes::OFFER_EXPIRED.code;
    pub const ACCEPT_KEY_PACKAGE_REQUIRED: &str = accept::error_codes::KEY_PACKAGE_REQUIRED.code;
    pub const ACCEPT_KEY_PACKAGE_NOT_EXPECTED: &str =
        accept::error_codes::KEY_PACKAGE_NOT_EXPECTED.code;
    pub const ACCEPT_KEY_PACKAGE_INVALID: &str = accept::error_codes::KEY_PACKAGE_INVALID.code;
    pub const ACCEPT_ALREADY_ACCEPTED: &str = accept::error_codes::ALREADY_ACCEPTED.code;
    pub const ACCEPT_ADMISSION_PENDING: &str = accept::error_codes::ADMISSION_PENDING.code;
    pub const ACCEPT_KEY_HOLDER_REFUSED: &str = accept::error_codes::KEY_HOLDER_REFUSED.code;
}

/// How long the VTA has to answer a step that only signs (mint, issue, store).
pub const SIGN_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the VTA has to answer a step that advances the room at its host — this
/// service — and so makes a round trip of its own before it answers.
pub const ADVANCE_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a Welcome is kept after an acceptance, to answer a repeated accept carrying
/// the same KeyPackage (`vtc/rooms/offers/accept` *Repeating an accept*). It matches the
/// life of the KeyPackage it is sealed to: a member's VTA discards an unused one after
/// seven days, so a Welcome kept longer could open nothing.
pub const WELCOME_KEPT: Duration = Duration::from_secs(604800);

/// The path a serverless room identity's log is served under: `/room-dids/<id>/did.jsonl`.
pub const ROOM_DID_PATH: &str = "room-dids";

/// A room the community owns, as the owner records it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OwnedRoom {
    pub room_id: String,
    pub label: String,
    /// `open`, `attributed` or `private`.
    pub visibility: String,
    /// The key the community's VTA signs as the room with — the `room` template's
    /// `#key-1`. Named on every `rooms/owner/*` call: nothing at the VTA maps a room's DID
    /// to its key.
    pub signing_key_id: String,
    /// The administrator who created it.
    pub created_by: String,
    /// RFC 3339.
    pub created_at: String,
    /// When the community's own `admin` authority over the room expires, RFC 3339.
    pub owner_authority_valid_until: String,
    /// The `<id>` this service serves the room's log under, for a serverless identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_path: Option<String>,
    /// What the room is for (`vtc/rooms/community/update/0.3`). Like [`Self::label`], the
    /// owner's record: never in the host record, and in the room only as its profile,
    /// written by its VTA ([`crate::rooms::community_profile`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// What administrators file the room under, as a set kept sorted. Shown to holders of
    /// `vtc.rooms.manage` only — never in an offer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// When the label, description or tags last changed, RFC 3339. Absent until the first
    /// change after creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_updated_at: Option<String>,
    /// The administrator who made that change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_updated_by: Option<String>,
    /// Where the room stands in its owner's lifecycle — archived, scheduled for removal,
    /// purged ([`super::community_lifecycle`]). Absent, for every room stored before
    /// archival existed: `active`.
    #[serde(default, skip_serializing_if = "OwnerStatus::is_initial")]
    pub status: OwnerStatus,
    /// The host record as it last stood before the room was purged: what the owner's reads
    /// show as a purging or removed room's `room` (`vtc/_shared/0.5` `CommunityRoomV3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted_snapshot: Option<Value>,
}

/// The three credentials issued to a member, kept for them to collect.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OfferCredentials {
    pub invitation: String,
    pub membership: String,
    pub authority: String,
}

/// The Welcome an acceptance produced, kept to answer a repeat with the same KeyPackage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeptWelcome {
    /// SHA-256 of the KeyPackage as sent (its base64url text), hex.
    pub key_package_digest: String,
    pub welcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratchet_tree: Option<String>,
    /// The room epoch the member joined at.
    pub epoch: u64,
}

/// One party offered admission to, or admitted to, a room the community owns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemberRecord {
    pub room_id: String,
    pub member: String,
    /// `read`, `write`, `curate` — never `admin`.
    pub actions: Vec<String>,
    /// RFC 3339: when the member's authority credential expires.
    pub valid_until: String,
    /// `offered`, `admitted`, `suspended` or `removed`.
    pub state: String,
    pub offered_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_at: Option<String>,
    /// RFC 3339: when the room was closed to its members and this admission withdrawn with
    /// everyone's (`suspended`, `vtc/rooms/community/archive/0.1`). Present exactly while
    /// the record is `suspended`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspended_at: Option<String>,
    /// The offer's credentials. Dropped when the member is removed or the offer withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<OfferCredentials>,
    /// The Welcome of a sealed-tier acceptance, while a repeat can still be answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub welcome: Option<KeptWelcome>,
    /// The room epoch the member was admitted at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admitted_epoch: Option<u64>,
    /// The latest renewal of this admission, kept for the member to collect
    /// (`vtc/rooms/offers/list/0.3` `renewals`) until the credentials it renews
    /// expire. Dropped when the member is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewal: Option<Renewal>,
    /// What covers this admission: empty for an administrator's direct admission
    /// (every record before group bindings); otherwise the group room bindings
    /// (`gb_…`) that do, with [`MemberRecord::DIRECT`] first where an
    /// administrator admitted the member too. A member leaving a group is
    /// removed from the room only when no source is left
    /// (`vtc/groups/bindings/add`, `groups::bindings`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
}

/// A renewal of an admission: the room's fresh membership and authority
/// credentials, granting the same actions until a later expiry. No invitation:
/// the member is already in the room.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Renewal {
    pub membership: String,
    pub authority: String,
    /// RFC 3339: when the renewed authority expires.
    pub valid_until: String,
    /// RFC 3339: when the authority it replaces expires; listed until then.
    pub renews: String,
    /// RFC 3339.
    pub issued_at: String,
}

impl MemberRecord {
    pub const OFFERED: &'static str = "offered";
    pub const ADMITTED: &'static str = "admitted";
    pub const REMOVED: &'static str = "removed";
    /// Admitted, but the room was closed to every member — archived with `noAccess`, or
    /// scheduled for removal — and the admission's credentials withdrawn with everyone's.
    /// Restored when the room reopens, never once it is purged.
    pub const SUSPENDED: &'static str = "suspended";
    /// The source of an administrator's direct admission, where a binding covers
    /// the member too.
    pub const DIRECT: &'static str = "direct";

    /// Whether an administrator admitted the member directly.
    pub fn is_direct(&self) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|s| s == Self::DIRECT)
    }

    /// The `RoomMember` of `vtc/_shared/0.1/community-room`, which has no `suspended`: a
    /// suspended admission is still one — the member is in the room, on a sealed tier in its
    /// group — so it reads as `admitted` there.
    pub fn wire(&self) -> Value {
        let mut v = self.wire_v2();
        if self.state == Self::SUSPENDED {
            v["state"] = Value::from(Self::ADMITTED);
        }
        if let Some(o) = v.as_object_mut() {
            o.remove("suspendedAt");
        }
        v
    }

    /// The `RoomMemberV2` of `vtc/_shared/0.5/community-room`.
    pub fn wire_v2(&self) -> Value {
        let mut v = serde_json::json!({
            "member": self.member,
            "actions": self.actions,
            "validUntil": self.valid_until,
            "state": self.state,
            "offeredAt": self.offered_at,
        });
        if let Some(at) = self
            .suspended_at
            .as_ref()
            .filter(|_| self.state == Self::SUSPENDED)
        {
            v["suspendedAt"] = Value::from(at.clone());
        }
        if let Some(at) = &self.admitted_at {
            v["admittedAt"] = Value::from(at.clone());
        }
        if let Some(at) = &self.removed_at {
            v["removedAt"] = Value::from(at.clone());
        }
        v
    }

    /// Whether a repeated accept can still be answered from what is kept, at `now`.
    pub fn welcome_kept(&self, now: SystemTime) -> bool {
        self.state == Self::ADMITTED
            && self
                .admitted_at
                .as_deref()
                .and_then(vti_rooms::clock::parse_rfc3339)
                .is_some_and(|a| now < vti_rooms::clock::add(a, WELCOME_KEPT))
    }
}

/// The digest a [`KeptWelcome`] is matched on.
pub fn key_package_digest(key_package: &str) -> String {
    hex::encode(Sha256::digest(key_package.as_bytes()))
}

/// Why a member's admissions to the community's rooms are being removed without an
/// administrator asking (`vtc/rooms/community/members/add` item 6: a member who leaves the
/// community **SHOULD** be removed from every room it owns).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DepartureCause {
    /// They left, through `vtc/members/self-remove`.
    Left,
    /// An administrator removed them from the community (`vtc/members/admin-remove`), or
    /// their member record says they were removed.
    Removed,
    /// Their ACL entry was removed while their member record remained (an ACL revocation,
    /// or `vtc acl remove` offline).
    AclRemoved,
    /// Their ACL entry expired.
    Expired,
    /// Their ACL entry is suspended (an open cooling-off reduction of their authority).
    Suspended,
    /// They are no longer in the group whose room binding admitted them, and nothing else
    /// covers the admission (`vtc/groups/bindings/add`, [`crate::groups::bindings`]).
    LeftGroup,
}

impl DepartureCause {
    /// The reason recorded with each automatic removal, naming the departure.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Left => "Left the community.",
            Self::Removed => "Removed from the community.",
            Self::AclRemoved => "Their access-control entry at the community was removed.",
            Self::Expired => "Their access-control entry at the community expired.",
            Self::Suspended => "Their access-control entry at the community was suspended.",
            Self::LeftGroup => "No longer in the group this room is bound to.",
        }
    }
}

/// A removal from one room the community owns, owed because the member left the community,
/// recorded durably at the departure and driven to completion by
/// [`crate::rooms::departures`] — the one retry owner. Kept in this keyspace (backed up), so
/// a restart, or a restore, resumes it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingRemoval {
    pub room_id: String,
    pub member: String,
    pub cause: DepartureCause,
    /// RFC 3339: when the departure was recorded.
    pub departed_at: String,
    /// Attempts made at the community's VTA so far.
    #[serde(default)]
    pub attempts: u32,
    /// RFC 3339: not attempted before this.
    pub next_attempt_at: String,
    /// RFC 3339 of the last attempt that did not complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<String>,
    /// Why the last attempt did not complete: the VTA's own code and message, or that it did
    /// not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl PendingRemoval {
    /// As an administrator's read shows it, under `ext["org.openvtc"].departureRemovals`:
    /// `pending` until an attempt fails, `retrying` after.
    pub fn wire(&self) -> Value {
        let mut v = serde_json::json!({
            "roomId": self.room_id,
            "member": self.member,
            "cause": self.cause,
            "departedAt": self.departed_at,
            "status": if self.last_error.is_some() { "retrying" } else { "pending" },
            "attempts": self.attempts,
            "nextAttemptAt": self.next_attempt_at,
        });
        if let Some(at) = &self.last_attempt_at {
            v["lastAttemptAt"] = Value::from(at.clone());
        }
        if let Some(e) = &self.last_error {
            v["lastError"] = Value::from(e.clone());
        }
        v
    }
}

/// A served room identity's log.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DidLog {
    did: String,
    log: String,
}

/// Why the community's VTA did not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HolderError {
    /// No answer this service could read, or it could not ask (no level, no
    /// resolver, an answer of the wrong shape): the outcome is unknown.
    Unavailable(String),
    /// The VTA's transport gave no answer at all: not delivered, or no reply
    /// within the deadline. The outcome is unknown, and the next request to
    /// the VTA is likely to fare the same — unlike [`Self::Unavailable`],
    /// which may be this one request's own trouble.
    NoAnswer(String),
    /// The VTA answered with a refusal — its own code and message.
    Refused { code: String, message: String },
}

impl HolderError {
    /// Whether the VTA may have signed what it was asked to: no answer, or none this service
    /// could read. A refusal signed nothing. A status-list slot the request named is then
    /// kept, never reused (`status_list::settle_unissued`).
    #[must_use]
    pub fn may_have_signed(&self) -> bool {
        matches!(self, Self::Unavailable(_) | Self::NoAnswer(_))
    }

    /// The message, whichever way it was not done.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Unavailable(m) | Self::NoAnswer(m) => m.clone(),
            Self::Refused { code, message } => format!("{code}: {message}"),
        }
    }

    /// `details` for a `keyHolderRefused`: the VTA's own code and message, bounded as the
    /// specifications bound them.
    pub fn refused_details(code: &str, message: &str) -> Value {
        serde_json::json!({
            "code": truncate(code, 128),
            "message": truncate(message, 500),
        })
    }
}

fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_string(),
        None => s.to_string(),
    }
}

/// The community's VTA, as the key holder of the rooms it owns.
#[derive(Clone)]
pub struct KeyHolder(Arc<dyn VtaChannel>);

impl KeyHolder {
    /// Send one Trust Task to the VTA and read its answer: the `#response` payload, or the
    /// refusal named.
    pub async fn ask(
        &self,
        type_uri: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Value, HolderError> {
        match self.ask_answered(type_uri, payload, timeout).await? {
            Ok(response) => Ok(response),
            Err(error) => Err(HolderError::Refused {
                code: error["code"].as_str().unwrap_or("unknown").to_string(),
                message: error["message"].as_str().unwrap_or("").to_string(),
            }),
        }
    }

    /// [`Self::ask`], with a refusal's whole `trust-task-error` payload — `details`
    /// included — for a caller that must read more than its code.
    pub async fn ask_answered(
        &self,
        type_uri: &str,
        payload: Value,
        timeout: Duration,
    ) -> Result<Result<Value, Value>, HolderError> {
        let reply = self
            .0
            .exchange(type_uri, &payload, timeout)
            .await
            .map_err(|e| match e {
                PeerError::Transient(m) => {
                    HolderError::NoAnswer(format!("the community's VTA could not be reached: {m}"))
                }
                PeerError::NoMatchingProtocol(m) => HolderError::Unavailable(format!(
                    "the community's VTA shares no transport with this community: {m}"
                )),
            })?;
        if reply.type_uri.slug() == "trust-task-error" {
            return Ok(Err(reply.payload));
        }
        if reply.type_uri.to_string() != format!("{type_uri}#response") {
            return Err(HolderError::Unavailable(format!(
                "the community's VTA answered `{}` to `{type_uri}`",
                reply.type_uri
            )));
        }
        Ok(Ok(reply.payload))
    }
}

/// The rooms this community owns: the owner's record, and the key holder it acts through.
pub struct CommunityRooms {
    ks: KeyspaceHandle,
    holder: std::sync::RwLock<Option<KeyHolder>>,
    /// Held across a membership change, which is read-check-ask-the-VTA-write: two changes
    /// to the community's rooms never race each other at the VTA, which holds one pending
    /// advance per room.
    write_lock: tokio::sync::Mutex<()>,
    /// When each member holding an admission was first seen no longer active by the
    /// departure reconciler. In memory only: it guards against reading a write in flight
    /// (a key rotation moves the entry, then the member row) as a departure, and a restart
    /// only delays a removal by one grace period.
    pub(crate) seen_inactive: std::sync::Mutex<std::collections::HashMap<String, SystemTime>>,
    /// Held across every read-modify-write of a room's record ([`Self::record_lock`]): a
    /// renewal moving the authority's expiry and an administrator changing the details
    /// never write back each other's stale copy. Never held across a call to the VTA.
    record_lock: tokio::sync::Mutex<()>,
}

/// Wakes the departure worker: a departure was recorded.
static DEPARTURES: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Tell open consoles that what the owner's reads show of the community's rooms changed
/// (the `communityRooms` topic of `vtc/admin/events/subscribe/0.6`). Called after the
/// record lands, from every write to this keyspace those reads show. A hint, carrying
/// nothing: no room, member or record is named (event 0.4 producer rule 9).
pub(crate) fn changed() {
    crate::admin_events::notify(crate::admin_events::Topic::CommunityRooms);
}

/// Tell the departure worker there is work.
pub fn departure_hint() {
    DEPARTURES.notify_one();
}

/// Wait for [`departure_hint`].
pub async fn departure_hinted() {
    DEPARTURES.notified().await
}

fn room_key(room_id: &str) -> Vec<u8> {
    format!("room:{room_id}").into_bytes()
}

fn member_prefix(room_id: &str) -> Vec<u8> {
    format!("member:{room_id}\u{0}").into_bytes()
}

fn member_key(room_id: &str, member: &str) -> Vec<u8> {
    let mut k = member_prefix(room_id);
    k.extend_from_slice(member.as_bytes());
    k
}

fn holder_prefix(member: &str) -> Vec<u8> {
    format!("holder:{member}\u{0}").into_bytes()
}

fn holder_key(member: &str, room_id: &str) -> Vec<u8> {
    let mut k = holder_prefix(member);
    k.extend_from_slice(room_id.as_bytes());
    k
}

const DEPARTURE_PREFIX: &str = "departure:";

fn departure_room_prefix(room_id: &str) -> Vec<u8> {
    format!("{DEPARTURE_PREFIX}{room_id}\u{0}").into_bytes()
}

fn departure_key(room_id: &str, member: &str) -> Vec<u8> {
    let mut k = departure_room_prefix(room_id);
    k.extend_from_slice(member.as_bytes());
    k
}

fn did_log_key(id: &str) -> Vec<u8> {
    format!("didlog:{id}").into_bytes()
}

impl CommunityRooms {
    pub fn new(ks: KeyspaceHandle, holder: Option<Arc<dyn VtaChannel>>) -> Arc<Self> {
        Arc::new(Self {
            ks,
            holder: std::sync::RwLock::new(holder.map(KeyHolder)),
            write_lock: tokio::sync::Mutex::new(()),
            seen_inactive: Default::default(),
            record_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// The keyspace, for the backup.
    pub fn keyspace(&self) -> &KeyspaceHandle {
        &self.ks
    }

    /// Connect the community's VTA.
    pub fn set_key_holder(&self, vta: Arc<dyn VtaChannel>) {
        *self.holder.write().expect("holder lock") = Some(KeyHolder(vta));
    }

    /// The community's VTA, when this service has a link to one.
    pub fn key_holder(&self) -> Option<KeyHolder> {
        self.holder.read().expect("holder lock").clone()
    }

    /// Hold this across a membership change.
    pub async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.write_lock.lock().await
    }

    /// Hold this across a read-modify-write of one room's record — re-read it under the
    /// guard, change it, write it. Brief: nothing is asked of the VTA while it is held.
    pub async fn record_lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.record_lock.lock().await
    }

    pub async fn room(&self, room_id: &str) -> Result<Option<OwnedRoom>, AppError> {
        self.ks.get(room_key(room_id)).await
    }

    pub async fn put_room(&self, room: &OwnedRoom) -> Result<(), AppError> {
        self.ks.insert(room_key(&room.room_id), room).await?;
        // A hint only: an open console re-reads what it shows (`admin_events`).
        crate::admin_events::notify(crate::admin_events::Topic::Rooms);
        changed();
        Ok(())
    }

    /// Store a change to a room's details only. The `rooms` topic covers the host's view,
    /// which carries no room's details, so this is the `communityRooms` topic's alone
    /// (`vtc/rooms/community/update/0.3` *Live updates*).
    pub async fn put_room_details(&self, room: &OwnedRoom) -> Result<(), AppError> {
        self.ks.insert(room_key(&room.room_id), room).await?;
        changed();
        Ok(())
    }

    /// Every room the community owns, by identifier.
    pub async fn rooms(&self) -> Result<Vec<OwnedRoom>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(b"room:".to_vec()).await? {
            out.push(serde_json::from_slice::<OwnedRoom>(&raw)?);
        }
        out.sort_by(|a, b| a.room_id.cmp(&b.room_id));
        Ok(out)
    }

    pub async fn member(
        &self,
        room_id: &str,
        member: &str,
    ) -> Result<Option<MemberRecord>, AppError> {
        self.ks.get(member_key(room_id, member)).await
    }

    /// Store a member's record, and the index the member's own listing reads.
    pub async fn put_member(&self, record: &MemberRecord) -> Result<(), AppError> {
        self.ks
            .insert(member_key(&record.room_id, &record.member), record)
            .await?;
        self.ks
            .insert(holder_key(&record.member, &record.room_id), &true)
            .await?;
        crate::admin_events::notify(crate::admin_events::Topic::Rooms);
        changed();
        Ok(())
    }

    /// Every member record of a room, by member DID.
    pub async fn members(&self, room_id: &str) -> Result<Vec<MemberRecord>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(member_prefix(room_id)).await? {
            out.push(serde_json::from_slice::<MemberRecord>(&raw)?);
        }
        out.sort_by(|a, b| a.member.cmp(&b.member));
        Ok(out)
    }

    /// Every record naming `member`, across the rooms the community owns, by room.
    pub async fn records_of(&self, member: &str) -> Result<Vec<MemberRecord>, AppError> {
        let prefix = holder_prefix(member);
        let mut out = Vec::new();
        for key in self.ks.prefix_keys(prefix.clone()).await? {
            let Ok(room_id) = std::str::from_utf8(&key[prefix.len()..]) else {
                continue;
            };
            if let Some(r) = self.member(room_id, member).await? {
                out.push(r);
            }
        }
        out.sort_by(|a, b| a.room_id.cmp(&b.room_id));
        Ok(out)
    }

    /// `(admitted, offered)`: members in state `admitted`, and offers not yet accepted or
    /// withdrawn. A `suspended` admission is counted as admitted, as the shapes this
    /// answers for have no other place for it.
    pub async fn counts(&self, room_id: &str) -> Result<(u64, u64), AppError> {
        let (admitted, offered, suspended) = self.counts_v2(room_id).await?;
        Ok((admitted + suspended, offered))
    }

    /// `(admitted, offered, suspended)`.
    pub async fn counts_v2(&self, room_id: &str) -> Result<(u64, u64, u64), AppError> {
        let members = self.members(room_id).await?;
        let count = |s: &str| members.iter().filter(|m| m.state == s).count() as u64;
        Ok((
            count(MemberRecord::ADMITTED),
            count(MemberRecord::OFFERED),
            count(MemberRecord::SUSPENDED),
        ))
    }

    /// Forget what this community keeps beside a purged room's record to act on it — the
    /// profile it writes — leaving the record itself as the room's tombstone.
    ///
    /// The renewal record (`authority-renewal:<room>`) is not among them: the community's
    /// authority over a removed room is renewed until its retirement is settled
    /// (`vtc/rooms/community/remove/0.2` item 14), and the renewal sweeper forgets the
    /// record then (`rooms::community_renewal`).
    pub async fn forget_room_state(&self, room_id: &str) -> Result<(), AppError> {
        self.ks
            .remove(format!("room-profile:{room_id}").into_bytes())
            .await?;
        changed();
        Ok(())
    }

    /// Record that `member` left the community: a [`PendingRemoval`] for every room the
    /// community owns in which they hold an admission or an open offer, unless one is
    /// already owed. Answers how many were recorded. Asks nothing of the VTA — a departure
    /// is never held up by it — and wakes the worker that does.
    ///
    /// The member is named verbatim, as their records are keyed.
    pub async fn record_departure(
        &self,
        member: &str,
        cause: DepartureCause,
        now: SystemTime,
    ) -> Result<usize, AppError> {
        let at = vti_rooms::clock::rfc3339_secs(now);
        let mut recorded = 0;
        for r in self.records_of(member).await? {
            if r.state == MemberRecord::REMOVED
                || self.pending_removal(&r.room_id, member).await?.is_some()
            {
                continue;
            }
            let pending = PendingRemoval {
                room_id: r.room_id.clone(),
                member: member.to_string(),
                cause,
                departed_at: at.clone(),
                attempts: 0,
                next_attempt_at: at.clone(),
                last_attempt_at: None,
                last_error: None,
            };
            self.ks
                .insert(departure_key(&r.room_id, member), &pending)
                .await?;
            recorded += 1;
        }
        if recorded > 0 {
            tracing::info!(
                member,
                ?cause,
                rooms = recorded,
                "a departing member's community-room admissions are queued for removal"
            );
            crate::admin_events::notify(crate::admin_events::Topic::Rooms);
            changed();
            departure_hint();
        }
        Ok(recorded)
    }

    /// Record that `member`'s admission to `room_id` is owed a removal for `cause`,
    /// unless one already is, and wake the worker that drives it ([`Self::record_departure`]
    /// for one room).
    pub async fn record_removal(
        &self,
        room_id: &str,
        member: &str,
        cause: DepartureCause,
        now: SystemTime,
    ) -> Result<bool, AppError> {
        if self.pending_removal(room_id, member).await?.is_some() {
            return Ok(false);
        }
        let at = vti_rooms::clock::rfc3339_secs(now);
        let pending = PendingRemoval {
            room_id: room_id.to_string(),
            member: member.to_string(),
            cause,
            departed_at: at.clone(),
            attempts: 0,
            next_attempt_at: at,
            last_attempt_at: None,
            last_error: None,
        };
        self.ks
            .insert(departure_key(room_id, member), &pending)
            .await?;
        crate::admin_events::notify(crate::admin_events::Topic::Rooms);
        changed();
        departure_hint();
        Ok(true)
    }

    pub async fn pending_removal(
        &self,
        room_id: &str,
        member: &str,
    ) -> Result<Option<PendingRemoval>, AppError> {
        self.ks.get(departure_key(room_id, member)).await
    }

    /// Store a removal owed — retried, or failed and waiting out its backoff.
    pub async fn put_pending_removal(&self, p: &PendingRemoval) -> Result<(), AppError> {
        self.ks
            .insert(departure_key(&p.room_id, &p.member), p)
            .await?;
        changed();
        Ok(())
    }

    pub async fn drop_pending_removal(&self, room_id: &str, member: &str) -> Result<(), AppError> {
        self.ks.remove(departure_key(room_id, member)).await?;
        changed();
        Ok(())
    }

    /// Every removal owed on departure, by room then member.
    pub async fn pending_removals(&self) -> Result<Vec<PendingRemoval>, AppError> {
        self.pending_under(DEPARTURE_PREFIX.as_bytes().to_vec())
            .await
    }

    /// The removals owed on departure in one room, by member.
    pub async fn pending_removals_in(
        &self,
        room_id: &str,
    ) -> Result<Vec<PendingRemoval>, AppError> {
        self.pending_under(departure_room_prefix(room_id)).await
    }

    async fn pending_under(&self, prefix: Vec<u8>) -> Result<Vec<PendingRemoval>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(prefix).await? {
            match serde_json::from_slice::<PendingRemoval>(&raw) {
                Ok(p) => out.push(p),
                Err(e) => tracing::warn!(error = %e, "skipping an unreadable pending removal"),
            }
        }
        out.sort_by(|a, b| (&a.room_id, &a.member).cmp(&(&b.room_id, &b.member)));
        Ok(out)
    }

    /// Write a member's record as removed and drop the removal owed on their departure, as
    /// one batch: a crash leaves either both or neither.
    pub async fn settle_removal(&self, record: &MemberRecord) -> Result<(), AppError> {
        let mut batch = vti_common::store::Batch::new();
        batch.insert(member_key(&record.room_id, &record.member), record)?;
        batch.insert(holder_key(&record.member, &record.room_id), &true)?;
        batch.remove(departure_key(&record.room_id, &record.member));
        self.ks.apply_batch(batch).await?;
        crate::admin_events::notify(crate::admin_events::Topic::Rooms);
        changed();
        Ok(())
    }

    /// Serve `log` as the `did.jsonl` of `did` under `id`.
    pub async fn put_did_log(&self, id: &str, did: &str, log: &str) -> Result<(), AppError> {
        self.ks
            .insert(
                did_log_key(id),
                &DidLog {
                    did: did.to_string(),
                    log: log.to_string(),
                },
            )
            .await
    }

    pub async fn remove_did_log(&self, id: &str) -> Result<(), AppError> {
        self.ks.remove(did_log_key(id)).await
    }

    /// Append `entry` — the deactivating `did.jsonl` line the community's VTA answered
    /// `rooms/owner/retire` with — to the log served under `id`, only once it is verified
    /// as that log's next entry: the whole extended chain is checked (every proof, the
    /// chain of `versionId`s, the DID, the served log a byte prefix:
    /// [`crate::did_log_install::check`]), exactly one entry is added, and that entry
    /// deactivates the DID. Anything else is [`AppendOutcome::Refused`] and nothing is
    /// written: this community serves a room's log only as the room signed it.
    ///
    /// A repeat after a lost answer carries the same entry: when it is already the log's
    /// last line, byte for byte, it was appended before ([`AppendOutcome::Appended`]). A
    /// different line under the same `versionId` is refused.
    pub async fn append_did_log(
        &self,
        id: &str,
        entry: &str,
        version_id: &str,
    ) -> Result<AppendOutcome, AppError> {
        let Some(mut stored) = self.ks.get::<DidLog>(did_log_key(id)).await? else {
            return Ok(AppendOutcome::NoLog);
        };
        let entry = entry.trim_end_matches(['\n', '\r']);
        if last_line(&stored.log) == Some(entry) {
            return Ok(AppendOutcome::Appended);
        }
        if last_version_id(&stored.log).as_deref() == Some(version_id) {
            return Ok(AppendOutcome::Refused(format!(
                "the served log already ends with an entry {version_id} that differs from the \
                 one answered"
            )));
        }
        let mut extended = stored.log.clone();
        if !extended.is_empty() && !extended.ends_with('\n') {
            extended.push('\n');
        }
        extended.push_str(entry);
        extended.push('\n');
        if let Err(reason) = verify_deactivating_append(&stored.did, &stored.log, &extended) {
            return Ok(AppendOutcome::Refused(reason));
        }
        stored.log = extended;
        self.ks.insert(did_log_key(id), &stored).await?;
        Ok(AppendOutcome::Appended)
    }

    async fn did_log(&self, id: &str) -> Result<Option<String>, AppError> {
        Ok(self.ks.get::<DidLog>(did_log_key(id)).await?.map(|l| l.log))
    }
}

/// What [`CommunityRooms::append_did_log`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppendOutcome {
    /// The entry is the served log's last line: appended now, or by an earlier attempt.
    Appended,
    /// No log is kept under the id: nothing to append to, and nothing is served.
    NoLog,
    /// The entry is not a verified deactivating extension of the served log; nothing was
    /// written. Why, for the administrator.
    Refused(String),
}

/// Whether `extended` is `served` plus exactly one entry, verified as the log of `did`
/// ([`crate::did_log_install::check`]), whose entry deactivates the DID.
fn verify_deactivating_append(did: &str, served: &str, extended: &str) -> Result<(), String> {
    let accepted = crate::did_log_install::check(did, served, extended).map_err(|e| {
        format!("the deactivating entry does not verify against the served log: {e}")
    })?;
    if accepted.entries_added != 1 {
        return Err(format!(
            "the answer adds {} entries to the served log, not one",
            accepted.entries_added
        ));
    }
    let deactivated = last_line(extended)
        .and_then(|l| serde_json::from_str::<Value>(l).ok())
        .is_some_and(|v| v["parameters"]["deactivated"] == Value::Bool(true));
    if !deactivated {
        return Err("the entry verifies but does not deactivate the DID".into());
    }
    Ok(())
}

/// The last non-blank line of a `did.jsonl` log.
fn last_line(log: &str) -> Option<&str> {
    log.lines().rev().find(|l| !l.trim().is_empty())
}

/// The `versionId` of a `did.jsonl` log's last entry, if it has one.
fn last_version_id(log: &str) -> Option<String> {
    let line = last_line(log)?;
    serde_json::from_str::<Value>(line).ok()?["versionId"]
        .as_str()
        .map(str::to_string)
}

/// Whether `id` is a path segment this service could have issued: lower-case hex.
fn plain_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `GET /room-dids/{id}/did.jsonl` — the log of a room identity this community minted
/// serverless. Public, like the community's own `/.well-known/did.jsonl`: a resolver
/// carries no credential, and a `did:webvh` log is published by design.
pub async fn serve_room_did_log(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !plain_id(&id) {
        return (StatusCode::NOT_FOUND, "did log not found").into_response();
    }
    match state.community_rooms.did_log(&id).await {
        Ok(Some(log)) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/jsonl; charset=utf-8"),
            )],
            log,
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "did log not found").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "could not read a room identity's log");
            (StatusCode::INTERNAL_SERVER_ERROR, "did log unavailable").into_response()
        }
    }
}

/// Whether `path` is a room identity's log this service may serve: the surface gate lets
/// it through on every host, as it does the community's own log.
pub fn is_room_did_log_path(path: &str) -> bool {
    path.strip_prefix(&format!("/{ROOM_DID_PATH}/"))
        .and_then(|rest| rest.strip_suffix("/did.jsonl"))
        .is_some_and(plain_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_issued_ids_are_served() {
        assert!(is_room_did_log_path("/room-dids/0a1b2c/did.jsonl"));
        assert!(!is_room_did_log_path("/room-dids/../did.jsonl"));
        assert!(!is_room_did_log_path("/room-dids/x/y/did.jsonl"));
        assert!(!is_room_did_log_path("/room-dids//did.jsonl"));
        assert!(!is_room_did_log_path("/room-dids/0a1b/other"));
    }

    #[test]
    fn the_last_entry_of_a_log_names_its_version() {
        let log = "{\"versionId\":\"1-Qa\"}\n{\"versionId\":\"2-Qb\"}\n\n";
        assert_eq!(last_version_id(log).as_deref(), Some("2-Qb"));
        assert_eq!(
            last_version_id("{\"versionId\":\"1-Qa\"}").as_deref(),
            Some("1-Qa")
        );
        assert_eq!(last_version_id(""), None);
        assert_eq!(last_version_id("not json"), None);
    }

    #[test]
    fn a_welcome_is_kept_for_a_week_after_admission() {
        let now = vti_rooms::clock::now();
        let mut r = MemberRecord {
            room_id: "did:example:room".into(),
            member: "did:example:m".into(),
            actions: vec!["read".into()],
            valid_until: vta_sdk::tt_time::stamp_offset(now),
            state: MemberRecord::ADMITTED.into(),
            offered_at: vta_sdk::tt_time::stamp_offset(now),
            admitted_at: Some(vta_sdk::tt_time::stamp_offset(vti_rooms::clock::sub(
                now,
                std::time::Duration::from_secs(6 * 86_400),
            ))),
            removed_at: None,
            suspended_at: None,
            credentials: None,
            welcome: None,
            admitted_epoch: Some(2),
            renewal: None,
            sources: Vec::new(),
        };
        assert!(r.welcome_kept(now));
        r.admitted_at = Some(vta_sdk::tt_time::stamp_offset(vti_rooms::clock::sub(
            now,
            std::time::Duration::from_secs(8 * 86_400),
        )));
        assert!(!r.welcome_kept(now));
        r.state = MemberRecord::OFFERED.into();
        assert!(!r.welcome_kept(now));
    }
}
