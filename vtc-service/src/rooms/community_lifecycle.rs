//! A room the community owns, archived and removed — `vtc/rooms/community/{archive,
//! unarchive,remove,removal/cancel}/0.1` (trust-tasks-tf `vtc/_shared/0.5/community-room`).
//!
//! # The owner's lifecycle, beside the host's
//!
//! A hosted room already has a lifecycle — `live`, `lapsed`, `dormant`, `reclaimable` — and
//! it is **computed** from the room's epoch, never set ([`vti_rooms::lifecycle`]): the host
//! never decides. This one is the other kind. It is the **owner's** decision, made by an
//! administrator and stored in the owner's record ([`OwnerStatus`] on [`OwnedRoom`]):
//!
//! ```text
//!   active ──archive──▶ archived(readOnly | noAccess) ──remove──▶ removalScheduled ──purgeAt──▶ purging ──▶ removed
//!     ▲                    │    ▲                                     │
//!     └────unarchive───────┘    └─────────── removal/cancel ──────────┘
//! ```
//!
//! - **archived, `readOnly`** — this community, as the room's host, refuses every task but a
//!   read (`vti_rooms::Room::frozen_at`); open offers are withdrawn; members keep reading.
//! - **archived, `noAccess`** — the room is **reset**: one revocation list withdrawing every
//!   credential it issued, from everyone (`rooms/owner/revoke`, a `room` withdrawal), the
//!   only withdrawal a `private` room's host can apply. Admitted members become
//!   `suspended`. A reset withdraws the community's own credentials too, so the VTA
//!   re-issues them before anything is recorded.
//! - **removalScheduled** — `noAccess`, with a date the content is purged; cancellable.
//! - **purging** — the content is being deleted at the host and every storage config.
//!   Not reversible.
//! - **removed** — a tombstone: the owner's record, the members' records without
//!   credentials, and a snapshot of the host record as it last stood.
//!
//! # Remote first, and resumable
//!
//! Every step at the VTA comes before the local record says it happened (R2.1). A reset is
//! the one step whose effect outlives a failure after it: the host may already refuse every
//! credential while the community's own re-issue has not landed. That is recorded as a
//! [`Pending`] change **before** the reset is asked for, and the worker here finishes it —
//! re-asking for the reset only while its outcome is unknown, never once the host accepted
//! one. A repeated request finishes it too, under the same lock.
//!
//! # One worker
//!
//! [`spawn`] is the one retry owner for what these transitions leave to do in the
//! background: finishing a pending change, starting a purge whose grace period ended,
//! purging, restoring suspended members once a room leaves `noAccess`, and retiring a
//! removed room at the VTA.
//!
//! # The room's retirement (#3179)
//!
//! Ending a room is a room operation. A purge first has the community's VTA retire the room
//! as its owner (`rooms/owner/retire/0.1`, VTI-VTA-021) — the final revocation list
//! delivered to this community as the room's host, the room's DID deactivated, its keys
//! destroyed — **while** this community still serves the DID's log and holds the room's
//! host rows. The log is never deleted: a serverless identity's deactivating entry is
//! appended to it, and it goes on being served as the room's tombstone (VTI-KEY-064: a DID
//! is retired by deactivating it, never by ceasing to publish it). A hosted identity's
//! deactivation the VTA publishes, retrying by itself.
//!
//! The retirement never holds the purge: a refusal or no answer is recorded on the room as a
//! [`PendingRetirement`], and this worker asks again — capped backoff with jitter from five
//! minutes to a day while the VTA cannot be reached, once a day after a refusal. A repeat
//! after a lost answer is answered from the VTA's record, and the same entry is appended
//! once. A VTA that does not serve `rooms/owner/retire` is a refusal like any other: there
//! is no fallback to deleting the DID. A refusal, or a day without an answer, raises one
//! action-list item per room (`rooms.didRetirement.review`,
//! [`crate::admin_actions::queues`]) telling a holder of `vtc.rooms.manage` what to have
//! done; it closes itself when a retry succeeds.

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use trust_tasks_rs::Payload;
use vtc_audit::{AuditEvent, CommunityRoomChangedData};
use vti_common::error::AppError;

use super::community::{AppendOutcome, CommunityRooms, HolderError, MemberRecord, OwnedRoom};
use crate::server::AppState;
use vti_specs::rooms::owner::retire::v0_1 as owner_retire;

/// The audit actor of a step the community takes by itself: a purge whose grace period
/// ended, a pending change finished, a member restored.
pub const ACTOR: &str = "vtc:room-lifecycle";

/// The grace period of a removal when neither the request nor `[rooms.community]` names
/// one, in days.
pub const DEFAULT_REMOVAL_GRACE_DAYS: u32 = 30;

/// The longest grace period a removal may ask for, in days (`remove/0.1` `graceDays`).
pub const MAX_REMOVAL_GRACE_DAYS: u32 = 365;
/// The minimum delay between a removal's request and its purge a community states until
/// it states its own (`minimumGraceDays`): seven days, as VTI-APV-025 recommends.
pub const DEFAULT_REMOVAL_MINIMUM_GRACE_DAYS: u32 = 7;

/// How often the worker looks for due work that nothing announces.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

const BACKOFF_BASE_SECS: u64 = 30;
const BACKOFF_CAP_SECS: u64 = 60 * 60;

/// Where a room stands in its owner's lifecycle (`RoomState`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RoomState {
    #[default]
    Active,
    Archived,
    RemovalScheduled,
    Purging,
    Removed,
}

impl RoomState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Archived => "archived",
            Self::RemovalScheduled => "removalScheduled",
            Self::Purging => "purging",
            Self::Removed => "removed",
        }
    }

    /// Whether every credential the room issued is withdrawn and none will be restored: a
    /// room on its way out, or gone.
    pub fn withdrew_everyone_for_good(self) -> bool {
        matches!(self, Self::RemovalScheduled | Self::Purging | Self::Removed)
    }

    /// Whether the room's content is gone or going: nothing but its record remains to act on.
    pub fn purged_or_purging(self) -> bool {
        matches!(self, Self::Purging | Self::Removed)
    }
}

/// What an archived room's members may still do (`ArchiveAccess`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Access {
    ReadOnly,
    NoAccess,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "readOnly",
            Self::NoAccess => "noAccess",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "readOnly" => Some(Self::ReadOnly),
            "noAccess" => Some(Self::NoAccess),
            _ => None,
        }
    }
}

/// Attempts at a step the worker retries, and how the last went (`PurgeProgress`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl Progress {
    fn due(&self, now: SystemTime) -> bool {
        self.next_attempt_at
            .as_deref()
            .and_then(parse_time)
            .is_none_or(|next| next <= now)
    }

    fn failed(&mut self, now: SystemTime, why: String) {
        let delay = backoff(self.attempts.saturating_add(1));
        self.failed_after(now, why, delay);
    }

    fn failed_after(&mut self, now: SystemTime, why: String, delay: Duration) {
        self.attempts = self.attempts.saturating_add(1);
        self.last_attempt_at = Some(rfc3339(now));
        self.next_attempt_at = Some(rfc3339(now + delay));
        self.last_error = Some(bounded(&why, 500));
    }

    /// The `PurgeProgress` of `vtc/_shared/0.5/community-room`.
    pub fn wire(&self) -> Value {
        let mut v = json!({ "attempts": self.attempts });
        if let Some(a) = &self.last_attempt_at {
            v["lastAttemptAt"] = json!(a);
        }
        if let Some(a) = &self.next_attempt_at {
            v["nextAttemptAt"] = json!(a);
        }
        if let Some(e) = &self.last_error {
            v["lastError"] = json!(e);
        }
        v
    }
}

/// A change of state begun and not finished (`PendingChange`): recorded before the VTA is
/// asked to reset the room, so a failure after the host accepted the reset is finished
/// rather than forgotten.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    /// The state the change leads to: `archived` (with `noAccess`), `removalScheduled` or
    /// `purging` (a removal without a grace period).
    pub state: RoomState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Access>,
    pub began_at: String,
    /// The administrator who asked, recorded as `changedBy` when it finishes.
    pub requested_by: String,
    pub reason: String,
    /// For a removal: when the purge is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purge_at: Option<String>,
    /// Once the host accepted the reset: its `revokedAt`, and the list's head. While absent
    /// the reset's outcome is unknown, and asking for it again is safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<Value>,
    #[serde(default)]
    pub progress: Progress,
    /// For a removal: the schedule it records (`status.removal`, `remove/0.2` item 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<RemovalRecord>,
}

/// A room's removal as its owner records it (`RemovalSchedule`, `vtc/_shared/0.9`): who
/// asked and when, the minimum in force then, and what became of an expedited request.
/// Kept while `removalScheduled`, `purging` and `removed`; gone when cancelled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemovalRecord {
    pub requested_at: String,
    pub requested_by: String,
    pub minimum_grace_days: u32,
    pub minimum_purge_at: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expedited: bool,
    /// `agreement` or `singleAdministratorMode`, once expedited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expedited_under: Option<String>,
    /// The open action holding an expedited request for another administrator's agreement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expedite_action_id: Option<String>,
    /// The `purgeAt` that held request asks for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_purge_at: Option<String>,
    /// The latest notice told to the other administrators (`remove/0.2` item 8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_action_id: Option<String>,
}

impl RemovalRecord {
    /// A removal first requested at `now` by `actor`, under a minimum of `minimum_days`.
    pub fn new(now: SystemTime, actor: &str, minimum_days: u32) -> Self {
        Self {
            requested_at: rfc3339(now),
            requested_by: actor.to_string(),
            minimum_grace_days: minimum_days,
            minimum_purge_at: rfc3339(vti_rooms::clock::add(
                now,
                Duration::from_secs(u64::from(minimum_days) * 86_400),
            )),
            expedited: false,
            expedited_under: None,
            expedite_action_id: None,
            requested_purge_at: None,
            notice_action_id: None,
        }
    }

    /// `minimumPurgeAt`, read back.
    pub fn minimum_purge_at(&self) -> SystemTime {
        parse_time(&self.minimum_purge_at).unwrap_or(std::time::UNIX_EPOCH)
    }

    /// As `RemovalSchedule`.
    pub fn wire(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// A room's state in its owner's lifecycle, as the owner records it (`RoomStatus`).
/// The default — every room stored before archival existed — is `active`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OwnerStatus {
    #[serde(default)]
    pub state: RoomState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Access>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purge_at: Option<String>,
    /// While `purging`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purge: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    /// Failures restoring suspended members, while they fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<Progress>,
    /// What became of the room at the VTA (`rooms/owner/retire/0.1`), as last asked: a step
    /// that does not hold the purge. `retired: …` once done, `not retired: …` while
    /// [`Self::did_retirement_pending`] retries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_retirement: Option<String>,
    /// The room while the VTA has not retired it (#3179): retried by the worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_retirement_pending: Option<PendingRetirement>,
    /// The room's retirement as the VTA answered `rooms/owner/retire/0.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_retired: Option<RoomRetired>,
    /// The removal this room is under (`status.removal`, `remove/0.2`): from its request
    /// through `removed`; gone when it is cancelled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal: Option<RemovalRecord>,
}

/// What the community's VTA answered when it retired the room (`rooms/owner/retire/0.1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RoomRetired {
    /// The VTA's `retiredAt`.
    pub retired_at: String,
    /// The head of the room's final revocation list.
    pub head: Value,
    /// The `versionId` of the entry deactivating a serverless identity, which this community
    /// appended to the log it serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deactivation_version_id: Option<String>,
    pub serverless: bool,
    /// For a hosted identity: whether its hosting service had accepted the deactivation when
    /// the VTA answered (it keeps publishing by itself until it does).
    pub published: bool,
}

impl RoomRetired {
    /// As the console is shown it, under `ext["org.openvtc"].lifecycle.roomRetired`.
    pub fn wire(&self) -> Value {
        let mut v = json!({
            "retiredAt": self.retired_at,
            "head": self.head,
            "serverless": self.serverless,
            "published": self.published,
        });
        if let Some(id) = &self.deactivation_version_id {
            v["deactivationVersionId"] = json!(id);
        }
        v
    }
}

impl OwnerStatus {
    pub fn is_initial(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the room's members' credentials are withdrawn at its host — every member is
    /// `suspended`, and none is restored while it stays so.
    pub fn closed_to_members(&self) -> bool {
        self.state.withdrew_everyone_for_good() || self.access == Some(Access::NoAccess)
    }

    /// Whether the room admits, renews and restores: open, or archived `readOnly`.
    pub fn restores_members(&self) -> bool {
        matches!(self.state, RoomState::Active | RoomState::Archived) && !self.closed_to_members()
    }

    /// The `RoomStatus` of `vtc/_shared/0.5/community-room`; `restoring` is the count of
    /// suspended admissions the room owes a restore.
    pub fn wire(&self, restoring: u64) -> Value {
        let mut v = json!({ "state": self.state.as_str() });
        if matches!(
            self.state,
            RoomState::Archived | RoomState::RemovalScheduled
        ) {
            v["access"] = json!(self.access.unwrap_or(Access::NoAccess).as_str());
        }
        if let (Some(at), Some(by)) = (&self.changed_at, &self.changed_by) {
            v["changedAt"] = json!(at);
            v["changedBy"] = json!(by);
        }
        if let Some(at) = &self.purge_at
            && self.state != RoomState::Active
            && self.state != RoomState::Archived
        {
            v["purgeAt"] = json!(at);
        }
        if self.state == RoomState::Purging {
            v["purge"] = self.purge.clone().unwrap_or_default().wire();
        }
        if self.state == RoomState::Removed
            && let Some(at) = &self.removed_at
        {
            v["removedAt"] = json!(at);
        }
        if let Some(p) = &self.pending {
            let mut c = json!({ "state": p.state.as_str(), "beganAt": p.began_at });
            if let Some(a) = p.access {
                c["access"] = json!(a.as_str());
            }
            if let Some(e) = &p.progress.last_error {
                c["lastError"] = json!(e);
            }
            v["pendingChange"] = c;
        }
        if restoring > 0 && self.restores_members() {
            v["restoring"] = json!(restoring);
        }
        v
    }

    /// The `RoomStatusV2` of `vtc/_shared/0.9`: [`Self::wire`], with the removal it is
    /// under and, from the purge's beginning, its retirement.
    pub fn wire_v2(&self, restoring: u64) -> Value {
        let mut v = self.wire(restoring);
        if let Some(r) = &self.removal
            && !matches!(self.state, RoomState::Active | RoomState::Archived)
        {
            v["removal"] = r.wire();
        }
        if let Some(r) = self.retirement_wire() {
            v["retirement"] = r;
        }
        v
    }

    /// `RoomRetirement`: present from the purge's beginning.
    pub fn retirement_wire(&self) -> Option<Value> {
        if !self.state.purged_or_purging() {
            return None;
        }
        if let Some(r) = &self.room_retired {
            return Some(json!({
                "state": "retired",
                "retiredAt": r.retired_at,
                "deactivated": true,
                "published": r.published,
            }));
        }
        let mut v = json!({ "state": "pending" });
        if let Some(p) = &self.did_retirement_pending {
            if let Some(r) = &p.refusal {
                v["state"] = json!("refused");
                let mut refusal = json!({ "code": bounded(&r.code, 128) });
                if !r.message.is_empty() {
                    refusal["message"] = json!(bounded(&r.message, 500));
                }
                v["refusal"] = refusal;
            }
            v["attempts"] = json!(p.progress.attempts);
            if let Some(at) = &p.progress.next_attempt_at {
                v["nextAttemptAt"] = json!(at);
            }
            if let Some(e) = p.progress.last_error.as_deref().filter(|e| !e.is_empty()) {
                v["lastError"] = json!(bounded(e, 500));
            }
        }
        Some(v)
    }

    /// Whether the community must go on renewing its own authority over this room for its
    /// retirement (`remove/0.2` item 14): until the room is retired. Whatever the VTA
    /// refused with, the lifecycle worker keeps asking — an upgraded VTA, the manual
    /// retirement, a verified entry or a transient refusal can each let the next attempt
    /// succeed — and every attempt needs the authority in force, so no refusal stops the
    /// renewal. A room retired before `room_retired` was recorded is settled by its note.
    pub fn retirement_needs_authority(&self) -> bool {
        if self.room_retired.is_some() {
            return false;
        }
        match (&self.did_retirement, &self.did_retirement_pending) {
            // Still being asked for, whatever the last refusal was.
            (_, Some(_)) => true,
            // Not asked for yet.
            (None, None) => true,
            // Settled before retries were recorded: retired, unless the worker is about
            // to backfill it as not retired.
            (Some(note), None) => note.starts_with("not retired"),
        }
    }

    /// What the console is shown that `RoomStatus` has no member for, under
    /// `ext["org.openvtc"].lifecycle`: a failing restore, the reset a pending change is
    /// waiting on, and what became of the room's DID.
    pub fn ext(&self) -> Option<Value> {
        let mut v = serde_json::Map::new();
        if let Some(r) = &self.restore {
            v.insert("restore".into(), r.wire());
        }
        if let Some(p) = &self.pending {
            v.insert("pendingChange".into(), p.progress.wire());
        }
        if let Some(d) = &self.did_retirement {
            v.insert("didRetirement".into(), json!(d));
        }
        if let Some(p) = &self.did_retirement_pending {
            v.insert("didRetirementPending".into(), p.wire());
        }
        if let Some(r) = &self.room_retired {
            v.insert("roomRetired".into(), r.wire());
        }
        (!v.is_empty()).then_some(Value::Object(v))
    }
}

/// Why a transition did not happen.
#[derive(Debug)]
pub enum Refusal {
    /// The room is not in a state this transition starts from.
    WrongState(RoomState),
    /// The room is still in a state the transition starts from, but not the one the
    /// request was judged against (another request moved it meanwhile): nothing was
    /// written. A removal re-judges once; never answered as `wrongState`, whose details
    /// cannot name a removable state (`remove/0.2`).
    Moved(RoomState),
    /// The community's VTA, or the host behind it, did not do what was asked. With a
    /// [`Pending`] recorded, the worker finishes the change.
    Holder(HolderError),
    Internal(AppError),
}

impl From<AppError> for Refusal {
    fn from(e: AppError) -> Self {
        Self::Internal(e)
    }
}

/// What a transition did.
#[derive(Debug, Default)]
pub struct Outcome {
    pub room: Option<OwnedRoom>,
    pub changed: bool,
    pub withdrawn_offers: u64,
    /// The revocation list's head the host accepted, and its `revokedAt`.
    pub revocation: Option<(Value, String)>,
    /// The removal the room was under before this transition (a reschedule's, a
    /// cancellation's), whose open items the caller closes.
    pub previous_removal: Option<RemovalRecord>,
}

// ─── the transitions ─────────────────────────────────────────────────────

/// `vtc/rooms/community/archive/0.1`: archive `room_id` with `access`, or move an archived
/// room to the other access. Held under the community's room lock throughout.
pub async fn archive(
    state: &AppState,
    room_id: &str,
    access: Access,
    actor: &str,
    reason: &str,
) -> Result<Outcome, Refusal> {
    let cr = &*state.community_rooms;
    let _guard = cr.lock().await;
    let room = finish_pending_locked(state, room_id).await?;
    let from = room.status.clone();
    match from.state {
        RoomState::Active | RoomState::Archived => {}
        other => return Err(Refusal::WrongState(other)),
    }
    if from.state == RoomState::Archived && from.access == Some(access) {
        return Ok(Outcome {
            room: Some(room),
            ..Default::default()
        });
    }
    let now = vti_rooms::clock::now();
    let offers: Vec<MemberRecord> = cr
        .members(room_id)
        .await?
        .into_iter()
        .filter(|m| m.state == MemberRecord::OFFERED)
        .collect();

    match access {
        Access::NoAccess => {
            // A reset withdraws the offers' credentials with everyone else's; `close`
            // records and audits the change once the community holds fresh credentials.
            reset_and_close(
                state,
                room,
                Pending {
                    state: RoomState::Archived,
                    access: Some(Access::NoAccess),
                    began_at: rfc3339(now),
                    requested_by: actor.to_string(),
                    reason: reason.to_string(),
                    purge_at: None,
                    revoked_at: None,
                    revocation: None,
                    progress: Progress::default(),
                    removal: None,
                },
            )
            .await
        }
        Access::ReadOnly => {
            let mut revocation = None;
            if from.state == RoomState::Active && !offers.is_empty() && room.visibility != "private"
            {
                // The offers' credentials, withdrawn at the host before anything is recorded
                // (archive item 4). A private room's host cannot be told whom to refuse.
                let holder = holder(cr)?;
                let withdraw: Vec<Value> = offers
                    .iter()
                    .map(|o| json!({ "kind": "subject", "subject": o.member }))
                    .collect();
                let answer = super::departures::revoke_at_host(
                    &holder,
                    &room,
                    &host(state).await,
                    Value::Array(withdraw),
                    reason,
                )
                .await
                .map_err(Refusal::Holder)?;
                let at = super::departures::latest_revoked_at(&answer, |e| e["kind"] == "subject");
                revocation = Some((answer["head"].clone(), at));
            }
            set_frozen(state, room_id, true).await?;
            let now = vti_rooms::clock::now();
            for mut o in offers.iter().cloned() {
                withdraw_offer(&mut o, now);
                cr.settle_removal(&o).await?;
            }
            let mut room = room;
            room.status = OwnerStatus {
                state: RoomState::Archived,
                access: Some(Access::ReadOnly),
                changed_at: Some(rfc3339(now)),
                changed_by: Some(actor.to_string()),
                ..Default::default()
            };
            put_room(state, &room).await?;
            let mut row = crate::trust_tasks::community_room_tasks::change("archived", &room);
            row.note = Some(format!(
                "readOnly (was {}); {} offer(s) withdrawn",
                describe(&from),
                offers.len()
            ));
            row.reason = Some(reason.to_string());
            audit(state, actor, row).await;
            hint();
            Ok(Outcome {
                room: Some(room),
                changed: true,
                withdrawn_offers: offers.len() as u64,
                revocation,
                previous_removal: None,
            })
        }
    }
}

/// `vtc/rooms/community/unarchive/0.1`: an archived room becomes active again. Suspended
/// members are restored by the worker.
pub async fn unarchive(
    state: &AppState,
    room_id: &str,
    actor: &str,
    reason: &str,
) -> Result<Outcome, Refusal> {
    let cr = &*state.community_rooms;
    let _guard = cr.lock().await;
    let mut room = finish_pending_locked(state, room_id).await?;
    if room.status.state != RoomState::Archived {
        return Err(Refusal::WrongState(room.status.state));
    }
    let from = room.status.clone();
    set_frozen(state, room_id, false).await?;
    super::repair_unarchived_room(state, room_id).await;
    let now = vti_rooms::clock::now();
    room.status = OwnerStatus {
        state: RoomState::Active,
        changed_at: Some(rfc3339(now)),
        changed_by: Some(actor.to_string()),
        ..Default::default()
    };
    put_room(state, &room).await?;
    let mut row = crate::trust_tasks::community_room_tasks::change("unarchived", &room);
    row.note = Some(format!("was {}", describe(&from)));
    row.reason = Some(reason.to_string());
    audit(state, actor, row).await;
    // A profile write owed is resumed by its own sweeper's next pass; suspended members
    // by this worker.
    hint();
    Ok(Outcome {
        room: Some(room),
        changed: true,
        ..Default::default()
    })
}

/// A room's state a removal was judged against, re-checked under the room lock before
/// anything is written: the request was judged outside it (the settings, the approvers,
/// the requester's gesture), so a room that moved meanwhile is refused, never scheduled
/// on a judgement about another state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub state: RoomState,
    /// The removal's `requestedAt`, for a room already scheduled.
    pub requested_at: Option<String>,
}

impl Judged {
    pub fn of(room: &OwnedRoom) -> Self {
        Self {
            state: room.status.state,
            requested_at: room.status.removal.as_ref().map(|r| r.requested_at.clone()),
        }
    }
}

/// `vtc/rooms/community/remove` (`remove/0.2` item 5): schedule an archived room's purge at
/// `purge_at` under `removal` — begun at once when `purge_at` is not after now — resetting
/// it first when it is still `readOnly`. A room already scheduled is rescheduled: its
/// removal kept as the caller passes it back (a reschedule never restarts the minimum).
///
/// `judged` is the state the request was judged against; a room no longer in it is
/// refused `Moved` (or `WrongState`, out of the removable states) with nothing written.
///
/// `grant` is what authorizes this schedule beyond the requester's gesture — a consent
/// waived in single-administrator mode — spent under the room lock once the judgement is
/// confirmed and before anything is written: so its `Critical` row is written only for a
/// schedule that goes ahead, and still before the write it authorizes (VTI-APV-022). The
/// gesture itself was redeemed by the gate, so spending later opens no second use.
#[allow(clippy::too_many_arguments)]
pub async fn schedule(
    state: &AppState,
    room_id: &str,
    judged: &Judged,
    purge_at: SystemTime,
    removal: RemovalRecord,
    actor: &str,
    reason: &str,
    grant: Option<crate::acl::admin_consent::ReadyGrant>,
) -> Result<Outcome, Refusal> {
    let cr = &*state.community_rooms;
    let _guard = cr.lock().await;
    let room = finish_pending_locked(state, room_id).await?;
    let from = room.status.clone();
    match from.state {
        RoomState::Archived | RoomState::RemovalScheduled => {}
        other => return Err(Refusal::WrongState(other)),
    }
    if Judged::of(&room) != *judged {
        return Err(Refusal::Moved(from.state));
    }
    if let Some(grant) = grant {
        grant.spend(state).await?;
    }
    let now = vti_rooms::clock::now();
    let target = if purge_at <= now {
        RoomState::Purging
    } else {
        RoomState::RemovalScheduled
    };
    let pending = Pending {
        state: target,
        access: Some(Access::NoAccess),
        began_at: rfc3339(now),
        requested_by: actor.to_string(),
        reason: reason.to_string(),
        purge_at: Some(rfc3339(purge_at.max(now))),
        revoked_at: None,
        revocation: None,
        progress: Progress::default(),
        removal: Some(removal),
    };
    let out = if from.closed_to_members() {
        // Already reset: nothing to ask the VTA.
        close(state, room, pending, vti_rooms::clock::now()).await?
    } else {
        reset_and_close(state, room, pending).await?
    };
    hint();
    Ok(Outcome {
        previous_removal: from.removal,
        ..out
    })
}

/// Change the removal a scheduled room is under, in place — record an expedited
/// request's action, or the latest notice — when it is still the removal requested at
/// `requested_at`. `Ok(None)` when it is not (the room moved on: nothing to record).
pub async fn update_removal(
    state: &AppState,
    room_id: &str,
    requested_at: &str,
    change: impl FnOnce(&mut RemovalRecord),
) -> Result<Option<OwnedRoom>, AppError> {
    let cr = &*state.community_rooms;
    let _guard = cr.lock().await;
    let Some(mut room) = cr.room(room_id).await? else {
        return Ok(None);
    };
    let Some(removal) = room
        .status
        .removal
        .as_mut()
        .filter(|r| r.requested_at == requested_at)
    else {
        return Ok(None);
    };
    change(removal);
    put_room(state, &room).await?;
    Ok(Some(room))
}

/// An expedited removal taking effect (`remove/0.2` items 6 and 7): the room, still
/// `removalScheduled` under the removal requested at `requested_at`, is brought forward to
/// `purge_at` (never before now), recorded `expedited` under `under`, and the held
/// request's action cleared. Begun at once when `purge_at` has come. Audited at
/// `removalExpedited` as `expediter` — who asked for the expedite, not necessarily who
/// first requested the removal — naming `approver`. `grant` (the approved action's) is
/// spent under the room lock once the removal is confirmed, before the write.
///
/// `action_id` is the approved action: brought forward only while the room's removal
/// still holds that action as its expedite (`expediteActionId`). An expedite superseded by
/// a later one, or one whose removal was cancelled (and perhaps requested again), is
/// `Moved` even if closing it failed and it was approved after all — never applied to a
/// removal it was not held for. (The action's state pin also ties it to the removal's
/// `requestedAt` as it was held; this is the check that tells two expedites of one
/// removal apart.)
#[allow(clippy::too_many_arguments)]
pub async fn bring_forward(
    state: &AppState,
    room_id: &str,
    action_id: &str,
    purge_at: SystemTime,
    under: &str,
    expediter: &str,
    approver: Option<&str>,
    grant: Option<crate::acl::admin_consent::ReadyGrant>,
) -> Result<Outcome, Refusal> {
    let cr = &*state.community_rooms;
    let now = vti_rooms::clock::now();
    let room = {
        let _guard = cr.lock().await;
        let mut room = finish_pending_locked(state, room_id).await?;
        match room.status.state {
            RoomState::RemovalScheduled => {}
            // Cancelled meanwhile: the removal agreed to is gone.
            RoomState::Archived => return Err(Refusal::Moved(room.status.state)),
            other => return Err(Refusal::WrongState(other)),
        }
        let Some(removal) = room
            .status
            .removal
            .as_mut()
            .filter(|r| r.expedite_action_id.as_deref() == Some(action_id))
        else {
            // Not the expedite this removal holds: superseded, or its removal cancelled
            // (and perhaps requested again) — never the one agreed to.
            return Err(Refusal::Moved(room.status.state));
        };
        if let Some(grant) = grant {
            grant.spend(state).await?;
        }
        let requested_at = removal.requested_at.clone();
        removal.expedited = true;
        removal.expedited_under = Some(under.to_string());
        removal.expedite_action_id = None;
        removal.requested_purge_at = None;
        room.status.purge_at = Some(rfc3339(purge_at.max(now)));
        put_room(state, &room).await?;
        let mut row = crate::trust_tasks::community_room_tasks::change("removalExpedited", &room);
        row.note = Some(match approver {
            Some(a) => format!(
                "the purge brought forward to {} on the agreement of {a} (VTI-APV-025)",
                rfc3339(purge_at.max(now))
            ),
            None => format!(
                "the purge brought forward to {} on another administrator's agreement, whose \
                 approver the action did not record (VTI-APV-025)",
                rfc3339(purge_at.max(now))
            ),
        });
        audit(state, expediter, row).await;
        (room, requested_at)
    };
    let (room, requested_at) = room;
    if purge_at <= now {
        begin_purge(state, room_id, now, Some(&requested_at)).await?;
    }
    hint();
    Ok(Outcome {
        room: cr.room(room_id).await?.or(Some(room)),
        changed: true,
        ..Default::default()
    })
}

/// `vtc/rooms/community/removal/cancel/0.1`: a scheduled removal is called off, and the
/// room stays archived with `noAccess`.
pub async fn cancel_removal(
    state: &AppState,
    room_id: &str,
    actor: &str,
    reason: &str,
) -> Result<Outcome, Refusal> {
    let cr = &*state.community_rooms;
    let _guard = cr.lock().await;
    let mut room = finish_pending_locked(state, room_id).await?;
    if room.status.state != RoomState::RemovalScheduled {
        return Err(Refusal::WrongState(room.status.state));
    }
    let was = room.status.purge_at.clone().unwrap_or_default();
    let previous_removal = room.status.removal.clone();
    room.status = OwnerStatus {
        state: RoomState::Archived,
        access: Some(Access::NoAccess),
        changed_at: Some(rfc3339(vti_rooms::clock::now())),
        changed_by: Some(actor.to_string()),
        ..Default::default()
    };
    put_room(state, &room).await?;
    let mut row = crate::trust_tasks::community_room_tasks::change("removalCancelled", &room);
    row.note = Some(match &previous_removal {
        Some(r) => format!(
            "the purge was due at {was}; the removal was requested at {} by {}",
            r.requested_at, r.requested_by
        ),
        None => format!("the purge was due at {was}"),
    });
    row.reason = Some(reason.to_string());
    audit(state, actor, row).await;
    hint();
    Ok(Outcome {
        room: Some(room),
        changed: true,
        previous_removal,
        ..Default::default()
    })
}

// ─── reset, and closing a room ───────────────────────────────────────────

/// Record `pending`, reset the room at its host, re-issue the community's own credentials,
/// and close the room into `pending.state`. A step that fails leaves `pending` for the
/// worker; a reset the VTA refused outright leaves nothing.
async fn reset_and_close(
    state: &AppState,
    mut room: OwnedRoom,
    pending: Pending,
) -> Result<Outcome, Refusal> {
    room.status.pending = Some(pending);
    put_room(state, &room).await?;
    drive_pending(state, room).await
}

/// Take a recorded [`Pending`] as far as it goes. Called under the room lock.
async fn drive_pending(state: &AppState, mut room: OwnedRoom) -> Result<Outcome, Refusal> {
    let Some(mut pending) = room.status.pending.clone() else {
        return Ok(Outcome {
            room: Some(room),
            ..Default::default()
        });
    };
    let cr = &*state.community_rooms;
    let now = vti_rooms::clock::now();
    let holder = match cr.key_holder() {
        Some(h) => h,
        None => {
            let e = HolderError::Unavailable(
                "this community has no link to the VTA that holds the room's keys".into(),
            );
            return Err(record_failure(state, room, pending, e).await);
        }
    };

    if pending.revoked_at.is_none() {
        match super::departures::revoke_at_host(
            &holder,
            &room,
            &host(state).await,
            json!([{ "kind": "room" }]),
            &pending.reason,
        )
        .await
        {
            Ok(answer) => {
                pending.revoked_at = Some(super::departures::latest_revoked_at(&answer, |e| {
                    e["kind"] == "room"
                }));
                pending.revocation = Some(answer["head"].clone());
                room.status.pending = Some(pending.clone());
                put_room(state, &room).await?;
            }
            // Refused outright: the VTA signed nothing, so nothing is pending.
            Err(HolderError::Refused { code, message }) if pending.progress.attempts == 0 => {
                room.status.pending = None;
                put_room(state, &room).await?;
                return Err(Refusal::Holder(HolderError::Refused { code, message }));
            }
            Err(e) => return Err(record_failure(state, room, pending, e).await),
        }
    }

    // The re-issue must be later than the reset by the credential's own clock, whatever
    // precision either is written with: `validFrom` before `revokedAt` is withdrawn by it
    // (`rooms/revocations/put` *Matching*).
    let revoked_at = pending
        .revoked_at
        .as_deref()
        .and_then(parse_time)
        .unwrap_or(now);
    let after = vti_rooms::clock::add(
        vta_sdk::tt_time::truncate_to_seconds(revoked_at),
        Duration::from_secs(1),
    );
    if let Ok(wait) = after.duration_since(vti_rooms::clock::now()) {
        tokio::time::sleep(wait).await;
    }
    match super::community_renewal::reissue_after_reset(state, &holder, &room).await {
        Ok(until) => room.owner_authority_valid_until = until,
        Err(why) => {
            return Err(record_failure(state, room, pending, HolderError::Unavailable(why)).await);
        }
    }

    close(state, room, pending, vti_rooms::clock::now())
        .await
        .map_err(Refusal::from)
}

/// Close the room into `pending`'s state once its credentials are withdrawn: every admitted
/// member `suspended`, every open offer withdrawn, writes refused at the host, and — for a
/// removal without a grace period — the purge begun. Audited here, as `pending` asked for
/// it, whether the request or the worker got it this far.
async fn close(
    state: &AppState,
    mut room: OwnedRoom,
    pending: Pending,
    now: SystemTime,
) -> Result<Outcome, AppError> {
    let cr = &*state.community_rooms;
    let at = rfc3339(now);
    let from = room.status.clone();
    let (mut suspended, mut withdrawn) = (0u64, 0u64);
    for mut m in cr.members(&room.room_id).await? {
        if m.state == MemberRecord::ADMITTED {
            m.state = MemberRecord::SUSPENDED.into();
            m.suspended_at = Some(at.clone());
            // Credentials the reset withdrew are of no use to the member.
            m.renewal = None;
            m.welcome = None;
            cr.put_member(&m).await?;
            suspended += 1;
        } else if m.state == MemberRecord::OFFERED {
            withdraw_offer(&mut m, now);
            cr.settle_removal(&m).await?;
            withdrawn += 1;
        }
    }
    set_frozen(state, &room.room_id, true).await?;
    let mut status = OwnerStatus {
        state: pending.state,
        access: Some(Access::NoAccess),
        changed_at: Some(at.clone()),
        changed_by: Some(pending.requested_by.clone()),
        purge_at: pending.purge_at.clone(),
        removal: pending.removal.clone(),
        ..Default::default()
    };
    if status.state == RoomState::Purging {
        status.purge = Some(Progress::default());
        room.hosted_snapshot = snapshot(state, &room.room_id).await?;
    }
    room.status = status;
    put_room(state, &room).await?;

    let event = match pending.state {
        RoomState::Archived => "archived",
        RoomState::Purging => "removedNow",
        _ => "removalScheduled",
    };
    let mut row = crate::trust_tasks::community_room_tasks::change(event, &room);
    let mut note = format!(
        "noAccess (was {}); {suspended} member(s) suspended, {withdrawn} offer(s) withdrawn",
        describe(&from)
    );
    if let Some(at) = &pending.purge_at {
        note.push_str(&format!("; purge at {at}"));
    }
    if let Some(r) = &pending.revoked_at {
        note.push_str(&format!("; credentials reset at {r}"));
    }
    if let Some(r) = &pending.removal {
        note.push_str(&format!(
            "; requested at {} by {}, minimum {} day(s) (not before {}){}",
            r.requested_at,
            r.requested_by,
            r.minimum_grace_days,
            r.minimum_purge_at,
            match r.expedited_under.as_deref() {
                Some(under) => format!(", expedited under {under}"),
                None if r.expedited => ", expedited".into(),
                None => String::new(),
            }
        ));
    }
    row.note = Some(note);
    row.reason = Some(pending.reason.clone());
    audit(state, &pending.requested_by, row).await;
    hint();
    Ok(Outcome {
        room: Some(room),
        changed: true,
        withdrawn_offers: withdrawn,
        revocation: pending.revocation.clone().zip(pending.revoked_at.clone()),
        previous_removal: None,
    })
}

async fn record_failure(
    state: &AppState,
    mut room: OwnedRoom,
    mut pending: Pending,
    e: HolderError,
) -> Refusal {
    let why = match &e {
        HolderError::Unavailable(m) | HolderError::NoAnswer(m) => m.clone(),
        HolderError::Refused { code, message } => {
            format!("the community's VTA refused: {code} {message}")
        }
    };
    pending
        .progress
        .failed(vti_rooms::clock::now(), why.clone());
    room.status.pending = Some(pending);
    if let Err(e) = put_room(state, &room).await {
        return Refusal::Internal(e);
    }
    tracing::warn!(room = %room.room_id, error = %why,
        "a community room's change of state did not finish; the community finishes it");
    hint();
    Refusal::Holder(e)
}

/// The room, with any pending change finished first (`remove/0.2` item 2): the request is
/// judged against the state the room reached.
pub async fn settle_pending(state: &AppState, room_id: &str) -> Result<OwnedRoom, Refusal> {
    let _guard = state.community_rooms.lock().await;
    finish_pending_locked(state, room_id).await
}

/// The room, with any pending change finished first. Under the room lock.
async fn finish_pending_locked(state: &AppState, room_id: &str) -> Result<OwnedRoom, Refusal> {
    let Some(room) = state.community_rooms.room(room_id).await? else {
        return Err(Refusal::Internal(AppError::NotFound(format!(
            "this community owns no room `{room_id}`"
        ))));
    };
    if room.status.pending.is_none() {
        return Ok(room);
    }
    let out = drive_pending(state, room).await?;
    Ok(out.room.expect("driven"))
}

// ─── the worker ──────────────────────────────────────────────────────────

static WORK: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// Wake the worker.
pub fn hint() {
    WORK.notify_one();
}

/// What a pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub finished: Vec<String>,
    pub purges_started: Vec<String>,
    pub removed: Vec<String>,
    pub restored: u64,
    pub failed: Vec<String>,
}

/// Run the worker until shutdown: a pass at start, on every [`hint`], and every
/// [`SWEEP_INTERVAL`].
pub fn spawn(
    state: AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(e) = run_once(&state, vti_rooms::clock::now()).await {
                tracing::warn!(error = %e, "community room lifecycle pass failed");
            }
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = WORK.notified() => {}
                _ = tokio::time::sleep(SWEEP_INTERVAL) => {}
            }
        }
    })
}

/// One pass at `now`.
pub async fn run_once(state: &AppState, now: SystemTime) -> Result<Report, AppError> {
    let mut report = Report::default();
    let cr = &*state.community_rooms;
    for room in cr.rooms().await? {
        let id = room.room_id.clone();
        // A purge begun closes its removal's held request and notice (`remove/0.2` item 9).
        if room.status.state.purged_or_purging()
            && room
                .status
                .removal
                .as_ref()
                .is_some_and(|r| r.expedite_action_id.is_some() || r.notice_action_id.is_some())
            && let Err(e) = super::community_removal::settle_purging(state, &id).await
        {
            tracing::warn!(room = %id, error = %e, "could not close a purged room's removal items");
        }
        // The room's retirement at the VTA (#3179), whatever else the room is doing.
        let backfill = needs_backfill(&room);
        if backfill
            || room
                .status
                .did_retirement_pending
                .as_ref()
                .is_some_and(|p| p.progress.due(now))
        {
            if backfill && let Err(e) = backfill_retirement(state, &id, now).await {
                tracing::warn!(room = %id, error = %e, "could not record a removed room for retirement");
            }
            if let Err(e) = retry_retirement(state, &id, now).await {
                tracing::warn!(room = %id, error = %e, "could not retry a removed room's retirement");
            }
        }
        // A change begun and not finished.
        if let Some(p) = &room.status.pending {
            if !p.progress.due(now) {
                continue;
            }
            let _guard = cr.lock().await;
            let Some(room) = cr.room(&id).await? else {
                continue;
            };
            match drive_pending(state, room).await {
                Ok(_) => report.finished.push(id.clone()),
                Err(_) => report.failed.push(id.clone()),
            }
            continue;
        }
        match room.status.state {
            RoomState::RemovalScheduled
                if room
                    .status
                    .purge_at
                    .as_deref()
                    .and_then(parse_time)
                    .is_some_and(|at| at <= now) =>
            {
                // Judged on the pass's snapshot: begun only if, under the lock, the room is
                // still under that removal and its purge still due.
                let requested_at = room
                    .status
                    .removal
                    .as_ref()
                    .map(|r| r.requested_at.as_str());
                if !begin_purge(state, &id, now, requested_at).await? {
                    continue;
                }
                super::community_removal::settle_purging(state, &id).await?;
                report.purges_started.push(id.clone());
                // Purged in the same pass, below.
                if purge_pass(state, &id, now).await? {
                    report.removed.push(id);
                } else {
                    report.failed.push(id);
                }
            }
            RoomState::Purging if room.status.purge.clone().unwrap_or_default().due(now) => {
                if purge_pass(state, &id, now).await? {
                    report.removed.push(id);
                } else {
                    report.failed.push(id);
                }
            }
            _ if room.status.restores_members() => {
                let restore = room.status.restore.clone().unwrap_or_default();
                if restore.due(now) {
                    report.restored += restore_pass(state, &id, now).await?;
                }
            }
            _ => {}
        }
    }
    Ok(report)
}

/// Begin the purge of `room_id` (`removalScheduled → purging`) at `now`, judged on a read
/// taken before the room lock: begun only if, re-read under the lock, the room is still
/// scheduled under the removal requested at `requested_at`, with no change pending and its
/// `purgeAt` come. A removal cancelled and requested again, or rescheduled later, meanwhile
/// is left to its own minimum (VTI-APV-025). `Ok(true)` when begun.
async fn begin_purge(
    state: &AppState,
    room_id: &str,
    now: SystemTime,
    requested_at: Option<&str>,
) -> Result<bool, AppError> {
    let cr = &*state.community_rooms;
    let _guard = cr.lock().await;
    let Some(mut room) = cr.room(room_id).await? else {
        return Ok(false);
    };
    if !purge_due(&room, now, requested_at) {
        return Ok(false);
    }
    room.hosted_snapshot = snapshot(state, room_id).await?;
    room.status.state = RoomState::Purging;
    room.status.purge = Some(Progress::default());
    put_room(state, &room).await?;
    let mut row = crate::trust_tasks::community_room_tasks::change("purgeStarted", &room);
    row.note = Some(format!("grace period ended at {}", rfc3339(now)));
    audit(state, ACTOR, row).await;
    Ok(true)
}

/// Whether `room` is due to begin its purge at `now` under the removal requested at
/// `requested_at` ([`begin_purge`]).
fn purge_due(room: &OwnedRoom, now: SystemTime, requested_at: Option<&str>) -> bool {
    room.status.state == RoomState::RemovalScheduled
        && room.status.pending.is_none()
        && room
            .status
            .removal
            .as_ref()
            .map(|r| r.requested_at.as_str())
            == requested_at
        && room
            .status
            .purge_at
            .as_deref()
            .and_then(parse_time)
            .is_some_and(|at| at <= now)
}

/// Audit a removal brought forward in single-administrator mode at `removalExpedited`
/// (VTI-APV-022, VTI-APV-025 item 4), as [`bring_forward`] audits one agreed to.
pub async fn audit_expedited_alone(state: &AppState, room: &OwnedRoom, requester: &str) {
    let mut row = crate::trust_tasks::community_room_tasks::change("removalExpedited", room);
    row.note = Some(format!(
        "the purge brought forward to {} in single-administrator mode: the requester's bound \
         step-up stood in for another administrator's agreement (VTI-APV-022, VTI-APV-025)",
        room.status.purge_at.as_deref().unwrap_or("now")
    ));
    audit(state, requester, row).await;
}

/// One purge pass over `room_id`. `Ok(true)` once the room is `removed`.
///
/// Every step is idempotent, so a pass interrupted anywhere is finished by the next. The
/// owner's tombstone is written last: until it says `removed`, the next pass purges again.
pub async fn purge_pass(
    state: &AppState,
    room_id: &str,
    now: SystemTime,
) -> Result<bool, AppError> {
    let cr = &*state.community_rooms;
    let Some(room) = cr.room(room_id).await? else {
        return Ok(false);
    };
    if room.status.state != RoomState::Purging {
        return Ok(room.status.state == RoomState::Removed);
    }

    // The room's retirement, first (`rooms/owner/retire/0.1`, VTI-VTA-021): while its log
    // is still served here and its host rows are still held, so the VTA resolves the room's
    // DID and this community accepts the final list as its host (#3179). Asked once per
    // purge; not a step that holds the purge: a room left unretired admits nobody to a room
    // that no longer exists anywhere, and the worker asks again.
    //
    // `vtc/rooms/community/remove/0.1` items 7 and 8 still say to stop serving the log and
    // to delete the DID; VTI-KEY-064 (deactivate, never retire by ceasing to publish) and
    // trust-tasks-tf #1639 (`remove/0.2`) supersede them: the log is kept and served,
    // deactivated, and the DID is never deleted.
    if room.status.did_retirement.is_none() {
        let (outcome, retired) = retire_room(state, &room).await;
        let current = {
            let _guard = cr.lock().await;
            let Some(mut current) = cr.room(room_id).await? else {
                return Ok(false);
            };
            record_retirement(&mut current, &outcome, retired.as_ref(), now);
            put_room(state, &current).await?;
            current
        };
        log_retirement(&current, &outcome, &host(state).await);
        if matches!(outcome, Retirement::Retired(_)) {
            audit_retired(state, &current).await;
        }
    }

    match purge_content(state, &room).await {
        Ok(()) => {}
        Err(why) => {
            let _guard = cr.lock().await;
            let Some(mut room) = cr.room(room_id).await? else {
                return Ok(false);
            };
            let mut p = room.status.purge.clone().unwrap_or_default();
            p.failed(now, why.clone());
            room.status.purge = Some(p);
            put_room(state, &room).await?;
            tracing::warn!(room = %room_id, error = %why,
                "a community room's purge did not finish; retrying");
            return Ok(false);
        }
    }

    let guard = cr.lock().await;
    let Some(mut room) = cr.room(room_id).await? else {
        return Ok(false);
    };
    // The owner's side: credentials, Welcomes, renewals and owed removals go; the members'
    // records stay, with their states and dates, as the room's history.
    let at = rfc3339(now);
    for mut m in cr.members(room_id).await? {
        let removed = m.state != MemberRecord::REMOVED;
        m.credentials = None;
        m.welcome = None;
        m.renewal = None;
        m.sources.clear();
        if removed {
            m.state = MemberRecord::REMOVED.into();
            m.removed_at = Some(at.clone());
            m.suspended_at = None;
        }
        cr.settle_removal(&m).await?;
    }
    for p in cr.pending_removals_in(room_id).await? {
        cr.drop_pending_removal(&p.room_id, &p.member).await?;
    }
    cr.forget_room_state(room_id).await?;
    room.status.state = RoomState::Removed;
    room.status.removed_at = Some(at);
    room.status.purge = None;
    put_room(state, &room).await?;
    drop(guard);
    let mut row = crate::trust_tasks::community_room_tasks::change("removed", &room);
    row.note = room.status.did_retirement.clone();
    audit(state, ACTOR, row).await;
    tracing::info!(room = %room_id, "a community room was purged and removed");
    escalate_retirement(state, &room, now).await;
    Ok(true)
}

/// Delete everything the room's host holds for it: its files in every storage config, its
/// records, epochs, commits and revocation list, its storage assignment and the group room
/// bindings naming it — and last the host record. Never the log of a serverless identity,
/// which goes on being served (VTI-KEY-064).
async fn purge_content(state: &AppState, room: &OwnedRoom) -> Result<(), String> {
    let id = room.room_id.as_str();
    let files = state
        .room_files
        .purge_room(id)
        .await
        .map_err(|e| format!("the room's files: {e}"))?;
    if files.remaining > 0 {
        return Err(format!(
            "{} of the room's files could not be deleted from storage yet: {}",
            files.remaining,
            files.last_error.unwrap_or_default()
        ));
    }
    // Bindings first: a binding naming a room that is gone would offer it again.
    let ks = state.directory.ks();
    for b in crate::groups::bindings::all(ks)
        .await
        .map_err(|e| e.to_string())?
    {
        if b.room().is_some_and(|r| r.room_id == id) {
            crate::groups::bindings::delete(ks, &b.group_id, &b.binding_id)
                .await
                .map_err(|e| format!("a group binding naming the room: {e}"))?;
        }
    }
    state
        .room_storage
        .drop_assignment(id)
        .await
        .map_err(|e| format!("the room's storage assignment: {e}"))?;
    // The served DID log of a serverless identity stays: it is the room's tombstone, served
    // deactivated once the VTA retires the room, and live until then (VTI-KEY-064).
    vti_rooms::storage::purge_room_rows(
        &state.rooms_ks,
        &state.room_records_ks,
        &state.room_epoch_links_ks,
        &state.room_revocations_ks,
        id,
    )
    .await
    .map_err(|e| format!("the room's records: {e}"))?;
    crate::admin_events::notify(crate::admin_events::Topic::Rooms);
    Ok(())
}

/// Why the community retires a removed room, for the VTA's own record of it. Never put into
/// the list or the log (the specification's `reason`), and never audited here.
const RETIRE_REASON: &str = "the community removed the room";

/// How long the VTA may take to retire a room: the final list delivered to this community as
/// the room's host, a signed entry and, for a hosted identity, a publish.
const RETIRE_TIMEOUT: Duration = Duration::from_secs(120);

/// Have the community's VTA retire the room (`rooms/owner/retire/0.1`, VTI-VTA-021): its
/// final revocation list delivered to this community as its host, its `did:webvh`
/// deactivated, its keys destroyed. The community asks as the room's owner, through the
/// authority its own chain gives it — never as an administrator of the DID's context.
///
/// A serverless identity's deactivating entry is appended to the log this community serves,
/// which it goes on serving (VTI-KEY-064: a party that served the document goes on serving
/// the deactivated one); a hosted one's the VTA publishes, retrying by itself. A repeat after
/// a lost answer is answered from the VTA's record with the same entry, appended once.
///
/// There is no fallback to deleting the DID (`vta/webvh/dids/delete`): a VTA that does not
/// serve `rooms/owner/retire` is a refusal the administrator is told to fix by upgrading it.
async fn retire_room(state: &AppState, room: &OwnedRoom) -> (Retirement, Option<RoomRetired>) {
    let unavailable = |m: String| (Retirement::Unavailable(m), None);
    let Some(holder) = state.community_rooms.key_holder() else {
        return unavailable("this community has no link to its VTA".into());
    };
    let host = host(state).await;
    if host.is_empty() {
        return unavailable("this community has no DID to name as the room's host".into());
    }
    let payload = json!({
        "roomId": room.room_id,
        "signingKeyId": room.signing_key_id,
        "hosts": [host],
        "reason": RETIRE_REASON,
    });
    let payload = match serde_json::from_value::<owner_retire::Payload>(payload)
        .and_then(serde_json::to_value)
    {
        Ok(p) => p,
        Err(e) => return unavailable(format!("the request could not be formed: {e}")),
    };
    let answer = match holder
        .ask_answered(
            <owner_retire::Payload as Payload>::TYPE_URI,
            payload,
            RETIRE_TIMEOUT,
        )
        .await
    {
        Ok(Ok(answer)) => answer,
        Ok(Err(error)) => {
            return (
                Retirement::Refused {
                    code: error["code"].as_str().unwrap_or("unknown").to_string(),
                    message: error["message"].as_str().unwrap_or("").to_string(),
                },
                None,
            );
        }
        Err(HolderError::Unavailable(m) | HolderError::NoAnswer(m)) => return unavailable(m),
        Err(HolderError::Refused { code, message }) => {
            return (Retirement::Refused { code, message }, None);
        }
    };
    let response: owner_retire::Response = match serde_json::from_value(answer) {
        Ok(r) => r,
        Err(e) => {
            return unavailable(format!(
                "the community's VTA answered rooms/owner/retire in a shape its specification \
                 does not define: {e}"
            ));
        }
    };
    if *response.room_id != room.room_id {
        return unavailable(format!(
            "the community's VTA answered rooms/owner/retire for {}, not this room",
            *response.room_id
        ));
    }
    let retired_at = serde_json::to_value(&response.retired_at)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let head = serde_json::to_value(&response.head).unwrap_or(Value::Null);
    let d = &response.deactivation;
    let mut retired = RoomRetired {
        retired_at,
        head,
        deactivation_version_id: None,
        serverless: d.serverless,
        published: d.published,
    };
    let note = if d.serverless {
        let Some(entry) = d.log_entry.as_deref() else {
            return unavailable(
                "the community's VTA deactivated the room's serverless DID but answered no \
                 entry for its log"
                    .into(),
            );
        };
        let Some(version) = deactivating_version(entry) else {
            return unavailable(
                "the community's VTA answered a deactivating entry that is not one did.jsonl \
                 line deactivating the DID with a versionId"
                    .into(),
            );
        };
        retired.deactivation_version_id = Some(version.clone());
        let outcome = match &room.did_path {
            Some(path) => {
                let cr = &*state.community_rooms;
                let _guard = cr.lock().await;
                match cr.append_did_log(path, entry, &version).await {
                    Ok(outcome) => outcome,
                    // Asked again: the VTA answers the same entry from its record.
                    Err(e) => {
                        return unavailable(format!(
                            "the room was retired, but its deactivated log could not be kept \
                             here yet: {e}"
                        ));
                    }
                }
            }
            None => AppendOutcome::NoLog,
        };
        // `published`, for a serverless room, is this community serving the deactivation:
        // true only once the verified entry is the served log's last line.
        retired.published = outcome == AppendOutcome::Appended;
        match outcome {
            AppendOutcome::Appended => format!(
                "retired: the VTA deactivated the room's DID ({version}) and destroyed its keys; \
                 this community serves its deactivated log"
            ),
            AppendOutcome::NoLog => {
                tracing::warn!(room = %room.room_id, %version,
                    "a removed community room was retired, but this community keeps no log \
                     for it, so no deactivated log is served");
                format!(
                    "retired: the VTA deactivated the room's DID ({version}) and destroyed its \
                     keys; this community keeps no log for the room, so it serves nothing for \
                     the DID (no deactivated log)"
                )
            }
            AppendOutcome::Refused(reason) => {
                tracing::warn!(room = %room.room_id, %version, %reason,
                    security_alert = true,
                    "the community's VTA answered a deactivating entry that does not verify \
                     against the room's served log; nothing was appended");
                return (
                    Retirement::Refused {
                        code: DEACTIVATION_UNVERIFIED.into(),
                        message: bounded(&reason, 400),
                    },
                    None,
                );
            }
        }
    } else if d.published {
        "retired: the VTA deactivated the room's DID at its hosting service and destroyed its \
         keys"
            .to_string()
    } else {
        "retired: the VTA deactivated the room's DID and destroyed its keys; it keeps \
         publishing the deactivation to the DID's hosting service by itself"
            .to_string()
    };
    (Retirement::Retired(note), Some(retired))
}

/// The `versionId` of `entry`, if it is one `did.jsonl` line that deactivates the DID: the
/// only thing this community appends to a log it serves.
fn deactivating_version(entry: &str) -> Option<String> {
    if entry.contains('\n') || entry.contains('\r') {
        return None;
    }
    let v: Value = serde_json::from_str(entry).ok()?;
    if v["parameters"]["deactivated"] != Value::Bool(true) {
        return None;
    }
    v["versionId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

// ─── the room's retirement at the VTA (#3179) ───────────────────────────

/// Not a code the VTA answers: this community's own refusal of a deactivating entry that
/// does not verify as the next entry of the room's served log (proofs, chain, DID, prefix,
/// `deactivated: true`). Nothing is appended; the retirement stays pending.
pub const DEACTIVATION_UNVERIFIED: &str = "deactivationUnverified";
/// Codes the community's VTA answers when it does not serve `rooms/owner/retire/0.1`.
const UNSUPPORTED: [&str; 2] = ["unsupportedType", "unsupportedVersion"];
/// The first retry after the VTA could not be asked; doubling from here.
const RETIRE_BASE_SECS: u64 = 5 * 60;
/// The longest wait between retries — and the wait after a refusal.
const RETIRE_CAP_SECS: u64 = 24 * 60 * 60;
/// How long the VTA may stay unreachable before an administrator is asked.
pub const RETIRE_ESCALATE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// How asking the VTA to retire a room (`rooms/owner/retire/0.1`) went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Retirement {
    /// Retired — at the first asking, or answered from the VTA's record: the note recorded
    /// on the room.
    Retired(String),
    /// The VTA answered no: definitive until something changes at the VTA.
    Refused { code: String, message: String },
    /// No answer, no link, or none this service could read: the outcome is unknown.
    Unavailable(String),
}

impl Retirement {
    /// The room's `didRetirement` note.
    pub fn note(&self) -> String {
        match self {
            Self::Retired(n) => n.clone(),
            Self::Refused { code, message } => bounded(
                &format!("not retired: the VTA refused: {code} {message}"),
                500,
            ),
            Self::Unavailable(m) => bounded(&format!("not retired: {m}"), 500),
        }
    }
}

/// The VTA's refusal, kept for the administrator's item.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RetirementRefusal {
    pub code: String,
    pub message: String,
}

/// A removed room the VTA has not retired yet, and when to ask again.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingRetirement {
    pub did: String,
    /// RFC 3339: when the first attempt did not succeed.
    pub since: String,
    #[serde(default)]
    pub progress: Progress,
    /// The last answer, when it was a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<RetirementRefusal>,
}

impl PendingRetirement {
    fn new(did: &str, now: SystemTime) -> Self {
        Self {
            did: did.to_string(),
            since: rfc3339(now),
            progress: Progress::default(),
            refusal: None,
        }
    }

    /// As the console is shown it, under `ext["org.openvtc"].lifecycle.didRetirementPending`.
    pub fn wire(&self) -> Value {
        let mut v = self.progress.wire();
        v["did"] = json!(self.did);
        v["since"] = json!(self.since);
        if let Some(r) = &self.refusal {
            v["refusal"] = json!({ "code": r.code, "message": r.message });
        }
        v
    }
}

/// The command that retires the room by hand at the community's VTA, run by a holder of
/// the community's persona there (`host`, this community's DID, which owns the room).
pub fn retirement_command(room_id: &str, signing_key_id: &str, host: &str) -> String {
    format!("pnm rooms retire {room_id} --signing-key {signing_key_id} --host {host} --yes")
}

/// [`retirement_command`] for the room stored as `room_id`.
pub async fn retirement_command_for(state: &AppState, room_id: &str) -> String {
    let key = match state.community_rooms.room(room_id).await {
        Ok(Some(room)) => room.signing_key_id,
        _ => "<the room's signing key>".into(),
    };
    let host = host(state).await;
    let host = if host.is_empty() {
        "<this community's DID>".to_string()
    } else {
        host
    };
    retirement_command(room_id, &key, &host)
}

/// What to do about a room the community's VTA has not retired, by the VTA's refusal `code`
/// (`None`: no answer). Never a DID delete: the room is retired, not deleted (VTI-VTA-021,
/// VTI-KEY-064).
pub fn retirement_fix(code: Option<&str>, command: &str) -> String {
    let why = match code {
        Some(c) if c == owner_retire::error_codes::NO_AUTHORITY.code => {
            "The community's VTA holds no `admin` authority over the room for this community: \
             the community's own authority credential for the room has lapsed. The community \
             keeps renewing it until the room is retired, so it lapsed because renewal failed \
             (see the room's `authorityRenewal`): once it is renewed at the VTA, the community \
             can retire the room itself."
        }
        Some(c) if c == owner_retire::error_codes::NO_SIGNING_KEY.code => {
            "The community's VTA holds no key by the room's signing-key name that this \
             community may name, or the key is not one of the room's own signing keys."
        }
        Some(c) if c == owner_retire::error_codes::NOT_DEACTIVATABLE.code => {
            "The community's VTA cannot deactivate the room's DID: it does not hold a key that \
             may update it, its method defines no deactivation, or its log uses pre-rotation, \
             whose deactivation takes two entries."
        }
        Some(c) if UNSUPPORTED.contains(&c) => {
            "The community's VTA does not serve `rooms/owner/retire/0.1`: upgrade it. The \
             community does not fall back to deleting the room's DID; the room's log stays \
             served until the room is retired."
        }
        Some(DEACTIVATION_UNVERIFIED) => {
            "The community's VTA answered a deactivating entry for the room's log that does not \
             verify as the next entry of the log this community serves (its proof, its place in \
             the chain, the DID or `deactivated: true`), so nothing was appended and the room's \
             log is served as it was. Check the room's identity at the VTA \
             (`pnm did-mgmt dids get <room DID>`): the VTA's copy of the log and the one served \
             here must be the same chain."
        }
        Some(_) => "The community's VTA refused to retire the room.",
        None => "The community's VTA could not be asked to retire the room.",
    };
    format!(
        "{why} To finish by hand, a holder of this community's persona at its VTA runs \
         `{command}`; then approve this item to have the community ask again."
    )
}

/// The wait before asking again after `attempts` attempts the VTA did not answer: five
/// minutes doubling, at most a day, with jitter so many rooms do not ask in step.
fn retirement_delay(attempts: u32) -> Duration {
    use rand::RngExt as _;
    let shift = attempts.saturating_sub(1).min(16);
    let ceiling = (RETIRE_BASE_SECS << shift).min(RETIRE_CAP_SECS);
    let half = ceiling / 2;
    Duration::from_secs(half + rand::rng().random_range(0..=ceiling - half))
}

/// Record `outcome` on `room`: the note, the retirement the VTA answered, and the pending
/// retirement and its next attempt.
fn record_retirement(
    room: &mut OwnedRoom,
    outcome: &Retirement,
    retired: Option<&RoomRetired>,
    now: SystemTime,
) {
    room.status.did_retirement = Some(outcome.note());
    if let Some(r) = retired {
        room.status.room_retired = Some(r.clone());
    }
    let did = room.room_id.clone();
    match outcome {
        Retirement::Retired(_) => room.status.did_retirement_pending = None,
        Retirement::Refused { code, message } => {
            let p = room
                .status
                .did_retirement_pending
                .get_or_insert_with(|| PendingRetirement::new(&did, now));
            p.refusal = Some(RetirementRefusal {
                code: bounded(code, 128),
                message: bounded(message, 500),
            });
            p.progress
                .failed_after(now, outcome.note(), Duration::from_secs(RETIRE_CAP_SECS));
        }
        Retirement::Unavailable(_) => {
            let p = room
                .status
                .did_retirement_pending
                .get_or_insert_with(|| PendingRetirement::new(&did, now));
            p.refusal = None;
            let delay = retirement_delay(p.progress.attempts.saturating_add(1));
            p.progress.failed_after(now, outcome.note(), delay);
        }
    }
}

fn log_retirement(room: &OwnedRoom, outcome: &Retirement, host: &str) {
    let did = room.room_id.as_str();
    let fix = retirement_command(did, &room.signing_key_id, host);
    match outcome {
        Retirement::Retired(note) => {
            tracing::info!(room = %room.room_id, %note, "a removed community room was retired at the VTA");
        }
        Retirement::Refused { code, message } if UNSUPPORTED.contains(&code.as_str()) => {
            tracing::warn!(
                room = %room.room_id, %code, %message,
                "the community's VTA does not serve rooms/owner/retire/0.1, so it cannot retire \
                 a removed room; upgrade the VTA. The community does not delete the DID instead, \
                 keeps serving the room's log and asks again daily"
            )
        }
        Retirement::Refused { code, message } => tracing::warn!(
            room = %room.room_id, %code, %message, %fix,
            "the community's VTA refused to retire a removed room; it keeps the room's DID live \
             and its keys, and keeps collecting for it. The community asks again daily"
        ),
        Retirement::Unavailable(m) => tracing::warn!(
            room = %room.room_id, error = %m, %fix,
            "the community's VTA could not be asked to retire a removed room; retrying"
        ),
    }
}

/// The pending retirement an administrator should be asked about: a removed room's, refused,
/// or unanswered for more than [`RETIRE_ESCALATE_AFTER`].
pub fn needs_review(room: &OwnedRoom, now: SystemTime) -> Option<&PendingRetirement> {
    if room.status.state != RoomState::Removed {
        return None;
    }
    let p = room.status.did_retirement_pending.as_ref()?;
    let overdue = parse_time(&p.since)
        .and_then(|since| now.duration_since(since).ok())
        .is_some_and(|d| d > RETIRE_ESCALATE_AFTER);
    (p.refusal.is_some() || overdue).then_some(p)
}

/// Raise the administrator's item for `room`'s DID if it is due one. Best effort: the action
/// list's sweeper raises any that is missing.
async fn escalate_retirement(state: &AppState, room: &OwnedRoom, now: SystemTime) {
    let Some(p) = needs_review(room, now) else {
        return;
    };
    if let Err(e) = crate::admin_actions::queues::raise_room_did_retirement(state, room, p).await {
        tracing::warn!(room = %room.room_id, error = %e,
            "the review of a removed room's DID could not be raised now; the sweeper will");
    }
}

/// Ask the VTA again to retire a removed room, if a retirement is pending: the worker when it is
/// due, an administrator approving the action-list item at once. `None` when nothing was
/// pending.
pub async fn retry_retirement(
    state: &AppState,
    room_id: &str,
    now: SystemTime,
) -> Result<Option<Retirement>, AppError> {
    let cr = &*state.community_rooms;
    let Some(room) = cr.room(room_id).await? else {
        return Ok(None);
    };
    let Some(pending) = room.status.did_retirement_pending.clone() else {
        return Ok(None);
    };
    let (outcome, retired) = retire_room(state, &room).await;
    let room = {
        let _guard = cr.lock().await;
        let Some(mut room) = cr.room(room_id).await? else {
            return Ok(Some(outcome));
        };
        if room.status.did_retirement_pending.is_none() {
            // Finished by another attempt meanwhile.
            return Ok(Some(outcome));
        }
        record_retirement(&mut room, &outcome, retired.as_ref(), now);
        put_room(state, &room).await?;
        room
    };
    log_retirement(&room, &outcome, &host(state).await);
    if matches!(outcome, Retirement::Retired(_)) {
        audit_retired(state, &room).await;
        crate::admin_actions::queues::room_did_retired(state, &pending.did).await;
    } else {
        escalate_retirement(state, &room, now).await;
    }
    Ok(Some(outcome))
}

/// A room removed before retirements were retried, which the VTA did not retire (or, before
/// `rooms/owner/retire`, whose DID it did not delete): give it a pending retirement, due now. Idempotent — a room with one, or retired, is left alone.
async fn backfill_retirement(
    state: &AppState,
    room_id: &str,
    now: SystemTime,
) -> Result<(), AppError> {
    let cr = &*state.community_rooms;
    let _guard = cr.lock().await;
    let Some(mut room) = cr.room(room_id).await? else {
        return Ok(());
    };
    if !needs_backfill(&room) {
        return Ok(());
    }
    let mut p = PendingRetirement::new(&room.room_id, now);
    if let Some(at) = room.status.removed_at.clone() {
        p.since = at;
    }
    // A refusal recorded in the note, so the administrator is asked at once.
    if let Some(rest) = room
        .status
        .did_retirement
        .as_deref()
        .and_then(|n| n.strip_prefix("not retired: the VTA refused: "))
    {
        let (code, message) = rest.split_once(' ').unwrap_or((rest, ""));
        p.refusal = Some(RetirementRefusal {
            code: code.to_string(),
            message: message.to_string(),
        });
    }
    room.status.did_retirement_pending = Some(p);
    put_room(state, &room).await
}

fn needs_backfill(room: &OwnedRoom) -> bool {
    room.status.state == RoomState::Removed
        && room.status.did_retirement_pending.is_none()
        && room
            .status
            .did_retirement
            .as_deref()
            .is_some_and(|n| n.starts_with("not retired"))
}

/// Audit a room the community's VTA retired (`roomRetired`; rooms retired before
/// `rooms/owner/retire` were audited `didRetired`, which stays readable): the deactivating
/// entry's `versionId` where there is one. The `reason` is never audited.
async fn audit_retired(state: &AppState, room: &OwnedRoom) {
    let mut row = crate::trust_tasks::community_room_tasks::change("roomRetired", room);
    let version = room
        .status
        .room_retired
        .as_ref()
        .and_then(|r| r.deactivation_version_id.clone());
    row.note = Some(match version {
        Some(v) => format!("deactivated at {v}"),
        None => room.status.did_retirement.clone().unwrap_or_default(),
    });
    audit(state, ACTOR, row).await;
}

/// Restore every suspended member of a room that no longer withholds them: fresh membership
/// and authority, the same actions and expiry, kept for the member to collect as a renewal
/// (`unarchive/0.1`). An admission whose expiry has passed is recorded removed instead.
async fn restore_pass(state: &AppState, room_id: &str, now: SystemTime) -> Result<u64, AppError> {
    let cr = &*state.community_rooms;
    let suspended: Vec<MemberRecord> = cr
        .members(room_id)
        .await?
        .into_iter()
        .filter(|m| m.state == MemberRecord::SUSPENDED)
        .collect();
    if suspended.is_empty() {
        return Ok(0);
    }
    let Some(holder) = cr.key_holder() else {
        return Ok(0);
    };
    let mut restored = 0;
    for m in suspended {
        let _guard = cr.lock().await;
        let Some(room) = cr.room(room_id).await? else {
            return Ok(restored);
        };
        if !room.status.restores_members() {
            return Ok(restored);
        }
        let Some(mut current) = cr.member(room_id, &m.member).await? else {
            continue;
        };
        if current.state != MemberRecord::SUSPENDED {
            continue;
        }
        let expired = parse_time(&current.valid_until).is_none_or(|until| until <= now);
        if expired {
            current.state = MemberRecord::REMOVED.into();
            current.removed_at = Some(rfc3339(now));
            current.suspended_at = None;
            cr.settle_removal(&current).await?;
            let mut row = crate::trust_tasks::community_room_tasks::change("memberRemoved", &room);
            row.member = Some(current.member.clone());
            row.note = Some("not restored: the admission expired while the room was closed".into());
            audit(state, ACTOR, row).await;
            continue;
        }
        let issued = crate::trust_tasks::community_room_tasks::issue_renewal(
            &holder,
            &room,
            &current.member,
            &current.actions,
            &current.valid_until,
        )
        .await;
        match issued {
            Ok((membership, authority)) => {
                current.renewal = Some(super::community::Renewal {
                    membership,
                    authority,
                    valid_until: current.valid_until.clone(),
                    renews: current.valid_until.clone(),
                    issued_at: rfc3339(now),
                });
                current.state = MemberRecord::ADMITTED.into();
                current.suspended_at = None;
                cr.put_member(&current).await?;
                let mut row =
                    crate::trust_tasks::community_room_tasks::change("memberRestored", &room);
                row.member = Some(current.member.clone());
                row.actions = current.actions.clone();
                audit(state, ACTOR, row).await;
                restored += 1;
            }
            Err(e) => {
                let mut room = room;
                let mut p = room.status.restore.clone().unwrap_or_default();
                p.failed(
                    now,
                    match e {
                        HolderError::Unavailable(m) | HolderError::NoAnswer(m) => m,
                        HolderError::Refused { code, message } => {
                            format!("the community's VTA refused: {code} {message}")
                        }
                    },
                );
                room.status.restore = Some(p);
                put_room(state, &room).await?;
                return Ok(restored);
            }
        }
    }
    // Every one restored: a failure streak is over.
    let _guard = cr.lock().await;
    if let Some(mut room) = cr.room(room_id).await?
        && room.status.restore.is_some()
    {
        room.status.restore = None;
        put_room(state, &room).await?;
    }
    Ok(restored)
}

// ─── small things ────────────────────────────────────────────────────────

fn holder(cr: &CommunityRooms) -> Result<super::community::KeyHolder, Refusal> {
    cr.key_holder().ok_or_else(|| {
        Refusal::Holder(HolderError::Unavailable(
            "this community has no link to the VTA that holds the room's keys".into(),
        ))
    })
}

async fn host(state: &AppState) -> String {
    state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_default()
}

/// Write the owner's record of a room under the room lock, re-reading nothing: the caller
/// holds the lock and the current record. The details (label, description, tags) are the
/// record's own and are never written back stale, because `update` takes the same lock.
async fn put_room(state: &AppState, room: &OwnedRoom) -> Result<(), AppError> {
    let _g = state.community_rooms.record_lock().await;
    let mut current = state
        .community_rooms
        .room(&room.room_id)
        .await?
        .unwrap_or_else(|| room.clone());
    current.status = room.status.clone();
    current.owner_authority_valid_until = room.owner_authority_valid_until.clone();
    if room.hosted_snapshot.is_some() {
        current.hosted_snapshot = room.hosted_snapshot.clone();
    }
    state.community_rooms.put_room(&current).await
}

/// Refuse (or accept again) every task on the room but a read, as its host.
async fn set_frozen(state: &AppState, room_id: &str, frozen: bool) -> Result<(), AppError> {
    let at = frozen.then(|| vti_rooms::clock::unix_secs(vti_rooms::clock::now()));
    match vti_rooms::storage::set_frozen(&state.rooms_ks, room_id, at).await {
        Ok(()) | Err(AppError::NotFound(_)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The host record as it stands, as a purged room's reads keep showing it.
async fn snapshot(state: &AppState, room_id: &str) -> Result<Option<Value>, AppError> {
    match crate::routes::rooms::hosted_room(state, room_id).await {
        Ok(v) => Ok(Some(serde_json::to_value(v)?)),
        Err(AppError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

fn withdraw_offer(m: &mut MemberRecord, now: SystemTime) {
    m.state = MemberRecord::REMOVED.into();
    m.removed_at = Some(rfc3339(now));
    m.credentials = None;
    m.renewal = None;
    m.welcome = None;
}

fn describe(s: &OwnerStatus) -> String {
    match s.access {
        Some(a) if s.state == RoomState::Archived => format!("archived, {}", a.as_str()),
        _ => s.state.as_str().to_string(),
    }
}

async fn audit(state: &AppState, actor: &str, data: CommunityRoomChangedData) {
    let Some(writer) = state.audit_writer.as_ref() else {
        return;
    };
    let event = data.event.clone();
    if let Err(e) = writer
        .write(actor, None, AuditEvent::CommunityRoomChanged(data))
        .await
    {
        tracing::warn!(error = %e, %event, "could not audit a community room lifecycle change");
    }
}

/// The delay before the next attempt after `attempts` failures: 30 s doubling, at most an
/// hour — the departure worker's.
pub fn backoff(attempts: u32) -> Duration {
    let shift = attempts.saturating_sub(1).min(16);
    Duration::from_secs((BACKOFF_BASE_SECS << shift).min(BACKOFF_CAP_SECS))
}

fn rfc3339(t: SystemTime) -> String {
    vti_rooms::clock::rfc3339_secs(t)
}

fn parse_time(s: &str) -> Option<SystemTime> {
    vti_rooms::clock::parse_rfc3339(s)
}

fn bounded(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => s[..i].to_string(),
        None => s.to_string(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn an_absent_status_is_active() {
        let s: OwnerStatus = serde_json::from_value(json!({})).unwrap();
        assert_eq!(s.state, RoomState::Active);
        assert!(s.is_initial());
        assert!(s.restores_members());
        assert_eq!(s.wire(0), json!({ "state": "active" }));
    }

    #[test]
    fn no_access_withholds_members_and_read_only_does_not() {
        let ro = OwnerStatus {
            state: RoomState::Archived,
            access: Some(Access::ReadOnly),
            ..Default::default()
        };
        let na = OwnerStatus {
            access: Some(Access::NoAccess),
            ..ro.clone()
        };
        assert!(ro.restores_members() && !ro.closed_to_members());
        assert!(!na.restores_members() && na.closed_to_members());
        let scheduled = OwnerStatus {
            state: RoomState::RemovalScheduled,
            ..Default::default()
        };
        assert!(scheduled.closed_to_members());
        // A removal scheduled is always noAccess on the wire.
        assert_eq!(scheduled.wire(0)["access"], "noAccess");
    }

    #[test]
    fn restoring_is_shown_only_where_members_are_restored() {
        let active = OwnerStatus::default();
        assert_eq!(active.wire(3)["restoring"], 3);
        let na = OwnerStatus {
            state: RoomState::Archived,
            access: Some(Access::NoAccess),
            ..Default::default()
        };
        assert!(na.wire(3).get("restoring").is_none());
    }

    #[test]
    fn a_retirement_retries_from_five_minutes_to_a_day_with_jitter() {
        for _ in 0..50 {
            let first = retirement_delay(1);
            assert!(first >= Duration::from_secs(150) && first <= Duration::from_secs(300));
            let late = retirement_delay(40);
            assert!(late >= Duration::from_secs(12 * 3600) && late <= Duration::from_secs(86_400));
        }
    }

    #[test]
    fn a_refusal_is_retried_daily_and_reviewed_at_once() {
        let mut room: OwnedRoom = serde_json::from_value(json!({
            "roomId": "did:webvh:Qm:example.com:room", "label": "r", "visibility": "open",
            "signingKeyId": "k", "createdBy": "a", "createdAt": "2026-01-01T00:00:00Z",
            "ownerAuthorityValidUntil": "2027-01-01T00:00:00Z",
        }))
        .unwrap();
        room.status.state = RoomState::Removed;
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        record_retirement(
            &mut room,
            &Retirement::Unavailable("no answer".into()),
            None,
            now,
        );
        assert!(needs_review(&room, now).is_none(), "not yet a day");
        assert!(needs_review(&room, now + RETIRE_ESCALATE_AFTER * 2).is_some());
        record_retirement(
            &mut room,
            &Retirement::Refused {
                code: "permissionDenied".into(),
                message: "no".into(),
            },
            None,
            now,
        );
        let p = room.status.did_retirement_pending.clone().unwrap();
        assert_eq!(p.progress.attempts, 2);
        assert_eq!(
            p.progress.next_attempt_at,
            Some(rfc3339(now + Duration::from_secs(86_400)))
        );
        assert!(needs_review(&room, now).is_some());
        record_retirement(
            &mut room,
            &Retirement::Retired("retired: gone".into()),
            None,
            now,
        );
        assert!(room.status.did_retirement_pending.is_none());
        assert!(needs_review(&room, now).is_none());
    }

    /// The worker judges a purge due on a read taken before the room lock; it is begun only
    /// if, under the lock, the room is still under that removal with its purge come — a
    /// removal cancelled and requested again, or rescheduled later, meanwhile waits for its
    /// own minimum (VTI-APV-025).
    #[test]
    fn a_purge_is_begun_only_under_the_removal_it_was_judged_on() {
        let mut room: OwnedRoom = serde_json::from_value(json!({
            "roomId": "did:webvh:Qm:example.com:room", "label": "r", "visibility": "open",
            "signingKeyId": "k", "createdBy": "a", "createdAt": "2026-01-01T00:00:00Z",
            "ownerAuthorityValidUntil": "2027-01-01T00:00:00Z",
        }))
        .unwrap();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let day = Duration::from_secs(86_400);
        let first = RemovalRecord::new(now - day * 10, "did:key:a", 7);
        room.status.state = RoomState::RemovalScheduled;
        room.status.purge_at = Some(rfc3339(now - day));
        room.status.removal = Some(first.clone());
        let judged = Some(first.requested_at.as_str());
        assert!(purge_due(&room, now, judged));

        // Rescheduled later under the same removal: not yet.
        room.status.purge_at = Some(rfc3339(now + day));
        assert!(!purge_due(&room, now, judged));

        // Cancelled and requested again, due on paper: another removal, not judged.
        room.status.purge_at = Some(rfc3339(now - day));
        room.status.removal = Some(RemovalRecord::new(now - day * 2, "did:key:b", 0));
        assert!(!purge_due(&room, now, judged));

        // Cancelled outright, or a change still pending.
        room.status.removal = Some(first.clone());
        room.status.state = RoomState::Archived;
        assert!(!purge_due(&room, now, judged));
        room.status.state = RoomState::RemovalScheduled;
        room.status.pending = Some(Pending {
            state: RoomState::RemovalScheduled,
            access: Some(Access::NoAccess),
            began_at: rfc3339(now),
            requested_by: "did:key:a".into(),
            reason: "r".into(),
            purge_at: None,
            revoked_at: None,
            revocation: None,
            progress: Progress::default(),
            removal: None,
        });
        assert!(!purge_due(&room, now, judged));
    }

    /// The community keeps renewing its authority over a purged room until the room is
    /// retired, whatever the VTA refused with: every refusal may be fixed, and every retry
    /// needs the authority in force (remove/0.2 item 14).
    #[test]
    fn authority_is_renewed_until_the_room_is_retired() {
        let mut room: OwnedRoom = serde_json::from_value(json!({
            "roomId": "did:webvh:Qm:example.com:room", "label": "r", "visibility": "open",
            "signingKeyId": "k", "createdBy": "a", "createdAt": "2026-01-01T00:00:00Z",
            "ownerAuthorityValidUntil": "2027-01-01T00:00:00Z",
        }))
        .unwrap();
        room.status.state = RoomState::Purging;
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(room.status.retirement_needs_authority(), "not asked yet");
        for code in [
            "rooms/owner/retire:noAuthority",
            "unsupportedType",
            "unsupportedVersion",
            DEACTIVATION_UNVERIFIED,
            "rooms/owner/retire:notDeactivatable",
            "permissionDenied",
        ] {
            record_retirement(
                &mut room,
                &Retirement::Refused {
                    code: code.into(),
                    message: String::new(),
                },
                None,
                now,
            );
            assert!(room.status.retirement_needs_authority(), "{code}");
        }
        record_retirement(
            &mut room,
            &Retirement::Unavailable("down".into()),
            None,
            now,
        );
        assert!(room.status.retirement_needs_authority());
        record_retirement(
            &mut room,
            &Retirement::Retired("retired: gone".into()),
            None,
            now,
        );
        assert!(!room.status.retirement_needs_authority());
    }

    /// A community whose rooms are on, with an audit writer, and the number of
    /// `consentWaived` rows its audit log holds.
    pub(crate) async fn audited_vtc() -> crate::test_support::TestVtc {
        crate::test_support::TestVtc::builder()
            .with_audit(true)
            .with_community_rooms(crate::config::CommunityRoomsConfig {
                context: "vtc".into(),
                webvh_server: Some("hosting".into()),
                mediator_did: Some("did:example:mediator".into()),
                authority_valid_days: None,
                authority_renew_within_days: None,
                removal_grace_days: None,
                removal_minimum_grace_days: Some(7),
            })
            .build()
            .await
    }

    pub(crate) async fn waivers_audited(state: &AppState) -> usize {
        state
            .audit_ks
            .prefix_iter_raw(Vec::new())
            .await
            .unwrap()
            .into_iter()
            .filter(|(_, raw)| String::from_utf8_lossy(raw).contains("consentWaived"))
            .count()
    }

    fn stored_room(state: RoomState) -> OwnedRoom {
        let mut room: OwnedRoom = serde_json::from_value(json!({
            "roomId": "did:webvh:Qm:example.com:room", "label": "r", "visibility": "open",
            "signingKeyId": "k", "createdBy": "a", "createdAt": "2026-01-01T00:00:00Z",
            "ownerAuthorityValidUntil": "2027-01-01T00:00:00Z",
        }))
        .unwrap();
        room.status.state = state;
        room.status.access = Some(Access::NoAccess);
        room
    }

    /// A schedule whose room moved since it was judged spends nothing: no `consentWaived`
    /// row for a waiver that authorized nothing (VTI-APV-022, VTI-APV-025).
    #[tokio::test]
    async fn a_schedule_whose_room_moved_leaves_its_waiver_unspent() {
        let vtc = audited_vtc().await;
        let state = &vtc.state;
        let room = stored_room(RoomState::Archived);
        put_room(state, &room).await.unwrap();
        let judged = Judged {
            state: RoomState::RemovalScheduled,
            requested_at: Some("2026-01-01T00:00:00Z".into()),
        };
        let grant = crate::acl::admin_consent::ReadyGrant::waived_for_test(
            crate::acl::admin_consent::Act::ExpediteRoomRemoval,
            "did:key:z6MkA",
            &room.room_id,
        );
        let out = schedule(
            state,
            &room.room_id,
            &judged,
            vti_rooms::clock::now(),
            RemovalRecord::new(vti_rooms::clock::now(), "did:key:z6MkA", 7),
            "did:key:z6MkA",
            "r",
            Some(grant),
        )
        .await;
        assert!(
            matches!(out, Err(Refusal::Moved(RoomState::Archived))),
            "{out:?}"
        );
        assert_eq!(waivers_audited(state).await, 0);
        let kept = state
            .community_rooms
            .room(&room.room_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.status.state, RoomState::Archived);
    }

    /// An approved expedite is brought forward only while the room's removal holds that
    /// very action: one superseded by a later expedite, or whose removal was cancelled, is
    /// `Moved` and spends nothing (remove/0.2 item 7).
    #[tokio::test]
    async fn bring_forward_applies_only_the_expedite_the_removal_holds() {
        let vtc = audited_vtc().await;
        let state = &vtc.state;
        let now = vti_rooms::clock::now();
        let mut room = stored_room(RoomState::RemovalScheduled);
        let mut removal = RemovalRecord::new(now, "did:key:z6MkA", 7);
        removal.expedite_action_id = Some("act-later".into());
        let minimum_at = removal.minimum_purge_at.clone();
        room.status.purge_at = Some(minimum_at.clone());
        room.status.removal = Some(removal);
        put_room(state, &room).await.unwrap();
        let waived = || {
            crate::acl::admin_consent::ReadyGrant::waived_for_test(
                crate::acl::admin_consent::Act::ExpediteRoomRemoval,
                "did:key:z6MkB",
                "did:webvh:Qm:example.com:room",
            )
        };
        // Superseded: the removal holds a later expedite.
        let out = bring_forward(
            state,
            &room.room_id,
            "act-earlier",
            now,
            "agreement",
            "did:key:z6MkB",
            Some("did:key:z6MkC"),
            Some(waived()),
        )
        .await;
        assert!(matches!(out, Err(Refusal::Moved(_))), "{out:?}");
        // Cancelled: the room is archived again.
        let mut cancelled = room.clone();
        cancelled.status = OwnerStatus {
            state: RoomState::Archived,
            access: Some(Access::NoAccess),
            ..Default::default()
        };
        put_room(state, &cancelled).await.unwrap();
        let out = bring_forward(
            state,
            &room.room_id,
            "act-later",
            now,
            "agreement",
            "did:key:z6MkB",
            Some("did:key:z6MkC"),
            Some(waived()),
        )
        .await;
        assert!(
            matches!(out, Err(Refusal::Moved(RoomState::Archived))),
            "{out:?}"
        );
        assert_eq!(waivers_audited(state).await, 0);
        // The room restored as it was: the superseded action is still refused, and the
        // removal is left as it was.
        put_room(state, &room).await.unwrap();
        let out = bring_forward(
            state,
            &room.room_id,
            "act-earlier",
            now,
            "agreement",
            "did:key:z6MkB",
            None,
            None,
        )
        .await;
        assert!(out.is_err());
        let kept = state
            .community_rooms
            .room(&room.room_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.status.purge_at.as_deref(), Some(minimum_at.as_str()));
        assert!(!kept.status.removal.unwrap().expedited);
    }

    #[test]
    fn backoff_doubles_to_an_hour() {
        assert_eq!(backoff(1), Duration::from_secs(30));
        assert_eq!(backoff(3), Duration::from_secs(120));
        assert_eq!(backoff(40), Duration::from_secs(3600));
    }

    /// Only one `did.jsonl` line that deactivates the DID is appended to a served log.
    #[test]
    fn only_a_single_deactivating_line_is_appended() {
        let entry = r#"{"versionId":"2-Qm","parameters":{"deactivated":true,"updateKeys":[]}}"#;
        assert_eq!(deactivating_version(entry).as_deref(), Some("2-Qm"));
        assert!(deactivating_version(r#"{"versionId":"2-Qm","parameters":{}}"#).is_none());
        assert!(
            deactivating_version(
                "{\"versionId\":\"2-Qm\",\"parameters\":{\"deactivated\":true}}\n{}"
            )
            .is_none()
        );
        assert!(deactivating_version(r#"{"parameters":{"deactivated":true}}"#).is_none());
        assert!(deactivating_version("not json").is_none());
    }

    /// Each refusal of `rooms/owner/retire` is explained by what it means, and none sends an
    /// administrator to delete the DID.
    #[test]
    fn each_retire_refusal_says_what_to_do() {
        let cmd = retirement_command("did:webvh:Qm:x:room", "k1", "did:webvh:Qc:x");
        assert_eq!(
            cmd,
            "pnm rooms retire did:webvh:Qm:x:room --signing-key k1 --host did:webvh:Qc:x --yes"
        );
        let lapsed = retirement_fix(Some("rooms/owner/retire:noAuthority"), &cmd);
        assert!(
            lapsed.contains("lapsed") && lapsed.contains("renewed"),
            "{lapsed}"
        );
        let upgrade = retirement_fix(Some("unsupportedType"), &cmd);
        assert!(upgrade.contains("upgrade"), "{upgrade}");
        assert_eq!(upgrade, retirement_fix(Some("unsupportedVersion"), &cmd));
        for code in [
            Some("rooms/owner/retire:noSigningKey"),
            Some("rooms/owner/retire:notDeactivatable"),
            Some("permissionDenied"),
            None,
        ] {
            let fix = retirement_fix(code, &cmd);
            assert!(fix.contains(&cmd) && !fix.contains("dids delete"), "{fix}");
        }
    }
}
