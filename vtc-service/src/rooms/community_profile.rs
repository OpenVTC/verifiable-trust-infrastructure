//! The profile of every room the community owns — its label and description, written
//! **into the room** by the community's VTA, so the room's members can read what the room
//! is (`vtc/rooms/community/create/0.4` step 5, `vtc/rooms/community/update/0.3` items
//! 10–12, `rooms/keys/profile/write/0.1`).
//!
//! # What goes where
//!
//! The label becomes the profile's `name`, the description its `description`, and nothing
//! else of the owner's record: **tags never** (they are administrators' filing). They reach
//! the community's own VTA in `rooms/keys/profile/write`, which signs them as the community,
//! seals them under the room's current epoch and stores them at this host — where, on a
//! sealed tier, they are one more opaque record. They never go into the room's host record,
//! a credential, `rooms/owner/register` or any other `rooms/*` task.
//!
//! A write replaces the whole profile, so every member it does not manage — every member but
//! `name` and `description`: `tags`, `emoji`, `recordMembers`, `ext`, which a member holding
//! `curate` may have set in the room — is first read back (`rooms/keys/profile/read`) and
//! carried over (update item 10). A read that fails writes nothing: the profile stays pending
//! and is retried, because one written without its `recordMembers` would withdraw the
//! replies and reactions the room's writers may use.
//!
//! # Record members an administrator sets
//!
//! `create/0.6` and `update/0.5` may set the profile's `recordMembers` (create item 12,
//! update item 10). The set is kept as **requested** — in [`RecordMembersRecord`],
//! `room-record-members:<room>` — until a write carries it, and
//! replaces the read-back's only then; with none requested, the read-back's are carried
//! over as before. What the written profile listed is kept too, for `get/0.6` item 6 —
//! never a requested set no write has carried yet. A request made while a write is in
//! flight is not lost: it stays requested, and the room stays pending.
//!
//! # Never the request's to fail
//!
//! A room with no profile yet is a complete room: create and update answer `written` only
//! when the VTA answered `written`, and otherwise `pending`, and the room and the change to
//! the owner's record stand either way. A pending profile is kept here
//! (`room-profile:<room>`, beside the owner's record in the `community_rooms` keyspace,
//! never inside it) and retried by [`sweep`] — **the one retry owner** — one attempt per due
//! room per pass, a capped exponential backoff with jitter (1 minute doubling to 6 hours)
//! after each failure. What is written is always the room's label and description **as
//! they are at the attempt**, so a later update supersedes a pending one by construction.
//! A lapsed room refuses the write until it is renewed; the room stays pending and is
//! written after the renewal (update item 11).
//!
//! # Crash-safe
//!
//! The record is written `pending` before the VTA is asked, and `written` only after it
//! answered. A process that dies between finds it pending on the next pass and writes it
//! again — the same profile under the same epoch, which converges.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use trust_tasks_rs::Payload;
use vta_sdk::protocols::trust_task_reject_details as reject_details;
use vti_common::error::AppError;
use vti_specs::rooms::keys::profile::{read::v0_1 as profile_read, write::v0_1 as profile_write};

use super::community::{CommunityRooms, HolderError, KeyHolder, OwnedRoom};
use crate::server::AppState;

/// How long one profile write may take at the VTA. Longer than a signature: the VTA reads
/// the room's head from this host, seals and stores the record here, each a call back.
pub const PROFILE_TIMEOUT: Duration = Duration::from_secs(60);

const TICK: Duration = Duration::from_secs(60);
const FIRST_PASS: Duration = Duration::from_secs(90);
const RETRY_BASE: Duration = Duration::from_secs(60);
const RETRY_CAP: Duration = Duration::from_secs(6 * 60 * 60);

#[allow(deprecated)] // still asked at the version before trust-tasks-tf #1552: the community's own DID fits it, and any community VTA serves it
const PROFILE_READ: &str = <profile_read::Payload as Payload>::TYPE_URI;
#[allow(deprecated)] // still asked at the version before trust-tasks-tf #1552: the community's own DID fits it, and any community VTA serves it
const PROFILE_WRITE: &str = <profile_write::Payload as Payload>::TYPE_URI;

/// The `ext` namespace in which a request to the VTA names the member it acts as — the
/// community's own DID, whatever else the VTA holds for the caller in the room.
const MEMBER_EXT: &str = "org.openvtc.rooms";

/// Held while a [`ProfileRecord`] or the members' record is read, changed and stored, so that no
/// change is lost to another. Never held while the VTA is asked.
static RECORDS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn record_key(room_id: &str) -> Vec<u8> {
    format!("room-profile:{room_id}").into_bytes()
}

fn members_key(room_id: &str) -> Vec<u8> {
    format!("room-record-members:{room_id}").into_bytes()
}

/// What this community knows of one room's record members (`create/0.6`, `update/0.5`,
/// `get/0.6`), kept beside [`ProfileRecord`] (`room-record-members:<room>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RecordMembersRecord {
    /// Record members an administrator set that no write has carried yet; empty means the
    /// profile is to list none. Cleared once written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<Vec<String>>,
    /// The record members the profile listed at the community's last write — carried over
    /// from the read-back or set by a request. Absent: it listed none, or none was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<Vec<String>>,
}

/// The record-members record of `room_id`; empty when this community has none.
pub async fn members_record(
    rooms: &CommunityRooms,
    room_id: &str,
) -> Result<RecordMembersRecord, AppError> {
    Ok(rooms
        .keyspace()
        .get(members_key(room_id))
        .await?
        .unwrap_or_default())
}

async fn put_members_record(
    rooms: &CommunityRooms,
    room_id: &str,
    rec: &RecordMembersRecord,
) -> Result<(), AppError> {
    rooms.keyspace().insert(members_key(room_id), rec).await?;
    super::community::changed();
    Ok(())
}

fn rfc3339(t: SystemTime) -> String {
    vti_rooms::clock::rfc3339_secs(t)
}

fn parse_time(s: &str) -> Option<SystemTime> {
    vti_rooms::clock::parse_rfc3339(s)
}

/// `roomProfile` in create 0.3's and update 0.2's response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileOutcome {
    /// The VTA answered `written`.
    Written,
    /// Not written yet; the sweeper keeps trying.
    Pending,
    /// Nothing needed writing (update only).
    Unchanged,
}

impl ProfileOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Written => "written",
            Self::Pending => "pending",
            Self::Unchanged => "unchanged",
        }
    }
}

/// What this community knows about one room's profile.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRecord {
    pub room_id: String,
    /// Whether the room's current label and description still have to be written.
    #[serde(default)]
    pub pending: bool,
    /// How many advances have left the room owing a write ([`after_advance`]). An attempt that
    /// finds it raised at its end wrote before that advance, so another write is still owed.
    #[serde(default)]
    pub not_carried: u64,
    /// The name and description the VTA last answered `written` for, and when. Absent: the
    /// community has never written the room's profile (a room made before create 0.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written_at: Option<String>,
    /// Failures since the last success.
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl ProfileRecord {
    fn new(room_id: &str) -> Self {
        Self {
            room_id: room_id.to_string(),
            ..Default::default()
        }
    }

    /// Whether the community has ever written this room's profile.
    pub fn ever_written(&self) -> bool {
        self.written_at.is_some()
    }

    /// What the console is shown, in `ext["org.openvtc"].roomProfile`: `written`,
    /// `pending` (with the retry state) or `none` (never written, nothing pending).
    pub fn status(&self) -> Value {
        let state = if self.pending {
            "pending"
        } else if self.ever_written() {
            "written"
        } else {
            "none"
        };
        let mut v = json!({ "state": state });
        if self.attempts > 0 {
            v["attempts"] = json!(self.attempts);
        }
        for (name, field) in [
            ("writtenAt", &self.written_at),
            ("lastAttemptAt", &self.last_attempt_at),
            ("nextAttemptAt", &self.next_attempt_at),
            ("lastError", &self.last_error),
        ] {
            if let Some(f) = field {
                v[name] = json!(f);
            }
        }
        v
    }
}

/// The profile record of `room_id`, if this community has one.
pub async fn record(
    rooms: &CommunityRooms,
    room_id: &str,
) -> Result<Option<ProfileRecord>, AppError> {
    rooms.keyspace().get(record_key(room_id)).await
}

async fn put_record(rooms: &CommunityRooms, rec: &ProfileRecord) -> Result<(), AppError> {
    rooms
        .keyspace()
        .insert(record_key(&rec.room_id), rec)
        .await?;
    // The owner's reads show this record's state (`communityRooms`).
    super::community::changed();
    Ok(())
}

/// `ext["org.openvtc"].roomProfile` for one room's `get`.
pub async fn room_ext(state: &AppState, room_id: &str) -> Result<Value, AppError> {
    Ok(record(&state.community_rooms, room_id)
        .await?
        .unwrap_or_else(|| ProfileRecord::new(room_id))
        .status())
}

/// `ext["org.openvtc"].roomProfile` for a `list` page, by room DID.
pub async fn list_ext(state: &AppState, room_ids: &[String]) -> Result<Value, AppError> {
    let mut rooms = serde_json::Map::new();
    for id in room_ids {
        let status = record(&state.community_rooms, id)
            .await?
            .unwrap_or_else(|| ProfileRecord::new(id))
            .status();
        rooms.insert(id.clone(), status);
    }
    Ok(Value::Object(rooms))
}

/// Record the record members an administrator set for `room_id`'s profile (`create/0.6`,
/// `update/0.5`; empty: none), to be written by the next attempt. Call before
/// [`write_now`].
pub async fn request_record_members(
    state: &AppState,
    room_id: &str,
    members: Vec<String>,
) -> Result<(), AppError> {
    let _records = RECORDS.lock().await;
    let mut members_rec = members_record(&state.community_rooms, room_id).await?;
    members_rec.requested = Some(members);
    put_members_record(&state.community_rooms, room_id, &members_rec).await?;
    let mut rec = record(&state.community_rooms, room_id)
        .await?
        .unwrap_or_else(|| ProfileRecord::new(room_id));
    rec.pending = true;
    put_record(&state.community_rooms, &rec).await
}

/// The record members `room_id`'s profile listed when the community last wrote it
/// (`get/0.6` item 6): none for a profile that listed none or was never written.
pub async fn written_record_members(
    state: &AppState,
    room_id: &str,
) -> Result<Option<Vec<String>>, AppError> {
    Ok(members_record(&state.community_rooms, room_id)
        .await?
        .written)
}

/// Whether an update must write the profile (update 0.2 item 10): the label or description
/// changed, the community has never written it (a room made before create 0.3), or an
/// earlier write is still pending.
pub async fn update_needs_write(
    state: &AppState,
    room_id: &str,
    label_or_description_changed: bool,
) -> Result<bool, AppError> {
    if label_or_description_changed {
        return Ok(true);
    }
    let rec = record(&state.community_rooms, room_id).await?;
    Ok(rec.is_none_or(|r| r.pending || !r.ever_written()))
}

/// Write `room`'s profile now — one attempt — and record what happened. `Pending` on any
/// failure, which the sweeper then owns. Never an error for the caller's request: a store
/// failure is logged and answered `pending`.
pub async fn write_now(state: &AppState, room: &OwnedRoom, now: SystemTime) -> ProfileOutcome {
    match attempt(state, room, now).await {
        Ok(outcome) => outcome,
        Err(e) => {
            tracing::warn!(room = %room.room_id, error = %e,
                "could not record a community room's profile state; the sweeper retries it");
            ProfileOutcome::Pending
        }
    }
}

/// One attempt, recorded: `pending` before the VTA is asked, `written` only after.
async fn attempt(
    state: &AppState,
    room: &OwnedRoom,
    now: SystemTime,
) -> Result<ProfileOutcome, AppError> {
    let records = RECORDS.lock().await;
    let mut rec = record(&state.community_rooms, &room.room_id)
        .await?
        .unwrap_or_else(|| ProfileRecord::new(&room.room_id));
    rec.pending = true;
    rec.last_attempt_at = Some(rfc3339(now));
    put_record(&state.community_rooms, &rec).await?;
    drop(records);
    let not_carried = rec.not_carried;

    let RecordMembersRecord { requested, written } =
        members_record(&state.community_rooms, &room.room_id).await?;

    let vtc_did = state.config.read().await.vtc_did.clone();
    let result = match (state.community_rooms.key_holder(), vtc_did) {
        (Some(holder), Some(vtc_did)) => {
            write_at_vta(&holder, &vtc_did, room, requested.as_deref(), written).await
        }
        (None, _) => Err("this community has no VTA link to write the profile with".to_string()),
        (_, None) => Err("this community has no DID".to_string()),
    };
    // Read again: an update may have requested other record members while the VTA wrote, or an
    // advance not carried the profile on.
    let _records = RECORDS.lock().await;
    let mut rec = record(&state.community_rooms, &room.room_id)
        .await?
        .unwrap_or(rec);
    match result {
        Ok(listed) => {
            rec.written_name = Some(room.label.clone());
            rec.written_description = room.description.clone();
            rec.written_at = Some(rfc3339(now));
            rec.attempts = 0;
            rec.next_attempt_at = None;
            // What arrived meanwhile, a request or an advance, is still owed a write.
            let advanced = rec.not_carried != not_carried;
            if !advanced {
                rec.last_error = None;
            }
            let mut members_rec = members_record(&state.community_rooms, &room.room_id).await?;
            let requested_since = members_rec.requested != requested;
            if !requested_since {
                members_rec.requested = None;
            }
            let superseded = requested_since || advanced;
            members_rec.written = listed;
            put_members_record(&state.community_rooms, &room.room_id, &members_rec).await?;
            rec.pending = superseded;
            put_record(&state.community_rooms, &rec).await?;
            tracing::info!(room = %room.room_id, "wrote a community room's profile into the room");
            Ok(if superseded {
                ProfileOutcome::Pending
            } else {
                ProfileOutcome::Written
            })
        }
        Err(why) => {
            rec.attempts = rec.attempts.saturating_add(1);
            rec.next_attempt_at = Some(rfc3339(now + backoff(rec.attempts)));
            rec.last_error = Some(why.clone());
            put_record(&state.community_rooms, &rec).await?;
            tracing::warn!(room = %room.room_id, attempts = rec.attempts, error = %why,
                "could not write a community room's profile; will retry");
            Ok(ProfileOutcome::Pending)
        }
    }
}

/// What a VTA adds in `ext[`[`MEMBER_EXT`]`]` of an advance's answer when it did not write the
/// room's profile again under the new epoch: why.
fn not_carried(answer: &Value) -> Option<&str> {
    answer
        .pointer(&format!("/ext/{MEMBER_EXT}/profileNotCarried"))?
        .as_str()
}

/// After an advance the community's VTA answered with `answer`: where the room's profile was not
/// carried on, it is owed a write, which the sweeper makes. A write that is already owed keeps
/// its schedule, and one under way does not settle this. Never the advance's to fail.
pub async fn after_advance(rooms: &CommunityRooms, room_id: &str, answer: &Value) {
    let Some(why) = not_carried(answer) else {
        return;
    };
    let owe = async {
        let _records = RECORDS.lock().await;
        let mut rec = record(rooms, room_id)
            .await?
            .unwrap_or_else(|| ProfileRecord::new(room_id));
        if !rec.pending {
            rec.pending = true;
            rec.attempts = 0;
            rec.next_attempt_at = None;
        }
        rec.not_carried = rec.not_carried.wrapping_add(1);
        rec.last_error = Some(why.to_string());
        put_record(rooms, &rec).await
    };
    match owe.await {
        Ok(()) => tracing::warn!(
            room = room_id,
            why,
            "a community room's profile was not carried on; it is written again shortly"
        ),
        Err(e) => tracing::warn!(room = room_id, error = %e, why,
            "a community room's profile was not carried on, and that could not be recorded"),
    }
}

/// The profile write at the community's VTA, as the community: read the current profile,
/// carry over what the community does not manage, write the label and description — and
/// the record members `requested` sets, when it sets them (empty: none). Answers the
/// record members the written profile lists.
///
/// Where the current profile is not known ([`Current::InDoubt`], [`Current::Unread`]) nothing is
/// carried over: with a request the write is complete without it, and where a record in doubt names the
/// community itself, whose own word this write is, the record members are `written`, those the
/// community last wrote. What a record in doubt says is not proven, so nothing in it is used.
#[allow(deprecated)] // still asked at the version before trust-tasks-tf #1552: the community's own DID fits it, and any community VTA serves it
async fn write_at_vta(
    holder: &KeyHolder,
    vtc_did: &str,
    room: &OwnedRoom,
    requested: Option<&[String]>,
    written: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, String> {
    let as_community = json!({ MEMBER_EXT: { "member": vtc_did } });

    let mut profile = match carried_members(holder, vtc_did, room, &as_community).await? {
        Current::Members(members) => members,
        Current::InDoubt { .. } | Current::Unread { .. } if requested.is_some() => {
            serde_json::Map::new()
        }
        Current::InDoubt { names } if names.as_deref() == Some(vtc_did) => written
            .filter(|w| !w.is_empty())
            .map(|w| ("recordMembers".to_string(), json!(w)))
            .into_iter()
            .collect(),
        Current::InDoubt { names } => {
            let why = format!(
                "a newer record in the room, which names {} as its author, may be its current \
                 profile, and a signature on it does not hold by the keys now, so nothing is \
                 carried over from the one before it",
                names.as_deref().unwrap_or("somebody")
            );
            return Err(waits(&room.room_id, vtc_did, &why));
        }
        Current::Unread { why } => {
            let why = format!(
                "could not read the room's current profile, which is tried again by itself: {why}"
            );
            return Err(waits(&room.room_id, vtc_did, &why));
        }
    };
    profile.insert("name".into(), json!(room.label));
    if let Some(d) = &room.description {
        profile.insert("description".into(), json!(d));
    }
    match requested {
        Some([]) => {
            profile.remove("recordMembers");
        }
        Some(set) => {
            profile.insert("recordMembers".into(), json!(set));
        }
        None => {}
    }
    let listed = listed_record_members(&profile);

    let request: profile_write::Payload = serde_json::from_value(json!({
        "roomId": room.room_id,
        "host": vtc_did,
        "profile": profile,
        "ext": as_community,
    }))
    .map_err(|e| format!("the room's profile is not one the specification admits: {e}"))?;
    let answer = holder
        .ask(
            PROFILE_WRITE,
            serde_json::to_value(request).map_err(|e| e.to_string())?,
            PROFILE_TIMEOUT,
        )
        .await
        .map_err(|e| holder_error(&e))?;
    let answer: profile_write::Response = serde_json::from_value(answer).map_err(|e| {
        format!("the community's VTA answered rooms/keys/profile/write in a shape its specification does not define: {e}")
    })?;
    match answer.outcome {
        profile_write::ResponseOutcome::Written => Ok(listed),
        other => Err(format!(
            "the community's VTA answered rooms/keys/profile/write with outcome `{other}`"
        )),
    }
}

/// `why` a write waits for the current profile, and what settles it.
fn waits(room_id: &str, vtc_did: &str, why: &str) -> String {
    format!(
        "{why}. To settle it, set the room's record members: in the console, edit \
         the room's details and change \"Replies and reactions\" or \"Members' names\", and \
         change it back once the profile is written; or run `cnm rooms update {room_id} \
         --record-member …` with the whole set wanted. The label, the description and that set \
         are then written, and nothing else is kept. Or set the whole profile with pnm \
         connected to the community's own VTA, writing as the community: `pnm rooms profile set \
         --replace --room {room_id} --host-did {vtc_did} --member {vtc_did} --name … \
         --record-members …`. Give --record-members: without it replies, reactions and names are \
         switched off in the room"
    )
}

/// What a read of the room's current profile came to.
enum Current {
    /// What it says beside `name` and `description`.
    Members(serde_json::Map<String, Value>),
    /// A newer record may be the current profile, and could not be checked. `names`: whom it
    /// names as its author, which nothing has shown.
    InDoubt { names: Option<String> },
    /// The keys to check it by could not be read now: its author's DID does not answer.
    Unread { why: String },
}

/// The members of the room's current profile the community does not manage — every member
/// but `name` and `description` (update item 10) — or none when the room has no profile.
///
/// A list of what to keep would drop each member a later profile adds, as one of `tags`,
/// `emoji` and `ext` dropped `recordMembers`. A read that fails is an error, not an empty
/// profile: written blind, the profile would lose the `recordMembers` that let the room's
/// writers reply and react, so the write stays pending and is retried. Where the VTA answers
/// with a newer record in doubt, what it found may not be the room's present profile, and
/// written again it would stand as the community's own word: [`Current::InDoubt`].
#[allow(deprecated)] // still asked at the version before trust-tasks-tf #1552: the community's own DID fits it, and any community VTA serves it
async fn carried_members(
    holder: &KeyHolder,
    vtc_did: &str,
    room: &OwnedRoom,
    as_community: &Value,
) -> Result<Current, String> {
    let failed = |e: HolderError| {
        format!(
            "could not read the room's current profile: {}",
            holder_error(&e)
        )
    };
    let answered = holder
        .ask_answered(
            PROFILE_READ,
            json!({ "roomId": room.room_id, "host": vtc_did, "ext": as_community }),
            PROFILE_TIMEOUT,
        )
        .await
        .map_err(failed)?;
    let answer = match answered {
        Ok(answer) => answer,
        Err(error) => {
            let said = |member: &str| error[member].as_str().unwrap_or_default().to_string();
            if error["details"][reject_details::REASON] == reject_details::NOT_KNOWN_YET {
                return Ok(Current::Unread {
                    why: said("message"),
                });
            }
            return Err(failed(HolderError::Refused {
                code: said("code"),
                message: said("message"),
            }));
        }
    };
    let ext = &answer["ext"][MEMBER_EXT];
    if ext["newerInDoubt"] == true {
        let names = ext["newerNamesAuthor"].as_str().map(str::to_string);
        return Ok(Current::InDoubt { names });
    }
    let answer: profile_read::Response = serde_json::from_value(answer).map_err(|e| {
        format!("the community's VTA answered rooms/keys/profile/read in a shape its specification does not define: {e}")
    })?;
    let current = match (answer.status, answer.profile) {
        (profile_read::ResponseStatus::Found, Some(profile)) => profile,
        (profile_read::ResponseStatus::Found, None) => {
            return Err(
                "the community's VTA answered rooms/keys/profile/read `found` without a profile"
                    .into(),
            );
        }
        // Never written, or removed on purpose by a curator: nothing to carry.
        (profile_read::ResponseStatus::Absent | profile_read::ResponseStatus::Cleared, _) => {
            return Ok(Current::Members(serde_json::Map::new()));
        }
        (other, _) => {
            return Err(format!(
                "the community's VTA answered rooms/keys/profile/read with status `{other}`"
            ));
        }
    };
    let Value::Object(mut members) = serde_json::to_value(current).map_err(|e| e.to_string())?
    else {
        return Err("the room's current profile is not an object".into());
    };
    members.remove("name");
    members.remove("description");
    Ok(Current::Members(members))
}

/// The record members a profile lists, as strings; none when it lists none.
fn listed_record_members(profile: &serde_json::Map<String, Value>) -> Option<Vec<String>> {
    let list: Vec<String> = profile
        .get("recordMembers")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    (!list.is_empty()).then_some(list)
}

fn holder_error(e: &HolderError) -> String {
    match e {
        HolderError::Unavailable(m) | HolderError::NoAnswer(m) => {
            format!("rooms/keys/profile/write: {m}")
        }
        HolderError::Refused { code, message } => {
            format!("rooms/keys/profile/write: the community's VTA refused: {code} {message}")
        }
    }
}

/// The wait after `attempts` consecutive failures: half the capped exponential ceiling,
/// plus up to the other half at random.
fn backoff(attempts: u32) -> Duration {
    use rand::RngExt as _;
    let factor = 1u32
        .checked_shl(attempts.saturating_sub(1))
        .unwrap_or(u32::MAX);
    let ceiling = RETRY_BASE.saturating_mul(factor).min(RETRY_CAP).as_secs();
    let half = ceiling / 2;
    let secs = half + rand::rng().random_range(0..=ceiling - half);
    Duration::from_secs(secs)
}

/// Run the sweeper until shutdown.
pub fn spawn(state: AppState, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut wait = FIRST_PASS;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            wait = TICK;
            if let Err(e) = sweep(&state, vti_rooms::clock::now()).await {
                tracing::warn!(error = %e, "community room profile pass failed");
            }
        }
    });
}

/// What a pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub written: Vec<String>,
    pub failed: Vec<String>,
}

/// One pass at `now`: write every pending profile that is due, for a room this community
/// still hosts and owns.
pub async fn sweep(state: &AppState, now: SystemTime) -> Result<SweepReport, AppError> {
    let mut report = SweepReport::default();
    let vtc_did = state.config.read().await.vtc_did.clone();
    let Some(vtc_did) = vtc_did else {
        return Ok(report);
    };
    if state.community_rooms.key_holder().is_none() {
        return Ok(report);
    }
    for room in state.community_rooms.rooms().await? {
        // An archived room is written to by nobody, its owner included
        // (`vtc/rooms/community/archive/0.1` item 9): what is owed is written once it is
        // unarchived, and a room on its way out never.
        if room.status.state != super::community_lifecycle::RoomState::Active {
            continue;
        }
        let Some(rec) = record(&state.community_rooms, &room.room_id).await? else {
            continue;
        };
        if !rec.pending
            || rec
                .next_attempt_at
                .as_deref()
                .and_then(parse_time)
                .is_some_and(|next| next > now)
        {
            continue;
        }
        if !still_ours(state, &room, &vtc_did).await {
            continue;
        }
        match attempt(state, &room, now).await? {
            ProfileOutcome::Written => report.written.push(room.room_id.clone()),
            _ => report.failed.push(room.room_id.clone()),
        }
    }
    Ok(report)
}

/// Whether `room` is still one this community hosts and owns.
async fn still_ours(state: &AppState, room: &OwnedRoom, vtc_did: &str) -> bool {
    match vti_rooms::storage::get_room(&state.rooms_ks, &room.room_id).await {
        Ok(hosted) => hosted.owner_did == vtc_did,
        Err(AppError::NotFound(_)) => false,
        Err(e) => {
            tracing::warn!(room = %room.room_id, error = %e,
                "could not read a community room; not writing its profile now");
            false
        }
    }
}
