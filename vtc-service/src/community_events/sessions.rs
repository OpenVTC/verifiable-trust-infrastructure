//! An event's programme (`vtc/events/sessions/*`, `vtc/events/speakers/*`, VTI-EVT-300 – 312):
//! sessions held as child records of one event, the parties asked to speak at them, and the
//! seats of a session whose room is limited.
//!
//! A session is a part of the event, never an event of its own: registration, capacity of the
//! event, tickets, check-in and attendance stay the event's (VTI-EVT-301), and attendance counts
//! the event once however many sessions a registrant went to. A session is held as an offset in
//! minutes from the event's start and a duration, so a programme moves with its event.
//!
//! The community learns nothing of which sessions a registrant means to attend (VTI-EVT-312),
//! except a seat they take in a session with a number of seats (VTI-EVT-308). A seat is held by
//! the registration and released the moment the registration stops being `going`: the one
//! writer of registrations, [`super::put_registration`], releases it.
//!
//! Nothing here confers authority (VTI-EVT-002): a speaker is not a host (VTI-EVT-307).
//!
//! # Records (`events` keyspace)
//!
//! | Key | Value |
//! |---|---|
//! | `ses:<eventId>:<sessionId>` | [`Session`] |
//! | `sesi:<sessionId>` | the event a session belongs to |
//! | `spk:<sessionId>:<speakerId>` | [`Speaker`]: one request that a party speak |
//! | `spki:<speakerId>` | the session a request belongs to |
//! | `seat:<sessionId>:<registrationId>` | [`Seat`] |
//! | `seatr:<registrationId>:<sessionId>` | the seat's index by registration |
//! | `spknote:<speakerId>` | the `eventSpeaker` notification of a request ([`notices`]) |

use crate::clock;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::{EventRecord, Roster};

pub mod notices;

/// The most sessions one event holds (VTI-EVT-300).
pub const MAX_SESSIONS: usize = 200;
/// The most requests to speak one session holds (VTI-EVT-305).
pub const MAX_SPEAKERS: usize = 10;

/// `EventSessionStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Scheduled,
    Cancelled,
}

/// One session of one event (VTI-EVT-300). `access` is the session's own `AccessDetails`, kept
/// as received and released only as VTI-EVT-302 allows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub session_id: String,
    pub event_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track: Option<String>,
    pub starts_after_minutes: u32,
    pub duration_minutes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_booking_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_ids: Vec<String>,
    pub status: Status,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl Session {
    /// Minutes from the event's start to the session's end.
    #[must_use]
    pub fn ends_after_minutes(&self) -> u64 {
        u64::from(self.starts_after_minutes) + u64::from(self.duration_minutes)
    }

    /// The instants the session starts and ends, read from its event's start.
    #[must_use]
    pub fn interval(&self, ev: &EventRecord) -> Option<(SystemTime, SystemTime)> {
        let (start, _) = ev.interval().ok()?;
        let s = start + clock::minutes(i64::from(self.starts_after_minutes));
        Some((s, s + clock::minutes(i64::from(self.duration_minutes))))
    }

    /// Whether it overlaps `other` in time — both offsets from the same event's start.
    #[must_use]
    pub fn overlaps(&self, other: &Session) -> bool {
        u64::from(self.starts_after_minutes) < other.ends_after_minutes()
            && u64::from(other.starts_after_minutes) < self.ends_after_minutes()
    }
}

/// `EventSpeakerState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpeakerState {
    Invited,
    Accepted,
}

/// One request that a party speak at one session (VTI-EVT-305).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Speaker {
    pub speaker_id: String,
    pub session_id: String,
    pub event_id: String,
    /// The identifier the party speaks as and accepts by.
    pub identifier: String,
    pub state: SpeakerState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub invited_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub accepted_at: Option<SystemTime>,
}

/// One seat held for one registration in one session (VTI-EVT-308).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Seat {
    pub session_id: String,
    pub registration_id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub reserved_at: SystemTime,
}

// ─── identifiers and keys ────────────────────────────────────────────────

#[must_use]
pub fn new_session_id() -> String {
    super::new_id_with("ses")
}
#[must_use]
pub fn new_speaker_id() -> String {
    super::new_id_with("spk")
}

fn session_key(event: &str, id: &str) -> String {
    format!("ses:{event}:{id}")
}
fn session_index_key(id: &str) -> String {
    format!("sesi:{id}")
}
fn speaker_key(session: &str, id: &str) -> String {
    format!("spk:{session}:{id}")
}
fn speaker_index_key(id: &str) -> String {
    format!("spki:{id}")
}
fn seat_key(session: &str, reg: &str) -> String {
    format!("seat:{session}:{reg}")
}
fn seat_index_key(reg: &str, session: &str) -> String {
    format!("seatr:{reg}:{session}")
}

async fn rows<T: serde::de::DeserializeOwned>(
    ks: &KeyspaceHandle,
    prefix: String,
) -> Result<Vec<T>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(prefix.into_bytes()).await? {
        match serde_json::from_slice(&raw) {
            Ok(v) => out.push(v),
            Err(e) => tracing::warn!(error = %e, "a session record could not be read; skipped"),
        }
    }
    Ok(out)
}

// ─── sessions ────────────────────────────────────────────────────────────

/// The sessions of `event`, earliest first, then by track and identifier (`sessions/list`).
///
/// # Errors
/// A store failure.
pub async fn sessions_of(ks: &KeyspaceHandle, event: &str) -> Result<Vec<Session>, AppError> {
    let mut all: Vec<Session> = rows(ks, format!("ses:{event}:")).await?;
    all.sort_by(|a, b| {
        (a.starts_after_minutes, &a.track, &a.session_id).cmp(&(
            b.starts_after_minutes,
            &b.track,
            &b.session_id,
        ))
    });
    Ok(all)
}

/// Whether `event` has any session that is not cancelled — the event is then no series
/// candidate, and its time bounds its sessions (VTI-EVT-300, 301).
///
/// # Errors
/// A store failure.
pub async fn scheduled_of(ks: &KeyspaceHandle, event: &str) -> Result<Vec<Session>, AppError> {
    Ok(sessions_of(ks, event)
        .await?
        .into_iter()
        .filter(|s| s.status == Status::Scheduled)
        .collect())
}

/// One session, by its identifier.
///
/// # Errors
/// A store failure.
pub async fn get_session(ks: &KeyspaceHandle, id: &str) -> Result<Option<Session>, AppError> {
    let Some(raw) = ks.get_raw(session_index_key(id)).await? else {
        return Ok(None);
    };
    let event = String::from_utf8_lossy(&raw).to_string();
    ks.get(session_key(&event, id)).await
}

/// # Errors
/// A store failure.
pub async fn put_session(ks: &KeyspaceHandle, s: &Session) -> Result<(), AppError> {
    ks.insert_raw(
        session_index_key(&s.session_id),
        s.event_id.as_bytes().to_vec(),
    )
    .await?;
    ks.insert(session_key(&s.event_id, &s.session_id), s).await
}

/// Delete a session and every record of it — its requests to speak, their notifications not yet
/// told, and its seats (a draft's session, VTI-EVT-303; an event deleted, VTI-EVT-311).
///
/// # Errors
/// A store failure.
pub async fn delete_session(ks: &KeyspaceHandle, s: &Session) -> Result<(), AppError> {
    for sp in speakers_of(ks, &s.session_id).await? {
        remove_speaker(ks, &sp).await?;
        notices::forget(ks, &sp.speaker_id).await?;
    }
    release_all_seats(ks, &s.session_id).await?;
    ks.remove(session_index_key(&s.session_id)).await?;
    ks.remove(session_key(&s.event_id, &s.session_id)).await
}

/// Every record of every session of `event`, as the event is deleted (VTI-EVT-311).
///
/// # Errors
/// A store failure.
pub async fn on_event_deleted(ks: &KeyspaceHandle, event: &str) -> Result<(), AppError> {
    for s in sessions_of(ks, event).await? {
        delete_session(ks, &s).await?;
    }
    Ok(())
}

/// Why a session's time cannot be held within its event (VTI-EVT-301).
#[must_use]
pub fn outside(ev: &EventRecord, starts_after: u32, duration: u32) -> bool {
    let Ok((start, end)) = ev.interval() else {
        return true;
    };
    let span = clock::secs_between(end, start) / 60;
    i64::from(starts_after) + i64::from(duration) > span
}

/// Whether the event's time `when` would leave a scheduled session running past its end
/// (`vtc/events/update:sessionOutsideEvent`, VTI-EVT-301).
#[must_use]
pub fn when_leaves_session_outside(when: &super::When, scheduled: &[Session]) -> bool {
    let Ok((start, end)) = when.interval() else {
        return false;
    };
    let span = clock::secs_between(end, start) / 60;
    scheduled
        .iter()
        .any(|s| i64::try_from(s.ends_after_minutes()).unwrap_or(i64::MAX) > span)
}

// ─── speakers ────────────────────────────────────────────────────────────

/// The requests to speak at `session`, oldest first.
///
/// # Errors
/// A store failure.
pub async fn speakers_of(ks: &KeyspaceHandle, session: &str) -> Result<Vec<Speaker>, AppError> {
    let mut all: Vec<Speaker> = rows(ks, format!("spk:{session}:")).await?;
    all.sort_by(|a, b| (a.invited_at, &a.speaker_id).cmp(&(b.invited_at, &b.speaker_id)));
    Ok(all)
}

/// Every request made to `identifier`, oldest first (`speakers/list` `mine`).
///
/// # Errors
/// A store failure.
pub async fn speakers_for(ks: &KeyspaceHandle, identifier: &str) -> Result<Vec<Speaker>, AppError> {
    let mut all: Vec<Speaker> = rows::<Speaker>(ks, "spk:".into())
        .await?
        .into_iter()
        .filter(|s| s.identifier == identifier)
        .collect();
    all.sort_by(|a, b| (a.invited_at, &a.speaker_id).cmp(&(b.invited_at, &b.speaker_id)));
    Ok(all)
}

/// One request, by its identifier.
///
/// # Errors
/// A store failure.
pub async fn get_speaker(ks: &KeyspaceHandle, id: &str) -> Result<Option<Speaker>, AppError> {
    let Some(raw) = ks.get_raw(speaker_index_key(id)).await? else {
        return Ok(None);
    };
    let session = String::from_utf8_lossy(&raw).to_string();
    ks.get(speaker_key(&session, id)).await
}

/// # Errors
/// A store failure.
pub async fn put_speaker(ks: &KeyspaceHandle, s: &Speaker) -> Result<(), AppError> {
    ks.insert_raw(
        speaker_index_key(&s.speaker_id),
        s.session_id.as_bytes().to_vec(),
    )
    .await?;
    ks.insert(speaker_key(&s.session_id, &s.speaker_id), s)
        .await
}

/// # Errors
/// A store failure.
pub async fn remove_speaker(ks: &KeyspaceHandle, s: &Speaker) -> Result<(), AppError> {
    ks.remove(speaker_index_key(&s.speaker_id)).await?;
    ks.remove(speaker_key(&s.session_id, &s.speaker_id)).await
}

/// `EventSpeaker` as the reader may see it: `invitedAt` only to the event's hosts and the party
/// (VTI-EVT-305).
#[must_use]
pub fn speaker_wire(s: &Speaker, privileged: bool) -> Value {
    let mut v = json!({
        "speakerId": s.speaker_id,
        "sessionId": s.session_id,
        "eventId": s.event_id,
        "identifier": s.identifier,
        "state": s.state,
    });
    if let Some(n) = &s.display_name {
        v["displayName"] = json!(n);
    }
    if privileged {
        v["invitedAt"] = json!(stamp(s.invited_at));
    }
    if let Some(at) = s.accepted_at {
        v["acceptedAt"] = json!(stamp(at));
    }
    v
}

// ─── seats ───────────────────────────────────────────────────────────────

/// The seats held in `session`.
///
/// # Errors
/// A store failure.
pub async fn seats_of(ks: &KeyspaceHandle, session: &str) -> Result<Vec<Seat>, AppError> {
    rows(ks, format!("seat:{session}:")).await
}

/// The seats `registration` holds, across the sessions of its event.
///
/// # Errors
/// A store failure.
pub async fn seats_held_by(ks: &KeyspaceHandle, registration: &str) -> Result<Vec<Seat>, AppError> {
    let mut out = Vec::new();
    for (k, _) in ks
        .prefix_iter_raw(format!("seatr:{registration}:").into_bytes())
        .await?
    {
        let key = String::from_utf8_lossy(&k).to_string();
        if let Some(session) = key.rsplit(':').next()
            && let Some(seat) = ks.get::<Seat>(seat_key(session, registration)).await?
        {
            out.push(seat);
        }
    }
    Ok(out)
}

/// Hold a seat in `session` for `registration` (VTI-EVT-308). The caller holds the events write
/// lock and has checked the session's room.
///
/// # Errors
/// A store failure.
pub async fn put_seat(ks: &KeyspaceHandle, seat: &Seat) -> Result<(), AppError> {
    ks.insert_raw(
        seat_index_key(&seat.registration_id, &seat.session_id),
        Vec::new(),
    )
    .await?;
    ks.insert(seat_key(&seat.session_id, &seat.registration_id), seat)
        .await
}

/// Release `registration`'s seat in `session`; whether it held one.
///
/// # Errors
/// A store failure.
pub async fn release_seat(
    ks: &KeyspaceHandle,
    session: &str,
    registration: &str,
) -> Result<bool, AppError> {
    let held = ks.get_raw(seat_key(session, registration)).await?.is_some();
    ks.remove(seat_index_key(registration, session)).await?;
    ks.remove(seat_key(session, registration)).await?;
    Ok(held)
}

/// Release every seat `registration` holds — it stopped being `going` (VTI-EVT-308).
///
/// # Errors
/// A store failure.
pub async fn release_seats_of(ks: &KeyspaceHandle, registration: &str) -> Result<(), AppError> {
    for seat in seats_held_by(ks, registration).await? {
        release_seat(ks, &seat.session_id, registration).await?;
    }
    Ok(())
}

/// Release every seat of `session` — it was cancelled or deleted (VTI-EVT-303).
///
/// # Errors
/// A store failure.
pub async fn release_all_seats(ks: &KeyspaceHandle, session: &str) -> Result<(), AppError> {
    for seat in seats_of(ks, session).await? {
        release_seat(ks, session, &seat.registration_id).await?;
    }
    Ok(())
}

// ─── the wire ────────────────────────────────────────────────────────────

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// What a reader is to a session, for [`session_wire`].
#[derive(Debug, Clone, Default)]
pub struct Reader {
    /// A host of the session's event.
    pub host: bool,
    /// The reader's registration for the event, where they hold one.
    pub registration: Option<super::Registration>,
    /// The identifier the reader signs as, for their own request to speak.
    pub identifier: Option<String>,
    /// Whether the session's access details are released to the reader (VTI-EVT-302).
    pub access: bool,
}

/// `EventSession` as `reader` may see it (VTI-EVT-302, 305, 310).
#[must_use]
pub fn session_wire(
    ev: &EventRecord,
    s: &Session,
    speakers: &[Speaker],
    seats: &[Seat],
    reader: &Reader,
) -> Value {
    let (starts_at, ends_at) = s.interval(ev).unwrap_or((s.created_at, s.created_at));
    let mut v = json!({
        "sessionId": s.session_id,
        "eventId": s.event_id,
        "title": s.title,
        "startsAfterMinutes": s.starts_after_minutes,
        "durationMinutes": s.duration_minutes,
        "startsAt": stamp(starts_at),
        "endsAt": stamp(ends_at),
        "status": s.status,
        "createdAt": stamp(s.created_at),
        "updatedAt": stamp(s.updated_at),
    });
    if let Some(d) = &s.description {
        v["description"] = json!(d);
    }
    if let Some(t) = &s.track {
        v["track"] = json!(t);
    }
    if let Some(p) = &s.place_summary {
        v["placeSummary"] = json!(p);
    }
    if !s.attachment_ids.is_empty() {
        v["attachmentIds"] = json!(s.attachment_ids);
    }
    // The resource booking only to the event's hosts (VTI-EVT-302).
    if reader.host
        && let Some(b) = &s.resource_booking_id
    {
        v["resourceBookingId"] = json!(b);
    }
    // Accepted speakers to every reader; invited ones to the hosts, and a party's own request to
    // the party (VTI-EVT-305).
    let shown: Vec<Value> = speakers
        .iter()
        .filter(|sp| {
            sp.state == SpeakerState::Accepted
                || reader.host
                || reader.identifier.as_deref() == Some(sp.identifier.as_str())
        })
        .map(|sp| {
            let privileged =
                reader.host || reader.identifier.as_deref() == Some(sp.identifier.as_str());
            speaker_wire(sp, privileged)
        })
        .collect();
    v["speakers"] = json!(shown);
    if let Some(cap) = s.capacity {
        let taken = u32::try_from(seats.len()).unwrap_or(u32::MAX);
        let mut seats_v = json!({
            "capacity": cap,
            "taken": seats_taken(ev, taken, reader.host),
        });
        if taken >= cap {
            seats_v["full"] = json!(true);
        }
        if let Some(reg) = &reader.registration {
            seats_v["mine"] = json!(
                seats
                    .iter()
                    .any(|seat| seat.registration_id == reg.registration_id)
            );
        }
        // Who holds a seat: the hosts, on a `visible` roster alone (VTI-EVT-310).
        if reader.host && ev.roster == Roster::Visible {
            let mut holders: Vec<&str> = seats.iter().map(|s| s.registration_id.as_str()).collect();
            holders.sort_unstable();
            seats_v["holders"] = json!(holders);
        }
        v["seats"] = seats_v;
    }
    if reader.access
        && let Some(a) = &s.access
    {
        v["access"] = a.clone();
    }
    v
}

/// How many seats are taken, as the reader may see it (VTI-EVT-310): exact to the hosts, a
/// `Count` under the event's threshold to anyone else.
#[must_use]
pub fn seats_taken(ev: &EventRecord, taken: u32, host: bool) -> Value {
    if host {
        return json!({ "exact": taken });
    }
    let k = ev.threshold();
    if taken >= k {
        json!({ "exact": taken })
    } else {
        json!({ "fewerThan": k })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(start: u32, dur: u32) -> Session {
        let now = SystemTime::now();
        Session {
            session_id: new_session_id(),
            event_id: "evt_x".into(),
            title: "t".into(),
            description: None,
            track: None,
            starts_after_minutes: start,
            duration_minutes: dur,
            place_summary: None,
            access: None,
            capacity: None,
            resource_booking_id: None,
            attachment_ids: Vec::new(),
            status: Status::Scheduled,
            created_at: now,
            updated_at: now,
        }
    }

    /// VTI-EVT-308: two sessions overlap when each starts before the other ends; back to back
    /// is no overlap.
    #[test]
    fn vti_evt_308_overlap_is_strict() {
        assert!(session(0, 60).overlaps(&session(30, 60)));
        assert!(!session(0, 60).overlaps(&session(60, 30)));
        assert!(session(10, 20).overlaps(&session(0, 120)));
    }
}
