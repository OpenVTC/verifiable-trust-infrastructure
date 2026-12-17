//! Events hosted by a person (`vta/events/*/0.1`, VTI-PEV-001 – 043, dtgwg-vti-spec
//! `10c-vta-events.md`): events this VTA holds for its principal, outside any community,
//! under one of the principal's persona identifiers — the event's **host**.
//!
//! This module holds the event records and their lifecycle (VTI-PEV-001 – 003): create,
//! change, publish, cancel, delete, list and show, by a party with standing in the host's
//! trust context. Invitations, registrations and the invitees' own operations
//! (VTI-PEV-010 – 031) are [`super::hosted_invitations`].
//!
//! # Store layout ([`crate::keyspaces::CALENDAR`])
//!
//! Hosted events live in the calendar keyspace beside the principal's other events, so a
//! context deletion takes them with it ([`crate::operations::calendar::purge_context`]):
//!
//! - `pev:<contextId>\0<eventId>` → [`HostedEvent`]
//! - `pevid:<eventId>` → the context it is held in, so an event is found by its identifier
//!   alone and then refused to a caller without standing there (VTI-PEV-001)

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::operations::calendar::{parse_duration, period_of};

/// The longest event this VTA holds (`whenInvalid`). An event longer than a month is not
/// one occasion a guest list can describe.
pub const MAX_DURATION_DAYS: i64 = 31;

static WRITE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

fn event_key(ctx: &str, event_id: &str) -> String {
    format!("pev:{ctx}\0{event_id}")
}
fn event_prefix(ctx: &str) -> String {
    format!("pev:{ctx}\0")
}
fn index_key(event_id: &str) -> String {
    format!("pevid:{event_id}")
}

fn stamp(t: SystemTime) -> String {
    crate::clock::rfc3339_secs(t)
}

fn new_event_id() -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    format!(
        "evt_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// One event a VTA holds for its principal (`VtaEvent`, without the counts, which come from
/// invitations and registrations).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostedEvent {
    pub event_id: String,
    pub context_id: String,
    pub host: String,
    pub kind: String,
    pub status: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `When`, as given.
    pub when: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_summary: Option<String>,
    /// `AccessDetails`, as given; answered only by `show` (`vta/events/list` item 4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Value>,
    /// `RegistrationSettings`, as given.
    pub registration: Value,
    pub roster: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_reminder_minutes: Option<Value>,
    pub sequence: u64,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub published_at: Option<SystemTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub cancelled_at: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_reason: Option<String>,
}

impl HostedEvent {
    /// The instants the event runs.
    #[must_use]
    pub fn period(&self) -> Option<(SystemTime, SystemTime)> {
        period_of(&self.when)
    }

    /// Whether its end has passed — read from its time, never stored (VTI-EVT-004).
    #[must_use]
    pub fn ended(&self, now: SystemTime) -> bool {
        self.period().is_some_and(|(_, end)| end <= now)
    }

    /// The event as `VtaEvent`; `access` only where asked for.
    #[must_use]
    pub fn to_wire(&self, with_access: bool) -> Value {
        let mut v = json!({
            "eventId": self.event_id,
            "contextId": self.context_id,
            "host": self.host,
            "kind": self.kind,
            "status": self.status,
            "title": self.title,
            "when": self.when,
            "registration": self.registration,
            "roster": self.roster,
            "sequence": self.sequence,
            "createdAt": stamp(self.created_at),
            "updatedAt": stamp(self.updated_at),
        });
        if let Some(d) = &self.description {
            v["description"] = json!(d);
        }
        if let Some(p) = &self.place_summary {
            v["placeSummary"] = json!(p);
        }
        if with_access && let Some(a) = &self.access {
            v["access"] = a.clone();
        }
        if let Some(r) = &self.suggested_reminder_minutes {
            v["suggestedReminderMinutes"] = r.clone();
        }
        if let Some(t) = self.published_at {
            v["publishedAt"] = json!(stamp(t));
        }
        if let Some(t) = self.cancelled_at {
            v["cancelledAt"] = json!(stamp(t));
        }
        if let Some(r) = &self.cancel_reason {
            v["cancelReason"] = json!(r);
        }
        v
    }
}

/// Why an event's time or registration window is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WhenRefusal {
    /// `when.timeZone` is not a zone the time zone database knows (VTI-EVT-005).
    TimeZoneUnknown,
    /// The duration is zero or too long, the start cannot be read, or the registration
    /// window closes before it opens.
    Invalid(String),
}

/// Check an event's `when` and `registration` window (VTI-EVT-005, VTI-EVT-031).
///
/// # Errors
/// The refusal the task declares for it.
pub fn check_when(when: &Value, registration: &Value) -> Result<(), WhenRefusal> {
    let zone = when.get("timeZone").and_then(Value::as_str).unwrap_or("");
    if !crate::operations::calendar_tz::zone_is_valid(zone) {
        return Err(WhenRefusal::TimeZoneUnknown);
    }
    let duration = when
        .get("duration")
        .and_then(Value::as_str)
        .and_then(parse_duration)
        .ok_or_else(|| WhenRefusal::Invalid("`when.duration` cannot be read".into()))?;
    if duration.is_zero() {
        return Err(WhenRefusal::Invalid("`when.duration` is zero".into()));
    }
    if duration > Duration::from_secs(MAX_DURATION_DAYS.unsigned_abs() * 86_400) {
        return Err(WhenRefusal::Invalid(format!(
            "`when.duration` is longer than {MAX_DURATION_DAYS} days"
        )));
    }
    if period_of(when).is_none() {
        return Err(WhenRefusal::Invalid(
            "`when.start` is not a time in `when.timeZone`".into(),
        ));
    }
    let at = |k: &str| {
        registration
            .get(k)
            .and_then(Value::as_str)
            .and_then(crate::clock::parse)
    };
    if let (Some(opens), Some(closes)) = (at("opensAt"), at("closesAt"))
        && closes <= opens
    {
        return Err(WhenRefusal::Invalid(
            "`registration.closesAt` is not after `opensAt`".into(),
        ));
    }
    Ok(())
}

/// A new draft from `vta/events/create`'s payload, already checked (VTI-EVT-004: a draft at
/// `sequence` 0).
#[must_use]
pub fn draft_from(payload: &Value, now: SystemTime) -> HostedEvent {
    let s = |k: &str| payload.get(k).and_then(Value::as_str).map(str::to_string);
    HostedEvent {
        event_id: new_event_id(),
        context_id: s("contextId").unwrap_or_default(),
        host: s("host").unwrap_or_default(),
        kind: s("kind").unwrap_or_else(|| "event".into()),
        status: "draft".into(),
        title: s("title").unwrap_or_default(),
        description: s("description"),
        when: payload.get("when").cloned().unwrap_or(Value::Null),
        place_summary: s("placeSummary"),
        access: payload.get("access").cloned(),
        registration: payload.get("registration").cloned().unwrap_or(Value::Null),
        roster: s("roster").unwrap_or_else(|| "hidden".into()),
        suggested_reminder_minutes: payload.get("suggestedReminderMinutes").cloned(),
        sequence: 0,
        created_at: now,
        updated_at: now,
        published_at: None,
        cancelled_at: None,
        cancel_reason: None,
    }
}

/// Why `vta/events/update` changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpdateRefusal {
    /// The event is cancelled (`eventCancelled`).
    Cancelled,
    /// `roster` on a published event (`rosterLocked`, VTI-EVT-051).
    RosterLocked,
    /// The changed time or window is refused.
    When(WhenRefusal),
}

/// Apply `vta/events/update`'s payload to `event`, raising `sequence` when the time, access
/// details or kind of a published event change (VTI-EVT-006, VTI-EVT-063). `Ok(true)` when the
/// sequence was raised.
///
/// # Errors
/// The refusal the task declares; `event` is left unchanged.
pub fn apply_update(
    event: &mut HostedEvent,
    payload: &Value,
    now: SystemTime,
) -> Result<bool, UpdateRefusal> {
    if event.status == "cancelled" {
        return Err(UpdateRefusal::Cancelled);
    }
    let published = event.status == "published";
    let mut next = event.clone();
    let s = |k: &str| payload.get(k).and_then(Value::as_str).map(str::to_string);
    if let Some(roster) = s("roster")
        && roster != next.roster
    {
        if published {
            return Err(UpdateRefusal::RosterLocked);
        }
        next.roster = roster;
    }
    if let Some(v) = s("title") {
        next.title = v;
    }
    if let Some(v) = s("description") {
        next.description = Some(v);
    }
    if let Some(v) = s("placeSummary") {
        next.place_summary = Some(v);
    }
    if let Some(v) = s("kind") {
        next.kind = v;
    }
    if let Some(v) = payload.get("when") {
        next.when = v.clone();
    }
    if let Some(v) = payload.get("access") {
        next.access = Some(v.clone());
    }
    if let Some(v) = payload.get("registration") {
        // VTI-EVT-033 (`vta/events/update` item 5): lowering `capacity` never removes a
        // registration; nothing here touches one.
        next.registration = v.clone();
    }
    if let Some(v) = payload.get("suggestedReminderMinutes") {
        next.suggested_reminder_minutes = Some(v.clone());
    }
    check_when(&next.when, &next.registration).map_err(UpdateRefusal::When)?;
    let raised = published
        && (next.when != event.when || next.access != event.access || next.kind != event.kind);
    if raised {
        next.sequence += 1;
    }
    if next != *event {
        next.updated_at = now;
    }
    *event = next;
    Ok(raised)
}

// ─── storage ─────────────────────────────────────────────────────────────

/// The event `event_id`, wherever it is held.
///
/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, event_id: &str) -> Result<Option<HostedEvent>, AppError> {
    let Some(ctx) = ks.get::<String>(index_key(event_id)).await? else {
        return Ok(None);
    };
    ks.get(event_key(&ctx, event_id)).await
}

/// Write `event` and its index.
///
/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, event: &HostedEvent) -> Result<(), AppError> {
    ks.insert(index_key(&event.event_id), &event.context_id)
        .await?;
    ks.insert(event_key(&event.context_id, &event.event_id), event)
        .await
}

/// Remove `event` and its index, with nothing left of it (`vta/events/delete` item 3).
///
/// # Errors
/// A store failure.
pub async fn remove(ks: &KeyspaceHandle, event: &HostedEvent) -> Result<(), AppError> {
    ks.remove(event_key(&event.context_id, &event.event_id))
        .await?;
    ks.remove(index_key(&event.event_id)).await
}

/// Every event held in `ctx`.
///
/// # Errors
/// A store failure.
pub async fn in_context(ks: &KeyspaceHandle, ctx: &str) -> Result<Vec<HostedEvent>, AppError> {
    Ok(ks
        .prefix_iter_raw(event_prefix(ctx))
        .await?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
        .collect())
}

/// Hold one write to the hosted events at a time, so a read-change-write cannot interleave
/// with another.
pub async fn lock() -> tokio::sync::MutexGuard<'static, ()> {
    WRITE_LOCK.lock().await
}

/// Every key [`purge_context`] removes for `ctx`: its events and their index rows.
///
/// # Errors
/// A store failure.
pub async fn purge_context(ks: &KeyspaceHandle, ctx: &str) -> Result<usize, AppError> {
    let _g = lock().await;
    let events = in_context(ks, ctx).await?;
    for e in &events {
        remove(ks, e).await?;
    }
    // A row that no longer parses still belongs to the context.
    let leftover = ks.prefix_keys(event_prefix(ctx)).await?;
    let n =
        events.len() + leftover.len() + super::hosted_invitations::purge_context(ks, ctx).await?;
    for k in leftover {
        ks.remove(k).await?;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_event_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<HostedEvent>(
            r#"{"eventId":"pev_1","contextId":"ctx","host":"did:example:h","kind":"meetup","status":"published","title":"T","when":{"duration":"PT1H","start":"2026-12-05T10:00:00","timeZone":"UTC"},"registration":{},"roster":"visible","sequence":1,"createdAt":"{T}","updatedAt":"{T}","publishedAt":"{T}","cancelledAt":"{T}"}"#,
        );
    }

    fn payload() -> Value {
        json!({
            "contextId": "friends",
            "host": "did:key:z6MkHost",
            "title": "Friday dinner",
            "when": { "start": "2026-12-04T19:00:00", "timeZone": "Europe/London", "duration": "PT3H" },
            "registration": { "mode": "open", "capacity": 6 },
            "roster": "visible",
            "access": { "notes": "Ring the top bell." },
        })
    }

    #[test]
    fn vti_evt_005_an_unknown_zone_is_refused() {
        let when = json!({ "start": "2026-12-04T19:00:00", "timeZone": "Mars/Olympus", "duration": "PT3H" });
        assert_eq!(
            check_when(&when, &json!({ "mode": "open" })),
            Err(WhenRefusal::TimeZoneUnknown)
        );
    }

    #[test]
    fn pev_002_a_zero_long_or_inverted_window_is_refused() {
        let reg = json!({ "mode": "open" });
        let at =
            |d: &str| json!({ "start": "2026-12-04T19:00:00", "timeZone": "UTC", "duration": d });
        assert!(matches!(
            check_when(&at("PT0S"), &reg),
            Err(WhenRefusal::Invalid(_))
        ));
        assert!(matches!(
            check_when(&at("P32D"), &reg),
            Err(WhenRefusal::Invalid(_))
        ));
        assert!(check_when(&at("P31D"), &reg).is_ok());
        let inverted = json!({ "mode": "open", "opensAt": "2026-12-01T00:00:00Z", "closesAt": "2026-11-30T00:00:00Z" });
        assert!(matches!(
            check_when(&at("PT3H"), &inverted),
            Err(WhenRefusal::Invalid(_))
        ));
    }

    #[test]
    fn vti_evt_004_a_draft_starts_at_sequence_zero() {
        let e = draft_from(&payload(), crate::clock::now());
        assert_eq!((e.status.as_str(), e.sequence), ("draft", 0));
        assert!(e.event_id.starts_with("evt_") && e.event_id.len() >= 20);
        assert_eq!(e.to_wire(false).get("access"), None);
        assert!(e.to_wire(true).get("access").is_some());
    }

    #[test]
    fn vti_evt_006_a_published_event_raises_its_sequence_on_time_access_or_kind() {
        let now = crate::clock::now();
        let mut e = draft_from(&payload(), now);
        // A draft changes freely and keeps sequence 0.
        assert_eq!(
            apply_update(
                &mut e,
                &json!({ "when": { "start": "2026-12-05T19:00:00", "timeZone": "Europe/London", "duration": "PT3H" } }),
                now
            ),
            Ok(false)
        );
        e.status = "published".into();
        assert_eq!(
            apply_update(&mut e, &json!({ "title": "Dinner" }), now),
            Ok(false)
        );
        assert_eq!(e.sequence, 0);
        assert_eq!(
            apply_update(&mut e, &json!({ "access": { "notes": "Side door." } }), now),
            Ok(true)
        );
        assert_eq!(e.sequence, 1);
    }

    #[test]
    fn vti_evt_051_the_roster_is_fixed_once_published() {
        let now = crate::clock::now();
        let mut e = draft_from(&payload(), now);
        assert_eq!(
            apply_update(&mut e, &json!({ "roster": "hidden" }), now),
            Ok(false)
        );
        e.status = "published".into();
        assert_eq!(
            apply_update(&mut e, &json!({ "roster": "visible" }), now),
            Err(UpdateRefusal::RosterLocked)
        );
        assert_eq!(e.roster, "hidden");
        e.status = "cancelled".into();
        assert_eq!(
            apply_update(&mut e, &json!({ "title": "x" }), now),
            Err(UpdateRefusal::Cancelled)
        );
    }
}
