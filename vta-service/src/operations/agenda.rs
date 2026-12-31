//! The principal's personal agenda (`vta/calendar/agenda/*`, VTI-CAL-080 – 084): sessions
//! (VTI-EVT-300) of events the principal is going to, chosen by the principal and held by this
//! VTA alone.
//!
//! **Nothing of the agenda leaves the VTA** (VTI-CAL-080). The community learns only a seat the
//! principal asks for (VTI-CAL-083) — reserved and released signed as the identifier the
//! registration was made by — and a session is read from it with `vtc/events/sessions/show`,
//! as the calendar reads its events (VTI-CAL-011, 081). Reading a programme records nothing at
//! the community (VTI-EVT-312).
//!
//! An agenda session is a `mine` entry of `vta/calendar/list` 0.4 (VTI-CAL-082), reminded of as
//! its event is, before the session's start. It lies within its event, which the calendar
//! already counts toward overlaps and busy time, so it adds no busy time of its own and is never
//! marked as overlapping its own event.
//!
//! # Records (`calendar` keyspace)
//!
//! | Key | Value |
//! |---|---|
//! | `agenda:<ctx>\0<community>\0<event>\0<session>` | [`AgendaItem`] |

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::auth::AuthClaims;
use crate::clock;
use crate::operations::calendar::{self as cal, Entry, Membership};
use crate::operations::calendar_tz;
use crate::server::AppState;

/// The task that reads one session (VTI-CAL-081).
pub const SESSION_SHOW_TYPE: &str =
    <vti_specs::vtc::events::sessions::show::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// The task that reserves a seat (VTI-CAL-083).
pub const SEAT_RESERVE_TYPE: &str = <vti_specs::vtc::events::sessions::seats::reserve::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// The task that releases a seat (VTI-CAL-083).
pub const SEAT_RELEASE_TYPE: &str = <vti_specs::vtc::events::sessions::seats::release::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// The task that reads one event, as the attestation for an anonymous event's seat needs it
/// (its identity and live classes, VTI-CAL-083).
pub const EVENT_SHOW_TYPE: &str =
    <vti_specs::vtc::events::show::v0_5::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The event `event` at `m.community` where its roster is `anonymous` (VTI-CAL-083), as the
/// community shows it to `m.identifier`: `Ok(None)` for any other roster.
///
/// # Errors
/// What the community answered, where it did not show the event.
pub async fn anonymous_event(
    state: &AppState,
    auth: &AuthClaims,
    m: &Membership,
    event: &str,
) -> Result<Option<Value>, Asked> {
    match ask(state, auth, m, EVENT_SHOW_TYPE, json!({ "eventId": event })).await {
        Asked::Answered(p) => {
            let ev = p.get("event").cloned().unwrap_or(Value::Null);
            Ok((ev.get("roster").and_then(Value::as_str) == Some("anonymous")).then_some(ev))
        }
        other => Err(other),
    }
}

/// `VtaCalendarAgendaSeat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Seat {
    None,
    Held,
    Requested,
}

/// One session on the agenda, as its community last answered it (VTI-CAL-080).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgendaItem {
    pub context_id: String,
    pub community: String,
    /// The identifier the session was read as, and a seat reserved as.
    pub identifier: String,
    pub event_id: String,
    pub session_id: String,
    /// `EventSession` as received.
    pub session: Value,
    pub seat: Seat,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub added_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub read_at: SystemTime,
    /// The reminder offsets already fired, for the session start they were computed from.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub fired_for: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fired: Vec<u32>,
}

impl AgendaItem {
    /// The session's period, as the community last answered it.
    #[must_use]
    pub fn period(&self) -> Option<(SystemTime, SystemTime)> {
        let at = |k: &str| {
            self.session
                .get(k)
                .and_then(Value::as_str)
                .and_then(crate::clock::parse)
        };
        Some((at("startsAt")?, at("endsAt")?))
    }

    /// Cancelled as VTI-CAL-084 reads it: the session or its event cancelled, or the
    /// principal's registration no longer `going` (`entry`, the event as the calendar holds it).
    #[must_use]
    pub fn cancelled(&self, entry: Option<&Entry>) -> bool {
        self.session.get("status").and_then(Value::as_str) == Some("cancelled")
            || entry.is_none_or(|e| e.cancelled() || e.status() != "going")
    }

    /// `VtaCalendarAgendaItem`.
    #[must_use]
    pub fn to_wire(&self, entry: Option<&Entry>) -> Value {
        let (start, end) = self.period().unwrap_or((self.added_at, self.added_at));
        let mut session = json!({
            "sessionId": self.session_id,
            "title": self.session.get("title").cloned().unwrap_or(json!("")),
            "seat": self.seat,
        });
        if let Some(t) = self.session.get("track") {
            session["track"] = t.clone();
        }
        if self.cancelled(entry) {
            session["cancelled"] = json!(true);
        }
        json!({
            "contextId": self.context_id,
            "community": self.community,
            "eventId": self.event_id,
            "session": session,
            "period": { "startsAt": stamp(start), "endsAt": stamp(end) },
            "addedAt": stamp(self.added_at),
            "readAt": stamp(self.read_at),
        })
    }
}

fn stamp(t: SystemTime) -> String {
    crate::clock::rfc3339_secs(t)
}

fn prefix(ctx: &str) -> String {
    format!("agenda:{ctx}\0")
}

fn key(ctx: &str, community: &str, event: &str, session: &str) -> String {
    format!("agenda:{ctx}\0{community}\0{event}\0{session}")
}

/// The agenda of `ctx`, earliest first.
///
/// # Errors
/// A store failure.
pub async fn items(ks: &KeyspaceHandle, ctx: &str) -> Result<Vec<AgendaItem>, AppError> {
    let mut out: Vec<AgendaItem> = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(prefix(ctx)).await? {
        match serde_json::from_slice(&raw) {
            Ok(i) => out.push(i),
            Err(e) => tracing::warn!(error = %e, "an agenda item could not be read; skipped"),
        }
    }
    out.sort_by(|a, b| {
        (a.period().map(|p| p.0), &a.community, &a.session_id).cmp(&(
            b.period().map(|p| p.0),
            &b.community,
            &b.session_id,
        ))
    });
    Ok(out)
}

/// One agenda item.
///
/// # Errors
/// A store failure.
pub async fn get(
    ks: &KeyspaceHandle,
    ctx: &str,
    community: &str,
    event: &str,
    session: &str,
) -> Result<Option<AgendaItem>, AppError> {
    ks.get(key(ctx, community, event, session)).await
}

/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, i: &AgendaItem) -> Result<(), AppError> {
    ks.insert(
        key(&i.context_id, &i.community, &i.event_id, &i.session_id),
        i,
    )
    .await
}

/// # Errors
/// A store failure.
pub async fn remove(ks: &KeyspaceHandle, i: &AgendaItem) -> Result<(), AppError> {
    ks.remove(key(&i.context_id, &i.community, &i.event_id, &i.session_id))
        .await
}

/// The prefix a context's agenda is kept under, for its purge.
#[must_use]
pub fn context_prefix(ctx: &str) -> String {
    prefix(ctx)
}

/// The event an agenda item belongs to, as the calendar holds it.
///
/// # Errors
/// A store failure.
pub async fn entry_of(
    state: &AppState,
    ctx: &str,
    community: &str,
    event: &str,
) -> Result<Option<Entry>, AppError> {
    Ok(cal::entries(&state.calendar_ks, ctx)
        .await?
        .into_iter()
        .find(|e| e.community == community && e.event_id == event && !e.host_held))
}

/// The membership `ctx` holds at `community`, and the identifier it is held under.
///
/// # Errors
/// A store failure.
pub async fn membership(
    state: &AppState,
    ctx: &str,
    community: &str,
) -> Result<Option<Membership>, AppError> {
    #[cfg(test)]
    if let Some(identifier) = test_seam::identifier(community) {
        return Ok(Some(Membership {
            community: community.to_string(),
            identifier,
        }));
    }
    Ok(cal::memberships(state, ctx)
        .await?
        .into_iter()
        .find(|m| m.community == community))
}

/// What a community answered a request.
pub enum Asked {
    /// Its response payload.
    Answered(Value),
    /// It refused, with this code.
    Refused(String),
    /// Nothing came back.
    Unreachable(String),
}

/// One Trust Task to `m.community`, signed as `m.identifier`.
pub async fn ask(
    state: &AppState,
    auth: &AuthClaims,
    m: &Membership,
    ty: &str,
    payload: Value,
) -> Asked {
    ask_for(state, auth, auth, m, ty, payload).await
}

/// [`ask`], signed on `auth` for a request of `caller`, who is asked about again once the
/// community is looked up ([`crate::auth::standing::recheck`]): for a task that changes
/// something there.
pub(crate) async fn ask_for(
    state: &AppState,
    auth: &AuthClaims,
    caller: &AuthClaims,
    m: &Membership,
    ty: &str,
    payload: Value,
) -> Asked {
    #[cfg(test)]
    if let Some(asked) = test_seam::answer_as(&m.community, &m.identifier, ty, &payload) {
        return asked;
    }
    let Some(resolver) = state.did_resolver.as_ref() else {
        return Asked::Unreachable("this VTA has no DID resolver".into());
    };
    let out = crate::operations::outbound::Outbound::from_app_state(state, resolver, caller);
    let doc =
        crate::operations::room_host::build_room_task(ty, &m.community, &m.identifier, payload);
    let signed = match crate::operations::room_act::sign_as(state, auth, &m.identifier, doc).await {
        Ok(s) => s,
        Err(e) => return Asked::Unreachable(e.to_string()),
    };
    let reply = match out
        .send(
            &m.community,
            signed,
            crate::operations::outbound::ReplyTrust::SignedByRecipient,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return Asked::Unreachable(e.to_string()),
    };
    if reply.get("type").and_then(Value::as_str) != Some(&format!("{ty}#response")) {
        return Asked::Refused(
            reply
                .pointer("/payload/code")
                .and_then(Value::as_str)
                .unwrap_or("refused")
                .to_string(),
        );
    }
    Asked::Answered(reply.get("payload").cloned().unwrap_or(Value::Null))
}

/// The authority a background read acts under: an administrator of exactly the context the
/// identifier's key lives in, as the calendar's own background read does.
#[must_use]
pub fn acting_as(ctx: &str) -> AuthClaims {
    crate::operations::internal_authority::claims_in("internal:calendar-agenda", ctx)
}

/// Read each agenda session of `ctx` again (VTI-CAL-084): its time, its status, its seat. A
/// session the community no longer answers keeps what was last read. Run after each sync pass.
///
/// # Errors
/// A store failure.
pub async fn refresh(state: &AppState, ctx: &str, now: SystemTime) -> Result<(), AppError> {
    let ks = &state.calendar_ks;
    let auth = acting_as(ctx);
    for mut item in items(ks, ctx).await? {
        let m = Membership {
            community: item.community.clone(),
            identifier: item.identifier.clone(),
        };
        if let Asked::Answered(p) = ask(
            state,
            &auth,
            &m,
            SESSION_SHOW_TYPE,
            json!({ "sessionId": item.session_id }),
        )
        .await
            && let Some(s) = p.get("session")
        {
            // Taken off the agenda, or changed, while the community was asked: as it is now.
            let Some(held) =
                get(ks, ctx, &item.community, &item.event_id, &item.session_id).await?
            else {
                continue;
            };
            item = held;
            item.session = s.clone();
            item.read_at = now;
            // A seat the community no longer holds for the registration is gone (VTI-EVT-308).
            if item.seat == Seat::Held
                && s.pointer("/seats/mine").and_then(Value::as_bool) != Some(true)
            {
                item.seat = Seat::None;
            }
            put(ks, &item).await?;
        }
    }
    Ok(())
}

/// The calendar entry the reminder rule reads for an agenda session: its event, at the
/// session's own time (VTI-CAL-082).
#[must_use]
pub fn as_entry(item: &AgendaItem, event: &Entry) -> Option<Entry> {
    let (start, end) = item.period()?;
    let mut e = event.clone();
    e.event["when"] = json!({
        "start": calendar_tz::local_text(calendar_tz::utc_local(start)),
        "timeZone": "Etc/UTC",
        "duration": format!("PT{}M", (clock::secs_between(end, start) / 60).max(0)),
    });
    // The fired record is the item's own, for the start it was computed from.
    e.fired_sequence = e.sequence();
    e.fired = if item.fired_for == Some(start) {
        item.fired.clone()
    } else {
        Vec::new()
    };
    Some(e)
}

/// Reminders for agenda sessions due at `now` (VTI-CAL-082): as the event is reminded, before
/// the session's start. Returns the contexts something fired in.
///
/// # Errors
/// A store failure.
pub async fn remind(
    state: &AppState,
    ctx: &str,
    settings: &cal::Settings,
    now: SystemTime,
) -> Result<usize, AppError> {
    let ks = &state.calendar_ks;
    let mut fired = 0;
    for mut item in items(ks, ctx).await? {
        let Some(event) = entry_of(state, ctx, &item.community, &item.event_id).await? else {
            continue;
        };
        if item.cancelled(Some(&event)) {
            continue;
        }
        let Some(e) = as_entry(&item, &event) else {
            continue;
        };
        let a = cal::alert(ks, ctx, &event.community, &event.event_id).await?;
        let (_, offsets) = cal::reminders_for(&e, a.as_ref(), settings);
        let due = cal::due_reminders(&e, &offsets, settings.quiet_hours.as_ref(), now);
        if due.is_empty() {
            continue;
        }
        let start = item.period().map(|p| p.0);
        if item.fired_for != start {
            item.fired.clear();
            item.fired_for = start;
        }
        item.fired.extend(due.iter().copied());
        put(ks, &item).await?;
        fired += due.len();
    }
    Ok(fired)
}

/// Whether a seat request may still be made for a session the community answered (VTI-CAL-083):
/// it has seats.
#[must_use]
pub fn has_seats(session: &Value) -> bool {
    session.get("seats").is_some()
}

/// A community stood in for by the tests, by its DID: the identifier the principal holds there,
/// and what it answers each task. Never compiled outside tests.
#[cfg(test)]
pub mod test_seam {
    use super::Asked;
    use serde_json::Value;
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};

    type Answer = Arc<dyn Fn(&str, &Value) -> Asked + Send + Sync>;

    static COMMUNITIES: LazyLock<Mutex<HashMap<String, (String, Answer)>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    /// Stand in for `community`: the principal is a member as `identifier`, and `answer` answers
    /// each task sent to it.
    pub fn stand_in(
        community: &str,
        identifier: &str,
        answer: impl Fn(&str, &Value) -> Asked + Send + Sync + 'static,
    ) {
        COMMUNITIES.lock().unwrap().insert(
            community.to_string(),
            (identifier.to_string(), Arc::new(answer)),
        );
    }

    pub(super) fn identifier(community: &str) -> Option<String> {
        COMMUNITIES
            .lock()
            .unwrap()
            .get(community)
            .map(|(i, _)| i.clone())
    }

    pub(super) fn answer(community: &str, ty: &str, payload: &Value) -> Option<Asked> {
        let f = COMMUNITIES
            .lock()
            .unwrap()
            .get(community)
            .map(|(_, f)| f.clone())?;
        Some(f(ty, payload))
    }

    /// Every task sent to a stood-in community, with the identity it was signed as, in order.
    static SIGNED_AS: LazyLock<Mutex<HashMap<String, Vec<(String, String)>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    /// [`answer`], recording the identity `ty` was signed as (VTI-CAL-011, 015, 081, 083).
    pub(crate) fn answer_as(
        community: &str,
        identifier: &str,
        ty: &str,
        payload: &Value,
    ) -> Option<Asked> {
        let asked = answer(community, ty, payload)?;
        SIGNED_AS
            .lock()
            .unwrap()
            .entry(community.to_string())
            .or_default()
            .push((ty.to_string(), identifier.to_string()));
        Some(asked)
    }

    /// The tasks sent to `community` so far, each with the identity it was signed as.
    pub fn signed_as(community: &str) -> Vec<(String, String)> {
        SIGNED_AS
            .lock()
            .unwrap()
            .get(community)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod chrono_form_tests {
    use super::*;

    #[test]
    fn agenda_item_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<AgendaItem>(
            r#"{"contextId":"ctx","community":"did:example:c","identifier":"did:example:me","eventId":"evt_A","sessionId":"ses_1","session":{"sessionId":"ses_1"},"seat":"held","addedAt":"{T}","readAt":"{T}","firedFor":"{T}","fired":[15]}"#,
        );
    }
}
