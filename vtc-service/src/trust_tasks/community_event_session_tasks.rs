//! An event's programme (`vtc/events/sessions/*`, `vtc/events/speakers/*`, VTI-EVT-300 – 312;
//! [`crate::community_events::sessions`]).
//!
//! | task | authority (read now) |
//! |---|---|
//! | `sessions/{create,update,remove}/0.1` | the event's hosts — never a portal key (VTI-EVT-300) |
//! | `sessions/{list,show}/0.1` | whoever may see the event (a draft: its hosts); `show` also a party asked to speak at the session (VTI-EVT-302, 305) |
//! | `speakers/{appoint,remove}/0.1` | the event's hosts — never a portal key (VTI-EVT-305) |
//! | `speakers/{accept,decline}/0.1` | the party, signed as the identifier the request names — never a portal key (VTI-EVT-305) |
//! | `speakers/list/0.1` | `eventId`: whoever may see the event (invited requests only to its hosts); `mine`: the signer's own requests — never a portal key |
//! | `sessions/seats/{reserve,release}/0.1` | a registrant of the event who is `going`, as the identifier the registration was made by; a member portal acting as the member itself (VTI-EVT-308) |
//! | `sessions/seats/anonymous/{reserve,release}/0.1` | on an `anonymous` event, a fresh attestation whose tag the registration holds, in a document signed by a key made for it alone (VTI-EVT-309); built with `vetting-pcs`, served under `[events] anonymous` |
//!
//! The identified seat tasks refuse an anonymous event with `anonymousEvent`, pointing at the
//! anonymous ones; the hosts of an anonymous event see a count of seats, never which
//! registration holds one (VTI-EVT-310).

use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_audit::EventChangedData;
use vti_common::error::AppError;
use vti_specs::vtc::events::sessions::{
    create::v0_1 as ses_create, list::v0_1 as ses_list, remove::v0_1 as ses_remove,
    seats::release::v0_1 as seat_release, seats::reserve::v0_1 as seat_reserve,
    show::v0_1 as ses_show, update::v0_1 as ses_update,
};
use vti_specs::vtc::events::speakers::{
    accept::v0_1 as spk_accept, appoint::v0_1 as spk_appoint, decline::v0_1 as spk_decline,
    list::v0_1 as spk_list, remove::v0_1 as spk_remove,
};

use super::super::helpers::app_error_to_reject;
use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::{
    Doc, Seen, TrustTaskOutcome, audit, declared, declared_with, denied, event_change, events_on,
    host_signer, malformed, member_partner_or_guest, not_found, page, str_of, success_response,
    visible_event,
};
use crate::community_events::sessions::{
    self as ses, Reader, Seat, Session, Speaker, SpeakerState, Status,
};
use crate::community_events::{self as ce, Lifecycle, RegStatus, Roster, Viewer};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    CREATE_ERR_EVENTS_OFF = ses_create::EVENTS_OFF;
    CREATE_ERR_EVENT_CANCELLED = ses_create::EVENT_CANCELLED;
    CREATE_ERR_SERIES_UNSUPPORTED = ses_create::SERIES_UNSUPPORTED;
    CREATE_ERR_TOO_MANY_SESSIONS = ses_create::TOO_MANY_SESSIONS;
    CREATE_ERR_OUTSIDE_EVENT = ses_create::OUTSIDE_EVENT;
    CREATE_ERR_RESOURCE_BOOKING_UNKNOWN = ses_create::RESOURCE_BOOKING_UNKNOWN;
    CREATE_ERR_ROOM_TAKEN = ses_create::ROOM_TAKEN;
    CREATE_ERR_CAPACITY_EXCEEDS_ROOM = ses_create::CAPACITY_EXCEEDS_ROOM;
    CREATE_ERR_ATTACHMENT_UNKNOWN = ses_create::ATTACHMENT_UNKNOWN;
    UPDATE_ERR_EVENTS_OFF = ses_update::EVENTS_OFF;
    UPDATE_ERR_EVENT_CANCELLED = ses_update::EVENT_CANCELLED;
    UPDATE_ERR_SESSION_CANCELLED = ses_update::SESSION_CANCELLED;
    UPDATE_ERR_CLEAR_CONFLICT = ses_update::CLEAR_CONFLICT;
    UPDATE_ERR_CAPACITY_BELOW_SEATS = ses_update::CAPACITY_BELOW_SEATS;
    UPDATE_ERR_OUTSIDE_EVENT = ses_update::OUTSIDE_EVENT;
    UPDATE_ERR_RESOURCE_BOOKING_UNKNOWN = ses_update::RESOURCE_BOOKING_UNKNOWN;
    UPDATE_ERR_ROOM_TAKEN = ses_update::ROOM_TAKEN;
    UPDATE_ERR_CAPACITY_EXCEEDS_ROOM = ses_update::CAPACITY_EXCEEDS_ROOM;
    UPDATE_ERR_ATTACHMENT_UNKNOWN = ses_update::ATTACHMENT_UNKNOWN;
    REMOVE_ERR_EVENTS_OFF = ses_remove::EVENTS_OFF;
    REMOVE_ERR_SESSION_CANCELLED = ses_remove::SESSION_CANCELLED;
    LIST_ERR_EVENTS_OFF = ses_list::EVENTS_OFF;
    SHOW_ERR_EVENTS_OFF = ses_show::EVENTS_OFF;
    APPOINT_ERR_EVENTS_OFF = spk_appoint::EVENTS_OFF;
    APPOINT_ERR_SESSION_CANCELLED = spk_appoint::SESSION_CANCELLED;
    APPOINT_ERR_ALREADY_ASKED = spk_appoint::ALREADY_ASKED;
    APPOINT_ERR_TOO_MANY_SPEAKERS = spk_appoint::TOO_MANY_SPEAKERS;
    ACCEPT_ERR_EVENTS_OFF = spk_accept::EVENTS_OFF;
    ACCEPT_ERR_SESSION_CANCELLED = spk_accept::SESSION_CANCELLED;
    DECLINE_ERR_EVENTS_OFF = spk_decline::EVENTS_OFF;
    SPEAKERS_REMOVE_ERR_EVENTS_OFF = spk_remove::EVENTS_OFF;
    SPEAKERS_LIST_ERR_EVENTS_OFF = spk_list::EVENTS_OFF;
    RESERVE_ERR_EVENTS_OFF = seat_reserve::EVENTS_OFF;
    RESERVE_ERR_ANONYMOUS_EVENT = seat_reserve::ANONYMOUS_EVENT;
    RESERVE_ERR_NOT_GOING = seat_reserve::NOT_GOING;
    RESERVE_ERR_SESSION_CANCELLED = seat_reserve::SESSION_CANCELLED;
    RESERVE_ERR_NO_SEATS = seat_reserve::NO_SEATS;
    RESERVE_ERR_SESSION_FULL = seat_reserve::SESSION_FULL;
    RESERVE_ERR_SEAT_OVERLAP = seat_reserve::SEAT_OVERLAP;
    RESERVE_ERR_SESSION_ENDED = seat_reserve::SESSION_ENDED;
    RELEASE_ERR_EVENTS_OFF = seat_release::EVENTS_OFF;
    RELEASE_ERR_ANONYMOUS_EVENT = seat_release::ANONYMOUS_EVENT;
}

/// Register the programme's tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes =
        on!(routes, ses_create::Payload => |state, ctx, doc| handle_create(state, ctx, doc));
    let routes =
        on!(routes, ses_update::Payload => |state, ctx, doc| handle_update(state, ctx, doc));
    let routes =
        on!(routes, ses_remove::Payload => |state, ctx, doc| handle_remove(state, ctx, doc));
    let routes = on!(routes, ses_list::Payload => |state, ctx, doc| handle_list(state, ctx, doc));
    let routes = on!(routes, ses_show::Payload => |state, ctx, doc| handle_show(state, ctx, doc));
    let routes =
        on!(routes, spk_appoint::Payload => |state, ctx, doc| handle_appoint(state, ctx, doc));
    let routes =
        on!(routes, spk_accept::Payload => |state, ctx, doc| handle_accept(state, ctx, doc));
    let routes =
        on!(routes, spk_decline::Payload => |state, ctx, doc| handle_decline(state, ctx, doc));
    let routes = on!(routes, spk_remove::Payload => |state, ctx, doc| handle_speaker_remove(state, ctx, doc));
    let routes =
        on!(routes, spk_list::Payload => |state, ctx, doc| handle_speakers(state, ctx, doc));
    let routes =
        on!(routes, seat_reserve::Payload => |state, ctx, doc| handle_reserve(state, ctx, doc));
    let routes =
        on!(routes, seat_release::Payload => |state, ctx, doc| handle_release(state, ctx, doc));
    #[cfg(feature = "vetting-pcs")]
    let routes = anonymous_seats::register(routes);
    routes
}

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return super::event_reject($doc, &e),
        }
    };
}

// ─── shared ──────────────────────────────────────────────────────────────

/// A session's change, audited by the session's reference alone (VTI-EVT-311): never a seat's
/// registration, never a tag, never a title.
fn session_change(event: &str, session: &str, what: &str) -> EventChangedData {
    EventChangedData {
        fields: vec![session.to_string()],
        ..event_change(event, what)
    }
}

/// The party's own key, as the identifier it signs as — never a member portal's delegated key
/// (VTI-EVT-095, 305). `None`: the document is not the party's own.
async fn own_identifier(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &Doc,
) -> Result<Option<String>, TrustTaskOutcome> {
    let Some(signer) = ctx.verified_signer.as_deref() else {
        return Ok(None);
    };
    let delegated = crate::member_portal::delegation::accept(
        state,
        signer,
        &doc.type_uri.to_string(),
        &doc.id.to_string(),
    )
    .await
    .map_err(|e| app_error_to_reject(doc, &e))?;
    Ok(delegated.is_none().then(|| signer.to_string()))
}

/// The session `sessionId` and its event as `who` may see it; `None` is `notFound`
/// (VTI-EVT-023).
async fn session_seen(
    state: &AppState,
    who: &Viewer,
    id: &str,
) -> Result<Option<(Seen, Session)>, AppError> {
    let Some(s) = ses::get_session(&state.events_ks, id).await? else {
        return Ok(None);
    };
    Ok(visible_event(state, who, &s.event_id)
        .await?
        .map(|seen| (seen, s)))
}

/// The session as a host of its event sees it.
async fn host_wire(state: &AppState, seen: &Seen, s: &Session) -> Result<Value, AppError> {
    let ks = &state.events_ks;
    let speakers = ses::speakers_of(ks, &s.session_id).await?;
    let seats = ses::seats_of(ks, &s.session_id).await?;
    Ok(ses::session_wire(
        &seen.ev,
        s,
        &speakers,
        &seats,
        &Reader {
            host: true,
            access: true,
            ..Reader::default()
        },
    ))
}

/// Whether the session's access details reach a registrant (VTI-EVT-302): `going`, holding a
/// seat where the session has seats, and from the event's `revealAt`.
fn released_to_registrant(seen: &Seen, s: &Session, seats: &[Seat]) -> bool {
    let Some(reg) = seen.own.as_ref().filter(|r| r.status == RegStatus::Going) else {
        return false;
    };
    if s.capacity.is_some()
        && !seats
            .iter()
            .any(|x| x.registration_id == reg.registration_id)
    {
        return false;
    }
    revealed(&seen.ev)
}

/// The event's `revealAt` has passed, or it states none (VTI-EVT-060 – 063).
fn revealed(ev: &ce::EventRecord) -> bool {
    !ev.access
        .as_ref()
        .and_then(|a| a.get("revealAt"))
        .and_then(Value::as_str)
        .and_then(|s| affinidi_time::parse_rfc3339(s).ok())
        .is_some_and(|at| at > SystemTime::now())
}

/// The session as `who` may see it (VTI-EVT-302, 305, 307, 310). `identifier`: the identifier
/// the reader signs as, for their own request to speak.
async fn reader_wire(
    state: &AppState,
    seen: &Seen,
    s: &Session,
    identifier: Option<&str>,
) -> Result<Value, AppError> {
    if seen.host {
        return host_wire(state, seen, s).await;
    }
    let ks = &state.events_ks;
    let speakers = ses::speakers_of(ks, &s.session_id).await?;
    let seats = ses::seats_of(ks, &s.session_id).await?;
    let speaking = identifier.is_some_and(|id| {
        speakers
            .iter()
            .any(|sp| sp.identifier == id && sp.state == SpeakerState::Accepted)
    });
    let registrant = released_to_registrant(seen, s, &seats);
    let mut v = ses::session_wire(
        &seen.ev,
        s,
        &speakers,
        &seats,
        &Reader {
            host: false,
            registration: seen.own.clone(),
            identifier: identifier.map(str::to_string),
            access: registrant || (speaking && revealed(&seen.ev)),
        },
    );
    // An accepted speaker reaches the session by the event's access details where it has none of
    // its own (VTI-EVT-307).
    if speaking
        && revealed(&seen.ev)
        && s.access.is_none()
        && seen.ev.status != Lifecycle::Cancelled
        && let Some(a) = &seen.ev.access
    {
        v["access"] = a.clone();
    }
    Ok(v)
}

/// Why a session's settings cannot stand (VTI-EVT-301, 304).
enum Problem {
    Outside,
    BookingUnknown,
    RoomTaken,
    CapacityExceedsRoom,
    AttachmentUnknown,
}

/// The checks `create` and `update` share (VTI-EVT-301, 304), against the event's other
/// scheduled sessions.
async fn check(
    state: &AppState,
    ev: &ce::EventRecord,
    s: &Session,
) -> Result<Option<Problem>, AppError> {
    if ses::outside(ev, s.starts_after_minutes, s.duration_minutes) {
        return Ok(Some(Problem::Outside));
    }
    let ks = &state.events_ks;
    if let Some(bid) = &s.resource_booking_id {
        let booking = crate::resources::get_booking(ks, bid).await?.filter(|b| {
            !b.standalone
                && b.event_id.as_deref() == Some(ev.event_id.as_str())
                && b.status == crate::resources::BookingStatus::Confirmed
        });
        let Some(b) = booking else {
            return Ok(Some(Problem::BookingUnknown));
        };
        let others = ses::scheduled_of(ks, &ev.event_id).await?;
        if others.iter().any(|o| {
            o.session_id != s.session_id
                && o.resource_booking_id.as_deref() == Some(bid.as_str())
                && o.overlaps(s)
        }) {
            return Ok(Some(Problem::RoomTaken));
        }
        if let (Some(cap), Some(room)) = (
            s.capacity,
            crate::resources::get_resource(ks, &b.resource_id)
                .await?
                .and_then(|r| r.capacity),
        ) && cap > room
        {
            return Ok(Some(Problem::CapacityExceedsRoom));
        }
    }
    if !s.attachment_ids.is_empty() {
        let held: std::collections::BTreeSet<String> =
            ce::attachments::live_of_event(ks, &ev.event_id)
                .await?
                .into_iter()
                .map(|a| a.attachment_id)
                .collect();
        if s.attachment_ids.iter().any(|a| !held.contains(a)) {
            return Ok(Some(Problem::AttachmentUnknown));
        }
    }
    Ok(None)
}

/// The settings a payload gives, read onto `s`.
fn apply(s: &mut Session, p: &Value) {
    if let Some(t) = str_of(p, "title") {
        s.title = t.to_string();
    }
    if let Some(v) = str_of(p, "description") {
        s.description = Some(v.to_string());
    }
    if let Some(v) = str_of(p, "track") {
        s.track = Some(v.to_string());
    }
    if let Some(n) = p.get("startsAfterMinutes").and_then(Value::as_u64) {
        s.starts_after_minutes = u32::try_from(n).unwrap_or(u32::MAX);
    }
    if let Some(n) = p.get("durationMinutes").and_then(Value::as_u64) {
        s.duration_minutes = u32::try_from(n).unwrap_or(u32::MAX);
    }
    if let Some(v) = str_of(p, "placeSummary") {
        s.place_summary = Some(v.to_string());
    }
    if let Some(v) = p.get("access") {
        s.access = Some(v.clone());
    }
    if let Some(n) = p.get("capacity").and_then(Value::as_u64) {
        s.capacity = Some(u32::try_from(n).unwrap_or(u32::MAX));
    }
    if let Some(v) = str_of(p, "resourceBookingId") {
        s.resource_booking_id = Some(v.to_string());
    }
    if let Some(a) = p.get("attachmentIds").and_then(Value::as_array) {
        s.attachment_ids = a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
}

// ─── sessions ────────────────────────────────────────────────────────────

/// `sessions/create/0.1` (items 1 – 5).
async fn handle_create(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<ses_create::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            CREATE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    let Some(seen) = tri!(&doc, visible_event(state, &who, id).await) else {
        return not_found(&doc, "event");
    };
    // Item 1.
    if !seen.host {
        return denied(&doc, "an event's programme is kept by its hosts");
    }
    // Item 2.
    if seen.ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            CREATE_ERR_EVENT_CANCELLED,
            "A cancelled event takes no sessions.",
        );
    }
    if seen.ev.recurrence.is_some() {
        return declared(
            &doc,
            CREATE_ERR_SERIES_UNSUPPORTED,
            "A series takes no sessions; sessions belong to one event (VTI-EVT-300).",
        );
    }
    let ks = &state.events_ks;
    let held = tri!(&doc, ses::sessions_of(ks, &seen.ev.event_id).await);
    if held.len() >= ses::MAX_SESSIONS {
        return declared(
            &doc,
            CREATE_ERR_TOO_MANY_SESSIONS,
            format!("An event holds at most {} sessions.", ses::MAX_SESSIONS),
        );
    }
    let now = SystemTime::now();
    let mut s = Session {
        session_id: ses::new_session_id(),
        event_id: seen.ev.event_id.clone(),
        title: String::new(),
        description: None,
        track: None,
        starts_after_minutes: 0,
        duration_minutes: 0,
        place_summary: None,
        access: None,
        capacity: None,
        resource_booking_id: None,
        attachment_ids: Vec::new(),
        status: Status::Scheduled,
        created_at: now,
        updated_at: now,
    };
    apply(&mut s, &doc.payload);
    // Item 3.
    if let Some(problem) = tri!(&doc, check(state, &seen.ev, &s).await) {
        return refuse(
            &doc,
            problem,
            [
                CREATE_ERR_OUTSIDE_EVENT,
                CREATE_ERR_RESOURCE_BOOKING_UNKNOWN,
                CREATE_ERR_ROOM_TAKEN,
                CREATE_ERR_CAPACITY_EXCEEDS_ROOM,
                CREATE_ERR_ATTACHMENT_UNKNOWN,
            ],
        );
    }
    // Item 4.
    tri!(&doc, ses::put_session(ks, &s).await);
    if seen.ev.status == Lifecycle::Published {
        tri!(&doc, raise_sequence(state, &seen.ev.event_id).await);
    }
    drop(_guard);
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            session_change(&s.event_id, &s.session_id, "session.added")
        )
        .await
    );
    let out = tri!(&doc, host_wire(state, &seen, &s).await);
    success_response(&doc, json!({ "session": out }))
}

/// Raise the event's `sequence` on a change to its programme (VTI-EVT-006, 303).
async fn raise_sequence(state: &AppState, event: &str) -> Result<(), AppError> {
    let ks = &state.events_ks;
    if let Some(mut ev) = ce::get_event(ks, event).await? {
        ev.sequence += 1;
        ev.updated_at = SystemTime::now();
        ce::put_event(ks, &ev).await?;
        ce::kick();
    }
    Ok(())
}

/// Refuse a session's settings by the task's own code for `problem`.
fn refuse(doc: &Doc, problem: Problem, codes: [&str; 5]) -> TrustTaskOutcome {
    let [outside, booking, room, capacity, attachment] = codes;
    match problem {
        Problem::Outside => declared(
            doc,
            outside,
            "The session must lie wholly within the event's span (VTI-EVT-301).",
        ),
        Problem::BookingUnknown => declared(
            doc,
            booking,
            "No accepted booking of a resource held for this event has this identifier.",
        ),
        Problem::RoomTaken => declared(
            doc,
            room,
            "Another scheduled session at the same time is held in this resource booking.",
        ),
        Problem::CapacityExceedsRoom => declared(
            doc,
            capacity,
            "The session has more seats than the resource holds.",
        ),
        Problem::AttachmentUnknown => declared(
            doc,
            attachment,
            "The event has no attachment with this identifier.",
        ),
    }
}

/// The members `clear` names.
fn cleared(p: &Value) -> Vec<String> {
    p.get("clear")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// `sessions/update/0.1` (items 1 – 5).
async fn handle_update(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<ses_update::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            UPDATE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let id = str_of(&doc.payload, "sessionId").unwrap_or_default();
    let Some((seen, before)) = tri!(&doc, session_seen(state, &who, id).await) else {
        return not_found(&doc, "session");
    };
    // Item 1.
    if !seen.host {
        return denied(&doc, "an event's programme is kept by its hosts");
    }
    // Item 2.
    if seen.ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            UPDATE_ERR_EVENT_CANCELLED,
            "A cancelled event's sessions do not change.",
        );
    }
    if before.status == Status::Cancelled {
        return declared(
            &doc,
            UPDATE_ERR_SESSION_CANCELLED,
            "A cancelled session does not change.",
        );
    }
    let clear = cleared(&doc.payload);
    if let Some(both) = clear.iter().find(|m| doc.payload.get(m.as_str()).is_some()) {
        return declared_with(
            &doc,
            UPDATE_ERR_CLEAR_CONFLICT,
            format!("`{both}` is both given and cleared."),
            json!({ "member": both }),
        );
    }
    let mut s = before.clone();
    apply(&mut s, &doc.payload);
    for m in &clear {
        match m.as_str() {
            "description" => s.description = None,
            "track" => s.track = None,
            "placeSummary" => s.place_summary = None,
            "access" => s.access = None,
            "capacity" => s.capacity = None,
            "resourceBookingId" => s.resource_booking_id = None,
            "attachmentIds" => s.attachment_ids.clear(),
            _ => {}
        }
    }
    let ks = &state.events_ks;
    // Item 3.
    let seats = tri!(&doc, ses::seats_of(ks, &s.session_id).await);
    if !seats.is_empty() && s.capacity.is_none_or(|cap| (cap as usize) < seats.len()) {
        return declared_with(
            &doc,
            UPDATE_ERR_CAPACITY_BELOW_SEATS,
            format!("{} seats are held in this session.", seats.len()),
            json!({ "held": seats.len() }),
        );
    }
    if let Some(problem) = tri!(&doc, check(state, &seen.ev, &s).await) {
        return refuse(
            &doc,
            problem,
            [
                UPDATE_ERR_OUTSIDE_EVENT,
                UPDATE_ERR_RESOURCE_BOOKING_UNKNOWN,
                UPDATE_ERR_ROOM_TAKEN,
                UPDATE_ERR_CAPACITY_EXCEEDS_ROOM,
                UPDATE_ERR_ATTACHMENT_UNKNOWN,
            ],
        );
    }
    let changed = s != before;
    // Item 4: a change that moves the session, or changes where it is, raises the event's
    // `sequence` on a published event; a seat stays held across a change of time.
    let significant = s.starts_after_minutes != before.starts_after_minutes
        || s.duration_minutes != before.duration_minutes
        || s.place_summary != before.place_summary
        || s.access != before.access;
    if changed {
        s.updated_at = SystemTime::now();
        tri!(&doc, ses::put_session(ks, &s).await);
        if significant && seen.ev.status == Lifecycle::Published {
            tri!(&doc, raise_sequence(state, &seen.ev.event_id).await);
        }
    }
    drop(_guard);
    // Item 5.
    if changed {
        tri!(
            &doc,
            audit(
                state,
                &who.did,
                session_change(&s.event_id, &s.session_id, "session.changed")
            )
            .await
        );
    }
    let out = tri!(&doc, host_wire(state, &seen, &s).await);
    success_response(&doc, json!({ "session": out, "changed": changed }))
}

/// `sessions/remove/0.1` (items 1 – 4).
async fn handle_remove(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<ses_remove::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            REMOVE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let id = str_of(&doc.payload, "sessionId").unwrap_or_default();
    let Some((seen, mut s)) = tri!(&doc, session_seen(state, &who, id).await) else {
        return not_found(&doc, "session");
    };
    // Item 1.
    if !seen.host {
        return denied(&doc, "an event's programme is kept by its hosts");
    }
    if s.status == Status::Cancelled {
        return declared(
            &doc,
            REMOVE_ERR_SESSION_CANCELLED,
            "The session is already cancelled.",
        );
    }
    let ks = &state.events_ks;
    let deleted = seen.ev.status == Lifecycle::Draft;
    // Every request that a party speak at it ends; an unanswered one's notification is
    // withdrawn (VTI-EVT-306).
    for sp in tri!(&doc, ses::speakers_of(ks, &s.session_id).await) {
        if sp.state == SpeakerState::Invited {
            tri!(&doc, ses::notices::withdraw(ks, &sp.speaker_id).await);
        }
        tri!(&doc, ses::remove_speaker(ks, &sp).await);
    }
    if deleted {
        // Item 2: a draft's session goes with every record of it.
        tri!(&doc, ses::delete_session(ks, &s).await);
    } else {
        // Item 3: kept as cancelled, its seats released.
        tri!(&doc, ses::release_all_seats(ks, &s.session_id).await);
        s.status = Status::Cancelled;
        s.updated_at = SystemTime::now();
        tri!(&doc, ses::put_session(ks, &s).await);
        tri!(&doc, raise_sequence(state, &seen.ev.event_id).await);
    }
    drop(_guard);
    // Item 4.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            session_change(&s.event_id, &s.session_id, "session.removed")
        )
        .await
    );
    let mut out = json!({ "deleted": deleted });
    if !deleted {
        out["session"] = tri!(&doc, host_wire(state, &seen, &s).await);
    }
    success_response(&doc, out)
}

/// `sessions/list/0.1` (items 1 – 4).
async fn handle_list(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<ses_list::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            LIST_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    // Item 1: a draft only to its hosts — `visible_event` answers so.
    let Some(seen) = tri!(&doc, visible_event(state, &who, id).await) else {
        return not_found(&doc, "event");
    };
    let track = str_of(&doc.payload, "track");
    // Item 2.
    let all: Vec<Session> = tri!(&doc, ses::sessions_of(&state.events_ks, id).await)
        .into_iter()
        .filter(|s| track.is_none_or(|t| s.track.as_deref() == Some(t)))
        .collect();
    let binding = format!("sessions|{id}|{}", track.unwrap_or_default());
    let (items, next) = match page(state, &doc, &binding, &all, 200).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Items 3, 4: each shown as the reader may see it; nothing is recorded of who read.
    let mut out = Vec::with_capacity(items.len());
    for s in &items {
        out.push(tri!(
            &doc,
            reader_wire(state, &seen, s, Some(&who.did)).await
        ));
    }
    let mut v = json!({ "items": out });
    if let Some(c) = next {
        v["nextCursor"] = json!(c);
    }
    success_response(&doc, v)
}

/// `sessions/show/0.1` (items 1 – 3).
async fn handle_show(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<ses_show::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            SHOW_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let ks = &state.events_ks;
    let id = str_of(&doc.payload, "sessionId").unwrap_or_default();
    let Some(s) = tri!(&doc, ses::get_session(ks, id).await) else {
        return not_found(&doc, "session");
    };
    let seen = match tri!(&doc, visible_event(state, &who, &s.event_id).await) {
        Some(seen) => seen,
        None => {
            // Item 1: a party asked to speak at the session sees it, though the event's audience
            // may not admit them.
            let asked = tri!(&doc, ses::speakers_of(ks, &s.session_id).await)
                .iter()
                .any(|sp| sp.identifier == who.did);
            let Some(ev) = tri!(&doc, ce::get_event(ks, &s.event_id).await).filter(|_| asked)
            else {
                return not_found(&doc, "session");
            };
            let cal = tri!(&doc, ce::get_calendar(ks, &ev.calendar_id).await);
            Seen {
                ev,
                cal,
                host: false,
                own: None,
            }
        }
    };
    // Items 2, 3.
    let out = tri!(&doc, reader_wire(state, &seen, &s, Some(&who.did)).await);
    success_response(&doc, json!({ "session": out }))
}

// ─── speakers ────────────────────────────────────────────────────────────

/// `speakers/appoint/0.1` (items 1 – 5).
async fn handle_appoint(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<spk_appoint::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            APPOINT_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let id = str_of(&doc.payload, "sessionId").unwrap_or_default();
    let Some((seen, s)) = tri!(&doc, session_seen(state, &who, id).await) else {
        return not_found(&doc, "session");
    };
    // Item 1.
    if !seen.host {
        return denied(&doc, "a session's speakers are asked by the event's hosts");
    }
    // Item 2.
    if s.status == Status::Cancelled || seen.ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            APPOINT_ERR_SESSION_CANCELLED,
            "The session, or its event, is cancelled.",
        );
    }
    let identifier = str_of(&doc.payload, "identifier").unwrap_or_default();
    if identifier.is_empty() {
        return malformed(&doc, "`identifier` names the party asked to speak");
    }
    let ks = &state.events_ks;
    let held = tri!(&doc, ses::speakers_of(ks, &s.session_id).await);
    if held.iter().any(|sp| sp.identifier == identifier) {
        return declared(
            &doc,
            APPOINT_ERR_ALREADY_ASKED,
            "This identifier has already been asked to speak at this session.",
        );
    }
    if held.len() >= ses::MAX_SPEAKERS {
        return declared(
            &doc,
            APPOINT_ERR_TOO_MANY_SPEAKERS,
            format!(
                "A session holds at most {} requests to speak.",
                ses::MAX_SPEAKERS
            ),
        );
    }
    // Item 3: invited, shown to the hosts and the party alone.
    let sp = Speaker {
        speaker_id: ses::new_speaker_id(),
        session_id: s.session_id.clone(),
        event_id: s.event_id.clone(),
        identifier: identifier.to_string(),
        state: SpeakerState::Invited,
        display_name: None,
        invited_at: SystemTime::now(),
        accepted_at: None,
    };
    tri!(&doc, ses::put_speaker(ks, &sp).await);
    // Item 4: the notification, recorded before it is sent.
    tri!(
        &doc,
        ses::notices::ask(ks, &sp.speaker_id, identifier).await
    );
    drop(_guard);
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            session_change(&s.event_id, &s.session_id, "speaker.asked")
        )
        .await
    );
    success_response(&doc, json!({ "speaker": ses::speaker_wire(&sp, true) }))
}

/// The request `speakerId`, where it was made to `signer`; `None` answers `notFound` alike for a
/// request that does not exist and one made to another party (VTI-EVT-305).
async fn own_request(
    state: &AppState,
    doc: &Doc,
    signer: &str,
) -> Result<Option<Speaker>, AppError> {
    let id = str_of(&doc.payload, "speakerId").unwrap_or_default();
    Ok(ses::get_speaker(&state.events_ks, id)
        .await?
        .filter(|sp| sp.identifier == signer))
}

/// `speakers/accept/0.1` (items 1 – 5).
async fn handle_accept(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 1: the party's own key, as the identifier the request names.
    let signer = match own_identifier(state, ctx, &doc).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return denied(
                &doc,
                "a request to speak is accepted by the party's own key, never a portal's",
            );
        }
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<spk_accept::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            ACCEPT_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let Some(mut sp) = tri!(&doc, own_request(state, &doc, &signer).await) else {
        return not_found(&doc, "request to speak");
    };
    let ks = &state.events_ks;
    // Item 2.
    let session = tri!(&doc, ses::get_session(ks, &sp.session_id).await);
    let ev = tri!(&doc, ce::get_event(ks, &sp.event_id).await);
    let (Some(session), Some(ev)) = (session, ev) else {
        return not_found(&doc, "request to speak");
    };
    if session.status == Status::Cancelled || ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            ACCEPT_ERR_SESSION_CANCELLED,
            "The session, or its event, is cancelled.",
        );
    }
    // Item 3: accepted with the time and the name; a repeat may change the name.
    let name = str_of(&doc.payload, "displayName").map(str::to_string);
    let before = sp.clone();
    if sp.state != SpeakerState::Accepted {
        sp.state = SpeakerState::Accepted;
        sp.accepted_at = Some(SystemTime::now());
    }
    sp.display_name = name;
    let changed = sp != before;
    if changed {
        tri!(&doc, ses::put_speaker(ks, &sp).await);
    }
    // Item 5: the notification lapses on the party's own answer; nothing is withdrawn.
    tri!(&doc, ses::notices::forget(ks, &sp.speaker_id).await);
    drop(_guard);
    if changed {
        tri!(
            &doc,
            audit(
                state,
                &signer,
                session_change(&sp.event_id, &sp.session_id, "speaker.accepted")
            )
            .await
        );
    }
    success_response(
        &doc,
        json!({ "speaker": ses::speaker_wire(&sp, true), "changed": changed }),
    )
}

/// `speakers/decline/0.1` (items 1 – 3).
async fn handle_decline(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let signer = match own_identifier(state, ctx, &doc).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return denied(
                &doc,
                "a request to speak is declined by the party's own key, never a portal's",
            );
        }
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<spk_decline::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            DECLINE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    // Item 1.
    let Some(sp) = tri!(&doc, own_request(state, &doc, &signer).await) else {
        return not_found(&doc, "request to speak");
    };
    let ks = &state.events_ks;
    // Item 2: the request goes, and with it the party's name on the programme; the
    // notification lapses on the party's own answer.
    tri!(&doc, ses::remove_speaker(ks, &sp).await);
    tri!(&doc, ses::notices::forget(ks, &sp.speaker_id).await);
    drop(_guard);
    // Item 3.
    tri!(
        &doc,
        audit(
            state,
            &signer,
            session_change(&sp.event_id, &sp.session_id, "speaker.declined")
        )
        .await
    );
    success_response(&doc, json!({ "ended": true }))
}

/// `speakers/remove/0.1` (items 1 – 3).
async fn handle_speaker_remove(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<spk_remove::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            SPEAKERS_REMOVE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let ks = &state.events_ks;
    let id = str_of(&doc.payload, "speakerId").unwrap_or_default();
    let Some(sp) = tri!(&doc, ses::get_speaker(ks, id).await) else {
        return not_found(&doc, "request to speak");
    };
    // Item 1.
    let Some(seen) = tri!(&doc, visible_event(state, &who, &sp.event_id).await) else {
        return not_found(&doc, "request to speak");
    };
    if !seen.host {
        return denied(&doc, "a request to speak is ended by the event's hosts");
    }
    // Item 2.
    if sp.state == SpeakerState::Invited {
        tri!(&doc, ses::notices::withdraw(ks, &sp.speaker_id).await);
    }
    tri!(&doc, ses::remove_speaker(ks, &sp).await);
    drop(_guard);
    // Item 3.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            session_change(&sp.event_id, &sp.session_id, "speaker.removed")
        )
        .await
    );
    success_response(&doc, json!({ "ended": true }))
}

/// `speakers/list/0.1` (items 1 – 4).
async fn handle_speakers(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    if let Err(r) = parse_spec_payload::<spk_list::Payload>(&doc) {
        return r;
    }
    let ks = &state.events_ks;
    let mine = doc.payload.get("mine").and_then(Value::as_bool) == Some(true);
    // Item 1.
    if mine == doc.payload.get("eventId").is_some() {
        return malformed(&doc, "give exactly one of `eventId` and `mine`");
    }
    let (all, binding, host) = if mine {
        // Item 3: the signer's own requests — never a portal key on another identifier's
        // behalf.
        let signer = match own_identifier(state, ctx, &doc).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                return denied(
                    &doc,
                    "a party's requests to speak are listed by their own key, never a portal's",
                );
            }
            Err(r) => return r,
        };
        if !events_on(state).await {
            return declared(
                &doc,
                SPEAKERS_LIST_ERR_EVENTS_OFF,
                "Events are turned off in this community.",
            );
        }
        let all = tri!(&doc, ses::speakers_for(ks, &signer).await);
        (all, format!("speakers|mine|{signer}"), true)
    } else {
        let who = match member_partner_or_guest(state, ctx, &doc).await {
            Ok(w) => w,
            Err(r) => return r,
        };
        if !events_on(state).await {
            return declared(
                &doc,
                SPEAKERS_LIST_ERR_EVENTS_OFF,
                "Events are turned off in this community.",
            );
        }
        let id = str_of(&doc.payload, "eventId").unwrap_or_default();
        // Item 2.
        let Some(seen) = tri!(&doc, visible_event(state, &who, id).await) else {
            return not_found(&doc, "event");
        };
        let mut all = Vec::new();
        for s in tri!(&doc, ses::sessions_of(ks, id).await) {
            all.extend(
                tri!(&doc, ses::speakers_of(ks, &s.session_id).await)
                    .into_iter()
                    .filter(|sp| seen.host || sp.state == SpeakerState::Accepted),
            );
        }
        (all, format!("speakers|{id}"), seen.host)
    };
    // Item 4.
    let (items, next) = match page(state, &doc, &binding, &all, 200).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let out: Vec<Value> = items.iter().map(|sp| ses::speaker_wire(sp, host)).collect();
    let mut v = json!({ "items": out });
    if let Some(c) = next {
        v["nextCursor"] = json!(c);
    }
    success_response(&doc, v)
}

// ─── seats ───────────────────────────────────────────────────────────────

/// `sessions/seats/reserve/0.1` (items 1 – 5).
async fn handle_reserve(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    // Item 2: the registrant's own key, or a member portal acting as the member itself.
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<seat_reserve::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            RESERVE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let id = str_of(&doc.payload, "sessionId").unwrap_or_default();
    let Some((seen, s)) = tri!(&doc, session_seen(state, &who, id).await) else {
        return not_found(&doc, "session");
    };
    // Item 1, in the specification's order.
    if seen.ev.roster == Roster::Anonymous {
        return declared(
            &doc,
            RESERVE_ERR_ANONYMOUS_EVENT,
            "An anonymous event's seats are reserved with \
             vtc/events/sessions/seats/anonymous/reserve.",
        );
    }
    let held = match hold_seat(state, &doc, &seen, &s, &RESERVE_CODES).await {
        Ok(h) => h,
        Err(r) => return r,
    };
    drop(_guard);
    // Item 5: by the session's reference alone.
    if !held {
        tri!(
            &doc,
            audit(
                state,
                &who.did,
                session_change(&s.event_id, &s.session_id, "seat.reserved")
            )
            .await
        );
    }
    // Item 4.
    let out = tri!(&doc, reader_wire(state, &seen, &s, Some(&who.did)).await);
    success_response(&doc, json!({ "session": out, "changed": !held }))
}

/// `sessions/seats/release/0.1` (items 1 – 3).
async fn handle_release(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<seat_release::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            RELEASE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let id = str_of(&doc.payload, "sessionId").unwrap_or_default();
    let Some((seen, s)) = tri!(&doc, session_seen(state, &who, id).await) else {
        return not_found(&doc, "session");
    };
    // Item 1.
    if seen.ev.roster == Roster::Anonymous {
        return declared(
            &doc,
            RELEASE_ERR_ANONYMOUS_EVENT,
            "An anonymous event's seats are released with \
             vtc/events/sessions/seats/anonymous/release.",
        );
    }
    // Item 2.
    let released = match &seen.own {
        Some(reg) => tri!(
            &doc,
            ses::release_seat(&state.events_ks, &s.session_id, &reg.registration_id).await
        ),
        None => false,
    };
    drop(_guard);
    // Item 3.
    if released {
        tri!(
            &doc,
            audit(
                state,
                &who.did,
                session_change(&s.event_id, &s.session_id, "seat.released")
            )
            .await
        );
    }
    let out = tri!(&doc, reader_wire(state, &seen, &s, Some(&who.did)).await);
    success_response(&doc, json!({ "session": out, "changed": released }))
}

/// The codes the seat rules answer with, per task (VTI-EVT-308).
struct SeatCodes {
    not_going: &'static str,
    session_cancelled: &'static str,
    no_seats: &'static str,
    session_full: &'static str,
    session_ended: &'static str,
    seat_overlap: &'static str,
}

const RESERVE_CODES: SeatCodes = SeatCodes {
    not_going: RESERVE_ERR_NOT_GOING,
    session_cancelled: RESERVE_ERR_SESSION_CANCELLED,
    no_seats: RESERVE_ERR_NO_SEATS,
    session_full: RESERVE_ERR_SESSION_FULL,
    session_ended: RESERVE_ERR_SESSION_ENDED,
    seat_overlap: RESERVE_ERR_SEAT_OVERLAP,
};

/// Hold a seat in `s` for `seen.own` (VTI-EVT-308), under the events write lock the caller
/// holds: one per registration per session, refused when the registration is not `going`, the
/// session or its event is cancelled, the session has no capacity, is full or has ended, or
/// overlaps a session the registration already holds a seat in. `Ok(true)`: it was held
/// already (`changed: false`).
async fn hold_seat(
    state: &AppState,
    doc: &Doc,
    seen: &Seen,
    s: &Session,
    codes: &SeatCodes,
) -> Result<bool, TrustTaskOutcome> {
    let fail = |e: AppError| super::event_reject(doc, &e);
    let Some(reg) = seen.own.as_ref().filter(|r| r.status == RegStatus::Going) else {
        return Err(declared(
            doc,
            codes.not_going,
            "A seat is reserved for a registration that is going to the event.",
        ));
    };
    if s.status == Status::Cancelled || seen.ev.status == Lifecycle::Cancelled {
        return Err(declared(
            doc,
            codes.session_cancelled,
            "The session, or its event, is cancelled.",
        ));
    }
    let Some(capacity) = s.capacity else {
        return Err(declared(
            doc,
            codes.no_seats,
            "This session has no seats: anyone going to the event may come.",
        ));
    };
    let ks = &state.events_ks;
    let seats = ses::seats_of(ks, &s.session_id).await.map_err(fail)?;
    if seats
        .iter()
        .any(|x| x.registration_id == reg.registration_id)
    {
        return Ok(true);
    }
    if seats.len() >= capacity as usize {
        return Err(declared(doc, codes.session_full, "Every seat is held."));
    }
    let now = SystemTime::now();
    if s.interval(&seen.ev).is_some_and(|(_, end)| end <= now) {
        return Err(declared(doc, codes.session_ended, "The session has ended."));
    }
    for other in ses::seats_held_by(ks, &reg.registration_id)
        .await
        .map_err(fail)?
    {
        if let Some(o) = ses::get_session(ks, &other.session_id)
            .await
            .map_err(fail)?
            && o.session_id != s.session_id
            && o.status == Status::Scheduled
            && o.overlaps(s)
        {
            return Err(declared_with(
                doc,
                codes.seat_overlap,
                "Your registration already holds a seat in a session at the same time.",
                json!({ "sessionId": o.session_id }),
            ));
        }
    }
    // Under the write lock, so the last seat goes to one registration.
    ses::put_seat(
        ks,
        &Seat {
            session_id: s.session_id.clone(),
            registration_id: reg.registration_id.clone(),
            reserved_at: now,
        },
    )
    .await
    .map_err(fail)?;
    Ok(false)
}

// ─── anonymous seats (VTI-EVT-309) ───────────────────────────────────────

/// Seats on an event whose roster is `anonymous` (`sessions/seats/anonymous/*`, VTI-EVT-309):
/// asked for by a fresh attestation whose tag a registration holds, in a document signed by a
/// key made for it alone (VTI-EVT-213 – 215). Built with `vetting-pcs`, served only under
/// `[events] anonymous`, as anonymous registration is.
#[cfg(feature = "vetting-pcs")]
pub(crate) mod anonymous_seats {
    use super::super::anonymous::{AttCodes, checked_attestation};
    use super::*;
    use crate::community_events::anonymity as anon;
    use vti_specs::vtc::events::sessions::seats::anonymous::{
        release::v0_1 as anon_release, reserve::v0_1 as anon_reserve,
    };

    // The file's `tri!`, one module further down.
    macro_rules! tri {
        ($doc:expr, $e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return super::super::event_reject($doc, &e),
            }
        };
    }

    codes! {
        SEAT_ANON_RESERVE_ERR_EVENTS_OFF = anon_reserve::EVENTS_OFF;
        SEAT_ANON_RESERVE_ERR_NOT_FOUND = anon_reserve::NOT_FOUND;
        SEAT_ANON_RESERVE_ERR_NOT_ANONYMOUS = anon_reserve::NOT_ANONYMOUS;
        SEAT_ANON_RESERVE_ERR_ATTESTATION_INVALID = anon_reserve::ATTESTATION_INVALID;
        SEAT_ANON_RESERVE_ERR_CLASS_NOT_IN_AUDIENCE = anon_reserve::CLASS_NOT_IN_AUDIENCE;
        SEAT_ANON_RESERVE_ERR_ATTESTATION_REPLAYED = anon_reserve::ATTESTATION_REPLAYED;
        SEAT_ANON_RESERVE_ERR_SIGNER_KNOWN = anon_reserve::SIGNER_KNOWN;
        SEAT_ANON_RESERVE_ERR_NOT_GOING = anon_reserve::NOT_GOING;
        SEAT_ANON_RESERVE_ERR_SESSION_CANCELLED = anon_reserve::SESSION_CANCELLED;
        SEAT_ANON_RESERVE_ERR_NO_SEATS = anon_reserve::NO_SEATS;
        SEAT_ANON_RESERVE_ERR_SESSION_FULL = anon_reserve::SESSION_FULL;
        SEAT_ANON_RESERVE_ERR_SEAT_OVERLAP = anon_reserve::SEAT_OVERLAP;
        SEAT_ANON_RESERVE_ERR_SESSION_ENDED = anon_reserve::SESSION_ENDED;
        SEAT_ANON_RELEASE_ERR_EVENTS_OFF = anon_release::EVENTS_OFF;
        SEAT_ANON_RELEASE_ERR_NOT_FOUND = anon_release::NOT_FOUND;
        SEAT_ANON_RELEASE_ERR_NOT_ANONYMOUS = anon_release::NOT_ANONYMOUS;
        SEAT_ANON_RELEASE_ERR_ATTESTATION_INVALID = anon_release::ATTESTATION_INVALID;
        SEAT_ANON_RELEASE_ERR_CLASS_NOT_IN_AUDIENCE = anon_release::CLASS_NOT_IN_AUDIENCE;
        SEAT_ANON_RELEASE_ERR_ATTESTATION_REPLAYED = anon_release::ATTESTATION_REPLAYED;
        SEAT_ANON_RELEASE_ERR_SIGNER_KNOWN = anon_release::SIGNER_KNOWN;
    }

    const ANON_RESERVE_CODES: SeatCodes = SeatCodes {
        not_going: SEAT_ANON_RESERVE_ERR_NOT_GOING,
        session_cancelled: SEAT_ANON_RESERVE_ERR_SESSION_CANCELLED,
        no_seats: SEAT_ANON_RESERVE_ERR_NO_SEATS,
        session_full: SEAT_ANON_RESERVE_ERR_SESSION_FULL,
        session_ended: SEAT_ANON_RESERVE_ERR_SESSION_ENDED,
        seat_overlap: SEAT_ANON_RESERVE_ERR_SEAT_OVERLAP,
    };
    const RESERVE_ATT: AttCodes = AttCodes {
        invalid: SEAT_ANON_RESERVE_ERR_ATTESTATION_INVALID,
        class_not_in_audience: SEAT_ANON_RESERVE_ERR_CLASS_NOT_IN_AUDIENCE,
        replayed: SEAT_ANON_RESERVE_ERR_ATTESTATION_REPLAYED,
    };
    const RELEASE_ATT: AttCodes = AttCodes {
        invalid: SEAT_ANON_RELEASE_ERR_ATTESTATION_INVALID,
        class_not_in_audience: SEAT_ANON_RELEASE_ERR_CLASS_NOT_IN_AUDIENCE,
        replayed: SEAT_ANON_RELEASE_ERR_ATTESTATION_REPLAYED,
    };

    /// The door codes of one anonymous seat task.
    struct Door {
        events_off: &'static str,
        not_found: &'static str,
        not_anonymous: &'static str,
    }

    const RESERVE_DOOR: Door = Door {
        events_off: SEAT_ANON_RESERVE_ERR_EVENTS_OFF,
        not_found: SEAT_ANON_RESERVE_ERR_NOT_FOUND,
        not_anonymous: SEAT_ANON_RESERVE_ERR_NOT_ANONYMOUS,
    };
    const RELEASE_DOOR: Door = Door {
        events_off: SEAT_ANON_RELEASE_ERR_EVENTS_OFF,
        not_found: SEAT_ANON_RELEASE_ERR_NOT_FOUND,
        not_anonymous: SEAT_ANON_RELEASE_ERR_NOT_ANONYMOUS,
    };

    pub(in super::super) fn register(routes: Routes) -> Routes {
        let routes = on!(routes, anon_reserve::Payload => |state, ctx, doc| handle_anon_reserve(state, ctx, doc));
        on!(routes, anon_release::Payload => |state, ctx, doc| handle_anon_release(state, ctx, doc))
    }

    /// The document's signer: a key made for it alone. A key the community knows as an
    /// access-control entry's, or a member portal's delegated key, would name a party, so both
    /// are refused `signerKnown` (VTI-EVT-214).
    async fn one_time_signer(
        state: &AppState,
        ctx: &JoinAuthCtx,
        doc: &Doc,
        known: &str,
    ) -> Result<String, TrustTaskOutcome> {
        let Some(signer) = ctx.verified_signer.clone() else {
            return Err(denied(
                doc,
                "sign this document with a key made for it alone",
            ));
        };
        let portal = crate::member_portal::delegation::member_for(
            &state.member_sessions_ks,
            &signer,
            &doc.type_uri.to_string(),
        )
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
        let entry = crate::acl::get_acl_entry(&state.acl_ks, &signer)
            .await
            .map_err(|e| app_error_to_reject(doc, &e))?;
        if portal.is_some() || entry.is_some() {
            return Err(declared(
                doc,
                known,
                "An anonymous seat is asked for by a key made for the document alone, never one \
                 this community knows.",
            ));
        }
        Ok(signer)
    }

    /// The session `doc` names and its anonymous event, published or cancelled (item 1).
    async fn anonymous_session(
        state: &AppState,
        doc: &Doc,
        door: &Door,
    ) -> Result<(Seen, Session), TrustTaskOutcome> {
        let (enabled, anonymous) = {
            let c = state.config.read().await;
            (c.events.enabled, c.events.anonymous)
        };
        if !enabled {
            return Err(declared(
                doc,
                door.events_off,
                "Events are turned off in this community.",
            ));
        }
        let gone = || {
            declared(
                doc,
                door.not_found,
                "No session of an event you may see has this identifier.",
            )
        };
        // Anonymous registration not running here: no anonymous event is reachable.
        if !anonymous {
            return Err(gone());
        }
        let fail = |e: AppError| super::super::event_reject(doc, &e);
        let ks = &state.events_ks;
        let id = str_of(&doc.payload, "sessionId").unwrap_or_default();
        let Some(s) = ses::get_session(ks, id).await.map_err(fail)? else {
            return Err(gone());
        };
        let Some(ev) = ce::get_event(ks, &s.event_id)
            .await
            .map_err(fail)?
            .filter(|e| e.status != Lifecycle::Draft)
        else {
            return Err(gone());
        };
        if ev.roster != Roster::Anonymous {
            return Err(declared(
                doc,
                door.not_anonymous,
                "This session's event is not anonymous: use vtc/events/sessions/seats/reserve or \
                 release.",
            ));
        }
        let cal = ce::get_calendar(ks, &ev.calendar_id).await.map_err(fail)?;
        Ok((
            Seen {
                ev,
                cal,
                host: false,
                own: None,
            },
            s,
        ))
    }

    /// The registration to `event` that holds `tag` (VTI-EVT-213), whatever its status.
    async fn registration_of_tag(
        state: &AppState,
        event: &str,
        tag: &str,
    ) -> Result<Option<ce::Registration>, AppError> {
        let key = anon::anonymous_key(tag);
        Ok(ce::registrations_of(&state.events_ks, event)
            .await?
            .into_iter()
            .find(|r| r.entry_id == key))
    }

    /// `sessions/seats/anonymous/reserve/0.1` (items 1 – 5).
    async fn handle_anon_reserve(
        state: &AppState,
        ctx: &JoinAuthCtx,
        doc: Doc,
    ) -> TrustTaskOutcome {
        let signer =
            match one_time_signer(state, ctx, &doc, SEAT_ANON_RESERVE_ERR_SIGNER_KNOWN).await {
                Ok(s) => s,
                Err(r) => return r,
            };
        if let Err(r) = parse_spec_payload::<anon_reserve::Payload>(&doc) {
            return r;
        }
        // Item 1.
        let (mut seen, s) = match anonymous_session(state, &doc, &RESERVE_DOOR).await {
            Ok(x) => x,
            Err(r) => return r,
        };
        let _guard = ce::WRITE_LOCK.lock().await;
        // Item 2: before anything about the registrations is read.
        let att =
            match checked_attestation(state, &doc, &signer, &seen.ev, None, &RESERVE_ATT).await {
                Ok(a) => a,
                Err(r) => return r,
            };
        // Item 3: the registration the tag holds.
        seen.own = tri!(
            &doc,
            registration_of_tag(state, &seen.ev.event_id, att.tag()).await
        );
        let held = match hold_seat(state, &doc, &seen, &s, &ANON_RESERVE_CODES).await {
            Ok(h) => h,
            Err(r) => return r,
        };
        drop(_guard);
        // Item 5: by the session's reference alone, never the tag.
        if !held {
            tri!(
                &doc,
                audit(
                    state,
                    &signer,
                    session_change(&s.event_id, &s.session_id, "seat.reserved")
                )
                .await
            );
        }
        // Item 4: the answer shows the tag's own seat, never the tag.
        let out = tri!(&doc, reader_wire(state, &seen, &s, None).await);
        success_response(&doc, json!({ "session": out, "changed": !held }))
    }

    /// `sessions/seats/anonymous/release/0.1` (items 1 – 5).
    async fn handle_anon_release(
        state: &AppState,
        ctx: &JoinAuthCtx,
        doc: Doc,
    ) -> TrustTaskOutcome {
        let signer =
            match one_time_signer(state, ctx, &doc, SEAT_ANON_RELEASE_ERR_SIGNER_KNOWN).await {
                Ok(s) => s,
                Err(r) => return r,
            };
        if let Err(r) = parse_spec_payload::<anon_release::Payload>(&doc) {
            return r;
        }
        // Item 1.
        let (mut seen, s) = match anonymous_session(state, &doc, &RELEASE_DOOR).await {
            Ok(x) => x,
            Err(r) => return r,
        };
        let _guard = ce::WRITE_LOCK.lock().await;
        // Item 2.
        let att =
            match checked_attestation(state, &doc, &signer, &seen.ev, None, &RELEASE_ATT).await {
                Ok(a) => a,
                Err(r) => return r,
            };
        seen.own = tri!(
            &doc,
            registration_of_tag(state, &seen.ev.event_id, att.tag()).await
        );
        // Item 3: whatever the registration's status; none held is `changed: false`.
        let released = match &seen.own {
            Some(reg) => tri!(
                &doc,
                ses::release_seat(&state.events_ks, &s.session_id, &reg.registration_id).await
            ),
            None => false,
        };
        drop(_guard);
        // Item 5.
        if released {
            tri!(
                &doc,
                audit(
                    state,
                    &signer,
                    session_change(&s.event_id, &s.session_id, "seat.released")
                )
                .await
            );
        }
        let out = tri!(&doc, reader_wire(state, &seen, &s, None).await);
        success_response(&doc, json!({ "session": out, "changed": released }))
    }
}
