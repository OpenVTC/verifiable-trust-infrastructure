//! An event's programme (`vtc/events/sessions/*`, `vtc/events/speakers/*`, VTI-EVT-300 – 312):
//! sessions within one event, the parties asked to speak at them, and the seats of a session
//! whose room is limited.
//!
//! Every declared refusal of the programme's tasks — and `vtc/events/update:sessionOutsideEvent`
//! — is driven here and asserted by its code (the error-code census names these tests).

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::acl::{
    AdminAuthority, AdminRole, Capability, CapabilityGrant, CapabilityScope, store_acl_entry,
};
use vtc_service::clock;
use vtc_service::community_events::{self as ce, sessions as ses};
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, payload};
use crate::community_events_meetings::{community, going, member};

use vti_specs::vtc::events as e;

macro_rules! code {
    ($name:ident = $($seg:ident)::+) => {
        const $name: &str = e::$($seg)::+.code;
    };
}

code!(CREATE_ERR_EVENTS_OFF = sessions::create::v0_1::error_codes::EVENTS_OFF);
code!(CREATE_ERR_EVENT_CANCELLED = sessions::create::v0_1::error_codes::EVENT_CANCELLED);
code!(CREATE_ERR_SERIES_UNSUPPORTED = sessions::create::v0_1::error_codes::SERIES_UNSUPPORTED);
code!(CREATE_ERR_TOO_MANY_SESSIONS = sessions::create::v0_1::error_codes::TOO_MANY_SESSIONS);
code!(CREATE_ERR_OUTSIDE_EVENT = sessions::create::v0_1::error_codes::OUTSIDE_EVENT);
code!(
    CREATE_ERR_RESOURCE_BOOKING_UNKNOWN =
        sessions::create::v0_1::error_codes::RESOURCE_BOOKING_UNKNOWN
);
code!(CREATE_ERR_ROOM_TAKEN = sessions::create::v0_1::error_codes::ROOM_TAKEN);
code!(
    CREATE_ERR_CAPACITY_EXCEEDS_ROOM = sessions::create::v0_1::error_codes::CAPACITY_EXCEEDS_ROOM
);
code!(CREATE_ERR_ATTACHMENT_UNKNOWN = sessions::create::v0_1::error_codes::ATTACHMENT_UNKNOWN);
code!(UPDATE_ERR_EVENTS_OFF = sessions::update::v0_1::error_codes::EVENTS_OFF);
code!(UPDATE_ERR_EVENT_CANCELLED = sessions::update::v0_1::error_codes::EVENT_CANCELLED);
code!(UPDATE_ERR_SESSION_CANCELLED = sessions::update::v0_1::error_codes::SESSION_CANCELLED);
code!(UPDATE_ERR_CLEAR_CONFLICT = sessions::update::v0_1::error_codes::CLEAR_CONFLICT);
code!(UPDATE_ERR_CAPACITY_BELOW_SEATS = sessions::update::v0_1::error_codes::CAPACITY_BELOW_SEATS);
code!(UPDATE_ERR_OUTSIDE_EVENT = sessions::update::v0_1::error_codes::OUTSIDE_EVENT);
code!(
    UPDATE_ERR_RESOURCE_BOOKING_UNKNOWN =
        sessions::update::v0_1::error_codes::RESOURCE_BOOKING_UNKNOWN
);
code!(UPDATE_ERR_ROOM_TAKEN = sessions::update::v0_1::error_codes::ROOM_TAKEN);
code!(
    UPDATE_ERR_CAPACITY_EXCEEDS_ROOM = sessions::update::v0_1::error_codes::CAPACITY_EXCEEDS_ROOM
);
code!(UPDATE_ERR_ATTACHMENT_UNKNOWN = sessions::update::v0_1::error_codes::ATTACHMENT_UNKNOWN);
code!(REMOVE_ERR_EVENTS_OFF = sessions::remove::v0_1::error_codes::EVENTS_OFF);
code!(REMOVE_ERR_SESSION_CANCELLED = sessions::remove::v0_1::error_codes::SESSION_CANCELLED);
code!(LIST_ERR_EVENTS_OFF = sessions::list::v0_1::error_codes::EVENTS_OFF);
code!(SHOW_ERR_EVENTS_OFF = sessions::show::v0_1::error_codes::EVENTS_OFF);
code!(APPOINT_ERR_EVENTS_OFF = speakers::appoint::v0_1::error_codes::EVENTS_OFF);
code!(APPOINT_ERR_SESSION_CANCELLED = speakers::appoint::v0_1::error_codes::SESSION_CANCELLED);
code!(APPOINT_ERR_ALREADY_ASKED = speakers::appoint::v0_1::error_codes::ALREADY_ASKED);
code!(APPOINT_ERR_TOO_MANY_SPEAKERS = speakers::appoint::v0_1::error_codes::TOO_MANY_SPEAKERS);
code!(ACCEPT_ERR_EVENTS_OFF = speakers::accept::v0_1::error_codes::EVENTS_OFF);
code!(ACCEPT_ERR_SESSION_CANCELLED = speakers::accept::v0_1::error_codes::SESSION_CANCELLED);
code!(DECLINE_ERR_EVENTS_OFF = speakers::decline::v0_1::error_codes::EVENTS_OFF);
code!(SPEAKERS_REMOVE_ERR_EVENTS_OFF = speakers::remove::v0_1::error_codes::EVENTS_OFF);
code!(SPEAKERS_LIST_ERR_EVENTS_OFF = speakers::list::v0_1::error_codes::EVENTS_OFF);
code!(RESERVE_ERR_EVENTS_OFF = sessions::seats::reserve::v0_1::error_codes::EVENTS_OFF);
code!(RESERVE_ERR_ANONYMOUS_EVENT = sessions::seats::reserve::v0_1::error_codes::ANONYMOUS_EVENT);
code!(RESERVE_ERR_NOT_GOING = sessions::seats::reserve::v0_1::error_codes::NOT_GOING);
code!(
    RESERVE_ERR_SESSION_CANCELLED = sessions::seats::reserve::v0_1::error_codes::SESSION_CANCELLED
);
code!(RESERVE_ERR_NO_SEATS = sessions::seats::reserve::v0_1::error_codes::NO_SEATS);
code!(RESERVE_ERR_SESSION_FULL = sessions::seats::reserve::v0_1::error_codes::SESSION_FULL);
code!(RESERVE_ERR_SEAT_OVERLAP = sessions::seats::reserve::v0_1::error_codes::SEAT_OVERLAP);
code!(RESERVE_ERR_SESSION_ENDED = sessions::seats::reserve::v0_1::error_codes::SESSION_ENDED);
code!(RELEASE_ERR_EVENTS_OFF = sessions::seats::release::v0_1::error_codes::EVENTS_OFF);
code!(RELEASE_ERR_ANONYMOUS_EVENT = sessions::seats::release::v0_1::error_codes::ANONYMOUS_EVENT);
code!(EV_UPDATE_ERR_SESSION_OUTSIDE_EVENT = update::v0_4::error_codes::SESSION_OUTSIDE_EVENT);
code!(EV_UPDATE_ERR_RECURRENCE_INVALID = update::v0_4::error_codes::RECURRENCE_INVALID);

const SPEC: &str = "https://trusttasks.org/spec/";
const SESSION: &str = "ses_NoSuchSessionAnywhere0001";
const SPEAKER: &str = "spk_NoSuchSpeakerAnywhere0001";
const EVENT: &str = "evt_NoSuchEventAnywhere0001";

fn uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" => "0.4",
        "registrations/register" | "registrations/withdraw" => "0.3",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn local(t: SystemTime) -> String {
    clock::local_secs(t)
}

/// A day's event, `days` from now, published when `publish`: the programme's frame.
async fn day(tv: &TestVtc, host: &Party, days: i64, publish: bool, extra: Value) -> String {
    let start = clock::start_of_day(clock::utc_day(clock::shift_days(SystemTime::now(), days)))
        + clock::hours(9);
    let mut body = json!({
        "title": "Summit",
        "when": { "start": local(start), "timeZone": "Etc/UTC", "duration": "PT8H" },
        "roster": "visible",
        "registration": { "mode": "open" },
    });
    for (k, v) in extra.as_object().into_iter().flatten() {
        body[k] = v.clone();
    }
    let (status, doc) = call(tv, host, &uri("create"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let id = payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    if publish {
        let (status, doc) = call(tv, host, &uri("publish"), json!({ "eventId": id })).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
    id
}

async fn add(tv: &TestVtc, host: &Party, ev: &str, body: Value) -> Value {
    let mut b = json!({ "eventId": ev, "title": "Keynote", "startsAfterMinutes": 0,
                        "durationMinutes": 60 });
    for (k, v) in body.as_object().into_iter().flatten() {
        b[k] = v.clone();
    }
    call(tv, host, &uri("sessions/create"), b).await.1
}

async fn session(tv: &TestVtc, host: &Party, ev: &str, body: Value) -> String {
    let doc = add(tv, host, ev, body).await;
    payload(&doc)["session"]["sessionId"]
        .as_str()
        .unwrap_or_else(|| panic!("no session: {doc}"))
        .to_string()
}

/// `who` reads one session; it must answer.
async fn show(tv: &TestVtc, who: &Party, id: &str) -> Value {
    let (status, doc) = call(tv, who, &uri("sessions/show"), json!({ "sessionId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["session"].clone()
}

/// `who` asks for a seat in session `s`; the answer.
async fn reserve(tv: &TestVtc, who: &Party, s: &str) -> Value {
    call(
        tv,
        who,
        &uri("sessions/seats/reserve"),
        json!({ "sessionId": s }),
    )
    .await
    .1
}

async fn events_off(tv: &TestVtc) {
    tv.state.config.write().await.events.enabled = false;
}

async fn event_of(tv: &TestVtc, id: &str) -> ce::EventRecord {
    ce::get_event(&tv.state.events_ks, id)
        .await
        .unwrap()
        .unwrap()
}

// ─── VTI-EVT-300 ─────────────────────────────────────────────────────────

/// VTI-EVT-300: only the event's hosts keep its programme; a series and a cancelled event take
/// no sessions; an event holds at most 200.
#[tokio::test]
async fn vti_evt_300_sessions_are_kept_by_hosts_within_one_event() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let ev = day(&tv, &host, 7, true, json!({})).await;

    // A member who is not a host is refused.
    let (status, _) = call(
        &tv,
        &alice,
        &uri("sessions/create"),
        json!({ "eventId": ev, "title": "Mine", "startsAfterMinutes": 0, "durationMinutes": 30 }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);

    // A series takes none.
    let series = day(
        &tv,
        &host,
        8,
        false,
        json!({ "recurrence": { "recurrenceRules": [{ "frequency": "weekly", "count": 3 }] } }),
    )
    .await;
    let doc = add(&tv, &host, &series, json!({})).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_SERIES_UNSUPPORTED, "{doc}");

    // 200 is the most.
    let ks = &tv.state.events_ks;
    let now = SystemTime::now();
    for i in 0..200u32 {
        ses::put_session(
            ks,
            &ses::Session {
                session_id: ses::new_session_id(),
                event_id: ev.clone(),
                title: format!("Talk {i}"),
                description: None,
                track: None,
                starts_after_minutes: 0,
                duration_minutes: 5,
                place_summary: None,
                access: None,
                capacity: None,
                resource_booking_id: None,
                attachment_ids: Vec::new(),
                status: ses::Status::Scheduled,
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .unwrap();
    }
    let doc = add(&tv, &host, &ev, json!({})).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_TOO_MANY_SESSIONS, "{doc}");

    // A cancelled event takes none.
    let other = day(&tv, &host, 9, true, json!({})).await;
    let (status, doc) = call(&tv, &host, &uri("cancel"), json!({ "eventId": other })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let doc = add(&tv, &host, &other, json!({})).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_EVENT_CANCELLED, "{doc}");
}

/// VTI-EVT-007: every programme task answers `eventsOff` when the community turned events off.
#[tokio::test]
async fn vti_evt_300_every_programme_task_answers_events_off() {
    let tv = community().await;
    let host = admin(&tv).await;
    events_off(&tv).await;
    let cases: [(&str, Value, &str); 12] = [
        (
            "sessions/create",
            json!({ "eventId": EVENT, "title": "K", "startsAfterMinutes": 0, "durationMinutes": 30 }),
            CREATE_ERR_EVENTS_OFF,
        ),
        (
            "sessions/update",
            json!({ "sessionId": SESSION, "title": "K" }),
            UPDATE_ERR_EVENTS_OFF,
        ),
        (
            "sessions/remove",
            json!({ "sessionId": SESSION }),
            REMOVE_ERR_EVENTS_OFF,
        ),
        (
            "sessions/list",
            json!({ "eventId": EVENT }),
            LIST_ERR_EVENTS_OFF,
        ),
        (
            "sessions/show",
            json!({ "sessionId": SESSION }),
            SHOW_ERR_EVENTS_OFF,
        ),
        (
            "speakers/appoint",
            json!({ "sessionId": SESSION, "identifier": "did:key:zNobody" }),
            APPOINT_ERR_EVENTS_OFF,
        ),
        (
            "speakers/accept",
            json!({ "speakerId": SPEAKER, "displayName": "Ada" }),
            ACCEPT_ERR_EVENTS_OFF,
        ),
        (
            "speakers/decline",
            json!({ "speakerId": SPEAKER }),
            DECLINE_ERR_EVENTS_OFF,
        ),
        (
            "speakers/remove",
            json!({ "speakerId": SPEAKER }),
            SPEAKERS_REMOVE_ERR_EVENTS_OFF,
        ),
        (
            "speakers/list",
            json!({ "eventId": EVENT }),
            SPEAKERS_LIST_ERR_EVENTS_OFF,
        ),
        (
            "sessions/seats/reserve",
            json!({ "sessionId": SESSION }),
            RESERVE_ERR_EVENTS_OFF,
        ),
        (
            "sessions/seats/release",
            json!({ "sessionId": SESSION }),
            RELEASE_ERR_EVENTS_OFF,
        ),
    ];
    for (task, body, code) in cases {
        let (_, doc) = call(&tv, &host, &uri(task), body).await;
        assert_eq!(tt_error_code(&doc), code, "{task}: {doc}");
    }
}

/// VTI-EVT-023: a session, request or event nothing the signer may see carries answers each
/// task's declared `notFound`.
#[tokio::test]
async fn vti_evt_302_the_programme_tasks_answer_their_declared_not_found() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let cases: [(&str, Value, &Party, &str); 12] = [
        (
            "sessions/create",
            json!({ "eventId": EVENT, "title": "K", "startsAfterMinutes": 0, "durationMinutes": 30 }),
            &host,
            e::sessions::create::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "sessions/update",
            json!({ "sessionId": SESSION, "title": "K" }),
            &host,
            e::sessions::update::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "sessions/remove",
            json!({ "sessionId": SESSION }),
            &host,
            e::sessions::remove::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "sessions/list",
            json!({ "eventId": EVENT }),
            &alice,
            e::sessions::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "sessions/show",
            json!({ "sessionId": SESSION }),
            &alice,
            e::sessions::show::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "speakers/appoint",
            json!({ "sessionId": SESSION, "identifier": "did:key:zNobody" }),
            &host,
            e::speakers::appoint::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "speakers/accept",
            json!({ "speakerId": SPEAKER, "displayName": "Ada" }),
            &alice,
            e::speakers::accept::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "speakers/decline",
            json!({ "speakerId": SPEAKER }),
            &alice,
            e::speakers::decline::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "speakers/remove",
            json!({ "speakerId": SPEAKER }),
            &host,
            e::speakers::remove::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "speakers/list",
            json!({ "eventId": EVENT }),
            &alice,
            e::speakers::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "sessions/seats/reserve",
            json!({ "sessionId": SESSION }),
            &alice,
            e::sessions::seats::reserve::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "sessions/seats/release",
            json!({ "sessionId": SESSION }),
            &alice,
            e::sessions::seats::release::v0_1::error_codes::NOT_FOUND.code,
        ),
    ];
    for (task, body, who, code) in cases {
        let (_, doc) = call(&tv, who, &uri(task), body).await;
        assert_eq!(tt_error_code(&doc), code, "{task}: {doc}");
    }
}

// ─── VTI-EVT-301 ─────────────────────────────────────────────────────────

/// VTI-EVT-301: a session lies within its event, moves with it, and keeps the event from
/// shrinking past it or becoming a series.
#[tokio::test]
async fn vti_evt_301_a_session_lies_within_its_event_and_moves_with_it() {
    let tv = community().await;
    let host = admin(&tv).await;
    let ev = day(&tv, &host, 7, false, json!({})).await;

    // Eight hours: 7h30 + 60 minutes runs past the end.
    let doc = add(&tv, &host, &ev, json!({ "startsAfterMinutes": 450 })).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_OUTSIDE_EVENT, "{doc}");
    let id = session(&tv, &host, &ev, json!({ "startsAfterMinutes": 360 })).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/update"),
        json!({ "sessionId": id, "durationMinutes": 180 }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_OUTSIDE_EVENT, "{doc}");

    // The event may not shrink past it, nor become a series.
    let start = event_of(&tv, &ev).await.when.start;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("update"),
        json!({ "eventId": ev, "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT6H" } }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        EV_UPDATE_ERR_SESSION_OUTSIDE_EVENT,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &host,
        &uri("update"),
        json!({ "eventId": ev, "recurrence": { "recurrenceRules": [{ "frequency": "weekly", "count": 3 }] } }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        EV_UPDATE_ERR_RECURRENCE_INVALID,
        "{doc}"
    );

    // A day later, the session is a day later.
    let before = payload(
        &call(
            &tv,
            &host,
            &uri("sessions/show"),
            json!({ "sessionId": id }),
        )
        .await
        .1,
    )["session"]["startsAt"]
        .as_str()
        .unwrap()
        .to_string();
    let later =
        clock::format_local(clock::parse_local(&start).unwrap() + jiff::Span::new().days(1));
    let (status, doc) = call(
        &tv,
        &host,
        &uri("update"),
        json!({ "eventId": ev, "when": { "start": later, "timeZone": "Etc/UTC", "duration": "PT8H" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let after = payload(
        &call(
            &tv,
            &host,
            &uri("sessions/show"),
            json!({ "sessionId": id }),
        )
        .await
        .1,
    )["session"]["startsAt"]
        .as_str()
        .unwrap()
        .to_string();
    let b = affinidi_time::parse_rfc3339(&before).unwrap();
    let a = affinidi_time::parse_rfc3339(&after).unwrap();
    assert_eq!(clock::since(a, b), clock::days(1));
}

// ─── VTI-EVT-302, 303 ────────────────────────────────────────────────────

/// VTI-EVT-302: the programme is shown to whoever sees the event, a draft's to its hosts alone;
/// a session's access details reach a registrant going (holding a seat where it has seats) and
/// nobody else.
#[tokio::test]
async fn vti_evt_302_access_reaches_going_registrants() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let ben = member(&tv).await;
    let draft = day(&tv, &host, 7, false, json!({})).await;
    session(&tv, &host, &draft, json!({})).await;
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("sessions/list"),
        json!({ "eventId": draft }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        "vtc/events/sessions/list:notFound",
        "{doc}"
    );

    let ev = day(&tv, &host, 7, true, json!({})).await;
    let link = json!({ "notes": "Room B, second floor" });
    let open = session(&tv, &host, &ev, json!({ "title": "Talk", "access": link })).await;
    let seated = session(
        &tv,
        &host,
        &ev,
        json!({ "title": "Workshop", "startsAfterMinutes": 120, "access": link, "capacity": 5 }),
    )
    .await;
    going(&tv, &alice, &ev).await;
    // A registrant going: the session without seats is theirs to reach; the seated one only with
    // a seat.
    assert_eq!(show(&tv, &alice, &open).await["access"], link);
    assert!(show(&tv, &alice, &seated).await.get("access").is_none());
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("sessions/seats/reserve"),
        json!({ "sessionId": seated }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["session"]["access"], link);
    assert_eq!(payload(&doc)["session"]["seats"]["mine"], true);
    // A member who is not registered sees the programme, never where it happens.
    let s = show(&tv, &ben, &open).await;
    assert!(s.get("access").is_none(), "{s}");
    assert!(s.get("resourceBookingId").is_none());
}

/// VTI-EVT-303: removing a draft's session deletes it; removing a published event's cancels it,
/// releases its seats and raises the event's `sequence`; a cancelled session changes no further.
#[tokio::test]
async fn vti_evt_303_removing_a_session() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;

    let draft = day(&tv, &host, 7, false, json!({})).await;
    let d = session(&tv, &host, &draft, json!({})).await;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("sessions/remove"),
        json!({ "sessionId": d }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["deleted"], true);
    assert!(
        ses::get_session(&tv.state.events_ks, &d)
            .await
            .unwrap()
            .is_none()
    );

    let ev = day(&tv, &host, 7, true, json!({})).await;
    let s = session(&tv, &host, &ev, json!({ "capacity": 3 })).await;
    going(&tv, &alice, &ev).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("sessions/seats/reserve"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let seq = event_of(&tv, &ev).await.sequence;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("sessions/remove"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["deleted"], false);
    assert_eq!(payload(&doc)["session"]["status"], "cancelled");
    assert_eq!(event_of(&tv, &ev).await.sequence, seq + 1);
    assert!(
        ses::seats_of(&tv.state.events_ks, &s)
            .await
            .unwrap()
            .is_empty()
    );
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/remove"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), REMOVE_ERR_SESSION_CANCELLED, "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/update"),
        json!({ "sessionId": s, "title": "Again" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_SESSION_CANCELLED, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("sessions/seats/reserve"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), RESERVE_ERR_SESSION_CANCELLED, "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &uri("speakers/appoint"),
        json!({ "sessionId": s, "identifier": "did:key:zSomeone" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), APPOINT_ERR_SESSION_CANCELLED, "{doc}");

    // `clear` may not name what is given; a cancelled event's sessions do not change.
    let t = session(&tv, &host, &ev, json!({ "track": "Main" })).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/update"),
        json!({ "sessionId": t, "track": "Side", "clear": ["track"] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_CLEAR_CONFLICT, "{doc}");
    let (status, doc) = call(&tv, &host, &uri("cancel"), json!({ "eventId": ev })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/update"),
        json!({ "sessionId": t, "title": "Late" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_EVENT_CANCELLED, "{doc}");
}

// ─── VTI-EVT-304 ─────────────────────────────────────────────────────────

/// An active member holding `vtc.resources.manage`.
async fn resource_manager(tv: &TestVtc) -> Party {
    let p = member(tv).await;
    let mut entry = vtc_service::acl::get_acl_entry(&tv.state.acl_ks, &p.did)
        .await
        .unwrap()
        .unwrap();
    entry.admin = AdminAuthority {
        capabilities: CapabilityScope::listed(vec![CapabilityGrant {
            capability: Capability::ResourcesManage,
            resource: None,
            additive: false,
        }])
        .unwrap(),
        ..AdminAuthority::for_role(AdminRole::CommunityAdmin)
    };
    store_acl_entry(&tv.state.acl_ks, &entry).await.unwrap();
    p
}

/// VTI-EVT-304: a session is held in an accepted booking of a resource held for its event, never
/// two at once in one booking nor with more seats than the room; it shows only the event's own
/// attachments.
#[tokio::test]
async fn vti_evt_304_rooms_and_attachments() {
    let tv = community().await;
    let host = admin(&tv).await;
    let boss = resource_manager(&tv).await;
    let ev = day(&tv, &host, 7, false, json!({})).await;

    let days = [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    ];
    let (status, doc) = call(
        &tv,
        &boss,
        &format!("{SPEC}vtc/resources/create/0.2"),
        json!({
            "name": "Room B", "kind": "room", "capacity": 20,
            "availability": { "timeZone": "Etc/UTC", "weekly": days.iter().map(|d| json!({ "day": d, "startTime": "00:00", "endTime": "23:30" })).collect::<Vec<_>>() },
            "maximumLengthMinutes": 720,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let room = payload(&doc)["resource"]["resourceId"]
        .as_str()
        .unwrap()
        .to_string();
    // VTI-RES-020: the host books in a tier the room admits them by — the members'.
    crate::resources::make_member(&tv, &host).await;
    let (status, doc) = call(
        &tv,
        &host,
        &format!("{SPEC}vtc/resources/bookings/book/0.1"),
        json!({ "resourceId": room, "eventId": ev }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let booking = payload(&doc)["booking"]["bookingId"]
        .as_str()
        .unwrap()
        .to_string();

    let doc = add(
        &tv,
        &host,
        &ev,
        json!({ "resourceBookingId": "rbk_NoSuchBookingAnywhere01" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_RESOURCE_BOOKING_UNKNOWN,
        "{doc}"
    );
    let doc = add(
        &tv,
        &host,
        &ev,
        json!({ "resourceBookingId": booking, "capacity": 40 }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_CAPACITY_EXCEEDS_ROOM,
        "{doc}"
    );
    let first = session(&tv, &host, &ev, json!({ "resourceBookingId": booking })).await;
    let doc = add(
        &tv,
        &host,
        &ev,
        json!({ "resourceBookingId": booking, "startsAfterMinutes": 30 }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_ROOM_TAKEN, "{doc}");
    let doc = add(
        &tv,
        &host,
        &ev,
        json!({ "attachmentIds": ["att_NoSuchAttachment000001"] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_ATTACHMENT_UNKNOWN, "{doc}");

    // The same refusals on a change.
    let second = session(&tv, &host, &ev, json!({ "startsAfterMinutes": 90 })).await;
    for (body, code) in [
        (
            json!({ "sessionId": second, "resourceBookingId": "rbk_NoSuchBookingAnywhere01" }),
            UPDATE_ERR_RESOURCE_BOOKING_UNKNOWN,
        ),
        (
            json!({ "sessionId": second, "resourceBookingId": booking, "startsAfterMinutes": 30 }),
            UPDATE_ERR_ROOM_TAKEN,
        ),
        (
            json!({ "sessionId": second, "resourceBookingId": booking, "capacity": 40 }),
            UPDATE_ERR_CAPACITY_EXCEEDS_ROOM,
        ),
        (
            json!({ "sessionId": second, "attachmentIds": ["att_NoSuchAttachment000001"] }),
            UPDATE_ERR_ATTACHMENT_UNKNOWN,
        ),
    ] {
        let (_, doc) = call(&tv, &host, &uri("sessions/update"), body).await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }
    // The booking is shown to the hosts alone.
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/show"),
        json!({ "sessionId": first }),
    )
    .await;
    assert_eq!(payload(&doc)["session"]["resourceBookingId"], booking);
}

// ─── VTI-EVT-305 – 307 ───────────────────────────────────────────────────

/// VTI-EVT-305 – 307: a party is named only after accepting by their own key; an invited request
/// is shown to the hosts and the party alone; a session holds at most ten.
#[tokio::test]
async fn vti_evt_305_speakers_accept_by_their_own_key() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let guest = Party::new();
    let ev = day(&tv, &host, 7, true, json!({})).await;
    let s = session(
        &tv,
        &host,
        &ev,
        json!({ "access": { "notes": "Stage door, ask for Ada" } }),
    )
    .await;

    let (status, doc) = call(
        &tv,
        &host,
        &uri("speakers/appoint"),
        json!({ "sessionId": s, "identifier": guest.did }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let sp = payload(&doc)["speaker"]["speakerId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(payload(&doc)["speaker"]["state"], "invited");
    // VTI-EVT-306: the notification is recorded before it is sent.
    let note = ses::notices::get(&tv.state.events_ks, &sp)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((note.revision, note.withdrawn), (1, false));
    let (_, doc) = call(
        &tv,
        &host,
        &uri("speakers/appoint"),
        json!({ "sessionId": s, "identifier": guest.did }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), APPOINT_ERR_ALREADY_ASKED, "{doc}");

    // Not yet on the programme to anyone else.
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("sessions/show"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(payload(&doc)["session"]["speakers"], json!([]), "{doc}");
    // Another party cannot accept for the guest: answered as no such request.
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("speakers/accept"),
        json!({ "speakerId": sp, "displayName": "Ada" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        "vtc/events/speakers/accept:notFound",
        "{doc}"
    );
    // The guest sees the session it is asked to speak at, and its own request.
    let (status, doc) = call(
        &tv,
        &guest,
        &uri("sessions/show"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["session"]["speakers"][0]["speakerId"], sp);
    let (status, doc) = call(&tv, &guest, &uri("speakers/list"), json!({ "mine": true })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["items"][0]["speakerId"], sp);

    // Accepted by the guest's own key: named, and given the session's access.
    let (status, doc) = call(
        &tv,
        &guest,
        &uri("speakers/accept"),
        json!({ "speakerId": sp, "displayName": "Ada Lovelace" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["changed"], true);
    // The notification lapsed on the party's own answer.
    assert!(
        ses::notices::get(&tv.state.events_ks, &sp)
            .await
            .unwrap()
            .is_none()
    );
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("sessions/show"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(
        payload(&doc)["session"]["speakers"][0]["displayName"],
        "Ada Lovelace"
    );
    let (_, doc) = call(
        &tv,
        &guest,
        &uri("sessions/show"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(
        payload(&doc)["session"]["access"]["notes"],
        "Stage door, ask for Ada"
    );
    // VTI-EVT-307: speaking confers nothing — the guest keeps no programme.
    let (status, _) = call(
        &tv,
        &guest,
        &uri("sessions/update"),
        json!({ "sessionId": s, "title": "Mine now" }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);

    // Decline ends it, and takes the name off the programme.
    let (status, doc) = call(
        &tv,
        &guest,
        &uri("speakers/decline"),
        json!({ "speakerId": sp }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("sessions/show"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(payload(&doc)["session"]["speakers"], json!([]));

    // Ten requests at most.
    for i in 0..10 {
        let (status, doc) = call(
            &tv,
            &host,
            &uri("speakers/appoint"),
            json!({ "sessionId": s, "identifier": format!("did:key:zSpeaker{i}") }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
    let (_, doc) = call(
        &tv,
        &host,
        &uri("speakers/appoint"),
        json!({ "sessionId": s, "identifier": "did:key:zEleventh" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), APPOINT_ERR_TOO_MANY_SPEAKERS, "{doc}");
}

/// VTI-EVT-306: the hosts ending a request the party has not answered withdraws its
/// notification; accepting on a cancelled session is refused.
#[tokio::test]
async fn vti_evt_306_ending_a_request_withdraws_its_notification() {
    let tv = community().await;
    let host = admin(&tv).await;
    let guest = Party::new();
    let ev = day(&tv, &host, 7, true, json!({})).await;
    let s = session(&tv, &host, &ev, json!({})).await;
    let appoint = |identifier: String| {
        let (tv, host, s) = (&tv, &host, s.clone());
        async move {
            let (status, doc) = call(
                tv,
                host,
                &uri("speakers/appoint"),
                json!({ "sessionId": s, "identifier": identifier }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{doc}");
            payload(&doc)["speaker"]["speakerId"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let sp = appoint("did:key:zNeverAnswers".into()).await;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("speakers/remove"),
        json!({ "speakerId": sp }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let note = ses::notices::get(&tv.state.events_ks, &sp)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((note.revision, note.withdrawn), (2, true));

    // A cancelled session cannot be accepted.
    let sp = appoint(guest.did.clone()).await;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("sessions/remove"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    // Removing the session ended the request: answered as no such request.
    let (_, doc) = call(
        &tv,
        &guest,
        &uri("speakers/accept"),
        json!({ "speakerId": sp, "displayName": "Ada" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        "vtc/events/speakers/accept:notFound",
        "{doc}"
    );
    let note = ses::notices::get(&tv.state.events_ks, &sp)
        .await
        .unwrap()
        .unwrap();
    assert!(note.withdrawn);
    // A request still held on a session cancelled underneath it.
    let s2 = session(&tv, &host, &ev, json!({ "title": "Second" })).await;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("speakers/appoint"),
        json!({ "sessionId": s2, "identifier": guest.did }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let sp2 = payload(&doc)["speaker"]["speakerId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut stored = ses::get_session(&tv.state.events_ks, &s2)
        .await
        .unwrap()
        .unwrap();
    stored.status = ses::Status::Cancelled;
    ses::put_session(&tv.state.events_ks, &stored)
        .await
        .unwrap();
    let (_, doc) = call(
        &tv,
        &guest,
        &uri("speakers/accept"),
        json!({ "speakerId": sp2, "displayName": "Ada" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ACCEPT_ERR_SESSION_CANCELLED, "{doc}");
}

// ─── VTI-EVT-308 – 310 ───────────────────────────────────────────────────

/// VTI-EVT-308: a registrant going reserves one seat per session, never in a full, ended,
/// seatless or overlapping one; a seat goes when the registration stops being `going`; a
/// session's capacity never falls below the seats held.
#[tokio::test]
async fn vti_evt_308_seats() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let ben = member(&tv).await;
    let ev = day(&tv, &host, 7, true, json!({})).await;
    let seated = session(&tv, &host, &ev, json!({ "capacity": 1 })).await;
    let overlapping = session(
        &tv,
        &host,
        &ev,
        json!({ "title": "Parallel", "startsAfterMinutes": 30, "capacity": 5 }),
    )
    .await;
    let open = session(
        &tv,
        &host,
        &ev,
        json!({ "title": "Hall", "startsAfterMinutes": 120 }),
    )
    .await;

    let doc = reserve(&tv, &alice, &seated).await;
    assert_eq!(tt_error_code(&doc), RESERVE_ERR_NOT_GOING, "{doc}");
    let reg = going(&tv, &alice, &ev).await;
    going(&tv, &ben, &ev).await;
    let doc = reserve(&tv, &alice, &open).await;
    assert_eq!(tt_error_code(&doc), RESERVE_ERR_NO_SEATS, "{doc}");
    let doc = reserve(&tv, &alice, &seated).await;
    assert_eq!(payload(&doc)["changed"], true, "{doc}");
    // A repeat changes nothing.
    let doc = reserve(&tv, &alice, &seated).await;
    assert_eq!(payload(&doc)["changed"], false, "{doc}");
    let doc = reserve(&tv, &ben, &seated).await;
    assert_eq!(tt_error_code(&doc), RESERVE_ERR_SESSION_FULL, "{doc}");
    let doc = reserve(&tv, &alice, &overlapping).await;
    assert_eq!(tt_error_code(&doc), RESERVE_ERR_SEAT_OVERLAP, "{doc}");
    // The capacity may not fall below the seats held.
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/update"),
        json!({ "sessionId": seated, "clear": ["capacity"] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        UPDATE_ERR_CAPACITY_BELOW_SEATS,
        "{doc}"
    );

    // VTI-EVT-310: on a visible roster the hosts see who holds a seat; others a count.
    let (_, doc) = call(
        &tv,
        &host,
        &uri("sessions/show"),
        json!({ "sessionId": seated }),
    )
    .await;
    assert_eq!(payload(&doc)["session"]["seats"]["holders"], json!([reg]));
    let (_, doc) = call(
        &tv,
        &ben,
        &uri("sessions/show"),
        json!({ "sessionId": seated }),
    )
    .await;
    assert!(payload(&doc)["session"]["seats"].get("holders").is_none());
    assert_eq!(payload(&doc)["session"]["seats"]["mine"], false);

    // Withdrawing releases the seat.
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": ev }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(
        ses::seats_of(&tv.state.events_ks, &seated)
            .await
            .unwrap()
            .is_empty()
    );
    let doc = reserve(&tv, &ben, &seated).await;
    assert_eq!(payload(&doc)["changed"], true, "{doc}");
    let (status, doc) = call(
        &tv,
        &ben,
        &uri("sessions/seats/release"),
        json!({ "sessionId": seated }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["changed"], true);

    // An ended session takes no reservation.
    let mut stored = event_of(&tv, &ev).await;
    let start = clock::local_secs(SystemTime::now() - clock::hours(4));
    stored.when = serde_json::from_value(
        json!({ "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT8H" }),
    )
    .unwrap();
    ce::put_event(&tv.state.events_ks, &stored).await.unwrap();
    let doc = reserve(&tv, &ben, &seated).await;
    assert_eq!(tt_error_code(&doc), RESERVE_ERR_SESSION_ENDED, "{doc}");
}

/// VTI-EVT-309: an anonymous event's seats are reserved and released by the anonymous tasks
/// alone.
#[tokio::test]
async fn vti_evt_309_an_anonymous_events_seats_take_the_anonymous_tasks() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let ev = day(&tv, &host, 7, true, json!({})).await;
    let s = session(&tv, &host, &ev, json!({ "capacity": 3 })).await;
    let mut stored = event_of(&tv, &ev).await;
    stored.roster = ce::Roster::Anonymous;
    ce::put_event(&tv.state.events_ks, &stored).await.unwrap();
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("sessions/seats/reserve"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), RESERVE_ERR_ANONYMOUS_EVENT, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("sessions/seats/release"),
        json!({ "sessionId": s }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), RELEASE_ERR_ANONYMOUS_EVENT, "{doc}");
}
