//! Scheduling polls and public pages (`vtc/events/polls/*`, `vtc/events/publication/set`,
//! VTI-EVT-270 – 273, 280 – 282).
//!
//! Every declared refusal of these tasks is driven here and asserted by its code (the
//! error-code census names these tests).

use axum::body::Body;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::SystemTime;
use tower::ServiceExt;
use vtc_service::clock;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, payload};
use crate::community_events_meetings::{community, entry_of, member};

use vti_specs::vtc::events::{polls as pl, publication as pb};

const POLL_CREATE_ERR_EVENTS_OFF: &str = pl::create::v0_1::error_codes::EVENTS_OFF.code;
const POLL_CREATE_ERR_CALENDAR_ARCHIVED: &str =
    pl::create::v0_1::error_codes::CALENDAR_ARCHIVED.code;
const POLL_CREATE_ERR_SLOTS_INVALID: &str = pl::create::v0_1::error_codes::SLOTS_INVALID.code;
const POLL_CREATE_ERR_AUDIENCE_INVALID: &str = pl::create::v0_1::error_codes::AUDIENCE_INVALID.code;
const POLL_ANSWER_ERR_POLL_CLOSED: &str = pl::answer::v0_2::error_codes::POLL_CLOSED.code;
const POLL_ANSWER_ERR_SLOT_UNKNOWN: &str = pl::answer::v0_2::error_codes::SLOT_UNKNOWN.code;
const POLL_ANSWER_ERR_MEMBER_ANSWERED: &str = pl::answer::v0_2::error_codes::MEMBER_ANSWERED.code;
const POLL_CLOSE_ERR_POLL_CLOSED: &str = pl::close::v0_1::error_codes::POLL_CLOSED.code;
const POLL_CLOSE_ERR_SLOT_UNKNOWN: &str = pl::close::v0_1::error_codes::SLOT_UNKNOWN.code;
const POLL_CLOSE_ERR_NO_SLOT_CHOSEN: &str = pl::close::v0_1::error_codes::NO_SLOT_CHOSEN.code;
const PUB_SET_ERR_EVENTS_OFF: &str = pb::set::v0_1::error_codes::EVENTS_OFF.code;
const PUB_SET_ERR_TARGET_INVALID: &str = pb::set::v0_1::error_codes::TARGET_INVALID.code;

const SPEC: &str = "https://trusttasks.org/spec/";

fn uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" => "0.4",
        "calendars/create" | "calendars/update" | "polls/answer" | "polls/show" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Not found: the task's declared `notFound` (VTI-EVT-023).
fn assert_not_found(doc: &Value) {
    // The task's own declared code, `<slug>:notFound`, read off the answered type URI.
    let uri = doc
        .pointer("/payload/inResponseTo/typeUri")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let slug = uri
        .trim_start_matches("https://trusttasks.org/spec/")
        .rsplit_once('/')
        .map(|(slug, _version)| slug)
        .unwrap_or_default();
    assert_eq!(tt_error_code(doc), format!("{slug}:notFound"), "{doc}");
}

fn when_in(days: i64) -> Value {
    let start = clock::local_secs(clock::shift_days(SystemTime::now(), days));
    json!({ "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT1H" })
}

fn slots() -> Value {
    json!([
        { "slotId": "sat-5", "when": when_in(7) },
        { "slotId": "sun-6", "when": when_in(8) },
    ])
}

/// The community calendar's identifier, made on first need.
async fn community_calendar(tv: &TestVtc) -> String {
    vtc_service::community_events::community_calendar(&tv.state.events_ks)
        .await
        .unwrap()
        .calendar_id
}

/// A poll `chair` opens in the community calendar with `voters`.
async fn open_poll(tv: &TestVtc, chair: &Party, voters: &str) -> String {
    let cal = community_calendar(tv).await;
    let (status, doc) = call(
        tv,
        chair,
        &uri("polls/create"),
        json!({ "calendarId": cal, "kind": "meeting", "title": "AGM 2026",
                "slots": slots(), "voters": voters }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["poll"]["pollId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn answer(tv: &TestVtc, who: &Party, poll: &str, sat: &str, sun: &str) -> Value {
    let (_, doc) = call(
        tv,
        who,
        &uri("polls/answer"),
        json!({ "pollId": poll, "answers": { "sat-5": sat, "sun-6": sun } }),
    )
    .await;
    doc
}

async fn show(tv: &TestVtc, who: &Party, poll: &str) -> Value {
    let (_, doc) = call(tv, who, &uri("polls/show"), json!({ "pollId": poll })).await;
    doc
}

// ─── polls ───────────────────────────────────────────────────────────────

/// VTI-EVT-270: who may open a poll, and what `polls/create` refuses.
#[tokio::test]
async fn vti_evt_270_poll_create_refusals() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let cal = community_calendar(&tv).await;

    // A member who does not run the calendar is refused, not told it is missing: they see it.
    let (_, doc) = call(
        &tv,
        &ada,
        &uri("polls/create"),
        json!({ "calendarId": cal, "title": "T", "slots": slots(), "voters": "visible" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    // A calendar that does not exist is not found.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/create"),
        json!({ "calendarId": "cal_NoSuchCalendar000000", "title": "T", "slots": slots(),
                "voters": "visible" }),
    )
    .await;
    assert_not_found(&doc);

    // A time named twice, and a time in a zone nobody knows.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/create"),
        json!({ "calendarId": cal, "title": "T", "voters": "visible",
                "slots": [{ "slotId": "a", "when": when_in(3) },
                          { "slotId": "a", "when": when_in(4) }] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), POLL_CREATE_ERR_SLOTS_INVALID, "{doc}");
    assert_eq!(doc["payload"]["details"]["slotId"], "a", "{doc}");
    let mut bad = when_in(3);
    bad["timeZone"] = json!("Mars/Olympus_Mons");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/create"),
        json!({ "calendarId": cal, "title": "T", "voters": "visible",
                "slots": [{ "slotId": "a", "when": bad }, { "slotId": "b", "when": when_in(4) }] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), POLL_CREATE_ERR_SLOTS_INVALID, "{doc}");

    // An audience naming a group that does not exist.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/create"),
        json!({ "calendarId": cal, "title": "T", "slots": slots(), "voters": "visible",
                "audience": { "scope": "groups", "groups": ["grp_NoSuchGroup0000000000"] } }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        POLL_CREATE_ERR_AUDIENCE_INVALID,
        "{doc}"
    );

    // An archived calendar.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("calendars/create"),
        json!({ "name": "Old" }),
    )
    .await;
    let old = payload(&doc)["calendar"]["calendarId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("calendars/update"),
        json!({ "calendarId": old, "state": "archived" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/create"),
        json!({ "calendarId": old, "title": "T", "slots": slots(), "voters": "visible" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        POLL_CREATE_ERR_CALENDAR_ARCHIVED,
        "{doc}"
    );

    // Events off.
    tv.state.config.write().await.events.enabled = false;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/create"),
        json!({ "calendarId": cal, "title": "T", "slots": slots(), "voters": "visible" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), POLL_CREATE_ERR_EVENTS_OFF, "{doc}");
}

/// VTI-EVT-270, 271: a poll is seen by its audience, answered only by it, and later answers
/// replace earlier ones; who answered what is shown only as `voters` admits — `hidden` hides it
/// from its creator too — while the counts and a member's own answers are always shown.
#[tokio::test]
async fn vti_evt_271_voters_setting_decides_who_sees_who_answered() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let bo = member(&tv).await;
    let ada_entry = entry_of(&tv, &ada).await;

    for (voters, member_sees, creator_sees) in [
        ("visible", true, true),
        ("hostsOnly", false, true),
        ("hidden", false, false),
    ] {
        let poll = open_poll(&tv, &chair, voters).await;
        let doc = answer(&tv, &ada, &poll, "no", "no").await;
        assert_eq!(payload(&doc)["myAnswers"]["sat-5"], "no", "{doc}");
        // Item 3: replaced, not added to.
        let doc = answer(&tv, &ada, &poll, "yes", "ifNeedBe").await;
        assert_eq!(payload(&doc)["myAnswers"]["sun-6"], "ifNeedBe", "{doc}");
        answer(&tv, &bo, &poll, "yes", "no").await;

        let doc = show(&tv, &bo, &poll).await;
        let t = &payload(&doc)["tallies"];
        assert_eq!(t[0]["yes"], 2, "{voters}: {doc}");
        assert_eq!(
            t[0]["no"], 0,
            "{voters}: the earlier answer was replaced: {doc}"
        );
        assert_eq!(t[1]["ifNeedBe"], 1, "{doc}");
        assert_eq!(
            t[0].get("voters").is_some(),
            member_sees,
            "{voters}: a member reading: {doc}"
        );
        assert_eq!(payload(&doc)["myAnswers"]["sat-5"], "yes", "{doc}");

        let doc = show(&tv, &chair, &poll).await;
        let t = &payload(&doc)["tallies"];
        assert_eq!(
            t[0].get("voters").is_some(),
            creator_sees,
            "{voters}: its creator reading: {doc}"
        );
        if creator_sees {
            assert_eq!(t[0]["voters"][&ada_entry], "yes", "{doc}");
        }
        assert_eq!(payload(&doc)["poll"]["voters"], voters);
    }
}

/// VTI-EVT-270: a member outside the poll's audience is told nothing exists; its creator, who
/// may see it but is no member its audience admits, is refused an answer.
#[tokio::test]
async fn vti_evt_270_only_the_audience_answers() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let cal = community_calendar(&tv).await;
    // An audience of a role no one here holds.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("polls/create"),
        json!({ "calendarId": cal, "title": "Board only", "slots": slots(), "voters": "visible",
                "audience": { "scope": "roles", "roles": ["treasurer"] } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let poll = payload(&doc)["poll"]["pollId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_not_found(&show(&tv, &ada, &poll).await);
    assert_not_found(&answer(&tv, &ada, &poll, "yes", "yes").await);
    let doc = answer(&tv, &chair, &poll, "yes", "yes").await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    // The creator still reads it.
    let doc = show(&tv, &chair, &poll).await;
    assert_eq!(payload(&doc)["poll"]["pollId"], poll.as_str(), "{doc}");
    // A poll that does not exist.
    assert_not_found(&show(&tv, &chair, "pol_NoSuchPoll0000000000").await);
}

/// VTI-EVT-270: what `polls/answer` refuses.
#[tokio::test]
async fn vti_evt_270_answer_refusals() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let poll = open_poll(&tv, &chair, "visible").await;

    let (_, doc) = call(
        &tv,
        &ada,
        &uri("polls/answer"),
        json!({ "pollId": poll, "answers": { "mon-7": "yes" } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), POLL_ANSWER_ERR_SLOT_UNKNOWN, "{doc}");
    assert_eq!(doc["payload"]["details"]["slotId"], "mon-7", "{doc}");

    let (status, doc) = call(&tv, &chair, &uri("polls/close"), json!({ "pollId": poll })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let doc = answer(&tv, &ada, &poll, "yes", "yes").await;
    assert_eq!(tt_error_code(&doc), POLL_ANSWER_ERR_POLL_CLOSED, "{doc}");
}

async fn agent_answer(tv: &TestVtc, who: &Party, poll: &str, sat: &str, sun: &str) -> Value {
    let (_, doc) = call(
        tv,
        who,
        &uri("polls/answer"),
        json!({ "pollId": poll, "answers": { "sat-5": sat, "sun-6": sun }, "answeredBy": "agent" }),
    )
    .await;
    doc
}

/// VTI-EVT-275 – 276: an answer stated as the agent's is held as the agent's and told to the
/// member alone; the agent may replace its own answers, but once the member answers themselves
/// the agent's are refused with `memberAnswered` and the member's stand.
#[tokio::test]
async fn vti_evt_276_the_agent_never_replaces_the_member() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let bo = member(&tv).await;
    let poll = open_poll(&tv, &chair, "visible").await;

    // The agent answers, then answers again after a calendar change: replaced.
    let doc = agent_answer(&tv, &ada, &poll, "no", "yes").await;
    assert_eq!(payload(&doc)["answeredBy"], "agent", "{doc}");
    let doc = agent_answer(&tv, &ada, &poll, "yes", "yes").await;
    assert_eq!(payload(&doc)["myAnswers"]["sat-5"], "yes", "{doc}");
    let doc = show(&tv, &ada, &poll).await;
    assert_eq!(payload(&doc)["myAnswersBy"], "agent", "{doc}");

    // VTI-EVT-275: nobody else learns who gave them — not another member, not its creator,
    // though `visible` shows them who answered what.
    for reader in [&bo, &chair] {
        let doc = show(&tv, reader, &poll).await;
        assert!(payload(&doc).get("myAnswersBy").is_none(), "{doc}");
        let tallies = payload(&doc)["tallies"].to_string();
        assert!(!tallies.contains("agent"), "{doc}");
        assert_eq!(payload(&doc)["tallies"][0]["yes"], 1, "{doc}");
    }

    // The member answers: theirs, and it wins for good.
    let doc = answer(&tv, &ada, &poll, "ifNeedBe", "no").await;
    assert_eq!(payload(&doc)["answeredBy"], "member", "{doc}");
    let doc = agent_answer(&tv, &ada, &poll, "yes", "yes").await;
    assert_eq!(
        tt_error_code(&doc),
        POLL_ANSWER_ERR_MEMBER_ANSWERED,
        "{doc}"
    );
    let doc = show(&tv, &ada, &poll).await;
    assert_eq!(payload(&doc)["myAnswersBy"], "member", "{doc}");
    assert_eq!(payload(&doc)["myAnswers"]["sat-5"], "ifNeedBe", "{doc}");
}

/// VTI-EVT-274: opening a poll records a `schedulingPoll` notification for each member its
/// audience admits, before anything is sent; closing it withdraws them — and one never queued
/// is dropped, since nothing was told.
#[tokio::test]
async fn vti_evt_274_a_poll_tells_its_audience_and_withdraws_on_close() {
    use vtc_service::community_events::poll_notices;
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let bo = member(&tv).await;
    let ada_entry = entry_of(&tv, &ada).await;
    let bo_entry = entry_of(&tv, &bo).await;
    let poll = open_poll(&tv, &chair, "hidden").await;
    let ks = &tv.state.events_ks;

    poll_notices::settle(&tv.state, SystemTime::now())
        .await
        .unwrap();
    let held = poll_notices::notices_of(ks, &poll).await.unwrap();
    for entry in [&ada_entry, &bo_entry] {
        let n = held
            .iter()
            .find(|n| &n.entry_id == entry)
            .unwrap_or_else(|| panic!("{entry} told: {held:?}"));
        assert_eq!(n.revision, 1);
        assert!(!n.withdrawn);
    }
    // Settling again tells nobody twice.
    poll_notices::settle(&tv.state, SystemTime::now())
        .await
        .unwrap();
    assert_eq!(
        poll_notices::notices_of(ks, &poll).await.unwrap().len(),
        held.len()
    );

    let (status, doc) = call(&tv, &chair, &uri("polls/close"), json!({ "pollId": poll })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    poll_notices::settle(&tv.state, SystemTime::now())
        .await
        .unwrap();
    let after = poll_notices::notices_of(ks, &poll).await.unwrap();
    assert!(
        after.is_empty(),
        "never queued here, so withdrawn by dropping: {after:?}"
    );
}

/// VTI-EVT-272: closing names the time chosen and may make a draft of the poll's kind, in its
/// calendar, at that time, with its audience, exactly as `vtc/events/create` would; and what
/// `polls/close` refuses.
#[tokio::test]
async fn vti_evt_272_closing_makes_the_draft_and_its_refusals() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let poll = open_poll(&tv, &chair, "hidden").await;

    // Item 1: a member who neither created it nor runs its calendar is refused.
    let (_, doc) = call(&tv, &ada, &uri("polls/close"), json!({ "pollId": poll })).await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    // Item 2.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/close"),
        json!({ "pollId": poll, "chosenSlotId": "mon-7" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), POLL_CLOSE_ERR_SLOT_UNKNOWN, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("polls/close"),
        json!({ "pollId": poll, "createEvent": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), POLL_CLOSE_ERR_NO_SLOT_CHOSEN, "{doc}");

    // Item 3.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("polls/close"),
        json!({ "pollId": poll, "chosenSlotId": "sun-6", "createEvent": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let closed = &payload(&doc)["poll"];
    assert_eq!(closed["state"], "closed");
    assert_eq!(closed["chosenSlotId"], "sun-6");
    let event = closed["eventId"].as_str().unwrap().to_string();
    let chosen_when = closed["slots"][1]["when"].clone();
    let (status, doc) = call(&tv, &chair, &uri("show"), json!({ "eventId": event })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ev = &payload(&doc)["event"];
    assert_eq!(ev["status"], "draft");
    assert_eq!(ev["kind"], "meeting");
    assert_eq!(ev["title"], "AGM 2026");
    assert_eq!(ev["when"], chosen_when);
    assert_eq!(ev["audience"], json!({ "scope": "members" }));

    let (_, doc) = call(&tv, &chair, &uri("polls/close"), json!({ "pollId": poll })).await;
    assert_eq!(tt_error_code(&doc), POLL_CLOSE_ERR_POLL_CLOSED, "{doc}");
}

/// VTI-EVT-273: a closed poll's answers are deleted on the retention schedule; its counts stay,
/// and no one is named any more.
#[tokio::test]
async fn vti_evt_273_answers_are_deleted_after_closing_counts_kept() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let poll = open_poll(&tv, &chair, "visible").await;
    answer(&tv, &ada, &poll, "yes", "no").await;
    let (status, _) = call(&tv, &chair, &uri("polls/close"), json!({ "pollId": poll })).await;
    assert_eq!(status, StatusCode::OK);

    let ks = &tv.state.events_ks;
    use vtc_service::community_events::polls;
    // Not yet: the period has not passed.
    assert_eq!(polls::sweep_answers(&tv.state, 30).await.unwrap(), 0);
    assert_eq!(polls::sweep_answers(&tv.state, 0).await.unwrap(), 1);
    assert!(polls::answers_of(ks, &poll).await.unwrap().is_empty());
    let doc = show(&tv, &chair, &poll).await;
    let t = &payload(&doc)["tallies"];
    assert_eq!(t[0]["yes"], 1, "{doc}");
    assert_eq!(t[1]["no"], 1, "{doc}");
    assert!(t[0].get("voters").is_none(), "{doc}");
    assert!(payload(&doc).get("myAnswers").is_none(), "{doc}");
}

// ─── public pages ────────────────────────────────────────────────────────

async fn get(tv: &TestVtc, path: &str) -> (StatusCode, String, String) {
    let res = tv
        .router
        .clone()
        .oneshot(axum::http::Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let media = res
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, media, String::from_utf8_lossy(&bytes).to_string())
}

/// An event `chair` creates in the community calendar and publishes.
async fn published(tv: &TestVtc, chair: &Party, body: Value) -> String {
    let (status, doc) = call(tv, chair, &uri("create"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let id = payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, doc) = call(tv, chair, &uri("publish"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    id
}

/// VTI-EVT-280 – 282: what is projected publicly, and what never is.
#[tokio::test]
async fn vti_evt_281_a_public_projection_shows_only_what_it_may() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let open = published(
        &tv,
        &chair,
        json!({ "title": "Open day", "description": "Come and row.", "when": when_in(5),
                "placeSummary": "The boathouse",
                "access": { "public": true, "notes": "Side door, 12 Quay Street" } }),
    )
    .await;
    let unlisted = published(
        &tv,
        &chair,
        json!({ "title": "Quiet night", "when": when_in(6), "listed": false }),
    )
    .await;
    let roles = published(
        &tv,
        &chair,
        json!({ "title": "Board night", "when": when_in(6),
                "audience": { "scope": "roles", "roles": ["admin"] } }),
    )
    .await;
    for id in [&open, &unlisted, &roles] {
        let (status, doc) = call(
            &tv,
            &chair,
            &uri("publication/set"),
            json!({ "eventId": id, "public": true }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        assert_eq!(payload(&doc)["public"], true);
    }

    let (status, media, ics) = get(&tv, "/v1/events/public.ics").await;
    assert_eq!(status, StatusCode::OK, "{ics}");
    assert!(media.starts_with("text/calendar"), "{media}");
    assert!(ics.contains("SUMMARY:Open day"), "{ics}");
    assert!(ics.contains("LOCATION:The boathouse"), "{ics}");
    // VTI-EVT-281: access details never, whatever their own `public`; VTI-EVT-280: an unlisted
    // event, or one whose audience is not every member, never.
    assert!(!ics.contains("Quay Street"), "{ics}");
    assert!(!ics.contains("Quiet night"), "{ics}");
    assert!(!ics.contains("Board night"), "{ics}");
    assert!(
        !ics.contains("ATTENDEE") && !ics.contains("ORGANIZER"),
        "{ics}"
    );

    let (status, media, ld) = get(&tv, "/v1/events/public.jsonld").await;
    assert_eq!(status, StatusCode::OK, "{ld}");
    assert!(media.starts_with("application/ld+json"), "{media}");
    let ld: Value = serde_json::from_str(&ld).unwrap();
    let graph = ld["@graph"].as_array().unwrap();
    assert_eq!(graph.len(), 1, "{ld}");
    assert_eq!(graph[0]["name"], "Open day");
    assert_eq!(graph[0]["eventStatus"], "https://schema.org/EventScheduled");

    // VTI-EVT-281: cancelled, shown as cancelled until it ends.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("cancel"),
        json!({ "eventId": open, "reason": "Storm warning." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, _, ics) = get(&tv, "/v1/events/public.ics").await;
    assert!(ics.contains("STATUS:CANCELLED"), "{ics}");

    // VTI-EVT-282: no longer public, withdrawn from the next projection.
    let (status, _) = call(
        &tv,
        &chair,
        &uri("publication/set"),
        json!({ "eventId": open, "public": false }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, ics) = get(&tv, "/v1/events/public.ics").await;
    assert!(!ics.contains("Open day"), "{ics}");
}

/// VTI-EVT-280: a public calendar makes its listed, published events public; a draft never.
#[tokio::test]
async fn vti_evt_280_a_public_calendar_projects_its_published_events() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let cal = community_calendar(&tv).await;
    published(
        &tv,
        &chair,
        json!({ "title": "Regatta", "when": when_in(9) }),
    )
    .await;
    let (status, _) = call(
        &tv,
        &chair,
        &uri("create"),
        json!({ "title": "Draft plan", "when": when_in(9) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, ics) = get(&tv, "/v1/events/public.ics").await;
    assert!(!ics.contains("Regatta"), "not public yet: {ics}");
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("publication/set"),
        json!({ "calendarId": cal, "public": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["calendarId"], cal.as_str());
    let (_, _, ics) = get(&tv, "/v1/events/public.ics").await;
    assert!(ics.contains("SUMMARY:Regatta"), "{ics}");
    assert!(!ics.contains("Draft plan"), "{ics}");
}

/// VTI-EVT-280: what `publication/set` refuses, and who may set it.
#[tokio::test]
async fn vti_evt_280_publication_refusals() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let ada = member(&tv).await;
    let cal = community_calendar(&tv).await;
    let ev = published(
        &tv,
        &chair,
        json!({ "title": "Regatta", "when": when_in(9) }),
    )
    .await;

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("publication/set"),
        json!({ "calendarId": cal, "eventId": ev, "public": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PUB_SET_ERR_TARGET_INVALID, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("publication/set"),
        json!({ "public": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PUB_SET_ERR_TARGET_INVALID, "{doc}");

    // A member who sees the event but does not host it, nor run the calendar.
    let (_, doc) = call(
        &tv,
        &ada,
        &uri("publication/set"),
        json!({ "eventId": ev, "public": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    let (_, doc) = call(
        &tv,
        &ada,
        &uri("publication/set"),
        json!({ "calendarId": cal, "public": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("publication/set"),
        json!({ "eventId": "evt_NoSuchEvent00000000000", "public": true }),
    )
    .await;
    assert_not_found(&doc);

    tv.state.config.write().await.events.enabled = false;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("publication/set"),
        json!({ "eventId": ev, "public": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PUB_SET_ERR_EVENTS_OFF, "{doc}");
    // And nothing is projected while events are off.
    let (status, _, ics) = get(&tv, "/v1/events/public.ics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!ics.contains("BEGIN:VEVENT"), "{ics}");
}
