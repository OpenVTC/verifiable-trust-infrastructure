//! A meeting's governance (`vtc/events/meeting/*`, VTI-EVT-255 – 268): the agenda, the chair and
//! the secretary, the quorum read from the roll call, motions, minutes and action items.
//!
//! Every declared refusal of the meeting tasks is driven here and asserted by its code (the
//! error-code census names these tests), except a ballot box's refusal of a motion's election,
//! which needs one and is driven in `community_events_meetings_voting.rs` with the motion's
//! success path.

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::acl::VtcRole;
use vtc_service::clock;
use vtc_service::community_events as ce;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, party_with_role, payload};

use vti_specs::vtc::events::meeting as m;

const SHOW_ERR_NOT_A_MEETING: &str = m::show::v0_1::error_codes::NOT_A_MEETING.code;
const AGENDA_ERR_NOT_A_MEETING: &str = m::agenda::update::v0_1::error_codes::NOT_A_MEETING.code;
const AGENDA_ERR_EVENTS_OFF: &str = m::agenda::update::v0_1::error_codes::EVENTS_OFF.code;
const AGENDA_ERR_EVENT_CANCELLED: &str = m::agenda::update::v0_1::error_codes::EVENT_CANCELLED.code;
const AGENDA_ERR_AGENDA_INVALID: &str = m::agenda::update::v0_1::error_codes::AGENDA_INVALID.code;
const APPOINT_ERR_NOT_A_MEETING: &str = m::roles::appoint::v0_1::error_codes::NOT_A_MEETING.code;
const APPOINT_ERR_NOT_ELIGIBLE: &str = m::roles::appoint::v0_1::error_codes::NOT_ELIGIBLE.code;
const APPOINT_ERR_ROLE_HELD: &str = m::roles::appoint::v0_1::error_codes::ROLE_HELD.code;
const APPOINT_ERR_EVENT_CANCELLED: &str =
    m::roles::appoint::v0_1::error_codes::EVENT_CANCELLED.code;
const ROLES_REMOVE_ERR_NOT_A_MEETING: &str =
    m::roles::remove::v0_1::error_codes::NOT_A_MEETING.code;
const ROLES_REMOVE_ERR_ROLE_NOT_HELD: &str =
    m::roles::remove::v0_1::error_codes::ROLE_NOT_HELD.code;
const QUORUM_SET_ERR_NOT_A_MEETING: &str = m::quorum::set::v0_1::error_codes::NOT_A_MEETING.code;
const QUORUM_SET_ERR_EVENTS_OFF: &str = m::quorum::set::v0_1::error_codes::EVENTS_OFF.code;
const QUORUM_SET_ERR_MEETING_STARTED: &str =
    m::quorum::set::v0_1::error_codes::MEETING_STARTED.code;
const QUORUM_SET_ERR_QUORUM_INVALID: &str = m::quorum::set::v0_1::error_codes::QUORUM_INVALID.code;
const QUORUM_SHOW_ERR_NOT_A_MEETING: &str = m::quorum::show::v0_1::error_codes::NOT_A_MEETING.code;
const MOTION_ERR_NOT_A_MEETING: &str = m::motions::open::v0_1::error_codes::NOT_A_MEETING.code;
const MOTION_ERR_EVENT_CANCELLED: &str = m::motions::open::v0_1::error_codes::EVENT_CANCELLED.code;
const MOTION_ERR_NOT_DURING_MEETING: &str =
    m::motions::open::v0_1::error_codes::NOT_DURING_MEETING.code;
const MOTION_ERR_QUORUM_NOT_MET: &str = m::motions::open::v0_1::error_codes::QUORUM_NOT_MET.code;
const MOTION_ERR_TEMPLATE_INVALID: &str =
    m::motions::open::v0_1::error_codes::TEMPLATE_INVALID.code;
const MINUTES_RECORD_ERR_NOT_A_MEETING: &str =
    m::minutes::record::v0_1::error_codes::NOT_A_MEETING.code;
const MINUTES_RECORD_ERR_MINUTES_APPROVED: &str =
    m::minutes::record::v0_1::error_codes::MINUTES_APPROVED.code;
const MINUTES_RECORD_ERR_MINUTES_INVALID: &str =
    m::minutes::record::v0_1::error_codes::MINUTES_INVALID.code;
const MINUTES_APPROVE_ERR_NOT_A_MEETING: &str =
    m::minutes::approve::v0_1::error_codes::NOT_A_MEETING.code;
const MINUTES_APPROVE_ERR_NO_MINUTES: &str =
    m::minutes::approve::v0_1::error_codes::NO_MINUTES.code;
const MINUTES_APPROVE_ERR_MINUTES_APPROVED: &str =
    m::minutes::approve::v0_1::error_codes::MINUTES_APPROVED.code;
const ACTION_ADD_ERR_NOT_A_MEETING: &str = m::actions::add::v0_1::error_codes::NOT_A_MEETING.code;
const ACTION_ADD_ERR_ASSIGNEE_NOT_ELIGIBLE: &str =
    m::actions::add::v0_1::error_codes::ASSIGNEE_NOT_ELIGIBLE.code;
const ACTION_UPDATE_ERR_ACTION_NOT_FOUND: &str =
    m::actions::update::v0_1::error_codes::ACTION_NOT_FOUND.code;
const ACTION_UPDATE_ERR_ASSIGNEE_NOT_ELIGIBLE: &str =
    m::actions::update::v0_1::error_codes::ASSIGNEE_NOT_ELIGIBLE.code;
const ACTION_LIST_ERR_FILTER_INVALID: &str =
    m::actions::list::v0_1::error_codes::FILTER_INVALID.code;

const SPEC: &str = "https://trusttasks.org/spec/";

pub(crate) fn uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" => "0.4",
        "registrations/register" | "registrations/withdraw" => "0.3",
        "checkin/record" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A thing the caller may not see is answered as one that does not exist (VTI-EVT-023):
/// the task's declared `notFound`.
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

/// A template no ballot box this community trusts will take.
fn template() -> Value {
    json!({
        "questions": [{ "key": "carried", "type": "choice", "text": "Carry the motion?",
            "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "open", "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG",
        "allowEarlyClose": true, "resultsBeforeClose": false, "textReleaseThreshold": 10
    })
}

// ─── fixtures ────────────────────────────────────────────────────────────

pub(crate) async fn community() -> TestVtc {
    let tv = TestVtc::builder()
        .with_signers(true)
        .with_audit(true)
        .build()
        .await;
    vtc_service::policy::default::install_defaults(
        &tv.state.policies_ks,
        &tv.state.active_policies_ks,
    )
    .await
    .unwrap();
    tv
}

pub(crate) async fn entry_of(tv: &TestVtc, who: &Party) -> String {
    vtc_service::directory::cards::ensure(
        tv.state.directory.ks(),
        &who.did,
        &vtc_service::directory::model::Settings::default(),
        None,
    )
    .await
    .unwrap()
    .entry_id
}

/// An active member with a directory card.
pub(crate) async fn member(tv: &TestVtc) -> Party {
    let p = party_with_role(tv, VtcRole::Member, &[]).await;
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(p.did.clone()),
    )
    .await
    .unwrap();
    entry_of(tv, &p).await;
    p
}

/// A meeting (or, with `kind: "event"`, an event) `host` creates and, with `publish`, publishes.
pub(crate) async fn meeting(tv: &TestVtc, host: &Party, kind: &str, publish: bool) -> String {
    let (status, doc) = call(
        tv,
        host,
        &uri("create"),
        json!({ "title": "Annual general meeting", "kind": kind, "when": when_in(7),
                "roster": "visible" }),
    )
    .await;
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

/// `who` registers going; the registration's identifier.
pub(crate) async fn going(tv: &TestVtc, who: &Party, id: &str) -> String {
    let (status, doc) = call(
        tv,
        who,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Door staff (`host`) check `registration` in by name.
pub(crate) async fn check_in(tv: &TestVtc, host: &Party, id: &str, registration: &str) {
    let (status, doc) = call(
        tv,
        host,
        &uri("checkin/record"),
        json!({ "eventId": id, "registrationId": registration }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// Move a stored event so it began `minutes_ago` and runs two hours, as time passing would.
pub(crate) async fn start_ago(tv: &TestVtc, id: &str, minutes_ago: i64) {
    let ks = &tv.state.events_ks;
    let mut ev = ce::get_event(ks, id).await.unwrap().unwrap();
    let start = clock::local_secs(SystemTime::now() - clock::minutes(minutes_ago));
    ev.when = serde_json::from_value(
        json!({ "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT2H" }),
    )
    .unwrap();
    ce::put_event(ks, &ev).await.unwrap();
}

async fn cancel(tv: &TestVtc, host: &Party, id: &str) {
    let (status, doc) = call(tv, host, &uri("cancel"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

pub(crate) async fn appoint(tv: &TestVtc, host: &Party, id: &str, role: &str, who: &Party) {
    let entry = entry_of(tv, who).await;
    let (status, doc) = call(
        tv,
        host,
        &uri("meeting/roles/appoint"),
        json!({ "eventId": id, "role": role, "entryId": entry }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

async fn events_off(tv: &TestVtc) {
    tv.state.config.write().await.events.enabled = false;
}

// ─── VTI-EVT-255 ─────────────────────────────────────────────────────────

/// VTI-EVT-255: every meeting operation refuses an event of any other kind.
#[tokio::test]
async fn vti_evt_255_meeting_operations_refuse_other_kinds() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let id = meeting(&tv, &host, "event", true).await;
    let alice_entry = entry_of(&tv, &alice).await;
    let cases: [(&str, Value, &str); 8] = [
        (
            "meeting/show",
            json!({ "eventId": id }),
            SHOW_ERR_NOT_A_MEETING,
        ),
        (
            "meeting/agenda/update",
            json!({ "eventId": id, "agenda": [] }),
            AGENDA_ERR_NOT_A_MEETING,
        ),
        (
            "meeting/roles/appoint",
            json!({ "eventId": id, "role": "chair", "entryId": alice_entry }),
            APPOINT_ERR_NOT_A_MEETING,
        ),
        (
            "meeting/roles/remove",
            json!({ "eventId": id, "role": "chair" }),
            ROLES_REMOVE_ERR_NOT_A_MEETING,
        ),
        (
            "meeting/quorum/set",
            json!({ "eventId": id, "quorumRule": null }),
            QUORUM_SET_ERR_NOT_A_MEETING,
        ),
        (
            "meeting/quorum/show",
            json!({ "eventId": id }),
            QUORUM_SHOW_ERR_NOT_A_MEETING,
        ),
        (
            "meeting/motions/open",
            json!({ "eventId": id, "title": "Adopt the budget", "template": template() }),
            MOTION_ERR_NOT_A_MEETING,
        ),
        (
            "meeting/minutes/record",
            json!({ "eventId": id, "text": "Opened at seven." }),
            MINUTES_RECORD_ERR_NOT_A_MEETING,
        ),
    ];
    for (task, body, code) in cases {
        let (_, doc) = call(&tv, &host, &uri(task), body).await;
        assert_eq!(tt_error_code(&doc), code, "{task}: {doc}");
    }
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/minutes/approve"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        MINUTES_APPROVE_ERR_NOT_A_MEETING,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/actions/add"),
        json!({ "eventId": id, "title": "Book the hall", "assignee": alice_entry }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ACTION_ADD_ERR_NOT_A_MEETING, "{doc}");
    // An event holds no action items: the list, which declares no refusal for it, is empty.
    let (status, doc) = call(
        &tv,
        &host,
        &uri("meeting/actions/list"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["items"], json!([]));
    // A meeting nobody may see is not found, alike with one that does not exist.
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("meeting/show"),
        json!({ "eventId": "evt_NoSuchMeeting00000000" }),
    )
    .await;
    assert_not_found(&doc);
}

// ─── the agenda (VTI-EVT-256) ────────────────────────────────────────────

/// VTI-EVT-256: the agenda is an ordered list its chair, secretary or hosts replace; items keep
/// their identity, and each refusal is the one the task declares.
#[tokio::test]
async fn vti_evt_256_the_agenda_is_kept_in_order_by_those_who_run_the_meeting() {
    let tv = community().await;
    let host = admin(&tv).await;
    let sec = member(&tv).await;
    let alice = member(&tv).await;
    let id = meeting(&tv, &host, "meeting", true).await;
    appoint(&tv, &host, &id, "secretary", &sec).await;
    let alice_entry = entry_of(&tv, &alice).await;

    // The secretary sets the agenda; each item gets an identifier.
    let (status, doc) = call(
        &tv,
        &sec,
        &uri("meeting/agenda/update"),
        json!({ "eventId": id, "agenda": [
            { "title": "Apologies", "timeboxMinutes": 5 },
            { "title": "Budget", "owner": alice_entry,
              "links": [{ "url": "https://example.org/budget" }] }
        ] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let agenda = payload(&doc)["agenda"].as_array().unwrap().clone();
    assert_eq!(agenda.len(), 2);
    let budget = agenda[1]["itemId"].as_str().unwrap().to_string();
    assert!(budget.starts_with("agi_"));

    // Reordered, the named item keeps its identity.
    let (status, doc) = call(
        &tv,
        &host,
        &uri("meeting/agenda/update"),
        json!({ "eventId": id, "agenda": [
            { "itemId": budget, "title": "Budget", "done": true },
            { "title": "Any other business" }
        ] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["agenda"][0]["itemId"], json!(budget));
    let (_, doc) = call(&tv, &alice, &uri("meeting/show"), json!({ "eventId": id })).await;
    assert_eq!(payload(&doc)["agenda"][0]["done"], true, "{doc}");

    // An identifier it does not hold, one named twice, an owner who is no member.
    for agenda in [
        json!([{ "itemId": "agi_NotOnThisAgenda000000", "title": "x" }]),
        json!([{ "itemId": budget, "title": "x" }, { "itemId": budget, "title": "y" }]),
        json!([{ "title": "x", "owner": "dir_NoSuchMember00000000" }]),
    ] {
        let (_, doc) = call(
            &tv,
            &host,
            &uri("meeting/agenda/update"),
            json!({ "eventId": id, "agenda": agenda }),
        )
        .await;
        assert_eq!(tt_error_code(&doc), AGENDA_ERR_AGENDA_INVALID, "{doc}");
    }
    // A member who runs nothing.
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("meeting/agenda/update"),
        json!({ "eventId": id, "agenda": [] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    cancel(&tv, &host, &id).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/agenda/update"),
        json!({ "eventId": id, "agenda": [] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), AGENDA_ERR_EVENT_CANCELLED, "{doc}");

    events_off(&tv).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/agenda/update"),
        json!({ "eventId": id, "agenda": [] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), AGENDA_ERR_EVENTS_OFF, "{doc}");
}

// ─── roles (VTI-EVT-257) ─────────────────────────────────────────────────

/// VTI-EVT-257: a chair and a secretary, each appointed by a host from the active members as a
/// grant on the holder's own entry; a holder may end their own appointment.
#[tokio::test]
async fn vti_evt_257_chair_and_secretary_are_appointments() {
    let tv = community().await;
    let host = admin(&tv).await;
    let chair = member(&tv).await;
    let other = member(&tv).await;
    // A draft: only its hosts see it — and its chair, once appointed.
    let id = meeting(&tv, &host, "meeting", false).await;
    let (_, doc) = call(&tv, &chair, &uri("meeting/show"), json!({ "eventId": id })).await;
    assert_not_found(&doc);
    appoint(&tv, &host, &id, "chair", &chair).await;
    let chair_entry = entry_of(&tv, &chair).await;
    let (status, doc) = call(&tv, &chair, &uri("meeting/show"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["chair"], json!(chair_entry));

    // The appointment is a grant on the chair's entry, naming the host who made it.
    let entry = vtc_service::acl::get_acl_entry(&tv.state.acl_ks, &chair.did)
        .await
        .unwrap()
        .unwrap();
    let grant = entry
        .resource_grants
        .iter()
        .find(|g| g.capability == vtc_service::acl::Capability::EventsChair)
        .expect("the chair's grant");
    assert_eq!(grant.delegated_by, host.did);

    // The role is held; a non-member is not eligible; a member who hosts nothing appoints nobody.
    let other_entry = entry_of(&tv, &other).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/roles/appoint"),
        json!({ "eventId": id, "role": "chair", "entryId": other_entry }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), APPOINT_ERR_ROLE_HELD, "{doc}");
    let stranger = Party::new();
    let stranger_entry = entry_of(&tv, &stranger).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/roles/appoint"),
        json!({ "eventId": id, "role": "secretary", "entryId": stranger_entry }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), APPOINT_ERR_NOT_ELIGIBLE, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("meeting/roles/appoint"),
        json!({ "eventId": id, "role": "secretary", "entryId": other_entry }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    // Nobody holds the secretary's role; the chair ends their own.
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/roles/remove"),
        json!({ "eventId": id, "role": "secretary" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ROLES_REMOVE_ERR_ROLE_NOT_HELD, "{doc}");
    let (_, doc) = call(
        &tv,
        &other,
        &uri("meeting/roles/remove"),
        json!({ "eventId": id, "role": "chair" }),
    )
    .await;
    assert_ne!(
        payload(&doc).get("eventId").and_then(Value::as_str),
        Some(id.as_str()),
        "another member ends nobody's appointment: {doc}"
    );
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("meeting/roles/remove"),
        json!({ "eventId": id, "role": "chair", "reason": "Away that week." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("chair").is_none(), "{doc}");

    // A cancelled meeting takes no appointment.
    let (status, doc) = call(&tv, &host, &uri("publish"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    cancel(&tv, &host, &id).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/roles/appoint"),
        json!({ "eventId": id, "role": "chair", "entryId": other_entry }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), APPOINT_ERR_EVENT_CANCELLED, "{doc}");
}

// ─── quorum (VTI-EVT-258 – 261) ──────────────────────────────────────────

/// VTI-EVT-258, 260, 261: a quorum rule set by a host before the meeting starts, counted from
/// the check-ins and shown only to its hosts and its registrants going.
#[tokio::test]
async fn vti_evt_261_quorum_is_read_from_the_roll_call() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let carol = member(&tv).await;
    let id = meeting(&tv, &host, "meeting", true).await;

    for rule in [
        json!({ "of": "roster" }),
        json!({ "of": "roster", "count": 2, "fractionPercent": 50 }),
        json!({ "of": "role", "count": 2 }),
        json!({ "of": "roster", "role": "member", "count": 2 }),
    ] {
        let (_, doc) = call(
            &tv,
            &host,
            &uri("meeting/quorum/set"),
            json!({ "eventId": id, "quorumRule": rule }),
        )
        .await;
        assert_eq!(tt_error_code(&doc), QUORUM_SET_ERR_QUORUM_INVALID, "{doc}");
    }
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": { "of": "roster", "count": 1 } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    // Half of those going, rounded up.
    let (status, doc) = call(
        &tv,
        &host,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": { "of": "roster", "fractionPercent": 50 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let a = going(&tv, &alice, &id).await;
    let b = going(&tv, &bob, &id).await;
    going(&tv, &carol, &id).await;
    check_in(&tv, &host, &id, &a).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("meeting/quorum/show"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["quorum"],
        json!({ "present": 1, "eligible": 3, "required": 2, "met": false })
    );
    check_in(&tv, &host, &id, &b).await;
    let (_, doc) = call(&tv, &host, &uri("meeting/show"), json!({ "eventId": id })).await;
    assert_eq!(payload(&doc)["quorum"]["met"], true, "{doc}");

    // Not to a member who is not going: show answers without the counts, quorum/show refuses.
    let dan = member(&tv).await;
    let (status, doc) = call(&tv, &dan, &uri("meeting/show"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("quorum").is_none(), "{doc}");
    assert!(payload(&doc).get("quorumRule").is_some(), "{doc}");
    let (_, doc) = call(
        &tv,
        &dan,
        &uri("meeting/quorum/show"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    // Over a role: the active members holding it, of whom those checked in.
    let (status, doc) = call(
        &tv,
        &host,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": { "of": "role", "role": "member", "count": 2 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["quorum"]["present"], 2, "{doc}");
    assert_eq!(payload(&doc)["quorum"]["met"], true, "{doc}");

    // Once the meeting has started the rule is fixed.
    start_ago(&tv, &id, 5).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": null }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), QUORUM_SET_ERR_MEETING_STARTED, "{doc}");

    events_off(&tv).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": null }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), QUORUM_SET_ERR_EVENTS_OFF, "{doc}");
}

// ─── motions (VTI-EVT-262) ───────────────────────────────────────────────

/// VTI-EVT-261, 262: a motion is opened by the chair or a host, only while the meeting runs and
/// quorum is met, and only on a template the community's registrar accepts.
#[tokio::test]
async fn vti_evt_262_motion_refusals() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let id = meeting(&tv, &host, "meeting", true).await;
    let open =
        |id: &str| json!({ "eventId": id, "title": "Adopt the budget", "template": template() });

    // Not running yet.
    let (_, doc) = call(&tv, &host, &uri("meeting/motions/open"), open(&id)).await;
    assert_eq!(tt_error_code(&doc), MOTION_ERR_NOT_DURING_MEETING, "{doc}");

    // Running, with no quorum rule; then with one not met.
    let (status, doc) = call(
        &tv,
        &host,
        &uri("meeting/quorum/set"),
        json!({ "eventId": id, "quorumRule": { "of": "roster", "count": 1 } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let a = going(&tv, &alice, &id).await;
    start_ago(&tv, &id, 5).await;
    let (_, doc) = call(&tv, &host, &uri("meeting/motions/open"), open(&id)).await;
    assert_eq!(tt_error_code(&doc), MOTION_ERR_QUORUM_NOT_MET, "{doc}");
    assert_eq!(
        doc.pointer("/payload/details"),
        Some(&json!({ "present": 0, "required": 1 })),
        "{doc}"
    );

    // Quorum met: a template whose ballot box this community does not trust.
    check_in(&tv, &host, &id, &a).await;
    let (_, doc) = call(&tv, &host, &uri("meeting/motions/open"), open(&id)).await;
    assert_eq!(tt_error_code(&doc), MOTION_ERR_TEMPLATE_INVALID, "{doc}");
    assert!(
        ce::meetings::get(&tv.state.events_ks, &id)
            .await
            .unwrap()
            .motions
            .is_empty(),
        "a refused motion is not recorded"
    );

    // A member who neither chairs nor hosts.
    let (_, doc) = call(&tv, &alice, &uri("meeting/motions/open"), open(&id)).await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    // No quorum rule at all.
    let bare = meeting(&tv, &host, "meeting", true).await;
    start_ago(&tv, &bare, 5).await;
    let (_, doc) = call(&tv, &host, &uri("meeting/motions/open"), open(&bare)).await;
    assert_eq!(tt_error_code(&doc), MOTION_ERR_QUORUM_NOT_MET, "{doc}");

    cancel(&tv, &host, &id).await;
    let (_, doc) = call(&tv, &host, &uri("meeting/motions/open"), open(&id)).await;
    assert_eq!(tt_error_code(&doc), MOTION_ERR_EVENT_CANCELLED, "{doc}");
}

// ─── minutes (VTI-EVT-265) ───────────────────────────────────────────────

/// VTI-EVT-265: the secretary or the chair records the minutes — as text where the meeting has
/// no room — and only the chair approves them; approved minutes do not change.
#[tokio::test]
async fn vti_evt_265_minutes_are_recorded_then_approved_by_the_chair() {
    let tv = community().await;
    let host = admin(&tv).await;
    let chair = member(&tv).await;
    let sec = member(&tv).await;
    let id = meeting(&tv, &host, "meeting", true).await;
    appoint(&tv, &host, &id, "chair", &chair).await;
    appoint(&tv, &host, &id, "secretary", &sec).await;

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("meeting/minutes/approve"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), MINUTES_APPROVE_ERR_NO_MINUTES, "{doc}");

    // Neither, both, and a room record on a meeting with no room.
    for body in [
        json!({ "eventId": id }),
        json!({ "eventId": id, "text": "x", "roomRecordId": "rec_1" }),
        json!({ "eventId": id, "roomRecordId": "rec_1" }),
    ] {
        let (_, doc) = call(&tv, &sec, &uri("meeting/minutes/record"), body).await;
        assert_eq!(
            tt_error_code(&doc),
            MINUTES_RECORD_ERR_MINUTES_INVALID,
            "{doc}"
        );
    }
    // A host who is neither chair nor secretary records none.
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/minutes/record"),
        json!({ "eventId": id, "text": "Opened at seven." }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    let (status, doc) = call(
        &tv,
        &sec,
        &uri("meeting/minutes/record"),
        json!({ "eventId": id, "text": "Opened at seven. Budget adopted." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["minutes"]["state"], "draft");

    // Only the chair approves.
    let (_, doc) = call(
        &tv,
        &sec,
        &uri("meeting/minutes/approve"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("meeting/minutes/approve"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["minutes"]["state"], "approved");
    assert!(payload(&doc)["minutes"]["approvedAt"].is_string());

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("meeting/minutes/approve"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        MINUTES_APPROVE_ERR_MINUTES_APPROVED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &sec,
        &uri("meeting/minutes/record"),
        json!({ "eventId": id, "text": "A correction." }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        MINUTES_RECORD_ERR_MINUTES_APPROVED,
        "{doc}"
    );

    // The audit row names the minutes by reference, never their text (VTI-EVT-268).
    let rows: Vec<Value> = tv
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<Value>(&v).ok())
        .collect();
    let text = serde_json::to_string(&rows).unwrap();
    assert!(text.contains("meetingMinutesRecorded"), "audited");
    assert!(!text.contains("Budget adopted"), "never the minutes' text");
}

// ─── action items (VTI-EVT-266 – 267) ────────────────────────────────────

/// VTI-EVT-266, 267: action items recorded by those who run the meeting, assigned to active
/// members; the assignee changes only the status; each member reads their own across meetings.
#[tokio::test]
async fn vti_evt_266_action_items() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let id = meeting(&tv, &host, "meeting", true).await;
    let other = meeting(&tv, &host, "meeting", true).await;
    let alice_entry = entry_of(&tv, &alice).await;

    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/actions/add"),
        json!({ "eventId": id, "title": "Book the hall", "assignee": "dir_NoSuchMember00000000" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ACTION_ADD_ERR_ASSIGNEE_NOT_ELIGIBLE,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("meeting/actions/add"),
        json!({ "eventId": id, "title": "Book the hall", "assignee": alice_entry }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    let mut actions = Vec::new();
    for ev in [&id, &other] {
        let (status, doc) = call(
            &tv,
            &host,
            &uri("meeting/actions/add"),
            json!({ "eventId": ev, "title": "Book the hall", "assignee": alice_entry,
                    "dueAt": "2027-01-15T17:00:00Z" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        assert_eq!(payload(&doc)["action"]["status"], "open");
        actions.push(
            payload(&doc)["action"]["actionId"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }

    // The assignee changes the status, and nothing else.
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("meeting/actions/update"),
        json!({ "actionId": actions[0], "status": "done" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["action"]["status"], "done");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("meeting/actions/update"),
        json!({ "actionId": actions[0], "title": "Book a bigger hall" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    // Bob may not see it (the roster is visible, but he is not going): not found, alike.
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("meeting/actions/update"),
        json!({ "actionId": actions[0], "status": "open" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ACTION_UPDATE_ERR_ACTION_NOT_FOUND,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/actions/update"),
        json!({ "actionId": "act_NoSuchActionItem00000", "status": "open" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ACTION_UPDATE_ERR_ACTION_NOT_FOUND,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &host,
        &uri("meeting/actions/update"),
        json!({ "actionId": actions[0], "assignee": "dir_NoSuchMember00000000" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ACTION_UPDATE_ERR_ASSIGNEE_NOT_ELIGIBLE,
        "{doc}"
    );

    // The list: exactly one of a meeting and the caller's own.
    for body in [json!({}), json!({ "eventId": id, "assignedToMe": true })] {
        let (_, doc) = call(&tv, &alice, &uri("meeting/actions/list"), body).await;
        assert_eq!(tt_error_code(&doc), ACTION_LIST_ERR_FILTER_INVALID, "{doc}");
    }
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("meeting/actions/list"),
        json!({ "assignedToMe": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["items"].as_array().unwrap().len(), 2, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("meeting/actions/list"),
        json!({ "assignedToMe": true, "statuses": ["open"] }),
    )
    .await;
    assert_eq!(payload(&doc)["items"].as_array().unwrap().len(), 1, "{doc}");
    // Bob, who is not going, sees none of the meeting's items; once going on a visible roster,
    // every one.
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("meeting/actions/list"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(payload(&doc)["items"], json!([]), "{doc}");
    going(&tv, &bob, &id).await;
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("meeting/actions/list"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(payload(&doc)["items"].as_array().unwrap().len(), 1, "{doc}");
}
