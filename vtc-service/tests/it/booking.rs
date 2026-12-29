//! Booking pages (`vtc/booking/*`, VTI-BKG-001 – 053): a member's page where others book time
//! with them, and the bookings that are events.
//!
//! Every declared refusal of the booking tasks is driven here and asserted by its code (the
//! error-code census names these tests).

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::acl::VtcRole;
use vtc_service::clock;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{call, error_code, party_with_role, payload};

use vti_specs::vtc::booking as b;

const PG_CREATE_ERR_BOOKING_OFF: &str = b::pages::create::v0_2::error_codes::BOOKING_OFF.code;
const PG_CREATE_ERR_AVAILABILITY_INVALID: &str =
    b::pages::create::v0_2::error_codes::AVAILABILITY_INVALID.code;
const PG_CREATE_ERR_MEETING_TYPE_INVALID: &str =
    b::pages::create::v0_2::error_codes::MEETING_TYPE_INVALID.code;
const PG_CREATE_ERR_POLICY_REFUSED: &str = b::pages::create::v0_2::error_codes::POLICY_REFUSED.code;
const PG_UPDATE_ERR_BOOKING_OFF: &str = b::pages::update::v0_2::error_codes::BOOKING_OFF.code;
const PG_UPDATE_ERR_AVAILABILITY_INVALID: &str =
    b::pages::update::v0_2::error_codes::AVAILABILITY_INVALID.code;
const PG_UPDATE_ERR_MEETING_TYPE_INVALID: &str =
    b::pages::update::v0_2::error_codes::MEETING_TYPE_INVALID.code;
const PG_UPDATE_ERR_POLICY_REFUSED: &str = b::pages::update::v0_2::error_codes::POLICY_REFUSED.code;
const PG_DELETE_ERR_BOOKING_OFF: &str = b::pages::delete::v0_1::error_codes::BOOKING_OFF.code;
const PG_SHOW_ERR_PRESENTATION_INVALID: &str =
    b::pages::show::v0_2::error_codes::PRESENTATION_INVALID.code;
const SLOTS_ERR_RANGE_INVALID: &str = b::slots::list::v0_1::error_codes::RANGE_INVALID.code;
const SLOTS_ERR_TIER_NOT_OFFERED: &str = b::slots::list::v0_1::error_codes::TIER_NOT_OFFERED.code;
const SLOTS_ERR_PRESENTATION_INVALID: &str =
    b::slots::list::v0_1::error_codes::PRESENTATION_INVALID.code;
const BOOK_ERR_SLOT_TAKEN: &str = b::bookings::book::v0_1::error_codes::SLOT_TAKEN.code;
const BOOK_ERR_SLOT_NOT_OFFERED: &str = b::bookings::book::v0_1::error_codes::SLOT_NOT_OFFERED.code;
const BOOK_ERR_TIER_NOT_OFFERED: &str = b::bookings::book::v0_1::error_codes::TIER_NOT_OFFERED.code;
const BOOK_ERR_LIMIT_REACHED: &str = b::bookings::book::v0_1::error_codes::LIMIT_REACHED.code;
const BOOK_ERR_ANSWERS_INVALID: &str = b::bookings::book::v0_1::error_codes::ANSWERS_INVALID.code;
const BOOK_ERR_OWN_PAGE: &str = b::bookings::book::v0_1::error_codes::OWN_PAGE.code;
const BOOK_ERR_PRESENTATION_INVALID: &str =
    b::bookings::book::v0_1::error_codes::PRESENTATION_INVALID.code;
const RESCHED_ERR_SLOT_TAKEN: &str = b::bookings::reschedule::v0_1::error_codes::SLOT_TAKEN.code;
const RESCHED_ERR_SLOT_NOT_OFFERED: &str =
    b::bookings::reschedule::v0_1::error_codes::SLOT_NOT_OFFERED.code;
const RESCHED_ERR_NOTICE_PASSED: &str =
    b::bookings::reschedule::v0_1::error_codes::NOTICE_PASSED.code;
const RESCHED_ERR_BOOKING_CANCELLED: &str =
    b::bookings::reschedule::v0_1::error_codes::BOOKING_CANCELLED.code;
const CANCEL_ERR_NOTICE_PASSED: &str = b::bookings::cancel::v0_1::error_codes::NOTICE_PASSED.code;
const BK_LIST_ERR_RANGE_INVALID: &str = b::bookings::list::v0_1::error_codes::RANGE_INVALID.code;
const BUSY_ERR_INTERVALS_INVALID: &str = b::busy::put::v0_1::error_codes::INTERVALS_INVALID.code;

const SHOW_ERR_NOT_FOUND: &str = vti_specs::vtc::events::show::v0_5::error_codes::NOT_FOUND.code;

const SPEC: &str = "https://trusttasks.org/spec/";

/// `notFound`, as the spine answers it: a refused task whose reason is `not_found`.
const NOT_FOUND: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;

fn uri(task: &str) -> String {
    let v = match task {
        "pages/create" | "pages/update" | "pages/show" | "pages/list" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/booking/{task}/{v}")
}

fn events_uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "update" | "cancel" => "0.4",
        "mine/list" => "0.3",
        "registrations/decide" => "0.3",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    error_code(doc).unwrap_or_default()
}

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

/// Midnight UTC `days` from today.
fn day(days: i64) -> SystemTime {
    clock::start_of_day(clock::utc_day(clock::shift_days(SystemTime::now(), days)))
}

/// `hh:mm` UTC on the day `days` from today.
fn at(days: i64, h: i64, m: i64) -> SystemTime {
    day(days) + clock::hours(h) + clock::minutes(m)
}

// ─── fixtures ────────────────────────────────────────────────────────────

async fn community() -> TestVtc {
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

async fn member(tv: &TestVtc) -> Party {
    let m = party_with_role(tv, VtcRole::Member, &[]).await;
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(m.did.clone()),
    )
    .await
    .unwrap();
    vtc_service::directory::cards::ensure(
        tv.state.directory.ks(),
        &m.did,
        &vtc_service::directory::model::Settings::default(),
        None,
    )
    .await
    .unwrap();
    m
}

/// Every day, 00:00 – 23:30 UTC.
fn all_week() -> Value {
    let days = [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    ];
    json!({
        "timeZone": "Etc/UTC",
        "weekly": days.iter().map(|d| json!({ "day": d, "startTime": "00:00", "endTime": "23:30" })).collect::<Vec<_>>(),
    })
}

/// A page: `intro` (30 minutes, members and guests), `guests-only` (guests), `asked` (members,
/// a required question) and `capped` (members, one a day, a day's notice for members).
fn page_body() -> Value {
    json!({
        "title": "Mentoring calls",
        "availability": all_week(),
        "meetingTypes": [
            {
                "meetingTypeId": "intro",
                "title": "Intro call",
                "lengthMinutes": 30,
                "place": { "virtualPlaces": [{ "uri": "https://meet.example/priya" }] },
                "tiers": [{ "tier": "members" }, { "tier": "guests" }]
            },
            {
                "meetingTypeId": "guests-only",
                "title": "Open hour",
                "lengthMinutes": 30,
                "tiers": [{ "tier": "guests" }]
            },
            {
                "meetingTypeId": "asked",
                "title": "Review",
                "lengthMinutes": 30,
                "questions": [{ "questionId": "topic", "label": "Topic", "kind": "text", "required": true }],
                "tiers": [{ "tier": "members" }]
            },
            {
                "meetingTypeId": "capped",
                "title": "Deep dive",
                "lengthMinutes": 60,
                "dailyCap": 1,
                "tiers": [{ "tier": "members", "minimumNoticeMinutes": 60 }]
            }
        ]
    })
}

async fn create_page(tv: &TestVtc, host: &Party) -> (String, String) {
    let (status, doc) = call(tv, host, &uri("pages/create"), page_body()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let page = &payload(&doc)["page"];
    let link = page["link"].as_str().expect("the host sees the link");
    let code = link.split("_id=").nth(1).unwrap().to_string();
    (page["pageId"].as_str().unwrap().to_string(), code)
}

async fn book(tv: &TestVtc, who: &Party, page: &str, mt: &str, start: SystemTime) -> Value {
    call(
        tv,
        who,
        &uri("bookings/book"),
        json!({ "pageId": page, "meetingTypeId": mt, "start": stamp(start) }),
    )
    .await
    .1
}

async fn slots(tv: &TestVtc, who: &Party, page: &str, mt: &str) -> Value {
    call(
        tv,
        who,
        &uri("slots/list"),
        json!({ "pageId": page, "meetingTypeId": mt,
                "from": stamp(at(3, 9, 0)), "to": stamp(at(3, 12, 0)) }),
    )
    .await
    .1
}

const DENY_PAGES: &str = r#"package vtc.events
import rego.v1
default decision := {"effect": "allow"}
decision := {"effect": "deny", "with": {"reason": "no booking pages here"}} if {
    startswith(input.operation, "bookingPage")
}
"#;

async fn activate_events_policy(tv: &TestVtc, source: &str) {
    use sha2::{Digest, Sha256};
    use vtc_service::policy::{Policy, PolicyPurpose, set_active_policy_id, store_policy};
    let id = uuid::Uuid::new_v4();
    let now = SystemTime::now();
    store_policy(
        &tv.state.policies_ks,
        &Policy {
            id,
            purpose: PolicyPurpose::Events,
            rego_source: source.into(),
            sha256: Sha256::digest(source.as_bytes()).into(),
            activated_at: Some(now),
            author_did: "did:key:policy-author".into(),
            created_at: now,
            version: 99,
            name: None,
            description: None,
        },
    )
    .await
    .unwrap();
    set_active_policy_id(&tv.state.active_policies_ks, PolicyPurpose::Events, id)
        .await
        .unwrap();
}

// ─── pages ───────────────────────────────────────────────────────────────

/// VTI-BKG-001, 002, 010, 020, 030: each declared refusal of `pages/create`, `pages/update`
/// and `pages/delete`; a page is its host's alone.
#[tokio::test]
async fn vti_bkg_002_page_refusals() {
    let tv = community().await;
    let host = member(&tv).await;
    let other = member(&tv).await;

    // VTI-BKG-002: only an active member keeps a page.
    let (status, _) = call(&tv, &Party::new(), &uri("pages/create"), page_body()).await;
    assert_ne!(status, StatusCode::OK);

    let mut bad_zone = page_body();
    bad_zone["availability"]["timeZone"] = json!("Mars/Olympus_Mons");
    let (_, doc) = call(&tv, &host, &uri("pages/create"), bad_zone.clone()).await;
    assert_eq!(
        tt_error_code(&doc),
        PG_CREATE_ERR_AVAILABILITY_INVALID,
        "{doc}"
    );
    let mut dup = page_body();
    dup["meetingTypes"][1]["meetingTypeId"] = json!("intro");
    let (_, doc) = call(&tv, &host, &uri("pages/create"), dup.clone()).await;
    assert_eq!(
        tt_error_code(&doc),
        PG_CREATE_ERR_MEETING_TYPE_INVALID,
        "{doc}"
    );
    let mut misplaced = page_body();
    misplaced["meetingTypes"][1]["tiers"][0]["partners"] = json!(["did:example:partner"]);
    let (_, doc) = call(&tv, &host, &uri("pages/create"), misplaced).await;
    assert_eq!(
        tt_error_code(&doc),
        PG_CREATE_ERR_MEETING_TYPE_INVALID,
        "{doc}"
    );

    let (page, _) = create_page(&tv, &host).await;
    let (_, doc) = call(
        &tv,
        &host,
        &uri("pages/update"),
        json!({ "pageId": page, "availability": bad_zone["availability"] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PG_UPDATE_ERR_AVAILABILITY_INVALID,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &host,
        &uri("pages/update"),
        json!({ "pageId": page, "meetingTypes": dup["meetingTypes"] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PG_UPDATE_ERR_MEETING_TYPE_INVALID,
        "{doc}"
    );
    // VTI-BKG-001: only the host changes it; anyone else finds nothing.
    let (status, doc) = call(
        &tv,
        &other,
        &uri("pages/update"),
        json!({ "pageId": page, "title": "Mine now" }),
    )
    .await;
    assert_eq!(status, NOT_FOUND, "{doc}");
    let (status, doc) = call(&tv, &other, &uri("pages/delete"), json!({ "pageId": page })).await;
    assert_eq!(status, NOT_FOUND, "{doc}");

    // VTI-BKG-002, VTI-EVT-080: the events policy is asked last, and may refuse.
    activate_events_policy(&tv, DENY_PAGES).await;
    let (_, doc) = call(&tv, &host, &uri("pages/create"), page_body()).await;
    assert_eq!(tt_error_code(&doc), PG_CREATE_ERR_POLICY_REFUSED, "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &uri("pages/update"),
        json!({ "pageId": page, "title": "Renamed" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PG_UPDATE_ERR_POLICY_REFUSED, "{doc}");

    // Booking pages off.
    tv.state.config.write().await.events.booking_pages = false;
    let (_, doc) = call(&tv, &host, &uri("pages/create"), page_body()).await;
    assert_eq!(tt_error_code(&doc), PG_CREATE_ERR_BOOKING_OFF, "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &uri("pages/update"),
        json!({ "pageId": page, "title": "Renamed" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PG_UPDATE_ERR_BOOKING_OFF, "{doc}");
    let (_, doc) = call(&tv, &host, &uri("pages/delete"), json!({ "pageId": page })).await;
    assert_eq!(tt_error_code(&doc), PG_DELETE_ERR_BOOKING_OFF, "{doc}");
}

/// VTI-BKG-004, 030, 031: a booker is placed in the tier they prove, sees only what that tier
/// may book, and nobody else finds the page; a presentation that does not verify is refused.
#[tokio::test]
async fn vti_bkg_031_tiers_are_proven() {
    let tv = community().await;
    let host = member(&tv).await;
    let m = member(&tv).await;
    let stranger = Party::new();
    let (page, link_code) = create_page(&tv, &host).await;

    // The host: all of it, the link and the places.
    let (status, doc) = call(&tv, &host, &uri("pages/show"), json!({ "pageId": page })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("tier").is_none());
    assert_eq!(
        payload(&doc)["page"]["meetingTypes"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert!(
        payload(&doc)["page"]["meetingTypes"][0]
            .get("place")
            .is_some()
    );

    // A member: the members tier's meeting types, without places or other tiers' rules.
    let (status, doc) = call(&tv, &m, &uri("pages/show"), json!({ "pageId": page })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["tier"], "members");
    let types = payload(&doc)["page"]["meetingTypes"].as_array().unwrap();
    let ids: Vec<&str> = types
        .iter()
        .map(|t| t["meetingTypeId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["intro", "asked", "capped"]);
    assert!(types[0].get("place").is_none(), "{doc}");
    assert_eq!(types[0]["tiers"], json!([{ "tier": "members" }]));
    assert!(payload(&doc)["page"].get("link").is_none());

    // A stranger without the link finds nothing; with it, a guest.
    let (status, _) = call(
        &tv,
        &stranger,
        &uri("pages/show"),
        json!({ "pageId": page }),
    )
    .await;
    assert_eq!(status, NOT_FOUND);
    let (status, doc) = call(
        &tv,
        &stranger,
        &uri("pages/show"),
        json!({ "pageId": page, "linkCode": link_code }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["tier"], "guests");
    // A presentation that does not verify is refused, never used to see the page.
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("pages/show"),
        json!({ "pageId": page, "linkCode": link_code, "presentation": {} }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PG_SHOW_ERR_PRESENTATION_INVALID,
        "{doc}"
    );

    // Members list the pages a tier admits them to; others reach a page by its link.
    let (status, doc) = call(&tv, &m, &uri("pages/list"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["items"].as_array().unwrap().len(), 1);
    let (status, _) = call(&tv, &stranger, &uri("pages/list"), json!({})).await;
    assert_ne!(status, StatusCode::OK);
}

// ─── slots and busy time ─────────────────────────────────────────────────

/// VTI-BKG-020 – 022, 040, 041: slots in the availability, clear of the busy time the host's
/// agent supplied, never saying why; busy time only from the host, merged and on quarter hours.
#[tokio::test]
async fn vti_bkg_040_slots_and_busy_time() {
    let tv = community().await;
    let host = member(&tv).await;
    let m = member(&tv).await;
    let stranger = Party::new();
    let (page, link_code) = create_page(&tv, &host).await;
    let doc = slots(&tv, &m, &page, "intro").await;
    assert_eq!(payload(&doc)["tier"], "members", "{doc}");
    assert_eq!(payload(&doc)["slots"].as_array().unwrap().len(), 6, "{doc}");

    let (_, doc) = call(
        &tv,
        &m,
        &uri("slots/list"),
        json!({ "pageId": page, "meetingTypeId": "intro",
                "from": stamp(at(3, 12, 0)), "to": stamp(at(3, 9, 0)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SLOTS_ERR_RANGE_INVALID, "{doc}");
    let doc = slots(&tv, &m, &page, "guests-only").await;
    assert_eq!(tt_error_code(&doc), SLOTS_ERR_TIER_NOT_OFFERED, "{doc}");
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("slots/list"),
        json!({ "pageId": page, "meetingTypeId": "intro", "linkCode": link_code,
                "presentation": {}, "from": stamp(at(3, 9, 0)), "to": stamp(at(3, 12, 0)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SLOTS_ERR_PRESENTATION_INVALID, "{doc}");

    // VTI-BKG-040: only the host supplies busy time; anyone else finds no page.
    let busy = json!({ "pageId": page, "intervals": [
        { "start": stamp(at(3, 10, 0)), "end": stamp(at(3, 11, 0)) }] });
    let (status, _) = call(&tv, &m, &uri("busy/put"), busy.clone()).await;
    assert_eq!(status, NOT_FOUND);
    let (status, doc) = call(&tv, &host, &uri("busy/put"), busy).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["intervals"], 1);
    let doc = slots(&tv, &m, &page, "intro").await;
    let starts: Vec<&str> = payload(&doc)["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["start"].as_str().unwrap())
        .collect();
    assert_eq!(starts.len(), 4, "{doc}");
    assert!(!starts.contains(&stamp(at(3, 10, 0)).as_str()));
    // VTI-BKG-041: nothing in the answer says why, or that busy time exists.
    assert!(!doc.to_string().contains("busy"), "{doc}");

    for bad in [
        json!([{ "start": stamp(at(3, 10, 5)), "end": stamp(at(3, 11, 0)) }]),
        json!([{ "start": stamp(at(3, 10, 0)), "end": stamp(at(3, 11, 0)) },
               { "start": stamp(at(3, 11, 0)), "end": stamp(at(3, 12, 0)) }]),
        json!([{ "start": stamp(at(120, 10, 0)), "end": stamp(at(120, 11, 0)) }]),
    ] {
        let (_, doc) = call(
            &tv,
            &host,
            &uri("busy/put"),
            json!({ "pageId": page, "intervals": bad }),
        )
        .await;
        assert_eq!(tt_error_code(&doc), BUSY_ERR_INTERVALS_INVALID, "{doc}");
    }
    // An empty supply withdraws it (VTI-CAL-060).
    let (_, doc) = call(
        &tv,
        &host,
        &uri("busy/put"),
        json!({ "pageId": page, "intervals": [] }),
    )
    .await;
    assert_eq!(payload(&doc)["intervals"], 0, "{doc}");
    let doc = slots(&tv, &m, &page, "intro").await;
    assert_eq!(payload(&doc)["slots"].as_array().unwrap().len(), 6, "{doc}");
    // The host sees when it was last supplied.
    let (_, doc) = call(&tv, &host, &uri("pages/show"), json!({ "pageId": page })).await;
    assert!(payload(&doc)["page"]["busySuppliedAt"].is_string(), "{doc}");
}

// ─── bookings ────────────────────────────────────────────────────────────

/// VTI-BKG-011, 021, 050, 051, 053: each declared refusal of `bookings/book`; a booking is an
/// unlisted meeting only its two parties see, reaching both of their agents.
#[tokio::test]
async fn vti_bkg_051_booking_a_slot() {
    let tv = community().await;
    let host = member(&tv).await;
    let m = member(&tv).await;
    let rival = member(&tv).await;
    let bystander = member(&tv).await;
    let stranger = Party::new();
    let (page, link_code) = create_page(&tv, &host).await;
    let ten = at(3, 10, 0);

    let doc = book(&tv, &m, &page, "intro", ten).await;
    assert!(error_code(&doc).is_none(), "{doc}");
    let receipt = payload(&doc).clone();
    assert_eq!(receipt["booking"]["status"], "going");
    assert_eq!(receipt["booking"]["tier"], "members");
    assert_eq!(receipt["booking"]["start"], stamp(ten));
    let event_id = receipt["event"]["eventId"].as_str().unwrap().to_string();

    // VTI-BKG-051: the second booking of a slot is refused, offering the next free ones.
    let doc = book(&tv, &rival, &page, "intro", ten).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_SLOT_TAKEN, "{doc}");
    let next = &doc["payload"]["details"]["nextSlots"];
    assert_eq!(next[0]["start"], stamp(at(3, 10, 30)), "{doc}");
    // VTI-BKG-053.
    let doc = book(&tv, &host, &page, "intro", at(3, 11, 0)).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_OWN_PAGE, "{doc}");
    // VTI-BKG-030: a member may not book what only guests are offered.
    let doc = book(&tv, &rival, &page, "guests-only", at(3, 11, 0)).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_TIER_NOT_OFFERED, "{doc}");
    // VTI-BKG-011.
    let doc = book(&tv, &rival, &page, "asked", at(3, 11, 0)).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_ANSWERS_INVALID, "{doc}");
    // Not a slot: off the half hour.
    let doc = book(&tv, &rival, &page, "intro", at(3, 11, 10)).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_SLOT_NOT_OFFERED, "{doc}");
    // VTI-BKG-021: one a day.
    let doc = book(&tv, &rival, &page, "capped", at(4, 9, 0)).await;
    assert!(error_code(&doc).is_none(), "{doc}");
    let doc = book(&tv, &m, &page, "capped", at(4, 14, 0)).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_LIMIT_REACHED, "{doc}");
    // A presentation that does not verify.
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("bookings/book"),
        json!({ "pageId": page, "meetingTypeId": "intro", "start": stamp(at(3, 13, 0)),
                "linkCode": link_code, "presentation": {} }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_PRESENTATION_INVALID, "{doc}");

    // VTI-BKG-050: the booker and the host see the event; nobody else does.
    let (status, doc) = call(&tv, &m, &events_uri("show"), json!({ "eventId": event_id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ev = &payload(&doc)["event"];
    assert_eq!(ev["kind"], "meeting");
    assert_eq!(ev["listed"], false);
    assert_eq!(ev["roster"], "hidden");
    let (status, doc) = call(
        &tv,
        &host,
        &events_uri("show"),
        json!({ "eventId": event_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(
        payload(&doc)["event"]["access"].is_object(),
        "the host sees the place"
    );
    let (status, doc) = call(
        &tv,
        &bystander,
        &events_uri("show"),
        json!({ "eventId": event_id }),
    )
    .await;
    assert_eq!(status, NOT_FOUND);
    assert_eq!(tt_error_code(&doc), SHOW_ERR_NOT_FOUND, "{doc}");
    // Both parties' agents read it from their own registrations.
    for who in [&m, &host] {
        let (_, doc) = call(&tv, who, &events_uri("mine/list"), json!({})).await;
        assert!(
            payload(&doc)["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["event"]["eventId"] == event_id),
            "{doc}"
        );
    }

    // VTI-BKG-032: a guest's booking waits for the host.
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("bookings/book"),
        json!({ "pageId": page, "meetingTypeId": "intro", "start": stamp(at(3, 13, 0)),
                "linkCode": link_code }),
    )
    .await;
    assert!(error_code(&doc).is_none(), "{doc}");
    assert_eq!(payload(&doc)["booking"]["status"], "pending");
    assert_eq!(payload(&doc)["booking"]["bookerDid"], stranger.did);
    let reg_id = payload(&doc)["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, doc) = call(
        &tv,
        &host,
        &events_uri("registrations/decide"),
        json!({ "registrationId": reg_id, "decision": "approve" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// VTI-BKG-050: a booking's audience is answered as its parties — never as every member —
/// it is listed to them alone, and it is changed and cancelled through its page, since an
/// `Event` older than 0.5 cannot carry `parties`.
#[tokio::test]
async fn vti_bkg_050_a_bookings_audience_is_its_parties() {
    let tv = community().await;
    let host = member(&tv).await;
    let m = member(&tv).await;
    let bystander = member(&tv).await;
    let (page, _) = create_page(&tv, &host).await;
    let doc = book(&tv, &m, &page, "intro", at(3, 10, 0)).await;
    assert!(error_code(&doc).is_none(), "{doc}");
    let event_id = payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let window = json!({ "from": stamp(day(1)), "to": stamp(day(10)) });

    for who in [&m, &host] {
        let (status, doc) = call(
            &tv,
            who,
            &events_uri("show"),
            json!({ "eventId": event_id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        let audience = &payload(&doc)["event"]["audience"];
        assert_eq!(audience, &json!({ "scope": "parties" }), "{doc}");

        let (status, doc) = call(&tv, who, &events_uri("list"), window.clone()).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        let item = payload(&doc)["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["event"]["eventId"] == event_id)
            .cloned()
            .unwrap_or_else(|| panic!("a party lists its booking: {doc}"));
        assert_eq!(item["event"]["audience"]["scope"], "parties", "{doc}");
    }

    // Nobody else lists or sees it.
    let (status, doc) = call(&tv, &bystander, &events_uri("list"), window).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(
        !payload(&doc)["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["event"]["eventId"] == event_id),
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &bystander,
        &events_uri("show"),
        json!({ "eventId": event_id }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SHOW_ERR_NOT_FOUND, "{doc}");

    // Its host changes and cancels it through the page, not through the events tasks.
    for (task, body) in [
        ("update", json!({ "eventId": event_id, "title": "Renamed" })),
        ("cancel", json!({ "eventId": event_id })),
    ] {
        let (status, doc) = call(&tv, &host, &events_uri(task), body).await;
        assert_ne!(status, StatusCode::OK, "{task}: {doc}");
        assert!(error_code(&doc).is_some(), "{task}: {doc}");
    }
}

/// VTI-BKG-052: the booker reschedules and cancels within the notice; the host cancels at any
/// time; a reschedule raises the event's sequence.
#[tokio::test]
async fn vti_bkg_052_reschedule_and_cancel() {
    let tv = community().await;
    let host = member(&tv).await;
    let m = member(&tv).await;
    let rival = member(&tv).await;
    let (page, _) = create_page(&tv, &host).await;

    let doc = book(&tv, &m, &page, "intro", at(3, 10, 0)).await;
    let booking = payload(&doc)["booking"]["bookingId"]
        .as_str()
        .unwrap()
        .to_string();
    let doc = book(&tv, &rival, &page, "intro", at(3, 11, 0)).await;
    assert!(error_code(&doc).is_none(), "{doc}");

    let resched = |start: SystemTime| json!({ "bookingId": booking, "start": stamp(start) });
    let (status, doc) = call(&tv, &m, &uri("bookings/reschedule"), resched(at(3, 14, 0))).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["booking"]["start"], stamp(at(3, 14, 0)));
    assert_eq!(payload(&doc)["event"]["sequence"], 1);
    let (_, doc) = call(&tv, &m, &uri("bookings/reschedule"), resched(at(3, 11, 0))).await;
    assert_eq!(tt_error_code(&doc), RESCHED_ERR_SLOT_TAKEN, "{doc}");
    let (_, doc) = call(&tv, &m, &uri("bookings/reschedule"), resched(at(3, 14, 10))).await;
    assert_eq!(tt_error_code(&doc), RESCHED_ERR_SLOT_NOT_OFFERED, "{doc}");
    // Only the booker reschedules.
    let (status, _) = call(
        &tv,
        &rival,
        &uri("bookings/reschedule"),
        resched(at(3, 15, 0)),
    )
    .await;
    assert_eq!(status, NOT_FOUND);

    // The tier's notice grows past the booking's start: the booker may no longer move or
    // cancel it; the host still may.
    let mut body = page_body();
    body["meetingTypes"][0]["minimumNoticeMinutes"] = json!(30 * 24 * 60);
    body["pageId"] = json!(page);
    body.as_object_mut().unwrap().remove("title");
    body.as_object_mut().unwrap().remove("availability");
    let (status, doc) = call(&tv, &host, &uri("pages/update"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(&tv, &m, &uri("bookings/reschedule"), resched(at(3, 15, 0))).await;
    assert_eq!(tt_error_code(&doc), RESCHED_ERR_NOTICE_PASSED, "{doc}");
    let (_, doc) = call(
        &tv,
        &m,
        &uri("bookings/cancel"),
        json!({ "bookingId": booking }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CANCEL_ERR_NOTICE_PASSED, "{doc}");
    let (status, doc) = call(
        &tv,
        &host,
        &uri("bookings/cancel"),
        json!({ "bookingId": booking, "reason": "Travelling" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["changed"], true);
    let (_, doc) = call(
        &tv,
        &host,
        &uri("bookings/cancel"),
        json!({ "bookingId": booking }),
    )
    .await;
    assert_eq!(payload(&doc)["changed"], false, "{doc}");
    let (_, doc) = call(&tv, &m, &uri("bookings/reschedule"), resched(at(3, 15, 0))).await;
    assert_eq!(tt_error_code(&doc), RESCHED_ERR_BOOKING_CANCELLED, "{doc}");
}

/// VTI-BKG-003, 011: deleting a page cancels what has not started; a host lists the bookings on
/// their pages with answers, a booker their own without.
#[tokio::test]
async fn vti_bkg_003_deleting_a_page_cancels_its_bookings() {
    let tv = community().await;
    let host = member(&tv).await;
    let m = member(&tv).await;
    let (page, _) = create_page(&tv, &host).await;
    let (_, doc) = call(
        &tv,
        &m,
        &uri("bookings/book"),
        json!({ "pageId": page, "meetingTypeId": "asked", "start": stamp(at(3, 10, 0)),
                "answers": { "topic": "My thesis" } }),
    )
    .await;
    assert!(error_code(&doc).is_none(), "{doc}");

    let (_, doc) = call(&tv, &host, &uri("bookings/list"), json!({ "role": "host" })).await;
    assert_eq!(
        payload(&doc)["items"][0]["answers"]["topic"],
        "My thesis",
        "{doc}"
    );
    let (_, doc) = call(&tv, &m, &uri("bookings/list"), json!({ "role": "booker" })).await;
    assert_eq!(payload(&doc)["items"].as_array().unwrap().len(), 1, "{doc}");
    assert!(payload(&doc)["items"][0].get("answers").is_none(), "{doc}");
    let (_, doc) = call(
        &tv,
        &m,
        &uri("bookings/list"),
        json!({ "role": "booker", "from": stamp(at(4, 0, 0)), "to": stamp(at(3, 0, 0)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BK_LIST_ERR_RANGE_INVALID, "{doc}");

    let (status, doc) = call(
        &tv,
        &host,
        &uri("pages/delete"),
        json!({ "pageId": page, "reason": "Closing the page" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["bookingsCancelled"], 1);
    let (_, doc) = call(&tv, &m, &uri("bookings/list"), json!({ "role": "booker" })).await;
    assert_eq!(payload(&doc)["items"][0]["status"], "removed", "{doc}");
    let (status, _) = call(&tv, &m, &uri("pages/show"), json!({ "pageId": page })).await;
    assert_eq!(status, NOT_FOUND);
}

/// Every booking task whose specification declares `notFound`
/// (trustoverip/dtgwg-trust-tasks-tf#1433) answers it for a page or booking nothing the
/// signer may see carries, not a generic `taskFailed`. The error-code census names this
/// test for each of those codes.
#[tokio::test]
async fn every_booking_task_answers_its_declared_not_found() {
    let tv = community().await;
    let host = member(&tv).await;
    const PAGE: &str = "bkp_NoSuchPageAnywhere000001";
    const BOOKING: &str = "bkg_NoSuchBookingAnywhere001";

    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "bookings/cancel",
            json!({ "bookingId": BOOKING }),
            b::bookings::cancel::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "bookings/reschedule",
            json!({ "bookingId": BOOKING, "start": stamp(at(7, 10, 0)) }),
            b::bookings::reschedule::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "busy/put",
            json!({ "pageId": PAGE, "intervals": [] }),
            b::busy::put::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "pages/delete",
            json!({ "pageId": PAGE }),
            b::pages::delete::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "pages/show",
            json!({ "pageId": PAGE }),
            b::pages::show::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "pages/update",
            json!({ "pageId": PAGE, "title": "Office hours" }),
            b::pages::update::v0_2::error_codes::NOT_FOUND.code,
        ),
    ];

    let mut wrong = Vec::new();
    for (task, body, code) in cases {
        let (_, doc) = call(&tv, &host, &uri(task), body).await;
        if tt_error_code(&doc) != code {
            wrong.push(format!("{task}: wanted {code}, got {doc}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// VTI-BKG-051, 022: a guest's pending booking holds its slot against another guest, but yields
/// to a booker in the `members` tier — whose booking declines it, telling the guest only that
/// the slot is no longer available — and the pending bookings a booker, and the guests, hold on
/// a page are bounded.
#[tokio::test]
async fn vti_bkg_051_a_guests_pending_booking_yields_to_a_member() {
    let tv = community().await;
    let host = member(&tv).await;
    let m = member(&tv).await;
    let (page, link_code) = create_page(&tv, &host).await;
    let ten = at(3, 10, 0);

    let guest = Party::new();
    let doc = guest_book(&tv, &guest, &page, &link_code, ten).await;
    assert_eq!(payload(&doc)["booking"]["status"], "pending", "{doc}");
    let event_id = payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let reg_id = payload(&doc)["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    // Pending, it holds the slot against another guest.
    let doc = guest_book(&tv, &Party::new(), &page, &link_code, ten).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_SLOT_TAKEN, "{doc}");
    // A member is offered it, and books it.
    let doc = slots(&tv, &m, &page, "intro").await;
    assert!(
        payload(&doc)["slots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["start"] == json!(stamp(ten))),
        "{doc}"
    );
    let doc = book(&tv, &m, &page, "intro", ten).await;
    assert!(error_code(&doc).is_none(), "{doc}");
    assert_eq!(payload(&doc)["booking"]["status"], "going");
    // The guest's booking is declined, saying only that the slot is gone.
    let reg = vtc_service::community_events::registrations_of(&tv.state.events_ks, &event_id)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.registration_id == reg_id)
        .expect("the guest's registration");
    assert_eq!(reg.status.as_str(), "declined", "{reg:?}");
    assert_eq!(
        reg.note.as_deref(),
        Some(vtc_service::booking::SLOT_NO_LONGER_AVAILABLE)
    );

    // Bounded: one guest holds at most the booker's limit of pending bookings on the page.
    let eager = Party::new();
    for i in 0..vtc_service::booking::MAX_PENDING_PER_BOOKER as i64 {
        let doc = guest_book(&tv, &eager, &page, &link_code, at(5, 9 + i, 0)).await;
        assert_eq!(payload(&doc)["booking"]["status"], "pending", "{doc}");
    }
    let doc = guest_book(&tv, &eager, &page, &link_code, at(5, 20, 0)).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_LIMIT_REACHED, "{doc}");
}

/// A guest's booking of `intro` at `start` on `page`, by its link.
async fn guest_book(
    tv: &TestVtc,
    who: &Party,
    page: &str,
    link_code: &str,
    start: SystemTime,
) -> Value {
    call(
        tv,
        who,
        &uri("bookings/book"),
        json!({ "pageId": page, "meetingTypeId": "intro", "start": stamp(start),
                "linkCode": link_code }),
    )
    .await
    .1
}
