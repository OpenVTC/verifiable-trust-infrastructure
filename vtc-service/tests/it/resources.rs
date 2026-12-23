//! Bookable resources (`vtc/resources/*`, VTI-RES-001 – 063): the rooms, equipment and vehicles a
//! community owns, booked for its events or standalone.
//!
//! Every declared refusal of the resource tasks — and the resource refusals the events tasks
//! gained — is driven here and asserted by its code (the error-code census names these tests).

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::acl::{
    AdminAuthority, AdminRole, Capability, CapabilityGrant, CapabilityScope, ResourceQualifier,
    VtcRole, store_acl_entry,
};
use vtc_service::clock;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, error_code, party_with_role, payload};

use vti_specs::vtc::events as e;
use vti_specs::vtc::resources as r;

const CREATE_ERR_RESOURCES_OFF: &str = r::create::v0_2::error_codes::RESOURCES_OFF.code;
const CREATE_ERR_AVAILABILITY_INVALID: &str =
    r::create::v0_2::error_codes::AVAILABILITY_INVALID.code;
const CREATE_ERR_TIERS_INVALID: &str = r::create::v0_2::error_codes::TIERS_INVALID.code;
const CREATE_ERR_LENGTH_INVALID: &str = r::create::v0_2::error_codes::LENGTH_INVALID.code;
const UPDATE_ERR_RESOURCES_OFF: &str = r::update::v0_2::error_codes::RESOURCES_OFF.code;
const UPDATE_ERR_RESOURCE_RETIRED: &str = r::update::v0_2::error_codes::RESOURCE_RETIRED.code;
const UPDATE_ERR_AVAILABILITY_INVALID: &str =
    r::update::v0_2::error_codes::AVAILABILITY_INVALID.code;
const UPDATE_ERR_TIERS_INVALID: &str = r::update::v0_2::error_codes::TIERS_INVALID.code;
const UPDATE_ERR_LENGTH_INVALID: &str = r::update::v0_2::error_codes::LENGTH_INVALID.code;
const UPDATE_ERR_CAPACITY_BELOW_BOOKED: &str =
    r::update::v0_2::error_codes::CAPACITY_BELOW_BOOKED.code;
const RETIRE_ERR_RESOURCES_OFF: &str = r::retire::v0_1::error_codes::RESOURCES_OFF.code;
const RETIRE_ERR_RESOURCE_RETIRED: &str = r::retire::v0_1::error_codes::RESOURCE_RETIRED.code;
const SHOW_ERR_PRESENTATION_INVALID: &str = r::show::v0_2::error_codes::PRESENTATION_INVALID.code;
const SHOW_NOT_FOUND: &str = r::show::v0_2::error_codes::NOT_FOUND.code;
const BOOK_NOT_FOUND: &str = r::bookings::book::v0_1::error_codes::NOT_FOUND.code;
const LIST_ERR_PRESENTATION_INVALID: &str = r::list::v0_2::error_codes::PRESENTATION_INVALID.code;
const SLOTS_ERR_RANGE_INVALID: &str = r::slots::list::v0_1::error_codes::RANGE_INVALID.code;
const SLOTS_ERR_LENGTH_INVALID: &str = r::slots::list::v0_1::error_codes::LENGTH_INVALID.code;
const SLOTS_ERR_NOT_STANDALONE: &str = r::slots::list::v0_1::error_codes::NOT_STANDALONE.code;
const SLOTS_ERR_PRESENTATION_INVALID: &str =
    r::slots::list::v0_1::error_codes::PRESENTATION_INVALID.code;
const BOOK_ERR_RESOURCES_OFF: &str = r::bookings::book::v0_1::error_codes::RESOURCES_OFF.code;
const BOOK_ERR_RESOURCE_RETIRED: &str = r::bookings::book::v0_1::error_codes::RESOURCE_RETIRED.code;
const BOOK_ERR_NOT_FOR_EVENTS: &str = r::bookings::book::v0_1::error_codes::NOT_FOR_EVENTS.code;
const BOOK_ERR_NOT_STANDALONE: &str = r::bookings::book::v0_1::error_codes::NOT_STANDALONE.code;
const BOOK_ERR_EVENT_UNAVAILABLE: &str =
    r::bookings::book::v0_1::error_codes::EVENT_UNAVAILABLE.code;
const BOOK_ERR_OCCURRENCE_UNKNOWN: &str =
    r::bookings::book::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;
const BOOK_ERR_LENGTH_INVALID: &str = r::bookings::book::v0_1::error_codes::LENGTH_INVALID.code;
const BOOK_ERR_TIER_NOT_OFFERED: &str = r::bookings::book::v0_1::error_codes::TIER_NOT_OFFERED.code;
const BOOK_ERR_SLOT_NOT_OFFERED: &str = r::bookings::book::v0_1::error_codes::SLOT_NOT_OFFERED.code;
const BOOK_ERR_SLOT_TAKEN: &str = r::bookings::book::v0_1::error_codes::SLOT_TAKEN.code;
const BOOK_ERR_LIMIT_REACHED: &str = r::bookings::book::v0_1::error_codes::LIMIT_REACHED.code;
const BOOK_ERR_CAPACITY_EXCEEDED: &str =
    r::bookings::book::v0_1::error_codes::CAPACITY_EXCEEDED.code;
const BOOK_ERR_PRESENTATION_INVALID: &str =
    r::bookings::book::v0_1::error_codes::PRESENTATION_INVALID.code;
const DECIDE_ERR_NOT_PENDING: &str = r::bookings::decide::v0_1::error_codes::NOT_PENDING.code;
const DECIDE_ERR_CAPACITY_EXCEEDED: &str =
    r::bookings::decide::v0_1::error_codes::CAPACITY_EXCEEDED.code;
const CANCEL_ERR_NOT_ACTIVE: &str = r::bookings::cancel::v0_1::error_codes::NOT_ACTIVE.code;
const CANCEL_ERR_BOOKING_STARTED: &str =
    r::bookings::cancel::v0_1::error_codes::BOOKING_STARTED.code;
const CANCEL_ERR_NOTICE_TOO_SHORT: &str =
    r::bookings::cancel::v0_1::error_codes::NOTICE_TOO_SHORT.code;
const BK_LIST_ERR_RANGE_INVALID: &str = r::bookings::list::v0_1::error_codes::RANGE_INVALID.code;

const EV_UPDATE_ERR_RESOURCE_TAKEN: &str = e::update::v0_4::error_codes::RESOURCE_TAKEN.code;
const EV_UPDATE_ERR_RESOURCE_CAPACITY_EXCEEDED: &str =
    e::update::v0_4::error_codes::RESOURCE_CAPACITY_EXCEEDED.code;
const EV_PUBLISH_ERR_RESOURCE_CAPACITY_EXCEEDED: &str =
    e::publish::v0_4::error_codes::RESOURCE_CAPACITY_EXCEEDED.code;
const OCC_ERR_RESOURCE_TAKEN: &str = e::occurrences::update::v0_1::error_codes::RESOURCE_TAKEN.code;
const SPLIT_ERR_RESOURCE_TAKEN: &str = e::series::split::v0_1::error_codes::RESOURCE_TAKEN.code;

const SPEC: &str = "https://trusttasks.org/spec/";

fn uri(task: &str) -> String {
    let v = match task {
        "create" | "update" | "show" | "list" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/resources/{task}/{v}")
}

fn events_uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" => "0.4",
        "mine/list" => "0.3",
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

/// `hh:00` UTC on the day `days` from today.
fn at(days: i64, h: i64) -> SystemTime {
    clock::start_of_day(clock::utc_day(clock::shift_days(SystemTime::now(), days)))
        + clock::hours(h)
}

fn local(t: SystemTime) -> String {
    clock::local_secs(t)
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

/// An administrator who is also an active member: an event's host books a resource for it only
/// in a tier the resource admits them by (VTI-RES-020), and an administrator who is not a member
/// is in none.
pub(crate) async fn member_host(tv: &TestVtc) -> Party {
    let host = admin(tv).await;
    make_member(tv, &host).await;
    host
}

/// Record `p` as an active member with a directory card.
pub(crate) async fn make_member(tv: &TestVtc, p: &Party) {
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(p.did.clone()),
    )
    .await
    .unwrap();
    vtc_service::directory::cards::ensure(
        tv.state.directory.ks(),
        &p.did,
        &vtc_service::directory::model::Settings::default(),
        None,
    )
    .await
    .unwrap();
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

/// An active member holding `vtc.resources.manage` at `at` (unqualified when `None`).
async fn manager(tv: &TestVtc, at: Option<ResourceQualifier>) -> Party {
    let p = member(tv).await;
    let mut entry = vtc_service::acl::get_acl_entry(&tv.state.acl_ks, &p.did)
        .await
        .unwrap()
        .unwrap();
    entry.admin = AdminAuthority {
        capabilities: CapabilityScope::listed(vec![CapabilityGrant {
            capability: Capability::ResourcesManage,
            resource: at,
            additive: false,
        }])
        .unwrap(),
        ..AdminAuthority::for_role(AdminRole::CommunityAdmin)
    };
    store_acl_entry(&tv.state.acl_ks, &entry).await.unwrap();
    p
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

/// The workshop: a room for twenty, booked for events or standalone, half an hour kept free
/// after each booking.
fn workshop() -> Value {
    json!({
        "name": "Workshop",
        "kind": "room",
        "capacity": 20,
        "placeSummary": "Workshop, ground floor",
        "availability": all_week(),
        "bufferAfterMinutes": 30,
        "maximumLengthMinutes": 600,
    })
}

async fn create(tv: &TestVtc, who: &Party, body: Value) -> String {
    let (status, doc) = call(tv, who, &uri("create"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["resource"]["resourceId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn event(tv: &TestVtc, who: &Party, start: SystemTime, extra: Value) -> String {
    let mut body = json!({
        "title": "Intro to soldering",
        "when": { "start": local(start), "timeZone": "Etc/UTC", "duration": "PT2H" },
    });
    for (k, v) in extra.as_object().into_iter().flatten() {
        body[k] = v.clone();
    }
    let (status, doc) = call(tv, who, &events_uri("create"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn publish(tv: &TestVtc, who: &Party, id: &str) -> Value {
    call(tv, who, &events_uri("publish"), json!({ "eventId": id }))
        .await
        .1
}

async fn book(tv: &TestVtc, who: &Party, p: Value) -> Value {
    call(tv, who, &uri("bookings/book"), p).await.1
}

fn booking_id(doc: &Value) -> String {
    payload(doc)["booking"]["bookingId"]
        .as_str()
        .unwrap_or_else(|| panic!("no booking: {doc}"))
        .to_string()
}

// ─── resources ───────────────────────────────────────────────────────────

/// VTI-RES-001 – 004: only a manager creates, changes or retires a resource; its settings are
/// checked before anything is stored; a retired resource takes no change; a capacity never
/// falls below an event booked into it.
#[tokio::test]
async fn vti_res_002_resource_refusals() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let plain = member(&tv).await;

    // A member who is not a manager creates nothing.
    let (status, doc) = call(&tv, &plain, &uri("create"), workshop()).await;
    assert_ne!(status, StatusCode::OK, "{doc}");

    let mut bad = workshop();
    bad["availability"]["timeZone"] = json!("Mars/Olympus");
    let (_, doc) = call(&tv, &boss, &uri("create"), bad).await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_AVAILABILITY_INVALID,
        "{doc}"
    );
    let mut bad = workshop();
    bad["tiers"] = json!([{ "tier": "members" }, { "tier": "members" }]);
    let (_, doc) = call(&tv, &boss, &uri("create"), bad).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_TIERS_INVALID, "{doc}");
    let mut bad = workshop();
    bad["minimumLengthMinutes"] = json!(700);
    let (_, doc) = call(&tv, &boss, &uri("create"), bad).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_LENGTH_INVALID, "{doc}");

    let id = create(&tv, &boss, workshop()).await;

    // A member who may book it but not manage it is denied; a stranger sees nothing.
    let (status, doc) = call(
        &tv,
        &plain,
        &uri("update"),
        json!({ "resourceId": id, "name": "Mine now" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{doc}");

    for (field, value, code) in [
        (
            "availability",
            json!({ "timeZone": "Mars/Olympus", "weekly": [] }),
            UPDATE_ERR_AVAILABILITY_INVALID,
        ),
        (
            "tiers",
            json!([{ "tier": "guests", "audience": { "scope": "members" } }]),
            UPDATE_ERR_TIERS_INVALID,
        ),
        (
            "minimumLengthMinutes",
            json!(700),
            UPDATE_ERR_LENGTH_INVALID,
        ),
    ] {
        let mut p = json!({ "resourceId": id });
        p[field] = value;
        let (_, doc) = call(&tv, &boss, &uri("update"), p).await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }

    // VTI-RES-004: an event of fifteen booked into it holds the capacity at fifteen or more.
    let host = member_host(&tv).await;
    let ev = event(
        &tv,
        &host,
        at(3, 18),
        json!({ "registration": { "mode": "open", "capacity": 15 } }),
    )
    .await;
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": ev })).await;
    booking_id(&doc);
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": id, "capacity": 10 }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        UPDATE_ERR_CAPACITY_BELOW_BOOKED,
        "{doc}"
    );
    let (status, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": id, "capacity": 15, "name": "Workshop A" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["resource"]["name"], "Workshop A");
    assert_eq!(payload(&doc)["resource"]["kind"], "room");

    // VTI-RES-003: retired, it releases what has not started and takes nothing more.
    let (status, doc) = call(&tv, &boss, &uri("retire"), json!({ "resourceId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["released"], 1, "{doc}");
    assert_eq!(payload(&doc)["resource"]["status"], "retired");
    let (_, doc) = call(&tv, &boss, &uri("retire"), json!({ "resourceId": id })).await;
    assert_eq!(tt_error_code(&doc), RETIRE_ERR_RESOURCE_RETIRED, "{doc}");
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": id, "name": "Back" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_RESOURCE_RETIRED, "{doc}");
    let doc = book(
        &tv,
        &boss,
        json!({ "resourceId": id, "start": stamp(at(5, 10)), "end": stamp(at(5, 11)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_RESOURCE_RETIRED, "{doc}");

    // Resources turned off.
    let live = create(&tv, &boss, workshop()).await;
    tv.state.config.write().await.events.resources = false;
    let (_, doc) = call(&tv, &boss, &uri("create"), workshop()).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_RESOURCES_OFF, "{doc}");
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": live, "name": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_RESOURCES_OFF, "{doc}");
    let (_, doc) = call(&tv, &boss, &uri("retire"), json!({ "resourceId": live })).await;
    assert_eq!(tt_error_code(&doc), RETIRE_ERR_RESOURCES_OFF, "{doc}");
    let doc = book(
        &tv,
        &boss,
        json!({ "resourceId": live, "start": stamp(at(5, 10)), "end": stamp(at(5, 11)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_RESOURCES_OFF, "{doc}");
    let (status, doc) = call(&tv, &plain, &uri("list"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["resources"], json!([]));
}

/// VTI-RES-002: a manager qualified by one resource manages that one, and creates nothing.
#[tokio::test]
async fn vti_res_002_a_qualified_manager_manages_one_resource() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let id = create(&tv, &boss, workshop()).await;
    let other = create(&tv, &boss, workshop()).await;
    let keeper = manager(&tv, Some(ResourceQualifier::Resource(id.clone()))).await;

    let (status, doc) = call(&tv, &keeper, &uri("create"), workshop()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{doc}");
    let (status, doc) = call(
        &tv,
        &keeper,
        &uri("update"),
        json!({ "resourceId": id, "name": "Kept" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, doc) = call(
        &tv,
        &keeper,
        &uri("update"),
        json!({ "resourceId": other, "name": "Not mine" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{doc}");
}

/// VTI-RES-011, 051: a booker sees a resource with their own tier's rule; a manager sees all of
/// it; a stranger sees nothing; a presentation that does not verify is never used to see one.
#[tokio::test]
async fn vti_res_051_a_resource_as_the_caller_may_see_it() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let stranger = Party::new();
    let mut body = workshop();
    body["tiers"] = json!([
        { "tier": "members", "approvalRequired": false },
        { "tier": "known", "relationships": true, "approvalRequired": true }
    ]);
    let id = create(&tv, &boss, body).await;

    let (status, doc) = call(&tv, &alice, &uri("show"), json!({ "resourceId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let tiers = payload(&doc)["resource"]["tiers"].as_array().unwrap();
    assert_eq!(tiers.len(), 1);
    assert_eq!(tiers[0]["tier"], "members");
    let (_, doc) = call(&tv, &boss, &uri("show"), json!({ "resourceId": id })).await;
    assert_eq!(
        payload(&doc)["resource"]["tiers"].as_array().unwrap().len(),
        2
    );
    let (status, _) = call(&tv, &stranger, &uri("show"), json!({ "resourceId": id })).await;
    assert_ne!(status, StatusCode::OK);

    let bogus = json!({ "type": "VerifiablePresentation", "holder": stranger.did });
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("show"),
        json!({ "resourceId": id, "presentation": bogus.clone() }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SHOW_ERR_PRESENTATION_INVALID, "{doc}");
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("list"),
        json!({ "presentation": bogus.clone() }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), LIST_ERR_PRESENTATION_INVALID, "{doc}");
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("slots/list"),
        json!({ "resourceId": id, "from": stamp(at(1, 0)), "to": stamp(at(2, 0)), "presentation": bogus.clone() }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SLOTS_ERR_PRESENTATION_INVALID, "{doc}");
    let doc = book(
        &tv,
        &stranger,
        json!({ "resourceId": id, "start": stamp(at(5, 10)), "end": stamp(at(5, 11)), "presentation": bogus }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_PRESENTATION_INVALID, "{doc}");

    let (_, doc) = call(&tv, &alice, &uri("list"), json!({})).await;
    let listed = payload(&doc)["resources"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{doc}");
}

/// VTI-RES-010, 051: anyone who may book a resource sees its time as booked intervals with their
/// buffers and free slots — never who booked or for what.
#[tokio::test]
async fn vti_res_010_slots_and_booked_time() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let ben = member(&tv).await;
    let id = create(&tv, &boss, workshop()).await;

    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 10)), "end": stamp(at(4, 12)), "title": "Laser cutting" }),
    )
    .await;
    booking_id(&doc);

    let (status, doc) = call(
        &tv,
        &ben,
        &uri("slots/list"),
        json!({ "resourceId": id, "from": stamp(at(4, 0)), "to": stamp(at(5, 0)), "lengthMinutes": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let p = payload(&doc);
    assert_eq!(p["tier"], "members");
    assert_eq!(
        p["booked"],
        json!([{ "start": stamp(at(4, 10)), "end": stamp(at(4, 12) + clock::minutes(30)) }])
    );
    let slots = p["slots"].as_array().unwrap();
    assert!(
        slots
            .iter()
            .all(|s| s["start"] != json!(stamp(at(4, 11))) && s["start"] != json!(stamp(at(4, 12)))),
        "a slot inside the booking or its buffer is not offered: {doc}"
    );
    assert!(
        slots.iter().any(|s| s["start"] == json!(stamp(at(4, 13)))),
        "{doc}"
    );
    assert!(!doc.to_string().contains("Laser cutting"));

    for (p, code) in [
        (
            json!({ "resourceId": id, "from": stamp(at(5, 0)), "to": stamp(at(4, 0)) }),
            SLOTS_ERR_RANGE_INVALID,
        ),
        (
            json!({ "resourceId": id, "from": stamp(at(1, 0)), "to": stamp(at(80, 0)) }),
            SLOTS_ERR_RANGE_INVALID,
        ),
        (
            json!({ "resourceId": id, "from": stamp(at(4, 0)), "to": stamp(at(5, 0)), "lengthMinutes": 5 }),
            SLOTS_ERR_LENGTH_INVALID,
        ),
    ] {
        let (_, doc) = call(&tv, &ben, &uri("slots/list"), p).await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }

    let mut events_only = workshop();
    events_only["use"] = json!("events");
    let ev_only = create(&tv, &boss, events_only).await;
    let (_, doc) = call(
        &tv,
        &ben,
        &uri("slots/list"),
        json!({ "resourceId": ev_only, "from": stamp(at(4, 0)), "to": stamp(at(5, 0)), "lengthMinutes": 60 }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SLOTS_ERR_NOT_STANDALONE, "{doc}");
}

// ─── bookings ────────────────────────────────────────────────────────────

/// VTI-RES-020 – 023, 030: what a standalone booking and a booking for an event refuse.
#[tokio::test]
async fn vti_res_021_booking_refusals() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let ben = member(&tv).await;
    let host = member_host(&tv).await;
    let id = create(&tv, &boss, workshop()).await;

    // Standalone.
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 10)), "end": stamp(at(4, 10) + clock::minutes(5)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_LENGTH_INVALID, "{doc}");
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 10) + clock::minutes(7)), "end": stamp(at(4, 11) + clock::minutes(7)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_LENGTH_INVALID, "{doc}");
    // 23:30 – 00:30 is outside the windows.
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 23) + clock::minutes(30)), "end": stamp(at(5, 0) + clock::minutes(30)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_SLOT_NOT_OFFERED, "{doc}");
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 10)), "end": stamp(at(4, 12)) }),
    )
    .await;
    booking_id(&doc);
    let doc = book(
        &tv,
        &ben,
        json!({ "resourceId": id, "start": stamp(at(4, 11)), "end": stamp(at(4, 13)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_SLOT_TAKEN, "{doc}");
    assert!(
        !doc["payload"]["details"]["nextSlots"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{doc}"
    );

    // VTI-RES-011: the members' limit, and a tier the resource does not offer.
    let mut limited = workshop();
    limited["tiers"] =
        json!([{ "tier": "members", "bookerLimit": { "count": 1, "periodDays": 7 } }]);
    let limited = create(&tv, &boss, limited).await;
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": limited, "start": stamp(at(6, 10)), "end": stamp(at(6, 11)) }),
    )
    .await;
    booking_id(&doc);
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": limited, "start": stamp(at(7, 10)), "end": stamp(at(7, 11)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_LIMIT_REACHED, "{doc}");
    let mut known_only = workshop();
    known_only["tiers"] = json!([{ "tier": "known", "relationships": true }]);
    let known_only = create(&tv, &boss, known_only).await;
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": known_only, "start": stamp(at(6, 10)), "end": stamp(at(6, 11)) }),
    )
    .await;
    // VTI-RES-014: a member no tier admits learns nothing of the resource; its manager is told.
    assert_eq!(tt_error_code(&doc), BOOK_NOT_FOUND, "{doc}");
    let doc = book(
        &tv,
        &boss,
        json!({ "resourceId": known_only, "start": stamp(at(6, 10)), "end": stamp(at(6, 11)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_TIER_NOT_OFFERED, "{doc}");

    // VTI-RES-012: what it may be booked for.
    let mut events_only = workshop();
    events_only["use"] = json!("events");
    let events_only = create(&tv, &boss, events_only).await;
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": events_only, "start": stamp(at(6, 10)), "end": stamp(at(6, 11)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_NOT_STANDALONE, "{doc}");
    let mut standalone_only = workshop();
    standalone_only["use"] = json!("standalone");
    let standalone_only = create(&tv, &boss, standalone_only).await;
    let ev = event(&tv, &host, at(8, 18), json!({})).await;
    let doc = book(
        &tv,
        &host,
        json!({ "resourceId": standalone_only, "eventId": ev }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_NOT_FOR_EVENTS, "{doc}");

    // For an event: an occurrence only for a series; not a cancelled one; within the lengths it
    // takes; a published event's places within the room.
    let doc = book(
        &tv,
        &host,
        json!({ "resourceId": id, "eventId": ev, "occurrence": local(at(8, 18)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_OCCURRENCE_UNKNOWN, "{doc}");
    let long = event(
        &tv,
        &host,
        at(9, 8),
        json!({ "when": { "start": local(at(9, 8)), "timeZone": "Etc/UTC", "duration": "PT11H" } }),
    )
    .await;
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": long })).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_LENGTH_INVALID, "{doc}");
    let open = event(&tv, &host, at(10, 18), json!({})).await;
    let doc = publish(&tv, &host, &open).await;
    assert!(error_code(&doc).is_none(), "{doc}");
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": open })).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_CAPACITY_EXCEEDED, "{doc}");
    let (status, doc) = call(
        &tv,
        &host,
        &events_uri("cancel"),
        json!({ "eventId": open }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": open })).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_EVENT_UNAVAILABLE, "{doc}");

    // A member who does not host the event cannot book for it.
    let (status, _) = call(
        &tv,
        &alice,
        &uri("bookings/book"),
        json!({ "resourceId": id, "eventId": ev }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    // Neither one nor both of `eventId` and a time.
    let (status, _) = call(
        &tv,
        &alice,
        &uri("bookings/book"),
        json!({ "resourceId": id, "eventId": ev, "start": stamp(at(4, 10)), "end": stamp(at(4, 11)) }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
}

/// VTI-RES-023: a member's standalone booking is an unlisted event of its own, hidden, with the
/// member its only host and party, in their own calendar; cancelling it cancels the event.
#[tokio::test]
async fn vti_res_023_a_members_standalone_booking_is_an_event() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let ben = member(&tv).await;
    let id = create(&tv, &boss, workshop()).await;

    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 10)), "end": stamp(at(4, 12)), "title": "Laser cutting" }),
    )
    .await;
    let bid = booking_id(&doc);
    let p = payload(&doc);
    assert_eq!(p["booking"]["standalone"], true);
    assert_eq!(p["booking"]["status"], "confirmed");
    let ev = p["event"]["eventId"].as_str().unwrap().to_string();
    assert_eq!(p["booking"]["eventId"], json!(ev));

    let (status, doc) = call(&tv, &alice, &events_uri("show"), json!({ "eventId": ev })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let shown = &payload(&doc)["event"];
    assert_eq!(shown["title"], "Laser cutting");
    assert_eq!(shown["roster"], "hidden");
    assert_eq!(shown["listed"], false);
    assert_eq!(shown["audience"]["scope"], "parties");
    let (status, _) = call(&tv, &ben, &events_uri("show"), json!({ "eventId": ev })).await;
    assert_ne!(status, StatusCode::OK, "nobody else sees it");

    let (_, doc) = call(&tv, &alice, &events_uri("mine/list"), json!({})).await;
    assert!(
        doc.to_string().contains(&ev),
        "in the booker's own calendar: {doc}"
    );

    // Nobody else reads or cancels the booking; its booker does.
    let (status, _) = call(
        &tv,
        &ben,
        &uri("bookings/cancel"),
        json!({ "bookingId": bid }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("bookings/cancel"),
        json!({ "bookingId": bid }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["booking"]["status"], "cancelled");
    let (_, doc) = call(&tv, &alice, &events_uri("show"), json!({ "eventId": ev })).await;
    assert_eq!(payload(&doc)["event"]["status"], "cancelled", "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("bookings/cancel"),
        json!({ "bookingId": bid }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CANCEL_ERR_NOT_ACTIVE, "{doc}");
}

/// VTI-RES-022, 024, 030: a manager decides a booking that waits; the booker cancels within their
/// notice, a manager at any time; a booking that has started stands.
#[tokio::test]
async fn vti_res_022_decisions_and_cancellations() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let host = member_host(&tv).await;
    let mut body = workshop();
    body["tiers"] = json!([{ "tier": "members", "approvalRequired": true }]);
    let id = create(&tv, &boss, body).await;

    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 10)), "end": stamp(at(4, 12)) }),
    )
    .await;
    let bid = booking_id(&doc);
    assert_eq!(payload(&doc)["booking"]["status"], "pending");
    // A pending booking holds its slot.
    let doc = book(
        &tv,
        &host,
        json!({ "resourceId": id, "start": stamp(at(4, 11)), "end": stamp(at(4, 12)) }),
    )
    .await;
    assert!(error_code(&doc).is_some(), "{doc}");

    // Only a manager decides it.
    let (status, _) = call(
        &tv,
        &alice,
        &uri("bookings/decide"),
        json!({ "bookingId": bid, "decision": "approve" }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let (status, doc) = call(
        &tv,
        &boss,
        &uri("bookings/decide"),
        json!({ "bookingId": bid, "decision": "approve" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["booking"]["status"], "confirmed");
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("bookings/decide"),
        json!({ "bookingId": bid, "decision": "decline" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), DECIDE_ERR_NOT_PENDING, "{doc}");

    // VTI-RES-030 at approval: the event grew past the room since it was booked.
    let ev = event(
        &tv,
        &host,
        at(6, 18),
        json!({ "registration": { "mode": "open", "capacity": 10 } }),
    )
    .await;
    let doc = publish(&tv, &host, &ev).await;
    assert!(error_code(&doc).is_none(), "{doc}");
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": ev })).await;
    let pending = booking_id(&doc);
    assert_eq!(payload(&doc)["booking"]["status"], "pending");
    let ks = &tv.state.events_ks;
    let mut stored = vtc_service::community_events::get_event(ks, &ev)
        .await
        .unwrap()
        .unwrap();
    stored.registration = json!({ "mode": "open", "capacity": 40 });
    vtc_service::community_events::put_event(ks, &stored)
        .await
        .unwrap();
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("bookings/decide"),
        json!({ "bookingId": pending, "decision": "approve" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), DECIDE_ERR_CAPACITY_EXCEEDED, "{doc}");
    let (status, doc) = call(
        &tv,
        &boss,
        &uri("bookings/decide"),
        json!({ "bookingId": pending, "decision": "decline", "reason": "Too many people." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["booking"]["status"], "declined");

    // VTI-RES-024: the booker within their tier's notice — a manager's later change of notice
    // binds them — and a manager at any time.
    let (status, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": id, "tiers": [{ "tier": "members", "approvalRequired": true, "minimumNoticeMinutes": 20160 }] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("bookings/cancel"),
        json!({ "bookingId": bid }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CANCEL_ERR_NOTICE_TOO_SHORT, "{doc}");
    let (status, doc) = call(
        &tv,
        &boss,
        &uri("bookings/cancel"),
        json!({ "bookingId": bid }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    // A booking that has started stands.
    let now = SystemTime::now();
    let started = vtc_service::resources::Booking {
        booking_id: vtc_service::resources::new_booking_id(),
        resource_id: id.clone(),
        start: now - clock::minutes(30),
        end: now + clock::minutes(30),
        event_id: None,
        occurrence: None,
        standalone: true,
        tier: vtc_service::booking::Tier::Guests,
        status: vtc_service::resources::BookingStatus::Confirmed,
        released_because: None,
        booker_id: alice.did.clone(),
        booker_entry: None,
        booker_did: Some(alice.did.clone()),
        created_at: now,
        updated_at: now,
    };
    vtc_service::resources::put_booking(ks, &started)
        .await
        .unwrap();
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("bookings/cancel"),
        json!({ "bookingId": started.booking_id }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CANCEL_ERR_BOOKING_STARTED, "{doc}");
}

/// VTI-RES-050, 052: a manager reads every booking of the resource, a host the bookings for their
/// event, a booker their own — an event only by its identifier.
#[tokio::test]
async fn vti_res_050_who_reads_a_booking() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let ben = member(&tv).await;
    let host = member_host(&tv).await;
    let id = create(&tv, &boss, workshop()).await;
    let ev = event(&tv, &host, at(6, 18), json!({})).await;
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": ev })).await;
    booking_id(&doc);
    let doc = book(
        &tv,
        &alice,
        json!({ "resourceId": id, "start": stamp(at(4, 10)), "end": stamp(at(4, 12)) }),
    )
    .await;
    booking_id(&doc);

    let (status, doc) = call(
        &tv,
        &boss,
        &uri("bookings/list"),
        json!({ "resourceId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let all = payload(&doc)["bookings"].as_array().unwrap();
    assert_eq!(all.len(), 2);
    assert!(all[0]["start"].as_str() < all[1]["start"].as_str());
    assert!(
        !doc.to_string().contains("Intro to soldering"),
        "an event only by its id"
    );

    let (_, doc) = call(&tv, &host, &uri("bookings/list"), json!({ "eventId": ev })).await;
    assert_eq!(payload(&doc)["bookings"].as_array().unwrap().len(), 1);
    let (_, doc) = call(&tv, &alice, &uri("bookings/list"), json!({ "mine": true })).await;
    assert_eq!(payload(&doc)["bookings"].as_array().unwrap().len(), 1);
    let (status, _) = call(
        &tv,
        &ben,
        &uri("bookings/list"),
        json!({ "resourceId": id }),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("bookings/list"),
        json!({ "resourceId": id, "from": stamp(at(5, 0)), "to": stamp(at(4, 0)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BK_LIST_ERR_RANGE_INVALID, "{doc}");
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("bookings/list"),
        json!({ "resourceId": id, "from": stamp(at(5, 0)), "to": stamp(at(7, 0)) }),
    )
    .await;
    assert_eq!(payload(&doc)["bookings"].as_array().unwrap().len(), 1);
}

// ─── a booking follows its event ─────────────────────────────────────────

/// VTI-RES-030, 040, 041: a booking moves with its event or the move is refused; a published
/// event's places stay within the room; cancelling the event releases the booking.
#[tokio::test]
async fn vti_res_040_a_booking_follows_its_event() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let host = member_host(&tv).await;
    let id = create(&tv, &boss, workshop()).await;

    let a = event(
        &tv,
        &host,
        at(5, 18),
        json!({ "registration": { "mode": "open", "capacity": 12 } }),
    )
    .await;
    let b = event(
        &tv,
        &host,
        at(6, 18),
        json!({ "registration": { "mode": "open", "capacity": 12 } }),
    )
    .await;
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": a })).await;
    let ba = booking_id(&doc);
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": b })).await;
    booking_id(&doc);

    // Onto the other event's evening: refused, nothing changed.
    let (_, doc) = call(
        &tv,
        &host,
        &events_uri("update"),
        json!({ "eventId": a, "when": { "start": local(at(6, 19)), "timeZone": "Etc/UTC", "duration": "PT2H" } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), EV_UPDATE_ERR_RESOURCE_TAKEN, "{doc}");
    // Elsewhere: the booking moves with it.
    let (status, doc) = call(
        &tv,
        &host,
        &events_uri("update"),
        json!({ "eventId": a, "when": { "start": local(at(7, 18)), "timeZone": "Etc/UTC", "duration": "PT2H" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let stored = vtc_service::resources::get_booking(&tv.state.events_ks, &ba)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.start, at(7, 18));
    assert_eq!(stored.end, at(7, 20));

    // VTI-RES-030: published with twelve places; no more than twenty.
    let doc = publish(&tv, &host, &a).await;
    assert!(error_code(&doc).is_none(), "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &events_uri("update"),
        json!({ "eventId": a, "registration": { "mode": "open", "capacity": 30 } }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        EV_UPDATE_ERR_RESOURCE_CAPACITY_EXCEEDED,
        "{doc}"
    );
    let unbounded = event(&tv, &host, at(9, 18), json!({})).await;
    let doc = book(
        &tv,
        &host,
        json!({ "resourceId": id, "eventId": unbounded }),
    )
    .await;
    booking_id(&doc);
    let doc = publish(&tv, &host, &unbounded).await;
    assert_eq!(
        tt_error_code(&doc),
        EV_PUBLISH_ERR_RESOURCE_CAPACITY_EXCEEDED,
        "{doc}"
    );

    // VTI-RES-041: cancelled, the event releases the room.
    let (status, doc) = call(&tv, &host, &events_uri("cancel"), json!({ "eventId": a })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(&tv, &host, &uri("bookings/list"), json!({ "eventId": a })).await;
    let released = &payload(&doc)["bookings"][0];
    assert_eq!(released["status"], "released", "{doc}");
    assert_eq!(released["releasedBecause"], "eventCancelled");
    // A deleted draft releases its room too.
    let (status, doc) = call(
        &tv,
        &host,
        &events_uri("delete"),
        json!({ "eventId": unbounded }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let left = vtc_service::resources::bookings_of(&tv.state.events_ks, &id)
        .await
        .unwrap();
    assert!(
        left.iter().any(
            |x| x.released_because == Some(vtc_service::resources::ReleaseReason::EventDeleted)
        )
    );
}

/// A weekly series of `count` from `days` from today at 18:00 UTC, two hours long.
fn weekly(days: i64, count: u32) -> Value {
    json!({
        "title": "Build night",
        "when": { "start": local(at(days, 18)), "timeZone": "Etc/UTC", "duration": "PT2H" },
        "recurrence": { "recurrenceRules": [{ "frequency": "weekly", "count": count }] },
        "registrationScope": "occurrence",
    })
}

fn nth(days: i64, k: i64) -> String {
    local(at(days, 18) + 7 * clock::days(k))
}

/// VTI-RES-012, 040, 041: a series is booked one occurrence at a time; a booking moves with its
/// occurrence and is carried to a continuation, or the change is refused; a cancelled occurrence
/// releases it.
#[tokio::test]
async fn vti_res_040_a_booking_follows_its_occurrence() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let host = member_host(&tv).await;
    let id = create(&tv, &boss, workshop()).await;

    let (status, doc) = call(&tv, &host, &events_uri("create"), weekly(3, 4)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let series = payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    // No occurrence named for a series.
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": series })).await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_OCCURRENCE_UNKNOWN, "{doc}");
    for k in 1..4 {
        let doc = book(
            &tv,
            &host,
            json!({ "resourceId": id, "eventId": series, "occurrence": nth(3, k) }),
        )
        .await;
        booking_id(&doc);
    }
    // Something else holds the workshop the evening after the second occurrence.
    let other = event(&tv, &host, at(3 + 7, 18) + clock::days(1), json!({})).await;
    let doc = book(&tv, &host, json!({ "resourceId": id, "eventId": other })).await;
    booking_id(&doc);

    let clash = local(at(3 + 7, 18) + clock::days(1));
    let doc = call(
        &tv,
        &host,
        &events_uri("occurrences/update"),
        json!({ "eventId": series, "occurrence": nth(3, 1), "start": clash }),
    )
    .await
    .1;
    assert_eq!(tt_error_code(&doc), OCC_ERR_RESOURCE_TAKEN, "{doc}");

    // The continuation moved a day later clashes too.
    let doc = call(
        &tv,
        &host,
        &events_uri("series/split"),
        json!({
            "eventId": series,
            "from": nth(3, 1),
            "when": { "start": clash, "timeZone": "Etc/UTC", "duration": "PT2H" },
        }),
    )
    .await
    .1;
    assert_eq!(tt_error_code(&doc), SPLIT_ERR_RESOURCE_TAKEN, "{doc}");

    // Two days later is free: carried, renamed to the continuation's occurrences.
    let moved = local(at(3 + 7, 18) + clock::days(2));
    let (status, doc) = call(
        &tv,
        &host,
        &events_uri("series/split"),
        json!({
            "eventId": series,
            "from": nth(3, 1),
            "when": { "start": moved, "timeZone": "Etc/UTC", "duration": "PT2H" },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let next = payload(&doc)["continuation"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let carried = vtc_service::resources::bookings_for(&tv.state.events_ks, &next)
        .await
        .unwrap();
    assert_eq!(carried.len(), 3, "{carried:?}");
    assert_eq!(carried[0].occurrence.as_deref(), Some(moved.as_str()));
    assert_eq!(carried[0].start, at(3 + 7, 18) + clock::days(2));

    // A cancelled occurrence releases its booking.
    let (status, doc) = call(
        &tv,
        &host,
        &events_uri("occurrences/update"),
        json!({ "eventId": next, "occurrence": moved, "cancelled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let after = vtc_service::resources::bookings_for(&tv.state.events_ks, &next)
        .await
        .unwrap();
    assert_eq!(
        after[0].released_because,
        Some(vtc_service::resources::ReleaseReason::OccurrenceCancelled)
    );
}

/// Every resource task answers its declared `notFound` for what does not exist (and alike for
/// what the caller may not see).
#[tokio::test]
async fn every_resource_task_answers_its_declared_not_found() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let nowhere = "res_NoSuchResource0000";
    let no_booking = "rbk_NoSuchBooking00000";
    use r::bookings as rb;
    for (task, who, p, not_found) in [
        (
            "update",
            &boss,
            json!({ "resourceId": nowhere, "name": "x" }),
            r::update::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "retire",
            &boss,
            json!({ "resourceId": nowhere }),
            r::retire::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "show",
            &alice,
            json!({ "resourceId": nowhere }),
            r::show::v0_2::error_codes::NOT_FOUND.code,
        ),
        (
            "slots/list",
            &alice,
            json!({ "resourceId": nowhere, "from": stamp(at(1, 0)), "to": stamp(at(2, 0)) }),
            r::slots::list::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "bookings/book",
            &alice,
            json!({ "resourceId": nowhere, "start": stamp(at(4, 10)), "end": stamp(at(4, 11)) }),
            rb::book::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "bookings/decide",
            &boss,
            json!({ "bookingId": no_booking, "decision": "approve" }),
            rb::decide::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "bookings/cancel",
            &alice,
            json!({ "bookingId": no_booking }),
            rb::cancel::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "bookings/list",
            &boss,
            json!({ "resourceId": nowhere }),
            rb::list::v0_1::error_codes::NOT_FOUND.code,
        ),
    ] {
        let (_, doc) = call(&tv, who, &uri(task), p).await;
        assert_eq!(tt_error_code(&doc), not_found, "{task}: {doc}");
    }
}

/// The handle a guest presents: the `_id` of the resource's guest link.
fn code_of(link: &str) -> String {
    link.rsplit_once("_id=")
        .map(|(_, c)| c.to_string())
        .unwrap_or_else(|| panic!("no handle in {link}"))
}

fn guest_workshop() -> Value {
    let mut body = workshop();
    body["tiers"] = json!([
        { "tier": "members", "approvalRequired": false },
        { "tier": "guests", "approvalRequired": true }
    ]);
    body
}

/// VTI-RES-013: a resource offering `guests` has a guest link, answered to its managers only,
/// and a guest is placed in `guests` only by presenting its code.
#[tokio::test]
async fn vti_res_013_a_guest_link_shown_to_managers_only() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let guest = Party::new();

    // A resource without the guests tier has no link.
    let plain = create(&tv, &boss, workshop()).await;
    let (_, doc) = call(&tv, &boss, &uri("show"), json!({ "resourceId": plain })).await;
    assert!(payload(&doc)["resource"].get("link").is_none(), "{doc}");

    // One offering it does, from creation, and only managers are answered it.
    let (status, doc) = call(&tv, &boss, &uri("create"), guest_workshop()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let id = payload(&doc)["resource"]["resourceId"]
        .as_str()
        .unwrap()
        .to_string();
    let link = payload(&doc)["resource"]["link"]
        .as_str()
        .unwrap_or_else(|| panic!("no link: {doc}"))
        .to_string();
    assert!(link.starts_with("https://"), "{link}");
    let code = code_of(&link);
    assert!(code.len() >= 43, "a code of at least 256 bits: {code}");
    let (_, doc) = call(&tv, &alice, &uri("show"), json!({ "resourceId": id })).await;
    assert!(payload(&doc)["resource"].get("link").is_none(), "{doc}");

    // A guest with no code sees nothing; with it, this resource alone, and never its link.
    let (status, _) = call(&tv, &guest, &uri("show"), json!({ "resourceId": id })).await;
    assert_ne!(status, StatusCode::OK);
    let (status, doc) = call(
        &tv,
        &guest,
        &uri("show"),
        json!({ "resourceId": id, "linkCode": code }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc)["resource"].get("link").is_none(), "{doc}");
    let (_, doc) = call(&tv, &guest, &uri("list"), json!({ "linkCode": code })).await;
    let listed = payload(&doc)["resources"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{doc}");
    assert_eq!(listed[0]["resourceId"], id.as_str());
    assert!(listed[0].get("link").is_none(), "{doc}");
}

/// VTI-RES-014: rotating issues a new link and revokes the old at once; a stale code proves
/// nothing, bookings made with it stand, and withdrawing `guests` or retiring revokes the link.
#[tokio::test]
async fn vti_res_014_rotation_and_revocation() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let guest = Party::new();
    let (_, doc) = call(&tv, &boss, &uri("create"), guest_workshop()).await;
    let id = payload(&doc)["resource"]["resourceId"]
        .as_str()
        .unwrap()
        .to_string();
    let old = code_of(payload(&doc)["resource"]["link"].as_str().unwrap());

    // A guest books with the current code.
    let doc = book(
        &tv,
        &guest,
        json!({ "resourceId": id, "start": stamp(at(3, 10)), "end": stamp(at(3, 11)), "linkCode": old }),
    )
    .await;
    let held = booking_id(&doc);

    // Rotation: a new link, the old one refused from then on.
    let (status, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": id, "rotateLink": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let new = code_of(payload(&doc)["resource"]["link"].as_str().unwrap());
    assert_ne!(new, old);
    let (_, doc) = call(
        &tv,
        &guest,
        &uri("show"),
        json!({ "resourceId": id, "linkCode": old }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SHOW_NOT_FOUND, "{doc}");
    let doc = book(
        &tv,
        &guest,
        json!({ "resourceId": id, "start": stamp(at(4, 10)), "end": stamp(at(4, 11)), "linkCode": old }),
    )
    .await;
    assert!(
        payload(&doc).get("booking").is_none(),
        "a stale code books nothing: {doc}"
    );
    let (status, _) = call(
        &tv,
        &guest,
        &uri("show"),
        json!({ "resourceId": id, "linkCode": new }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The booking made with the old code stands.
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("bookings/list"),
        json!({ "resourceId": id, "from": stamp(at(0, 0)), "to": stamp(at(30, 0)) }),
    )
    .await;
    let bookings = payload(&doc)["bookings"].as_array().unwrap();
    assert!(
        bookings.iter().any(|b| b["bookingId"] == held.as_str()),
        "{doc}"
    );

    // Rotating without the guests tier is refused.
    let plain = create(&tv, &boss, workshop()).await;
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": plain, "rotateLink": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_TIERS_INVALID, "{doc}");

    // Withdrawing guests revokes the link; offering it again issues a new one.
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": id, "tiers": [{ "tier": "members" }] }),
    )
    .await;
    assert!(payload(&doc)["resource"].get("link").is_none(), "{doc}");
    let (_, doc) = call(
        &tv,
        &guest,
        &uri("show"),
        json!({ "resourceId": id, "linkCode": new }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SHOW_NOT_FOUND, "{doc}");
    let (_, doc) = call(
        &tv,
        &boss,
        &uri("update"),
        json!({ "resourceId": id, "tiers": guest_workshop()["tiers"].clone() }),
    )
    .await;
    let again = code_of(payload(&doc)["resource"]["link"].as_str().unwrap());
    assert!(again != new && again != old);

    // Retiring revokes it.
    let (_, doc) = call(&tv, &boss, &uri("retire"), json!({ "resourceId": id })).await;
    assert!(payload(&doc)["resource"].get("link").is_none(), "{doc}");
}

/// VTI-RES-014: a party no tier of a resource admits, and who manages none of it, is answered
/// exactly as for a resource that does not exist — never `resourceRetired`, `resourcesOff`,
/// `tierNotOffered` or a partner refusal that would show the resource is there.
#[tokio::test]
async fn vti_res_014_refusals_reveal_no_resource() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let alice = member(&tv).await;
    let slot = json!({ "start": stamp(at(5, 10)), "end": stamp(at(5, 11)) });
    let with = |id: &str| {
        let mut p = slot.clone();
        p["resourceId"] = json!(id);
        p
    };

    let retired = create(&tv, &boss, workshop()).await;
    let (status, _) = call(&tv, &boss, &uri("retire"), json!({ "resourceId": retired })).await;
    assert_eq!(status, StatusCode::OK);
    let doc = book(&tv, &alice, with(&retired)).await;
    assert_eq!(tt_error_code(&doc), BOOK_NOT_FOUND, "retired: {doc}");

    let mut guests_only = workshop();
    guests_only["tiers"] = json!([{ "tier": "guests" }]);
    let guests_only = create(&tv, &boss, guests_only).await;
    let doc = book(&tv, &alice, with(&guests_only)).await;
    assert_eq!(tt_error_code(&doc), BOOK_NOT_FOUND, "no tier: {doc}");

    let live = create(&tv, &boss, workshop()).await;
    tv.state.config.write().await.events.resources = false;
    let doc = book(&tv, &alice, with(&live)).await;
    assert_eq!(tt_error_code(&doc), BOOK_NOT_FOUND, "off: {doc}");
    tv.state.config.write().await.events.resources = true;
}

/// VTI-RES-020: a host books for an event only in a tier of the resource that admits them, and
/// that tier's notice and approval apply to the booking — not the members' tier by default.
#[tokio::test]
async fn vti_res_020_an_event_booking_takes_the_hosts_tier() {
    let tv = community().await;
    let boss = manager(&tv, None).await;
    let host = member_host(&tv).await;
    let outsider = admin(&tv).await;
    let mut body = workshop();
    body["tiers"] = json!([{ "tier": "members", "minimumNoticeMinutes": 20160 }]);
    let fortnight = create(&tv, &boss, body).await;
    let mut body = workshop();
    body["tiers"] = json!([{ "tier": "members", "approvalRequired": true }]);
    let approved = create(&tv, &boss, body).await;

    // The members' tier wants two weeks' notice: an event in three days is not offered.
    let ev = event(&tv, &host, at(3, 18), json!({})).await;
    let doc = book(
        &tv,
        &host,
        json!({ "resourceId": fortnight, "eventId": ev }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOOK_ERR_SLOT_NOT_OFFERED, "{doc}");
    // The tier's approval: the booking waits for a manager.
    let doc = book(&tv, &host, json!({ "resourceId": approved, "eventId": ev })).await;
    assert_eq!(payload(&doc)["booking"]["status"], "pending", "{doc}");
    assert_eq!(payload(&doc)["booking"]["tier"], "members", "{doc}");

    // An administrator hosting an event, whom no tier admits, books nothing.
    let ev = event(&tv, &outsider, at(4, 18), json!({})).await;
    let doc = book(
        &tv,
        &outsider,
        json!({ "resourceId": approved, "eventId": ev }),
    )
    .await;
    assert!(payload(&doc).get("booking").is_none(), "{doc}");
}
