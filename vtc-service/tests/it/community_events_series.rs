//! Recurring series and anonymous drafting (`vtc/events/*` 0.4, VTI-EVT-190 – 198, 210 – 218).
//!
//! Every refusal phase 5 declares is driven here and asserted by its code (the error-code
//! census names these tests), beside the paths that succeed: expansion on read, a single
//! occurrence changed or cancelled, registration by occurrence with its own capacity, check-in
//! per occurrence, and "this and following" carrying registrations into the continuation.

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::acl::VtcRole;
use vtc_service::clock;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, party_with_role, payload};

use vti_specs::vtc::events as e;

const CREATE_ERR_RECURRENCE_INVALID: &str = e::create::v0_4::error_codes::RECURRENCE_INVALID.code;
const CREATE_ERR_ANONYMITY_UNAVAILABLE: &str =
    e::create::v0_4::error_codes::ANONYMITY_UNAVAILABLE.code;
const CREATE_ERR_AUDIENCE_NOT_PROVABLE: &str =
    e::create::v0_4::error_codes::AUDIENCE_NOT_PROVABLE.code;
const UPDATE_ERR_RECURRENCE_INVALID: &str = e::update::v0_4::error_codes::RECURRENCE_INVALID.code;
const UPDATE_ERR_RECURRENCE_LOCKED: &str = e::update::v0_4::error_codes::RECURRENCE_LOCKED.code;
const UPDATE_ERR_REGISTRATION_SCOPE_LOCKED: &str =
    e::update::v0_4::error_codes::REGISTRATION_SCOPE_LOCKED.code;
const UPDATE_ERR_IDENTIFIED_LOCKED: &str = e::update::v0_4::error_codes::IDENTIFIED_LOCKED.code;
const UPDATE_ERR_ANONYMITY_UNAVAILABLE: &str =
    e::update::v0_4::error_codes::ANONYMITY_UNAVAILABLE.code;
const UPDATE_ERR_AUDIENCE_NOT_PROVABLE: &str =
    e::update::v0_4::error_codes::AUDIENCE_NOT_PROVABLE.code;
const PUBLISH_ERR_ANONYMITY_UNAVAILABLE: &str =
    e::publish::v0_4::error_codes::ANONYMITY_UNAVAILABLE.code;
const PUBLISH_ERR_ANONYMITY_SET_TOO_SMALL: &str =
    e::publish::v0_4::error_codes::ANONYMITY_SET_TOO_SMALL.code;
const SHOW_ERR_RANGE_INVALID: &str = e::show::v0_5::error_codes::RANGE_INVALID.code;
const REGISTER_ERR_ANONYMOUS_EVENT: &str =
    e::registrations::register::v0_3::error_codes::ANONYMOUS_EVENT.code;
const REGISTER_ERR_OCCURRENCE_REQUIRED: &str =
    e::registrations::register::v0_3::error_codes::OCCURRENCE_REQUIRED.code;
const REGISTER_ERR_OCCURRENCE_UNKNOWN: &str =
    e::registrations::register::v0_3::error_codes::OCCURRENCE_UNKNOWN.code;
const REGISTER_ERR_OCCURRENCE_CANCELLED: &str =
    e::registrations::register::v0_3::error_codes::OCCURRENCE_CANCELLED.code;
const REGISTER_ERR_FULL: &str = e::registrations::register::v0_3::error_codes::FULL.code;
const WITHDRAW_ERR_OCCURRENCE_REQUIRED: &str =
    e::registrations::withdraw::v0_3::error_codes::OCCURRENCE_REQUIRED.code;
const WITHDRAW_ERR_OCCURRENCE_UNKNOWN: &str =
    e::registrations::withdraw::v0_3::error_codes::OCCURRENCE_UNKNOWN.code;
const REG_LIST_ERR_OCCURRENCE_UNKNOWN: &str =
    e::registrations::list::v0_4::error_codes::OCCURRENCE_UNKNOWN.code;
const CHALLENGE_ERR_OCCURRENCE_REQUIRED: &str =
    e::checkin::challenge::v0_2::error_codes::OCCURRENCE_REQUIRED.code;
const CHALLENGE_ERR_OCCURRENCE_UNKNOWN: &str =
    e::checkin::challenge::v0_2::error_codes::OCCURRENCE_UNKNOWN.code;
const CHALLENGE_ERR_OCCURRENCE_CANCELLED: &str =
    e::checkin::challenge::v0_2::error_codes::OCCURRENCE_CANCELLED.code;
const CHECKIN_ERR_OCCURRENCE_REQUIRED: &str =
    e::checkin::record::v0_2::error_codes::OCCURRENCE_REQUIRED.code;
const CHECKIN_ERR_OCCURRENCE_UNKNOWN: &str =
    e::checkin::record::v0_2::error_codes::OCCURRENCE_UNKNOWN.code;
const CHECKIN_ERR_OCCURRENCE_CANCELLED: &str =
    e::checkin::record::v0_2::error_codes::OCCURRENCE_CANCELLED.code;
const CHECKINS_ERR_OCCURRENCE_UNKNOWN: &str =
    e::checkin::list::v0_2::error_codes::OCCURRENCE_UNKNOWN.code;
const ACCESS_ERR_OCCURRENCE_REQUIRED: &str =
    e::access::show::v0_2::error_codes::OCCURRENCE_REQUIRED.code;
const ACCESS_ERR_OCCURRENCE_UNKNOWN: &str =
    e::access::show::v0_2::error_codes::OCCURRENCE_UNKNOWN.code;
const ACCESS_ERR_OCCURRENCE_CANCELLED: &str =
    e::access::show::v0_2::error_codes::OCCURRENCE_CANCELLED.code;
const OCC_ERR_EVENTS_OFF: &str = e::occurrences::update::v0_1::error_codes::EVENTS_OFF.code;
const OCC_ERR_NOT_SERIES: &str = e::occurrences::update::v0_1::error_codes::NOT_SERIES.code;
const OCC_ERR_OCCURRENCE_UNKNOWN: &str =
    e::occurrences::update::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;
const OCC_ERR_EVENT_CANCELLED: &str =
    e::occurrences::update::v0_1::error_codes::EVENT_CANCELLED.code;
const OCC_ERR_OCCURRENCE_ENDED: &str =
    e::occurrences::update::v0_1::error_codes::OCCURRENCE_ENDED.code;
const OCC_ERR_WHEN_INVALID: &str = e::occurrences::update::v0_1::error_codes::WHEN_INVALID.code;
const SPLIT_ERR_EVENTS_OFF: &str = e::series::split::v0_1::error_codes::EVENTS_OFF.code;
const SPLIT_ERR_NOT_SERIES: &str = e::series::split::v0_1::error_codes::NOT_SERIES.code;
const SPLIT_ERR_OCCURRENCE_UNKNOWN: &str =
    e::series::split::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;
const SPLIT_ERR_FIRST_OCCURRENCE: &str = e::series::split::v0_1::error_codes::FIRST_OCCURRENCE.code;
const SPLIT_ERR_OCCURRENCE_ENDED: &str = e::series::split::v0_1::error_codes::OCCURRENCE_ENDED.code;
const SPLIT_ERR_EVENT_CANCELLED: &str = e::series::split::v0_1::error_codes::EVENT_CANCELLED.code;
const SPLIT_ERR_RECURRENCE_INVALID: &str =
    e::series::split::v0_1::error_codes::RECURRENCE_INVALID.code;
const SPLIT_ERR_WHEN_INVALID: &str = e::series::split::v0_1::error_codes::WHEN_INVALID.code;

const SPEC: &str = "https://trusttasks.org/spec/";
const NOWHERE: &str = "1999-01-01T00:00:00";

fn uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" | "registrations/list" => "0.4",
        "registrations/register"
        | "registrations/withdraw"
        | "registrations/decide"
        | "registrations/remove"
        | "mine/list" => "0.3",
        "checkin/challenge" | "checkin/record" | "checkin/list" | "access/show" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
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

/// 18:00 UTC on the day `days` from today, as a local date-time.
fn local_on(days: i64) -> SystemTime {
    clock::start_of_day(clock::utc_day(clock::shift_days(SystemTime::now(), days)))
        + clock::hours(18)
}

fn text(t: SystemTime) -> String {
    clock::local_secs(t)
}

/// A weekly series of `count` from `days` from today, two hours long, in UTC.
fn weekly(days: i64, count: u32, scope: &str) -> Value {
    json!({
        "title": "Build night",
        "when": { "start": text(local_on(days)), "timeZone": "Etc/UTC", "duration": "PT2H" },
        "recurrence": { "recurrenceRules": [{ "frequency": "weekly", "count": count }] },
        "registrationScope": scope,
    })
}

/// The `k`-th occurrence's name in a weekly series from `days` from today.
fn nth(days: i64, k: i64) -> String {
    text(local_on(days) + 7 * clock::days(k))
}

async fn create(tv: &TestVtc, who: &Party, body: Value) -> String {
    let (status, doc) = call(tv, who, &uri("create"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn published(tv: &TestVtc, who: &Party, body: Value) -> String {
    let id = create(tv, who, body).await;
    let (status, doc) = call(tv, who, &uri("publish"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    id
}

async fn occurrence_update(tv: &TestVtc, who: &Party, p: Value) -> Value {
    call(tv, who, &uri("occurrences/update"), p).await.1
}

// ─── recurrence ──────────────────────────────────────────────────────────

/// VTI-EVT-190 – 192: a series is expanded on read for the window asked, earliest first, in
/// its own zone; a rule outside the subset is refused, at create and at update; a window that
/// is half given, backwards or over 400 days is refused.
#[tokio::test]
async fn vti_evt_190_a_series_expands_on_read_within_a_bounded_window() {
    let tv = community().await;
    let chair = admin(&tv).await;

    let mut bad = weekly(3, 4, "series");
    bad["recurrence"]["recurrenceRules"][0]
        .as_object_mut()
        .unwrap()
        .insert("until".into(), json!(nth(3, 10)));
    let (_, doc) = call(&tv, &chair, &uri("create"), bad).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_RECURRENCE_INVALID, "{doc}");
    assert_eq!(doc["payload"]["details"]["member"], "recurrence", "{doc}");

    let id = published(&tv, &chair, weekly(3, 4, "series")).await;
    let from = clock::rfc3339_offset(SystemTime::now());
    let to = clock::rfc3339_offset(SystemTime::now() + clock::days(60));
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("show"),
        json!({ "eventId": id, "from": from, "to": to }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let occ: Vec<&str> = payload(&doc)["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["occurrence"].as_str().unwrap())
        .collect();
    assert_eq!(occ, [nth(3, 0), nth(3, 1), nth(3, 2), nth(3, 3)]);
    assert_eq!(payload(&doc)["event"]["registrationScope"], "series");

    // list within a range: one item per occurrence.
    let (_, doc) = call(&tv, &chair, &uri("list"), json!({ "from": from, "to": to })).await;
    let items = payload(&doc)["items"].as_array().unwrap();
    assert_eq!(
        items
            .iter()
            .filter(|i| i["event"]["eventId"] == id.as_str())
            .count(),
        4,
        "{doc}"
    );
    assert!(items.iter().all(|i| i.get("occurrence").is_some()));

    for range in [
        json!({ "eventId": id, "from": from }),
        json!({ "eventId": id, "from": to, "to": from }),
        json!({ "eventId": id, "from": from, "to": clock::rfc3339_offset(SystemTime::now() + clock::days(401)) }),
    ] {
        let (_, doc) = call(&tv, &chair, &uri("show"), range).await;
        assert_eq!(tt_error_code(&doc), SHOW_ERR_RANGE_INVALID, "{doc}");
    }

    // A draft's rule may change, and is checked when it does.
    let draft = create(&tv, &chair, weekly(3, 4, "series")).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": draft, "recurrence": { "recurrenceRules": [{ "frequency": "weekly" }] } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_RECURRENCE_INVALID, "{doc}");
}

/// VTI-EVT-193, 194, 231: once published, the rule changes only by split, and what a
/// registration is for and whether it must be identified are fixed.
#[tokio::test]
async fn vti_evt_194_rule_scope_and_identified_are_fixed_at_publish() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let id = published(&tv, &chair, weekly(3, 4, "series")).await;

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": id, "recurrence": { "recurrenceRules": [{ "frequency": "daily", "count": 3 }] } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_RECURRENCE_LOCKED, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": id, "registrationScope": "occurrence" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        UPDATE_ERR_REGISTRATION_SCOPE_LOCKED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": id, "identified": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), UPDATE_ERR_IDENTIFIED_LOCKED, "{doc}");
    // The same values are no change.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": id, "registrationScope": "series", "identified": false, "title": "Build nights" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

// ─── single occurrences ──────────────────────────────────────────────────

/// VTI-EVT-193, 196: one occurrence changed or cancelled against its original start, raising
/// the sequence; registrations for it kept; nothing released or registered for it while
/// cancelled; an ended occurrence never changes.
#[tokio::test]
async fn vti_evt_193_one_occurrence_changes_without_the_others() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;

    // A series that is not one, a cancelled one, an unknown occurrence.
    let single = published(
        &tv,
        &chair,
        json!({ "title": "Once", "when": { "start": text(local_on(3)), "timeZone": "Etc/UTC", "duration": "PT1H" } }),
    )
    .await;
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": single, "occurrence": text(local_on(3)), "cancelled": true }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), OCC_ERR_NOT_SERIES, "{doc}");

    // Started two weeks ago: its first two occurrences have ended.
    let mut body = weekly(-14, 6, "occurrence");
    body["access"] = json!({ "notes": "Ring the bell." });
    let id = published(&tv, &chair, body).await;
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": NOWHERE, "title": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), OCC_ERR_OCCURRENCE_UNKNOWN, "{doc}");
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": nth(-14, 0), "title": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), OCC_ERR_OCCURRENCE_ENDED, "{doc}");
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": nth(-14, 3), "duration": "P99999999999999999999W" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), OCC_ERR_WHEN_INVALID, "{doc}");

    // Alice registers for the fourth occurrence; then it is cancelled.
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "occurrence": nth(-14, 3), "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["registration"]["occurrence"], nth(-14, 3));
    assert_eq!(payload(&doc)["event"]["occurrence"], nth(-14, 3));
    let before = payload(&doc)["event"]["sequence"].as_u64().unwrap();
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": nth(-14, 3), "cancelled": true, "reason": "closed" }),
    )
    .await;
    assert_eq!(payload(&doc)["occurrence"]["status"], "cancelled", "{doc}");
    assert_eq!(
        payload(&doc)["event"]["sequence"].as_u64().unwrap(),
        before + 1
    );

    // Kept, shown cancelled; nothing released; no new registration for it.
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("access/show"),
        json!({ "eventId": id, "occurrence": nth(-14, 3) }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ACCESS_ERR_OCCURRENCE_CANCELLED,
        "{doc}"
    );
    let bob = member(&tv).await;
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("registrations/register"),
        json!({ "eventId": id, "occurrence": nth(-14, 3), "status": "going" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        REGISTER_ERR_OCCURRENCE_CANCELLED,
        "{doc}"
    );
    // A withdrawal from it changes nothing (VTI-EVT-196).
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id, "occurrence": nth(-14, 3) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["changed"], false, "{doc}");
    assert_eq!(payload(&doc)["registration"]["status"], "going", "{doc}");

    // Restored, it can be registered for again.
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": nth(-14, 3), "cancelled": false }),
    )
    .await;
    assert_eq!(payload(&doc)["occurrence"]["status"], "scheduled", "{doc}");

    // A cancelled series changes no occurrence.
    let (status, _) = call(&tv, &chair, &uri("cancel"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK);
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": nth(-14, 4), "title": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), OCC_ERR_EVENT_CANCELLED, "{doc}");

    tv.state.config.write().await.events.enabled = false;
    let doc = occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": nth(-14, 4), "title": "x" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), OCC_ERR_EVENTS_OFF, "{doc}");
}

// ─── registration by occurrence ──────────────────────────────────────────

/// VTI-EVT-194, 195: a series registered by occurrence takes one registration per occurrence,
/// each occurrence with its own places; the occurrence is required and must be one the rule
/// gives, on every task that names one.
#[tokio::test]
async fn vti_evt_195_each_occurrence_has_its_own_places() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let mut body = weekly(3, 4, "occurrence");
    body["registration"] = json!({ "mode": "open", "capacity": 1 });
    let id = published(&tv, &chair, body).await;

    let (_, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        REGISTER_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "occurrence": NOWHERE, "status": "going" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        REGISTER_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );

    for k in [0, 1] {
        let (status, doc) = call(
            &tv,
            &alice,
            &uri("registrations/register"),
            json!({ "eventId": id, "occurrence": nth(3, k), "status": "going" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
    // The first occurrence is full; the third is not.
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("registrations/register"),
        json!({ "eventId": id, "occurrence": nth(3, 0), "status": "going" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), REGISTER_ERR_FULL, "{doc}");
    let (status, doc) = call(
        &tv,
        &bob,
        &uri("registrations/register"),
        json!({ "eventId": id, "occurrence": nth(3, 2), "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    // The member's own list names each occurrence.
    let (_, doc) = call(&tv, &alice, &uri("mine/list"), json!({})).await;
    let occ: Vec<&str> = payload(&doc)["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["registration"]["occurrence"].as_str())
        .collect();
    assert_eq!(occ.len(), 2, "{doc}");

    // Withdrawal names the occurrence too.
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        WITHDRAW_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        WITHDRAW_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id, "occurrence": nth(3, 0) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["changed"], true);

    // The hosts' list, by occurrence.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("registrations/list"),
        json!({ "eventId": id, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        REG_LIST_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("registrations/list"),
        json!({ "eventId": id, "occurrence": nth(3, 2) }),
    )
    .await;
    assert_eq!(
        payload(&doc)["registrations"].as_array().unwrap().len(),
        1,
        "{doc}"
    );

    // Access details by occurrence.
    let (_, doc) = call(&tv, &bob, &uri("access/show"), json!({ "eventId": id })).await;
    assert_eq!(tt_error_code(&doc), ACCESS_ERR_OCCURRENCE_REQUIRED, "{doc}");
    let (_, doc) = call(
        &tv,
        &bob,
        &uri("access/show"),
        json!({ "eventId": id, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ACCESS_ERR_OCCURRENCE_UNKNOWN, "{doc}");
}

/// VTI-EVT-195, 196: the door is opened and check-in recorded per occurrence; a cancelled
/// occurrence opens no door and takes no check-in.
#[tokio::test]
async fn vti_evt_195_check_in_is_per_occurrence() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    // Running now: started an hour ago today, daily.
    let start = SystemTime::now() - clock::hours(1);
    let body = json!({
        "title": "Daily stand-up",
        "when": { "start": clock::local_secs(start), "timeZone": "Etc/UTC", "duration": "PT2H" },
        "recurrence": { "recurrenceRules": [{ "frequency": "daily", "count": 5 }] },
        "registrationScope": "occurrence",
        // Registrations stay open past the running occurrence's start (VTI-EVT-038).
        "registration": { "mode": "open", "closesAt": clock::secs(SystemTime::now() + clock::days(3)) },
    });
    let id = published(&tv, &chair, body).await;
    let first = clock::local_secs(start);
    let third = clock::local_secs(start + clock::days(2)).to_string();

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CHALLENGE_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": id, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CHALLENGE_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );

    for occ in [&first, &third] {
        let (status, doc) = call(
            &tv,
            &alice,
            &uri("registrations/register"),
            json!({ "eventId": id, "occurrence": occ, "status": "going" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": id, "occurrence": first }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let code = payload(&doc)["challenge"].as_str().unwrap().to_string();

    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id, "challenge": code }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CHECKIN_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id, "occurrence": NOWHERE, "challenge": code }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), CHECKIN_ERR_OCCURRENCE_UNKNOWN, "{doc}");
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("checkin/record"),
        json!({ "eventId": id, "occurrence": first, "challenge": code }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/list"),
        json!({ "eventId": id, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CHECKINS_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/list"),
        json!({ "eventId": id, "occurrence": first }),
    )
    .await;
    assert_eq!(payload(&doc)["checkedIn"], 1, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/list"),
        json!({ "eventId": id, "occurrence": third }),
    )
    .await;
    assert_eq!(payload(&doc)["checkedIn"], 0, "{doc}");

    // The third occurrence is cancelled: no door, no check-in for it.
    occurrence_update(
        &tv,
        &chair,
        json!({ "eventId": id, "occurrence": third, "cancelled": true }),
    )
    .await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": id, "occurrence": third }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CHALLENGE_ERR_OCCURRENCE_CANCELLED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("registrations/list"),
        json!({ "eventId": id, "occurrence": third }),
    )
    .await;
    let rid = payload(&doc)["registrations"][0]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/record"),
        json!({ "eventId": id, "registrationId": rid }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CHECKIN_ERR_OCCURRENCE_CANCELLED,
        "{doc}"
    );
}

// ─── this and following ──────────────────────────────────────────────────

/// VTI-EVT-197: a series changed from one occurrence onward ends before it and continues as a
/// new series, linked both ways, carrying registrations with their state, guests and answers.
#[tokio::test]
async fn vti_evt_197_this_and_following_carries_registrations() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;

    let single = published(
        &tv,
        &chair,
        json!({ "title": "Once", "when": { "start": text(local_on(3)), "timeZone": "Etc/UTC", "duration": "PT1H" } }),
    )
    .await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": single, "from": text(local_on(3)) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SPLIT_ERR_NOT_SERIES, "{doc}");

    let mut body = weekly(-14, 6, "series");
    body["registration"] = json!({ "mode": "open", "plusOnes": 2 });
    let id = published(&tv, &chair, body).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going", "guests": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    for (from, code) in [
        (NOWHERE.to_string(), SPLIT_ERR_OCCURRENCE_UNKNOWN),
        (nth(-14, 0), SPLIT_ERR_FIRST_OCCURRENCE),
        (nth(-14, 1), SPLIT_ERR_OCCURRENCE_ENDED),
    ] {
        let (_, doc) = call(
            &tv,
            &chair,
            &uri("series/split"),
            json!({ "eventId": id, "from": from }),
        )
        .await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": id, "from": nth(-14, 3), "recurrence": { "recurrenceRules": [{ "frequency": "weekly" }] } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SPLIT_ERR_RECURRENCE_INVALID, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": id, "from": nth(-14, 3), "when": { "start": nth(-14, 3), "timeZone": "Mars/Olympus", "duration": "PT2H" } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SPLIT_ERR_WHEN_INVALID, "{doc}");

    let (status, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": id, "from": nth(-14, 3), "title": "Build night (new room)" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ended = &payload(&doc)["ended"];
    let cont = &payload(&doc)["continuation"];
    let next_id = cont["eventId"].as_str().unwrap().to_string();
    assert_eq!(
        ended["recurrence"]["recurrenceRules"][0]["until"],
        nth(-14, 2)
    );
    assert_eq!(ended["relatedTo"][0]["relation"], "continuedBy");
    assert_eq!(ended["relatedTo"][0]["eventId"], next_id.as_str());
    assert_eq!(cont["relatedTo"][0]["relation"], "continues");
    assert_eq!(cont["recurrence"]["recurrenceRules"][0]["count"], 3);
    assert_eq!(cont["when"]["start"], nth(-14, 3));
    assert_eq!(cont["title"], "Build night (new room)");

    // Alice's registration is in both, with its state and guests.
    let (_, doc) = call(&tv, &alice, &uri("show"), json!({ "eventId": next_id })).await;
    assert_eq!(payload(&doc)["myRegistration"]["status"], "going", "{doc}");
    assert_eq!(payload(&doc)["myRegistration"]["guests"], 2, "{doc}");
    let (_, doc) = call(&tv, &alice, &uri("show"), json!({ "eventId": id })).await;
    assert_eq!(payload(&doc)["myRegistration"]["status"], "going", "{doc}");

    let (status, _) = call(&tv, &chair, &uri("cancel"), json!({ "eventId": next_id })).await;
    assert_eq!(status, StatusCode::OK);
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": next_id, "from": nth(-14, 4) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SPLIT_ERR_EVENT_CANCELLED, "{doc}");

    tv.state.config.write().await.events.enabled = false;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": id, "from": nth(-14, 2) }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), SPLIT_ERR_EVENTS_OFF, "{doc}");
}

/// R2.1, VTI-EVT-197: a slot recorded for an owed ticket has one owner. Splitting a series
/// copies a whole-series registration into the continuation without it, so the two never
/// issue into one slot (and a revocation of either never revokes the other's ticket).
#[tokio::test]
async fn a_split_never_shares_a_recorded_ticket_slot() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(&tv, &chair, weekly(-14, 6, "series")).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ks = &tv.state.events_ks;
    let mut reg = vtc_service::community_events::registrations_of(ks, &id)
        .await
        .unwrap()
        .remove(0);
    reg.ticket_slot = Some(77);
    vtc_service::community_events::put_registration(ks, &reg)
        .await
        .unwrap();

    let (status, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": id, "from": nth(-14, 3) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let next_id = payload(&doc)["continuation"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let original = vtc_service::community_events::registrations_of(ks, &id)
        .await
        .unwrap();
    let copied = vtc_service::community_events::registrations_of(ks, &next_id)
        .await
        .unwrap();
    assert_eq!(original[0].ticket_slot, Some(77), "the original keeps it");
    assert_eq!(copied.len(), 1);
    assert_eq!(copied[0].ticket_slot, None, "the copy does not share it");
}

/// R2.1: a registration moved by a split (registered for one occurrence) never takes its
/// recorded ticket slot along: the original gives it up as no longer owed — its bit set, since
/// the VTA may have signed a ticket naming it — and the moved one is issued in a slot of its own.
#[tokio::test]
async fn a_split_moving_a_registration_gives_up_its_recorded_slot() {
    let tv = community().await;
    vtc_service::status_list::ensure_initial(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        "https://vtc.example.com/v1/status-lists/revocation".to_string(),
    )
    .await
    .unwrap();
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(&tv, &chair, weekly(-14, 6, "occurrence")).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "occurrence": nth(-14, 4), "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ks = &tv.state.events_ks;
    let mut reg = vtc_service::community_events::registrations_of(ks, &id)
        .await
        .unwrap()
        .remove(0);
    reg.ticket_slot = Some(77);
    vtc_service::community_events::put_registration(ks, &reg)
        .await
        .unwrap();

    let (status, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": id, "from": nth(-14, 3) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let next_id = payload(&doc)["continuation"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        vtc_service::community_events::registrations_of(ks, &id)
            .await
            .unwrap()
            .is_empty(),
        "moved"
    );
    let moved = vtc_service::community_events::registrations_of(ks, &next_id)
        .await
        .unwrap();
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].ticket_slot, None, "the slot does not move with it");
    let list = vtc_service::status_list::get_state(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(list.is_set(77), "given up: its bit is set");
}

/// Invariant 2, VTI-EVT-172: a split moving a registration that holds a live ticket revokes
/// that ticket before the original goes, so it never verifies beside the copy's.
#[tokio::test]
async fn a_split_moving_a_registration_revokes_its_live_ticket() {
    let tv = community().await;
    vtc_service::status_list::ensure_initial(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        "https://vtc.example.com/v1/status-lists/revocation".to_string(),
    )
    .await
    .unwrap();
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let id = published(&tv, &chair, weekly(-14, 6, "occurrence")).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "occurrence": nth(-14, 4), "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ks = &tv.state.events_ks;
    let mut reg = vtc_service::community_events::registrations_of(ks, &id)
        .await
        .unwrap()
        .remove(0);
    reg.ticket = Some(vtc_service::community_events::Ticket {
        credential: json!({}),
        valid_until: SystemTime::now(),
        status_list_index: 88,
        revoked: false,
    });
    vtc_service::community_events::put_registration(ks, &reg)
        .await
        .unwrap();

    let (status, doc) = call(
        &tv,
        &chair,
        &uri("series/split"),
        json!({ "eventId": id, "from": nth(-14, 3) }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let next_id = payload(&doc)["continuation"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let moved = vtc_service::community_events::registrations_of(ks, &next_id)
        .await
        .unwrap();
    assert_eq!(moved.len(), 1);
    assert!(moved[0].ticket.is_none(), "the copy is issued its own");
    let list = vtc_service::status_list::get_state(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        list.is_set(88),
        "the moved registration's ticket is revoked"
    );
}

// ─── anonymous registration (experimental) ───────────────────────────────

/// VTI-EVT-210, 211, 216, 217: an `anonymous` event is refused where its audience cannot be
/// proven anonymously, then where the community does not run anonymous registration; with it
/// on (`[events] anonymous`), a draft is kept but never published while fewer members than the
/// floor hold a class credential — and none does, since class credentials are not yet issued.
/// It is never registered for by the identified task.
#[tokio::test]
async fn vti_evt_217_anonymous_events_need_a_provable_audience_and_the_floor() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let when = json!({ "start": text(local_on(3)), "timeZone": "Etc/UTC", "duration": "PT1H" });

    let (_, doc) = call(
        &tv,
        &chair,
        &uri("create"),
        json!({ "title": "Quiet", "when": when, "roster": "anonymous", "audience": { "scope": "roles", "roles": ["member"] } }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_AUDIENCE_NOT_PROVABLE,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("create"),
        json!({ "title": "Quiet", "when": when, "roster": "anonymous" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_ANONYMITY_UNAVAILABLE,
        "{doc}"
    );

    // update refuses the same, in the same order.
    let draft = create(&tv, &chair, json!({ "title": "Plain", "when": when })).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": draft, "roster": "anonymous", "registration": { "mode": "approval" } }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        UPDATE_ERR_AUDIENCE_NOT_PROVABLE,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("update"),
        json!({ "eventId": draft, "roster": "anonymous" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        UPDATE_ERR_ANONYMITY_UNAVAILABLE,
        "{doc}"
    );

    tv.state.config.write().await.events.anonymous = true;
    let id = create(
        &tv,
        &chair,
        json!({ "title": "Quiet", "when": when, "roster": "anonymous" }),
    )
    .await;
    let (_, doc) = call(&tv, &chair, &uri("publish"), json!({ "eventId": id })).await;
    assert_eq!(
        tt_error_code(&doc),
        PUBLISH_ERR_ANONYMITY_SET_TOO_SMALL,
        "{doc}"
    );
    assert_eq!(doc["payload"]["details"]["floor"], 10, "{doc}");
    assert_eq!(doc["payload"]["details"]["holderCount"], 0, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), REGISTER_ERR_ANONYMOUS_EVENT, "{doc}");

    tv.state.config.write().await.events.anonymous = false;
    let (_, doc) = call(&tv, &chair, &uri("publish"), json!({ "eventId": id })).await;
    assert_eq!(
        tt_error_code(&doc),
        PUBLISH_ERR_ANONYMITY_UNAVAILABLE,
        "{doc}"
    );
}
