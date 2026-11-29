//! Team booking pages (`vtc/booking/*`, VTI-BKG-060 – 067): a page its owner hosts with other
//! members, each a host only by their own acceptance, booked round-robin or all at once.
//!
//! Every declared refusal of the team tasks, their declared `notFound`s included, is driven
//! here and asserted by their codes (the error-code census names these tests).

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use vtc_service::acl::VtcRole;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{call, error_code, party_with_role, payload};

use vti_specs::vtc::booking as b;

const PG_CREATE_ERR_TEAM_INVALID: &str = b::pages::create::v0_2::error_codes::TEAM_INVALID.code;
const PG_UPDATE_ERR_NOT_TEAM: &str = b::pages::update::v0_2::error_codes::NOT_TEAM.code;
const PG_UPDATE_ERR_TEAM_INVALID: &str = b::pages::update::v0_2::error_codes::TEAM_INVALID.code;
const HOSTS_ACCEPT_ERR_BOOKING_OFF: &str =
    b::pages::hosts::accept::v0_1::error_codes::BOOKING_OFF.code;
const HOSTS_LEAVE_ERR_OWNER_CANNOT_LEAVE: &str =
    b::pages::hosts::leave::v0_1::error_codes::OWNER_CANNOT_LEAVE.code;

const SPEC: &str = "https://trusttasks.org/spec/";

fn uri(task: &str) -> String {
    let v = match task {
        "pages/create" | "pages/update" | "pages/show" | "pages/list" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/booking/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    error_code(doc).unwrap_or_default()
}

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// `hh:mm` UTC on the day `days` from today.
fn at(days: i64, h: i64, m: i64) -> DateTime<Utc> {
    let d = (Utc::now() + Duration::days(days)).date_naive();
    d.and_hms_opt(0, 0, 0).unwrap().and_utc() + Duration::hours(h) + Duration::minutes(m)
}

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

/// An active member, and their directory entry.
async fn member(tv: &TestVtc) -> (Party, String) {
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
    let entry = vtc_service::directory::cards::entry_of(tv.state.directory.ks(), &m.did)
        .await
        .unwrap()
        .expect("a card");
    (m, entry)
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

fn team_page(mode: &str, invite: &[&str]) -> Value {
    json!({
        "title": "Office hours with the team",
        "availability": all_week(),
        "meetingTypes": [{
            "meetingTypeId": "intro",
            "title": "Intro call",
            "lengthMinutes": 30,
            "tiers": [{ "tier": "members" }]
        }],
        "team": { "mode": mode, "invite": invite }
    })
}

async fn create(tv: &TestVtc, owner: &Party, body: Value) -> String {
    let (status, doc) = call(tv, owner, &uri("pages/create"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["page"]["pageId"]
        .as_str()
        .unwrap()
        .to_string()
}

async fn accept(tv: &TestVtc, who: &Party, page: &str) -> (StatusCode, Value) {
    call(
        tv,
        who,
        &uri("pages/hosts/accept"),
        json!({ "pageId": page }),
    )
    .await
}

async fn book(tv: &TestVtc, who: &Party, page: &str, start: DateTime<Utc>) -> (StatusCode, Value) {
    call(
        tv,
        who,
        &uri("bookings/book"),
        json!({ "pageId": page, "meetingTypeId": "intro", "start": stamp(start) }),
    )
    .await
}

async fn busy(tv: &TestVtc, host: &Party, page: &str, from: DateTime<Utc>, to: DateTime<Utc>) {
    let (status, doc) = call(
        tv,
        host,
        &uri("busy/put"),
        json!({ "pageId": page, "intervals": [{ "start": stamp(from), "end": stamp(to) }] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// The booking ids `host` hosts, as `bookings/list` answers a host (VTI-BKG-067).
async fn hosted(tv: &TestVtc, host: &Party) -> Vec<String> {
    let (status, doc) = call(tv, host, &uri("bookings/list"), json!({ "role": "host" })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["bookingId"].as_str().unwrap().to_string())
        .collect()
}

fn booking_id(doc: &Value) -> String {
    payload(doc)["booking"]["bookingId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// VTI-BKG-060, 061: a team is named at creation and fixed in mode; a member hosts only by their
/// own acceptance, and nothing is offered, booked or shown for an invitee. Only the owner
/// changes the page.
#[tokio::test]
async fn vti_bkg_061_a_host_only_by_their_own_acceptance() {
    let tv = community().await;
    let (owner, owner_entry) = member(&tv).await;
    let (sam, sam_entry) = member(&tv).await;
    let (ana, ana_entry) = member(&tv).await;
    let (booker, _) = member(&tv).await;

    // Item 6 of create: the owner, or a party who is not an active member, is refused.
    let (_, doc) = call(
        &tv,
        &owner,
        &uri("pages/create"),
        team_page("roundRobin", &[&owner_entry]),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PG_CREATE_ERR_TEAM_INVALID, "{doc}");
    let (_, doc) = call(
        &tv,
        &owner,
        &uri("pages/create"),
        team_page("roundRobin", &["dir_NobodyByThisName00"]),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PG_CREATE_ERR_TEAM_INVALID, "{doc}");

    let page = create(&tv, &owner, team_page("roundRobin", &[&sam_entry])).await;

    // Sam is invited, not a host: the hosts' view says so, a booker is told only the mode.
    let (status, doc) = call(&tv, &sam, &uri("pages/show"), json!({ "pageId": page })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["page"]["team"]["hosts"][0]["state"],
        "invited",
        "{doc}"
    );
    assert!(
        payload(&doc).get("tier").is_none(),
        "an invitee sees the hosts' view"
    );
    let (_, doc) = call(&tv, &booker, &uri("pages/show"), json!({ "pageId": page })).await;
    assert_eq!(payload(&doc)["page"]["team"]["mode"], "roundRobin");
    assert_eq!(
        payload(&doc)["page"]["team"]["hosts"],
        json!([]),
        "a booker never sees an invitee, nor whom a round-robin page books"
    );

    // An invitee's agent supplies no busy time for the page.
    let (_, doc) = call(
        &tv,
        &sam,
        &uri("busy/put"),
        json!({ "pageId": page, "intervals": [] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        b::busy::put::v0_1::error_codes::NOT_FOUND.code,
        "{doc}"
    );

    // While Sam is only invited, a booking takes the owner.
    let (status, doc) = book(&tv, &booker, &page, at(3, 9, 0)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let first = booking_id(&doc);
    assert!(hosted(&tv, &owner).await.contains(&first));
    assert!(!hosted(&tv, &sam).await.contains(&first));

    // Only an invitee accepts; anyone else is answered as for a page that does not exist.
    let (_, doc) = accept(&tv, &ana, &page).await;
    assert_eq!(
        tt_error_code(&doc),
        b::pages::hosts::accept::v0_1::error_codes::NOT_FOUND.code,
        "{doc}"
    );
    tv.state.config.write().await.events.booking_pages = false;
    let (_, doc) = accept(&tv, &sam, &page).await;
    assert_eq!(tt_error_code(&doc), HOSTS_ACCEPT_ERR_BOOKING_OFF, "{doc}");
    tv.state.config.write().await.events.booking_pages = true;
    let (status, doc) = accept(&tv, &sam, &page).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["changed"], true);
    assert_eq!(
        payload(&doc)["page"]["team"]["hosts"][0]["state"],
        "accepted"
    );
    let (_, doc) = accept(&tv, &sam, &page).await;
    assert_eq!(payload(&doc)["changed"], false, "a repeat changes nothing");

    // VTI-BKG-060: only the owner changes the page; another host is answered notFound.
    let (_, doc) = call(
        &tv,
        &sam,
        &uri("pages/update"),
        json!({ "pageId": page, "title": "Mine now" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        b::pages::update::v0_2::error_codes::NOT_FOUND.code,
        "{doc}"
    );
    // A host already named, or more than seven, is refused.
    let (_, doc) = call(
        &tv,
        &owner,
        &uri("pages/update"),
        json!({ "pageId": page, "invite": [sam_entry] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PG_UPDATE_ERR_TEAM_INVALID, "{doc}");
    let (status, doc) = call(
        &tv,
        &owner,
        &uri("pages/update"),
        json!({ "pageId": page, "invite": [ana_entry] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["page"]["team"]["hosts"][1]["state"],
        "invited"
    );

    // A page created without a team never gains one.
    let solo = create(
        &tv,
        &owner,
        json!({
            "title": "Just me",
            "availability": all_week(),
            "meetingTypes": [{ "meetingTypeId": "intro", "title": "Intro", "lengthMinutes": 30,
                               "tiers": [{ "tier": "members" }] }]
        }),
    )
    .await;
    let (_, doc) = call(
        &tv,
        &owner,
        &uri("pages/update"),
        json!({ "pageId": solo, "invite": [sam_entry] }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PG_UPDATE_ERR_NOT_TEAM, "{doc}");

    // `mine` lists the pages a member owns, hosts or is invited to.
    let (_, doc) = call(&tv, &ana, &uri("pages/list"), json!({ "mine": true })).await;
    let ids: Vec<&str> = payload(&doc)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["pageId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![page.as_str()], "{doc}");
}

/// VTI-BKG-062, 063, 065, 067: each host is free by their own time; the community chooses the
/// round-robin host — fewest upcoming bookings on the page, then the earliest acceptance, the
/// owner first — and only that host and the owner host the booking.
#[tokio::test]
async fn vti_bkg_063_round_robin_chooses_the_host() {
    let tv = community().await;
    let (owner, _) = member(&tv).await;
    let (sam, sam_entry) = member(&tv).await;
    let (booker, _) = member(&tv).await;
    let page = create(&tv, &owner, team_page("roundRobin", &[&sam_entry])).await;
    accept(&tv, &sam, &page).await;

    // A tie goes to the owner.
    let (status, doc) = book(&tv, &booker, &page, at(3, 9, 0)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let first = booking_id(&doc);
    assert!(!hosted(&tv, &sam).await.contains(&first));

    // Now the owner has one upcoming booking and Sam none: Sam is chosen.
    let (_, doc) = book(&tv, &booker, &page, at(3, 11, 0)).await;
    let second = booking_id(&doc);
    assert!(hosted(&tv, &sam).await.contains(&second), "{doc}");
    assert!(
        hosted(&tv, &owner).await.contains(&second),
        "the owner hosts every booking on the page"
    );

    // VTI-BKG-065: Sam's busy time is Sam's alone; the owner's view shows when Sam supplied it.
    busy(&tv, &sam, &page, at(4, 9, 0), at(4, 10, 0)).await;
    let (_, doc) = call(&tv, &owner, &uri("pages/show"), json!({ "pageId": page })).await;
    let shown = &payload(&doc)["page"];
    assert!(
        shown["team"]["hosts"][0]["busySuppliedAt"].is_string(),
        "{doc}"
    );
    assert!(
        shown.get("busySuppliedAt").is_none(),
        "the owner supplied none"
    );
    // Sam busy at 09:00 on day 4, and the owner free: the owner is booked though Sam has fewer.
    let (_, doc) = book(&tv, &booker, &page, at(4, 9, 0)).await;
    let third = booking_id(&doc);
    assert!(!hosted(&tv, &sam).await.contains(&third), "{doc}");

    // Both busy: the slot is not offered.
    busy(&tv, &owner, &page, at(5, 9, 0), at(5, 10, 0)).await;
    busy(&tv, &sam, &page, at(5, 9, 0), at(5, 10, 0)).await;
    let (_, doc) = book(&tv, &booker, &page, at(5, 9, 0)).await;
    assert_eq!(
        tt_error_code(&doc),
        b::bookings::book::v0_1::error_codes::SLOT_NOT_OFFERED.code,
        "{doc}"
    );

    // VTI-BKG-067: a host of the page the booking does not book may not cancel it.
    let (ana, ana_entry) = member(&tv).await;
    call(
        &tv,
        &owner,
        &uri("pages/update"),
        json!({ "pageId": page, "invite": [ana_entry] }),
    )
    .await;
    accept(&tv, &ana, &page).await;
    let (_, doc) = call(
        &tv,
        &ana,
        &uri("bookings/cancel"),
        json!({ "bookingId": second }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        b::bookings::cancel::v0_1::error_codes::NOT_FOUND.code,
        "{doc}"
    );
    let (status, doc) = call(
        &tv,
        &sam,
        &uri("bookings/cancel"),
        json!({ "bookingId": second }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a host the booking books cancels it: {doc}"
    );
}

/// VTI-BKG-062, 064: a collective slot needs every accepted host free, and books them all; a
/// booker may see a collective page's accepted hosts, never an invitee.
#[tokio::test]
async fn vti_bkg_064_collective_books_every_host() {
    let tv = community().await;
    let (owner, _) = member(&tv).await;
    let (sam, sam_entry) = member(&tv).await;
    let (_ana, ana_entry) = member(&tv).await;
    let (booker, _) = member(&tv).await;
    let page = create(
        &tv,
        &owner,
        team_page("collective", &[&sam_entry, &ana_entry]),
    )
    .await;
    accept(&tv, &sam, &page).await;

    let (_, doc) = call(&tv, &booker, &uri("pages/show"), json!({ "pageId": page })).await;
    assert_eq!(
        payload(&doc)["page"]["team"]["hosts"],
        json!([{ "entryId": sam_entry, "state": "accepted" }]),
        "the accepted host only: {doc}"
    );

    busy(&tv, &sam, &page, at(3, 9, 0), at(3, 10, 0)).await;
    let (_, doc) = book(&tv, &booker, &page, at(3, 9, 0)).await;
    assert_eq!(
        tt_error_code(&doc),
        b::bookings::book::v0_1::error_codes::SLOT_NOT_OFFERED.code,
        "Sam is busy, so the collective slot is not offered: {doc}"
    );
    let (status, doc) = book(&tv, &booker, &page, at(3, 11, 0)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let id = booking_id(&doc);
    assert!(hosted(&tv, &sam).await.contains(&id));
    assert!(hosted(&tv, &owner).await.contains(&id));
}

/// VTI-BKG-066: a host who leaves is taken off the page; their round-robin bookings move to
/// another free host or are cancelled; the owner never leaves.
#[tokio::test]
async fn vti_bkg_066_a_leaving_host_hands_on_their_bookings() {
    let tv = community().await;
    let (owner, _) = member(&tv).await;
    let (sam, sam_entry) = member(&tv).await;
    let (booker, _) = member(&tv).await;
    let page = create(&tv, &owner, team_page("roundRobin", &[&sam_entry])).await;
    accept(&tv, &sam, &page).await;

    // A tie takes the owner; then Sam has fewer, so Sam takes day 4 at 13:00 — a booking the
    // owner is free for. Then the owner is busy at 09:00 on day 3, so Sam takes that one too.
    let (_, doc) = book(&tv, &booker, &page, at(4, 11, 0)).await;
    let owners = booking_id(&doc);
    let (_, doc) = book(&tv, &booker, &page, at(4, 13, 0)).await;
    let movable = booking_id(&doc);
    busy(&tv, &owner, &page, at(3, 9, 0), at(3, 10, 0)).await;
    let (_, doc) = book(&tv, &booker, &page, at(3, 9, 0)).await;
    let stuck = booking_id(&doc);
    let sams = hosted(&tv, &sam).await;
    assert!(sams.contains(&movable) && sams.contains(&stuck) && !sams.contains(&owners));

    let (_, doc) = call(
        &tv,
        &owner,
        &uri("pages/hosts/leave"),
        json!({ "pageId": page }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        HOSTS_LEAVE_ERR_OWNER_CANNOT_LEAVE,
        "{doc}"
    );

    let (status, doc) = call(
        &tv,
        &sam,
        &uri("pages/hosts/leave"),
        json!({ "pageId": page }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let p = payload(&doc);
    assert_eq!(p["changed"], true);
    assert_eq!(
        p["bookingsReassigned"], 1,
        "the owner is free at 13:00: {doc}"
    );
    assert_eq!(
        p["bookingsCancelled"], 1,
        "nobody else is free at 09:00: {doc}"
    );
    assert!(hosted(&tv, &sam).await.is_empty(), "Sam hosts nothing now");
    // The moved booking keeps its event and raises its sequence; the cancelled one is cancelled.
    let (_, doc) = call(
        &tv,
        &booker,
        &uri("bookings/list"),
        json!({ "role": "booker" }),
    )
    .await;
    let items = payload(&doc)["items"].as_array().unwrap().clone();
    let status_of = |id: &str| {
        items
            .iter()
            .find(|b| b["bookingId"] == id)
            .map(|b| b["status"].as_str().unwrap_or_default().to_string())
    };
    assert_eq!(status_of(&movable).as_deref(), Some("going"), "{doc}");
    assert_eq!(status_of(&stuck).as_deref(), Some("removed"), "{doc}");

    // A second leave: Sam no longer hosts the page.
    let (_, doc) = call(
        &tv,
        &sam,
        &uri("pages/hosts/leave"),
        json!({ "pageId": page }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        b::pages::hosts::leave::v0_1::error_codes::NOT_FOUND.code,
        "{doc}"
    );
}

/// The team tasks' declared `notFound` (VTI-BKG-061), for a page that does not exist; the
/// other booking tasks' are driven in `booking.rs`.
#[tokio::test]
async fn vti_bkg_061_the_team_tasks_answer_their_declared_not_found() {
    let tv = community().await;
    let (m, _) = member(&tv).await;
    let page = json!({ "pageId": "bkp_NoSuchPageAtAll000" });
    let cases = [
        (
            "pages/hosts/accept",
            b::pages::hosts::accept::v0_1::error_codes::NOT_FOUND.code,
        ),
        (
            "pages/hosts/leave",
            b::pages::hosts::leave::v0_1::error_codes::NOT_FOUND.code,
        ),
    ];
    for (task, want) in cases {
        let (_, doc) = call(&tv, &m, &uri(task), page.clone()).await;
        assert_eq!(tt_error_code(&doc), want, "{task}: {doc}");
    }
}

// ─── the `bookingHost` notification (VTI-BKG-068, VTI-NTF-069) ───────────

use vtc_service::booking::notices;

async fn notices_of(tv: &TestVtc, page: &str, entry: &str) -> Vec<notices::HostNotice> {
    notices::notices_for(&tv.state.events_ks, page, entry)
        .await
        .unwrap()
}

async fn settle(tv: &TestVtc) {
    notices::settle(&tv.state).await.unwrap();
}

/// VTI-BKG-068, VTI-NTF-069: each invitee is told by a `bookingHost` notification when a page
/// names them or the owner invites them; it is withdrawn when the owner removes them before they
/// accept or the page is deleted, and lapses — nothing withdrawn — when they accept or leave.
#[tokio::test]
async fn vti_bkg_068_invitees_are_notified_and_withdrawn() {
    let tv = community().await;
    let (owner, _) = member(&tv).await;
    let (sam, sam_entry) = member(&tv).await;
    let (_ana, ana_entry) = member(&tv).await;
    let (zoe, zoe_entry) = member(&tv).await;
    let (_ben, ben_entry) = member(&tv).await;
    let page = create(
        &tv,
        &owner,
        team_page("roundRobin", &[&sam_entry, &ana_entry, &zoe_entry]),
    )
    .await;

    // Created naming them: one notification each, revision 1. (The harness resolves no
    // invitee's DID document, so the push is not queued here; queuing is the shared
    // `notifications::push_signed` the election and event notifications use.)
    for e in [&sam_entry, &ana_entry, &zoe_entry] {
        let n = notices_of(&tv, &page, e).await;
        assert_eq!(n.len(), 1, "one notification for {e}");
        assert_eq!((n[0].revision, n[0].withdrawn), (1, false));
    }
    assert_eq!(notices_of(&tv, &page, &sam_entry).await[0].did, sam.did);
    settle(&tv).await;
    for e in [&sam_entry, &ana_entry, &zoe_entry] {
        let n = notices_of(&tv, &page, e).await;
        assert_eq!(
            (n.len(), n[0].withdrawn),
            (1, false),
            "still offered to {e}"
        );
    }

    // Accepting: the notification lapses; nothing is withdrawn.
    let (status, doc) = accept(&tv, &sam, &page).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(notices_of(&tv, &page, &sam_entry).await.is_empty());

    // Leaving as an invitee: lapses likewise.
    let (status, doc) = call(
        &tv,
        &zoe,
        &uri("pages/hosts/leave"),
        json!({ "pageId": page }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(notices_of(&tv, &page, &zoe_entry).await.is_empty());

    // The owner invites Ben and removes Ana before she accepted: Ben is told; Ana's is
    // withdrawn at a higher revision, then queued and done.
    let (status, doc) = call(
        &tv,
        &owner,
        &uri("pages/update"),
        json!({ "pageId": page, "invite": [ben_entry], "removeHosts": [ana_entry] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ben = notices_of(&tv, &page, &ben_entry).await;
    assert_eq!(
        (ben.len(), ben[0].revision, ben[0].withdrawn),
        (1, 1, false)
    );
    let ana = notices_of(&tv, &page, &ana_entry).await;
    assert_eq!((ana[0].revision, ana[0].withdrawn), (2, true), "{ana:?}");
    settle(&tv).await;
    assert!(
        notices_of(&tv, &page, &ana_entry).await.is_empty(),
        "a withdrawal of what was never queued is dropped: nothing was told"
    );
    assert_eq!(notices_of(&tv, &page, &ben_entry).await.len(), 1);

    // Deleting the page withdraws every invitee's who had not accepted.
    let (status, doc) = call(&tv, &owner, &uri("pages/delete"), json!({ "pageId": page })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ben = notices_of(&tv, &page, &ben_entry).await;
    assert_eq!((ben[0].revision, ben[0].withdrawn), (2, true), "{ben:?}");
    assert!(
        notices_of(&tv, &page, &sam_entry).await.is_empty(),
        "Sam accepted"
    );
}

/// VTI-BKG-068: an invitee who stops being an active member before accepting has their
/// notification withdrawn.
#[tokio::test]
async fn vti_bkg_068_an_invitee_who_leaves_the_community_is_withdrawn() {
    let tv = community().await;
    let (owner, _) = member(&tv).await;
    let (_sam, sam_entry) = member(&tv).await;
    let page = create(&tv, &owner, team_page("collective", &[&sam_entry])).await;
    settle(&tv).await;
    vtc_service::booking::on_departure(&tv.state, &sam_entry)
        .await
        .unwrap();
    let n = notices_of(&tv, &page, &sam_entry).await;
    assert_eq!((n[0].revision, n[0].withdrawn), (2, true), "{n:?}");
}
