//! The member's calendar through its own handlers (VTI-CAL-001 – 071): standing per context,
//! the declared refusals, alerts, feeds (served on their REST route), receipts verified and kept
//! as received. Every party is a `did:key`, so every proof verifies with no network; entries
//! are written straight into the store as a sync would have left them.

use super::*;
use crate::operations::calendar::{self as cal, Entry};
use crate::operations::persona::test_fixture as personas;
use crate::test_support::{admin_claims_for_context, did_for_seed, sign_received_as};
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_tasks as uris;

const CTX: &str = "alice";
const OTHER: &str = "bob";
/// The community — a `did:key`, so its proof verifies offline.
const COMMUNITY: u8 = 51;
const EVENT: &str = "evt_AAAAAAAAAAAAAAAA";
const OTHER_EVENT: &str = "evt_BBBBBBBBBBBBBBBB";
const REGISTER_RESPONSE: &str =
    "https://trusttasks.org/spec/vtc/events/registrations/register/0.3#response";

async fn state() -> (AppState, tempfile::TempDir, String) {
    let (state, dir) = crate::test_support::build_signing_test_app_state().await;
    for (id, name) in [(CTX, "Alice"), (OTHER, "Bob")] {
        crate::contexts::create_context(&state.contexts_ks, id, name)
            .await
            .expect("create context");
    }
    let persona = personas::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.key_engine,
        &state.audit_sink,
        CTX,
        "alice-member",
    )
    .await;
    state.config.write().await.public_url = Some("https://vta.example".into());
    (state, dir, persona.did)
}

fn community() -> String {
    did_for_seed(COMMUNITY).0
}

/// An entry as a sync of `ctx` would have left it, starting `days` from now.
async fn put_entry(state: &AppState, ctx: &str, event_id: &str, title: &str, days: i64) {
    let start = crate::clock::utc_layout(crate::clock::in_days(days), "%Y-%m-%dT%H:%M:%S");
    let e = Entry {
        context_id: ctx.to_string(),
        community: community(),
        identifier: format!("did:key:z6Mk{ctx}member"),
        event_id: event_id.to_string(),
        event: json!({
            "eventId": event_id,
            "title": title,
            "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT2H" },
            "status": "published",
            "sequence": 1,
        }),
        registration: json!({ "status": "going" }),
        read_at: crate::clock::now(),
        host_held: false,
        fired_sequence: 0,
        fired: Vec::new(),
    };
    cal::put_entry(&state.calendar_ks, &e).await.unwrap();
}

/// The creator of a feed holds an ACL entry in `ctx` (VTI-CAL-055 reads it at every fetch).
async fn creator_in(state: &AppState, ctx: &str) {
    let did = admin_claims_for_context(ctx).did;
    let mut entry = crate::acl::AclEntry::new(&did, crate::acl::Role::Admin, "t");
    entry.allowed_contexts = vec![ctx.to_string()];
    crate::acl::store_acl_entry(&state.acl_ks, &entry)
        .await
        .unwrap();
}

fn task(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().unwrap();
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("JSON")
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b = body(out);
    assert!(out.status.is_success(), "expected success, got {b:#}");
    b["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)["payload"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn now_secs() -> String {
    vta_sdk::tt_time::now_rfc3339_secs()
}

/// GET the feed route the way axum would.
async fn fetch(state: &AppState, token: &str) -> (axum::http::StatusCode, String, String) {
    let resp = crate::routes::calendar_feed::calendar_feed_handler(
        State(state.clone()),
        Path(format!("{token}.ics")),
    )
    .await
    .into_response();
    let status = resp.status();
    let ct = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, ct, String::from_utf8(bytes.to_vec()).unwrap())
}

fn token_of(url: &str) -> String {
    url.rsplit('/')
        .next()
        .unwrap()
        .trim_end_matches(".ics")
        .to_string()
}

async fn create_feed(state: &AppState, payload: Value) -> TrustTaskOutcome {
    handle_feeds_create(
        state,
        &admin_claims_for_context(CTX),
        task(uris::TASK_VTA_CALENDAR_FEEDS_CREATE_0_1, payload),
    )
    .await
}

fn in_days(days: i64) -> String {
    crate::clock::rfc3339_secs(crate::clock::in_days(days))
}

// ─── standing (VTI-CAL-001, VTI-CAL-002) ─────────────────────────────────

/// VTI-CAL-001 / VTI-CAL-002: a listing answers only for the contexts the caller has standing
/// in. Naming another context is not an error — it is simply not answered for — and a task
/// about one context the caller has no standing in is refused before anything is read.
#[tokio::test]
async fn vti_cal_002_a_listing_answers_only_for_contexts_with_standing() {
    let (state, _dir, _) = state().await;
    put_entry(&state, CTX, EVENT, "Soldering night", 2).await;
    put_entry(&state, OTHER, OTHER_EVENT, "Bob's secret", 3).await;
    let alice = admin_claims_for_context(CTX);

    let all = ok(&handle_list(
        &state,
        &alice,
        task(uris::TASK_VTA_CALENDAR_LIST_0_1, json!({})),
    )
    .await);
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["contextId"], CTX);
    assert!(!all.to_string().contains("Bob's secret"));

    let named = ok(&handle_list(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_LIST_0_1,
            json!({ "contextIds": [OTHER] }),
        ),
    )
    .await);
    assert_eq!(
        named,
        json!({ "items": [] }),
        "no count, no error, no marked omission"
    );

    let out = handle_settings_show(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1,
            json!({ "contextId": OTHER }),
        ),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");
}

/// VTI-CAL-070: settings last changed by a client whose DID the version asked
/// for cannot carry are answered without `updatedBy`, for the change itself and
/// for every later read.
#[tokio::test]
async fn vti_cal_070_settings_a_long_did_changed_are_answered_without_its_name() {
    let (state, _dir, _) = state().await;
    let mut long = admin_claims_for_context(CTX);
    long.did = crate::test_support::long_client_did();
    let update = |sync: bool| {
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
            json!({ "contextId": CTX, "sync": sync }),
        )
    };
    let show = || {
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1,
            json!({ "contextId": CTX }),
        )
    };
    let alice = admin_claims_for_context(CTX);
    let changed = ok(&handle_settings_update(&state, &long, update(true)).await);
    let read = ok(&handle_settings_show(&state, &alice, show()).await);
    for answer in [&changed, &read] {
        assert_eq!(answer["settings"]["sync"], true, "{answer}");
        assert!(answer["settings"]["updatedAt"].is_string(), "{answer}");
        assert!(answer["settings"].get("updatedBy").is_none(), "{answer}");
    }

    // The next change names its own caller again.
    ok(&handle_settings_update(&state, &alice, update(false)).await);
    let read = ok(&handle_settings_show(&state, &alice, show()).await);
    assert_eq!(read["settings"]["updatedBy"], alice.did.as_str());
}

/// VTI-CAL-023: overlapping entries the caller may see are marked as overlapping.
#[tokio::test]
async fn vti_cal_023_overlaps_are_marked() {
    let (state, _dir, _) = state().await;
    put_entry(&state, CTX, EVENT, "One", 2).await;
    put_entry(&state, CTX, OTHER_EVENT, "Two", 2).await;
    let page = ok(&handle_list(
        &state,
        &admin_claims_for_context(CTX),
        task(uris::TASK_VTA_CALENDAR_LIST_0_1, json!({})),
    )
    .await);
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| i["overlaps"] == true));
}

/// `list` and `export` refuse a range whose end is not after its start.
#[tokio::test]
async fn vti_cal_list_and_export_refuse_an_inverted_range() {
    let (state, _dir, _) = state().await;
    let alice = admin_claims_for_context(CTX);
    let range = json!({ "from": in_days(2), "to": in_days(1) });
    let out = handle_list(
        &state,
        &alice,
        task(uris::TASK_VTA_CALENDAR_LIST_0_1, range.clone()),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/list:rangeInvalid");
    let out = handle_export(
        &state,
        &alice,
        task(uris::TASK_VTA_CALENDAR_EXPORT_0_1, range),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/export:rangeInvalid");
}

// ─── settings, sync, alerts, busy times ──────────────────────────────────

/// VTI-CAL-010: reading is off until the context turns it on; a context whose reading is off is
/// not read. Quiet hours name a real zone (VTI-CAL-042).
#[tokio::test]
async fn vti_cal_010_sync_is_off_until_turned_on_and_quiet_hours_are_checked() {
    let (state, _dir, _) = state().await;
    let alice = admin_claims_for_context(CTX);
    let shown = ok(&handle_settings_show(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await);
    assert_eq!(shown["settings"]["sync"], false);

    let out = handle_settings_update(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
            json!({ "contextId": CTX,
                    "quietHours": { "startsAt": "22:00", "endsAt": "07:00", "timeZone": "Nowhere/Atlantis" } }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/settings/update:quietHoursInvalid");

    let updated = ok(&handle_settings_update(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
            json!({ "contextId": CTX, "sync": true, "defaultReminderMinutes": [30],
                    "quietHours": { "startsAt": "22:00", "endsAt": "07:00", "timeZone": "Europe/Berlin" } }),
        ),
    )
    .await);
    assert_eq!(updated["settings"]["sync"], true);
    assert_eq!(updated["settings"]["updatedBy"], json!(alice.did));

    // With no membership credential in the context there is nothing to read.
    let synced = ok(&handle_sync(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_SYNC_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await);
    assert_eq!(synced, json!({ "results": [] }));
}

/// VTI-CAL-041: an alert is set only for an event the calendar holds, and overrides the
/// context's default; clearing it returns to the default.
#[tokio::test]
async fn vti_cal_041_an_alert_needs_a_held_event_and_overrides_the_default() {
    let (state, _dir, _) = state().await;
    let alice = admin_claims_for_context(CTX);
    let set = |event: &str, minutes: Value| {
        task(
            uris::TASK_VTA_CALENDAR_ALERTS_SET_0_1,
            json!({ "contextId": CTX, "community": community(), "eventId": event,
                    "reminderMinutes": minutes }),
        )
    };
    let out = handle_alerts_set(&state, &alice, set(EVENT, json!([15]))).await;
    assert_eq!(code(&out), "vta/calendar/alerts/set:eventNotHeld");

    put_entry(&state, CTX, EVENT, "Soldering night", 2).await;
    ok(&handle_alerts_set(&state, &alice, set(EVENT, json!([15, 60]))).await);
    let page = ok(&handle_list(
        &state,
        &alice,
        task(uris::TASK_VTA_CALENDAR_LIST_0_1, json!({})),
    )
    .await);
    assert_eq!(page["items"][0]["reminderSource"], "alert");

    let clear = || {
        task(
            uris::TASK_VTA_CALENDAR_ALERTS_CLEAR_0_1,
            json!({ "contextId": CTX, "community": community(), "eventId": EVENT }),
        )
    };
    assert_eq!(
        ok(&handle_alerts_clear(&state, &alice, clear()).await)["changed"],
        true
    );
    assert_eq!(
        ok(&handle_alerts_clear(&state, &alice, clear()).await)["changed"],
        false
    );
}

/// VTI-CAL-060: busy times come from the synced calendar, so sharing them needs sync on.
#[tokio::test]
async fn vti_cal_060_sharing_busy_times_needs_sync() {
    let (state, _dir, _) = state().await;
    let alice = admin_claims_for_context(CTX);
    let share = || {
        task(
            uris::TASK_VTA_CALENDAR_BUSY_SHARE_0_1,
            json!({ "contextId": CTX, "target": { "holder": community(), "pageId": "office-hours" },
                    "enabled": true }),
        )
    };
    let out = handle_busy_share(&state, &alice, share()).await;
    assert_eq!(code(&out), "vta/calendar/busy/share:syncOff");

    ok(&handle_settings_update(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
            json!({ "contextId": CTX, "sync": true }),
        ),
    )
    .await);
    let shared = ok(&handle_busy_share(&state, &alice, share()).await);
    assert_eq!(shared["share"]["enabled"], true);
}

// ─── find-a-time (VTI-CAL-062 – 066) ──────────────────────────────────────

/// VTI-CAL-062: the choice to let the VTA answer a community's polls is per community, off until
/// made, needs sync on, counts other contexts only where the caller has standing in them, is
/// audited (VTI-CAL-071), and reads back with `show` — enabled or not.
#[tokio::test]
async fn vti_cal_062_the_choice_to_answer_polls() {
    let (state, _dir, _) = state().await;
    let alice = admin_claims_for_context(CTX);
    let set = |payload: Value| task(uris::TASK_VTA_CALENDAR_POLLS_SETTINGS_SET_0_1, payload);
    let show = || {
        task(
            uris::TASK_VTA_CALENDAR_POLLS_SETTINGS_SHOW_0_1,
            json!({ "contextId": CTX }),
        )
    };
    // Off until chosen.
    assert_eq!(
        ok(&handle_polls_settings_show(&state, &alice, show()).await)["choices"],
        json!([])
    );

    // Item 3: answers come from the synced calendar.
    let on = json!({ "contextId": CTX, "community": community(), "enabled": true });
    let out = handle_polls_settings_set(&state, &alice, set(on.clone())).await;
    assert_eq!(code(&out), "vta/calendar/polls/settings/set:syncOff");

    ok(&handle_settings_update(
        &state,
        &alice,
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
            json!({ "contextId": CTX, "sync": true }),
        ),
    )
    .await);

    // Item 2: a context the VTA does not hold, or one the caller has no standing in.
    for other in ["nowhere", OTHER] {
        let mut p = on.clone();
        p["alsoCount"] = json!([other]);
        let out = handle_polls_settings_set(&state, &alice, set(p)).await;
        assert_eq!(
            code(&out),
            "vta/calendar/polls/settings/set:contextUnknown",
            "{other}"
        );
    }

    let chose = ok(&handle_polls_settings_set(&state, &alice, set(on)).await);
    assert_eq!(chose["choice"]["enabled"], true);
    assert!(chose["choice"].get("alsoCount").is_none());

    // Item 6: withdrawn, it is kept as a choice not to answer.
    let off = json!({ "contextId": CTX, "community": community(), "enabled": false });
    ok(&handle_polls_settings_set(&state, &alice, set(off)).await);
    let shown = ok(&handle_polls_settings_show(&state, &alice, show()).await);
    assert_eq!(shown["choices"].as_array().unwrap().len(), 1);
    assert_eq!(shown["choices"][0]["enabled"], false);

    // VTI-CAL-001: no standing in the context, nothing answered.
    let bob = admin_claims_for_context(OTHER);
    let out = handle_polls_settings_show(&state, &bob, show()).await;
    assert_eq!(code(&out), "permissionDenied");
}

// ─── feeds (VTI-CAL-050 – 055) ───────────────────────────────────────────

/// VTI-CAL-051 / 052 / 054: the address is returned once and never listed; an unknown, revoked
/// or expired address is answered alike; each read is recorded; a feed expires within a year.
#[tokio::test]
async fn vti_cal_052_a_feed_is_served_until_revoked_and_answered_alike_after() {
    let (state, _dir, _) = state().await;
    creator_in(&state, CTX).await;
    put_entry(&state, CTX, EVENT, "Soldering night", 2).await;

    let out = create_feed(
        &state,
        json!({ "label": "Phone", "contextIds": [CTX], "expiresAt": in_days(400) }),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/feeds/create:expiryInvalid");

    let created = ok(&create_feed(
        &state,
        json!({ "label": "Phone", "contextIds": [CTX], "expiresAt": in_days(30) }),
    )
    .await);
    let url = created["url"].as_str().unwrap();
    assert!(url.starts_with("https://vta.example/calendar/feeds/"));
    let token = token_of(url);
    assert_eq!(token.len(), 64, "256 bits (VTI-CAL-051)");
    let feed_id = created["feed"]["feedId"].as_str().unwrap().to_string();

    let (status, ct, ics) = fetch(&state, &token).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert!(ct.starts_with("text/calendar"));
    assert!(ics.contains("SUMMARY:Soldering night"));

    let listed = ok(&handle_feeds_list(
        &state,
        &admin_claims_for_context(CTX),
        task(uris::TASK_VTA_CALENDAR_FEEDS_LIST_0_1, json!({})),
    )
    .await);
    assert_eq!(listed["items"][0]["fetchCount"], 1, "VTI-CAL-054");
    assert!(listed["items"][0].get("lastFetchedAt").is_some());
    assert!(!listed.to_string().contains(&token), "never the address");

    let unknown = fetch(&state, &"0".repeat(64)).await;
    assert_eq!(unknown.0, axum::http::StatusCode::NOT_FOUND);

    let revoke = || {
        task(
            uris::TASK_VTA_CALENDAR_FEEDS_REVOKE_0_1,
            json!({ "feedId": feed_id }),
        )
    };
    ok(&handle_feeds_revoke(&state, &admin_claims_for_context(CTX), revoke()).await);
    let after = fetch(&state, &token).await;
    assert_eq!(
        (after.0, after.2),
        (unknown.0, unknown.2),
        "revoked reads as unknown"
    );

    let out = handle_feeds_revoke(&state, &admin_claims_for_context(CTX), revoke()).await;
    assert_eq!(code(&out), "vta/calendar/feeds/revoke:alreadyRevoked");
    let out = handle_feeds_revoke(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_CALENDAR_FEEDS_REVOKE_0_1,
            json!({ "feedId": "feed_CCCCCCCCCCCCCCCCCCCCCC" }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/feeds/revoke:feedNotFound");
    // A feed over a context the caller has no standing in is not theirs to see.
    let out = handle_feeds_revoke(&state, &admin_claims_for_context(OTHER), revoke()).await;
    assert_eq!(code(&out), "vta/calendar/feeds/revoke:feedNotFound");
}

/// VTI-CAL-053: titles and times only, a `busy` feed not even titles, never the identifier the
/// entry was read as, and event UIDs that differ between feeds.
#[tokio::test]
async fn vti_cal_053_a_feed_carries_titles_and_times_only_and_uids_differ_between_feeds() {
    let (state, _dir, _) = state().await;
    creator_in(&state, CTX).await;
    put_entry(&state, CTX, EVENT, "Soldering night", 2).await;
    let make = |detail: &str| json!({ "label": "Phone", "contextIds": [CTX], "expiresAt": in_days(30), "detail": detail });
    let a = token_of(
        ok(&create_feed(&state, make("titles")).await)["url"]
            .as_str()
            .unwrap(),
    );
    let b = token_of(
        ok(&create_feed(&state, make("busy")).await)["url"]
            .as_str()
            .unwrap(),
    );
    let (_, _, ics_a) = fetch(&state, &a).await;
    let (_, _, ics_b) = fetch(&state, &b).await;
    assert!(ics_a.contains("Soldering night"));
    assert!(
        !ics_b.contains("Soldering night"),
        "busy detail drops titles"
    );
    for ics in [&ics_a, &ics_b] {
        assert!(!ics.contains("member"), "never the identifier");
        assert!(!ics.contains(&community()), "never the community's DID");
    }
    let uid = |ics: &str| {
        ics.lines()
            .find(|l| l.starts_with("UID:"))
            .unwrap()
            .to_string()
    };
    assert_ne!(uid(&ics_a), uid(&ics_b));
}

/// VTI-CAL-055: a feed stops covering a context when its creator loses standing there.
#[tokio::test]
async fn vti_cal_055_a_feed_follows_its_creators_standing() {
    let (state, _dir, _) = state().await;
    creator_in(&state, CTX).await;
    put_entry(&state, CTX, EVENT, "Soldering night", 2).await;
    let token = token_of(
        ok(&create_feed(
            &state,
            json!({ "label": "Phone", "contextIds": [CTX], "expiresAt": in_days(30) }),
        )
        .await)["url"]
            .as_str()
            .unwrap(),
    );
    assert!(fetch(&state, &token).await.2.contains("Soldering night"));
    creator_in(&state, OTHER).await;
    assert!(!fetch(&state, &token).await.2.contains("Soldering night"));
}

/// A VTA keeps a bounded number of live feeds.
#[tokio::test]
async fn vti_cal_feeds_are_bounded() {
    let (state, _dir, _) = state().await;
    let payload = json!({ "label": "Phone", "contextIds": [CTX], "expiresAt": in_days(30) });
    for _ in 0..cal::MAX_LIVE_FEEDS {
        ok(&create_feed(&state, payload.clone()).await);
    }
    let out = create_feed(&state, payload).await;
    assert_eq!(code(&out), "vta/calendar/feeds/create:limitReached");
}

// ─── receipts (VTI-CAL-030 – 032) ────────────────────────────────────────

fn reply(recipient: &str, type_uri: &str) -> Value {
    let now = now_secs();
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": community(),
        "recipient": recipient,
        "issuedAt": now,
        "threadId": "urn:uuid:7c1e0f0a-0000-4000-8000-000000000001",
        "payload": { "registration": { "status": "going" }, "event": { "eventId": EVENT } },
    });
    sign_received_as(COMMUNITY, "assertionMethod", &now, &mut doc);
    doc
}

async fn deposit(state: &AppState, ctx: &str, document: Value) -> TrustTaskOutcome {
    let received = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": uris::TASK_VTA_CALENDAR_RECEIPTS_DEPOSIT_0_1,
        "payload": { "contextId": ctx, "document": document },
    });
    let doc: TrustTask<Value> = serde_json::from_value(received.clone()).unwrap();
    let auth = admin_claims_for_context(ctx);
    super::super::received::scope(std::sync::Arc::new(received), async move {
        handle_receipts_deposit(state, &auth, doc).await
    })
    .await
}

/// VTI-CAL-030: a community's signed reply, addressed to an identifier this VTA holds, is
/// verified and kept exactly as received, once.
#[tokio::test]
async fn vti_cal_030_a_reply_is_verified_and_kept_as_received_once() {
    let (state, _dir, member) = state().await;
    let sent = reply(&member, REGISTER_RESPONSE);
    let first = ok(&deposit(&state, CTX, sent.clone()).await);
    assert_eq!(first["alreadyKept"], false);
    assert_eq!(first["receipt"]["community"], json!(community()));
    assert_eq!(first["receipt"]["eventId"], EVENT);
    let again = ok(&deposit(&state, CTX, sent.clone()).await);
    assert_eq!(again["alreadyKept"], true);
    assert_eq!(again["receipt"]["receiptId"], first["receipt"]["receiptId"]);

    let listed = ok(&handle_receipts_list(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_CALENDAR_RECEIPTS_LIST_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await);
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);
    assert_eq!(listed["items"][0]["document"], sent, "exactly as received");
}

/// A reply is kept only for a caller whose access is as it was once its issuer is looked up.
#[tokio::test]
async fn a_reply_is_kept_only_for_a_caller_who_still_stands() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    use vti_common::acl::{AclEntry, Role, delete_acl_entry, store_acl_entry};
    for ends in [false, true] {
        let (state, _dir, member) = state().await;
        let caller = did_for_seed(78).0;
        let entry = AclEntry::new(&caller, Role::Admin, "test").with_contexts(vec![CTX.into()]);
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
        let auth =
            crate::messaging::auth::auth_from_did(&caller, &state.acl_ks, &state.sessions_ks)
                .await
                .unwrap();
        let received = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": uris::TASK_VTA_CALENDAR_RECEIPTS_DEPOSIT_0_1,
            "payload": { "contextId": CTX, "document": reply(&member, REGISTER_RESPONSE) },
        });
        let doc: TrustTask<Value> = serde_json::from_value(received.clone()).unwrap();
        let ask = super::super::received::scope(std::sync::Arc::new(received), async {
            if ends {
                delete_acl_entry(&state.acl_ks, &caller).await.unwrap();
            }
            handle_receipts_deposit(&state, &auth, doc).await
        });
        let out = with_dispatch(&state, ClaimsSource::Sender, &auth, Vec::new(), ask).await;
        assert_eq!(code(&out) == "permissionDenied", ends, "{}", body(&out));
        let kept = ok(&handle_receipts_list(
            &state,
            &admin_claims_for_context(CTX),
            task(
                uris::TASK_VTA_CALENDAR_RECEIPTS_LIST_0_1,
                json!({ "contextId": CTX }),
            ),
        )
        .await);
        assert_eq!(kept["items"].as_array().unwrap().is_empty(), ends);
    }
}

/// VTI-CAL-030: what is not a reply about a registration, what is addressed elsewhere, and what
/// the issuer did not sign are refused.
#[tokio::test]
async fn vti_cal_030_a_reply_not_addressed_here_or_not_signed_is_refused() {
    let (state, _dir, member) = state().await;
    let out = deposit(
        &state,
        CTX,
        reply(
            &member,
            "https://trusttasks.org/spec/vtc/events/list/0.5#response",
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/receipts/deposit:notAReply");

    let out = deposit(&state, CTX, reply(&did_for_seed(77).0, REGISTER_RESPONSE)).await;
    assert_eq!(code(&out), "vta/calendar/receipts/deposit:notAddressed");
    // The persona is held in CTX, not in OTHER.
    let out = deposit(&state, OTHER, reply(&member, REGISTER_RESPONSE)).await;
    assert_eq!(code(&out), "vta/calendar/receipts/deposit:notAddressed");

    let mut tampered = reply(&member, REGISTER_RESPONSE);
    tampered["payload"]["registration"]["status"] = json!("declined");
    let out = deposit(&state, CTX, tampered).await;
    assert_eq!(code(&out), "proofInvalid");
}

/// VTI-CAL-001: deleting a context takes its calendar with it and leaves every feed.
#[tokio::test]
async fn vti_cal_001_a_context_deletion_purges_its_calendar() {
    let (state, _dir, _) = state().await;
    put_entry(&state, CTX, EVENT, "Soldering night", 2).await;
    ok(&create_feed(
        &state,
        json!({ "label": "Phone", "contextIds": [CTX], "expiresAt": in_days(30) }),
    )
    .await);
    let removed = cal::purge_context(&state.calendar_ks, CTX).await.unwrap();
    assert_eq!(removed, 2, "the entry, and the feed left covering nothing");
    assert!(
        cal::entries(&state.calendar_ks, CTX)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(cal::feeds(&state.calendar_ks).await.unwrap().is_empty());
}

// ─── vta/calendar/list/0.3: hosted events, hosts' events, action items ───

async fn list_0_3(state: &AppState, payload: Value) -> Value {
    ok(&handle_list_0_3(
        state,
        &admin_claims_for_context(CTX),
        task(uris::TASK_VTA_CALENDAR_LIST_0_3, payload),
    )
    .await)
}

#[allow(deprecated)]
async fn list_0_1(state: &AppState, payload: Value) -> Value {
    ok(&handle_list(
        state,
        &admin_claims_for_context(CTX),
        task(uris::TASK_VTA_CALENDAR_LIST_0_1, payload),
    )
    .await)
}

/// A published event the principal hosts, under `host`, starting `days` from now.
async fn hosted(state: &AppState, host: &str, days: i64) -> String {
    let start = crate::clock::utc_layout(crate::clock::in_days(days), "%Y-%m-%dT19:00:00");
    let mut e = crate::operations::hosted_events::draft_from(
        &json!({ "contextId": CTX, "host": host, "title": "Friday dinner",
                 "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT3H" },
                 "placeSummary": "Leeds", "registration": { "mode": "open" }, "roster": "hidden",
                 "access": { "notes": "Ring the top bell." }, "suggestedReminderMinutes": [60] }),
        crate::clock::now(),
    );
    e.status = "published".into();
    e.published_at = Some(crate::clock::now());
    crate::operations::hosted_events::put(&state.calendar_ks, &e)
        .await
        .unwrap();
    e.event_id
}

/// VTI-CAL-025: an event the principal hosts is a `mine` entry named by its host, marked
/// hosted, with no access details, reminded at its suggested reminders — and absent from 0.1.
#[tokio::test]
async fn vti_cal_025_a_hosted_event_is_in_the_calendar_named_by_its_host() {
    let (state, _dir, persona) = state().await;
    let id = hosted(&state, &persona, 3).await;
    let items = list_0_3(&state, json!({})).await;
    let e = items["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["eventId"] == id.as_str())
        .expect("the hosted event")
        .clone();
    assert_eq!(e["hosting"], true);
    assert_eq!(e["host"], persona.as_str());
    assert!(e.get("community").is_none());
    assert_eq!(e["tier"], "mine");
    assert_eq!(e["reminders"], json!([60]));
    assert_eq!(e["placeSummary"], "Leeds");
    assert!(!e.to_string().contains("top bell"), "no access details");
    let old = list_0_1(&state, json!({})).await;
    assert!(
        !old["items"].to_string().contains(&id),
        "0.1 cannot name a host, so it leaves the event out"
    );
}

/// VTI-PEV-030: an event read from the host that invited the principal is named by `host`,
/// never as a community.
#[tokio::test]
async fn vti_pev_030_an_event_read_from_its_host_is_named_by_the_host() {
    let (state, _dir, persona) = state().await;
    put_entry(&state, CTX, EVENT, "Book club", 2).await;
    let host = did_for_seed(77).0;
    let mut e = state
        .calendar_ks
        .get::<Entry>(format!("ent:{CTX}\0{}\0{EVENT}", community()))
        .await
        .unwrap()
        .unwrap();
    state
        .calendar_ks
        .remove(format!("ent:{CTX}\0{}\0{EVENT}", community()))
        .await
        .unwrap();
    e.community = host.clone();
    e.identifier = persona;
    e.host_held = true;
    state
        .calendar_ks
        .insert(format!("ent:{CTX}\0{host}\0{EVENT}"), &e)
        .await
        .unwrap();
    let items = list_0_3(&state, json!({})).await;
    assert_eq!(items["items"][0]["host"], host.as_str());
    assert!(items["items"][0].get("community").is_none());
    assert!(items["items"][0].get("hosting").is_none());
    let old = list_0_1(&state, json!({})).await;
    assert_eq!(old["items"], json!([]));
}

/// VTI-CAL-024: an action item with a due date is a `mine` entry at that instant, held by its
/// community and naming its meeting, never reminded; 0.1 leaves it out.
#[tokio::test]
async fn vti_cal_024_an_action_item_is_shown_at_its_due_date() {
    let (state, _dir, persona) = state().await;
    let due = crate::clock::rfc3339_secs(crate::clock::in_days(4));
    state
        .calendar_ks
        .insert(
            format!("act:{CTX}\0{}\0act_TheMinutes0000000", community()),
            &cal::ActionRecord {
                context_id: CTX.into(),
                community: community(),
                identifier: persona,
                item: json!({ "actionId": "act_TheMinutes0000000", "eventId": EVENT,
                              "title": "Circulate the minutes", "assignee": "ent_Alice",
                              "status": "open", "dueAt": due,
                              "createdAt": now_secs(), "updatedAt": now_secs() }),
                read_at: crate::clock::now(),
            },
        )
        .await
        .unwrap();
    let items = list_0_3(&state, json!({})).await;
    let e = &items["items"][0];
    assert_eq!(e["actionItem"]["title"], "Circulate the minutes");
    assert_eq!(e["community"], community().as_str());
    assert_eq!(e["eventId"], EVENT);
    assert_eq!(e["period"]["startsAt"], e["period"]["endsAt"]);
    assert_eq!(e["reminderSource"], "none");
    assert!(e.get("event").is_none());
    let old = list_0_1(&state, json!({})).await;
    assert_eq!(old["items"], json!([]), "0.1 carries no action item");
}

// ─── the personal agenda (VTI-CAL-080 – 084) ─────────────────────────────

/// A session the stood-in community answers: `seats` with a capacity, or none.
fn answered_session(session: &str, event: &str, seats: Option<u32>, mine: bool) -> Value {
    let start = crate::clock::rfc3339_secs(crate::clock::in_days(2));
    let end = crate::clock::rfc3339_secs(
        crate::clock::now() + crate::clock::days(2) + std::time::Duration::from_hours(1),
    );
    let mut s = json!({
        "sessionId": session, "eventId": event, "title": "Hands-on workshop", "track": "Workshops",
        "startsAfterMinutes": 0, "durationMinutes": 60, "startsAt": start, "endsAt": end,
        "status": "scheduled", "speakers": [],
        "createdAt": start, "updatedAt": start,
    });
    if let Some(cap) = seats {
        s["seats"] = json!({ "capacity": cap, "taken": { "exact": 0 }, "mine": mine });
    }
    json!({ "session": s })
}

async fn sync_on(state: &AppState, on: bool) {
    ok(&handle_settings_update(
        state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
            json!({ "contextId": CTX, "sync": on }),
        ),
    )
    .await);
}

async fn agenda_add(state: &AppState, payload: Value) -> TrustTaskOutcome {
    handle_agenda_add(
        state,
        &admin_claims_for_context(CTX),
        task(uris::TASK_VTA_CALENDAR_AGENDA_ADD_0_1, payload),
    )
    .await
}

async fn agenda_remove(state: &AppState, payload: Value) -> TrustTaskOutcome {
    handle_agenda_remove(
        state,
        &admin_claims_for_context(CTX),
        task(uris::TASK_VTA_CALENDAR_AGENDA_REMOVE_0_1, payload),
    )
    .await
}

/// An event the principal is going to at `community`, as a sync would have left it.
async fn going_to(state: &AppState, community: &str, identifier: &str, event: &str) {
    let start = crate::clock::utc_layout(crate::clock::in_days(2), "%Y-%m-%dT%H:%M:%S");
    cal::put_entry(
        &state.calendar_ks,
        &Entry {
            context_id: CTX.into(),
            community: community.into(),
            identifier: identifier.into(),
            event_id: event.into(),
            event: json!({ "eventId": event, "title": "Summit", "status": "published",
                           "sequence": 1,
                           "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT8H" } }),
            registration: json!({ "status": "going" }),
            read_at: crate::clock::now(),
            host_held: false,
            fired_sequence: 0,
            fired: Vec::new(),
        },
    )
    .await
    .unwrap();
}

/// VTI-CAL-080, 081: the context must be held and synced; the session must be one the community
/// answers, of an event the principal is going to; the agenda is listed from the VTA alone.
#[tokio::test]
async fn vti_cal_081_a_session_goes_on_the_agenda_only_for_an_event_going_to() {
    use crate::operations::agenda::{Asked, test_seam};
    let (state, _dir, _) = state().await;
    let community = did_for_seed(61).0;
    let session = "ses_AgendaWorkshop000001";
    let p = json!({ "contextId": CTX, "community": community, "eventId": EVENT,
                    "sessionId": session });
    let elsewhere = |task_uri: &str, payload: Value| {
        let mut payload = payload;
        payload["contextId"] = json!("nowhere");
        task(task_uri, payload)
    };
    let nowhere = admin_claims_for_context("nowhere");

    // A context this VTA does not hold.
    let out = handle_agenda_add(
        &state,
        &nowhere,
        elsewhere(uris::TASK_VTA_CALENDAR_AGENDA_ADD_0_1, p.clone()),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/agenda/add:contextUnknown");
    let out = handle_agenda_list(
        &state,
        &nowhere,
        elsewhere(uris::TASK_VTA_CALENDAR_AGENDA_LIST_0_1, json!({})),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/agenda/list:contextUnknown");
    let out = handle_agenda_remove(
        &state,
        &nowhere,
        elsewhere(uris::TASK_VTA_CALENDAR_AGENDA_REMOVE_0_1, p.clone()),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/agenda/remove:contextUnknown");
    // No standing in the context.
    let out = handle_agenda_add(
        &state,
        &admin_claims_for_context(OTHER),
        task(uris::TASK_VTA_CALENDAR_AGENDA_ADD_0_1, p.clone()),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");

    // Sync off.
    let out = agenda_add(&state, p.clone()).await;
    assert_eq!(code(&out), "vta/calendar/agenda/add:syncOff");
    sync_on(&state, true).await;

    // No membership there: answered as no such session.
    let out = agenda_add(&state, p.clone()).await;
    assert_eq!(code(&out), "vta/calendar/agenda/add:notFound");

    // The community does not answer.
    test_seam::stand_in(&community, "did:key:z6MkAgendaMember", |_, _| {
        Asked::Unreachable("no route".into())
    });
    let out = agenda_add(&state, p.clone()).await;
    assert_eq!(code(&out), "vta/calendar/agenda/add:communityUnreachable");

    // It answers the session, but the principal is not going (and the event is not anonymous,
    // whose registrations the calendar never holds).
    test_seam::stand_in(&community, "did:key:z6MkAgendaMember", move |ty, _| {
        if ty == crate::operations::agenda::EVENT_SHOW_TYPE {
            return Asked::Answered(json!({ "event": { "eventId": EVENT, "roster": "visible" } }));
        }
        assert_eq!(
            ty,
            crate::operations::agenda::SESSION_SHOW_TYPE,
            "nothing but the session and its event is asked for"
        );
        Asked::Answered(answered_session(session, EVENT, None, false))
    });
    let out = agenda_add(&state, p.clone()).await;
    assert_eq!(code(&out), "vta/calendar/agenda/add:notGoing");

    // Going: on the agenda, held here, listed from here.
    going_to(&state, &community, "did:key:z6MkAgendaMember", EVENT).await;
    let added = ok(&agenda_add(&state, p.clone()).await);
    assert_eq!(added["item"]["session"]["sessionId"], session);
    assert_eq!(added["item"]["session"]["seat"], "none");
    // A repeat answers the item unchanged.
    assert_eq!(ok(&agenda_add(&state, p.clone()).await), added);
    let listed = ok(&handle_agenda_list(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_CALENDAR_AGENDA_LIST_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await);
    assert_eq!(listed["items"].as_array().unwrap().len(), 1);

    // VTI-CAL-082: a `mine` session entry of list 0.4, never of 0.3; never overlapping its own
    // event.
    let l4 = ok(&handle_list_0_4(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_CALENDAR_LIST_0_4,
            json!({ "contextIds": [CTX] }),
        ),
    )
    .await);
    let items = l4["items"].as_array().unwrap();
    let s = items
        .iter()
        .find(|i| i.get("session").is_some())
        .expect("a session entry");
    assert_eq!(s["tier"], "mine");
    assert_eq!(s["community"], json!(community));
    assert!(s.get("overlaps").is_none(), "{s}");
    let l3 = list_0_3(&state, json!({ "contextIds": [CTX] })).await;
    assert!(
        l3["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i.get("session").is_none())
    );

    // Removing: not on the agenda is `notFound`; on it, gone.
    let gone = json!({ "contextId": CTX, "community": community, "eventId": EVENT,
                       "sessionId": "ses_NotOnTheAgenda000001" });
    let out = agenda_remove(&state, gone).await;
    assert_eq!(code(&out), "vta/calendar/agenda/remove:notFound");
    let removed = ok(&agenda_remove(&state, p).await);
    assert_eq!(removed["removed"], true);
    assert!(removed.get("seatReleased").is_none());
}

/// VTI-CAL-083: a seat only where asked and only where the session has seats; a community's
/// refusal is carried unchanged and keeps nothing; a held seat is released on removal unless
/// kept.
#[tokio::test]
async fn vti_cal_083_a_seat_only_where_asked() {
    use crate::operations::agenda::{Asked, SEAT_RELEASE_TYPE, SEAT_RESERVE_TYPE, test_seam};
    let (state, _dir, _) = state().await;
    sync_on(&state, true).await;
    let community = did_for_seed(62).0;
    let event = "evt_AgendaSeatsSummit001";
    let member = "did:key:z6MkSeatMember";
    going_to(&state, &community, member, event).await;
    let ask = |session: &str| {
        json!({ "contextId": CTX, "community": community, "eventId": event,
                "sessionId": session, "reserveSeat": true })
    };
    let leave = |session: &str, keep: bool| {
        let mut p = json!({ "contextId": CTX, "community": community, "eventId": event,
                            "sessionId": session });
        if keep {
            p["keepSeat"] = json!(true);
        }
        p
    };

    // No seats to reserve.
    test_seam::stand_in(&community, member, move |_, p| {
        let s = p["sessionId"].as_str().unwrap().to_string();
        Asked::Answered(answered_session(&s, event, None, false))
    });
    let out = agenda_add(&state, ask("ses_NoSeatsAnywhere000001")).await;
    assert_eq!(code(&out), "vta/calendar/agenda/add:noSeats");

    // The community refuses the seat: carried unchanged, nothing kept.
    test_seam::stand_in(&community, member, move |ty, p| {
        let s = p["sessionId"].as_str().unwrap().to_string();
        if ty == SEAT_RESERVE_TYPE {
            Asked::Refused("vtc/events/sessions/seats/reserve:sessionFull".into())
        } else {
            Asked::Answered(answered_session(&s, event, Some(1), false))
        }
    });
    let out = agenda_add(&state, ask("ses_FullWorkshop00000001")).await;
    assert_eq!(code(&out), "vta/calendar/agenda/add:communityRefused");
    assert_eq!(
        body(&out)["payload"]["details"]["code"],
        "vtc/events/sessions/seats/reserve:sessionFull"
    );
    assert!(
        crate::operations::agenda::items(&state.calendar_ks, CTX)
            .await
            .unwrap()
            .is_empty()
    );

    // Taken: held, and released with the item unless kept.
    test_seam::stand_in(&community, member, move |ty, p| {
        let s = p["sessionId"].as_str().unwrap().to_string();
        let mut a = answered_session(&s, event, Some(5), ty == SEAT_RESERVE_TYPE);
        if ty == SEAT_RELEASE_TYPE {
            a["changed"] = json!(true);
        }
        Asked::Answered(a)
    });
    let held = ok(&agenda_add(&state, ask("ses_OpenWorkshop00000001")).await);
    assert_eq!(held["item"]["session"]["seat"], "held");
    let out = ok(&agenda_remove(&state, leave("ses_OpenWorkshop00000001", false)).await);
    assert_eq!(out["seatReleased"], true);
    ok(&agenda_add(&state, ask("ses_KeptWorkshop00000001")).await);
    let out = ok(&agenda_remove(&state, leave("ses_KeptWorkshop00000001", true)).await);
    assert!(out.get("seatReleased").is_none());

    // A release the community refuses, or never hears, keeps the item.
    ok(&agenda_add(&state, ask("ses_StuckWorkshop0000001")).await);
    test_seam::stand_in(&community, member, move |ty, p| {
        let s = p["sessionId"].as_str().unwrap().to_string();
        if ty == SEAT_RELEASE_TYPE {
            Asked::Refused("vtc/events/sessions/seats/release:anonymousEvent".into())
        } else {
            Asked::Answered(answered_session(&s, event, Some(5), true))
        }
    });
    let out = agenda_remove(&state, leave("ses_StuckWorkshop0000001", false)).await;
    assert_eq!(code(&out), "vta/calendar/agenda/remove:communityRefused");
    test_seam::stand_in(&community, member, |_, _| {
        Asked::Unreachable("no route".into())
    });
    let out = agenda_remove(&state, leave("ses_StuckWorkshop0000001", false)).await;
    assert_eq!(
        code(&out),
        "vta/calendar/agenda/remove:communityUnreachable"
    );
    // Sync off: a held seat is released with the calendar's reads.
    sync_on(&state, false).await;
    let out = agenda_remove(&state, leave("ses_StuckWorkshop0000001", false)).await;
    assert_eq!(code(&out), "vta/calendar/agenda/remove:syncOff");
}

/// VTI-CAL-083, VTI-EVT-309: on an anonymous event the seat request is made by the member's
/// events engine — a document signed by a key made for it alone, carrying an attestation under
/// the registration's tag — and returned to the client to send; nothing is sent from here, and
/// the item holds the seat as `requested`. Removing it returns the release the same way.
#[tokio::test]
async fn vti_cal_083_an_anonymous_events_seat_is_returned_for_the_client_to_send() {
    use crate::operations::agenda::{Asked, EVENT_SHOW_TYPE, SESSION_SHOW_TYPE, test_seam};
    use crate::operations::pcs::Caller;
    use crate::operations::pcs_member;
    use vti_vetting_pcs::events::{Binding, ClassIssuer, EventAttestation};

    let (state, _dir, member) = state().await;
    sync_on(&state, true).await;
    let community = did_for_seed(63).0;
    let event = "evt_AnonymousSummit00001";
    let session = "ses_AnonWorkshop00000001";
    let issuer = ClassIssuer::derive(&community, &[7; 32]).unwrap();
    let period = crate::clock::utc_layout(crate::clock::now(), "%Y-%m");
    let label = format!("member/{period}");

    // The principal's events engine holds this period's membership class (VTI-EVT-212).
    let auth = admin_claims_for_context(CTX);
    let caller = Caller {
        auth: &auth,
        did: "did:key:z6MkAgendaTest",
        channel: "test",
    };
    let params = json!({
        "suite": vti_vetting_pcs::events::SUITE,
        "verificationKey": issuer.verification_key(std::slice::from_ref(&label)).unwrap(),
        "deployment": format!("{community}#events-pcs"),
        "period": period,
        "periodEndsAt": crate::clock::rfc3339_secs(crate::clock::in_days(20)),
        "classes": [label],
        "floor": 10,
    });
    let req = pcs_member::enrol_request(
        &state,
        &caller,
        &auth,
        CTX,
        &community,
        &member,
        &params,
        std::slice::from_ref(&label),
    )
    .await
    .unwrap();
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let pre = issuer
        .issue(
            &label,
            req["payload"]["pcsIdentity"].as_str().unwrap(),
            req["payload"]["requests"][0]["request"].as_str().unwrap(),
            &mut rng,
        )
        .unwrap();
    pcs_member::enrol_accept(
        &state,
        &caller,
        CTX,
        &community,
        &json!({ "period": period, "preCredentials": [{ "classLabel": label, "preCredential": pre }] }),
    )
    .await
    .unwrap();

    // The community shows the anonymous event and its session; the calendar holds no `going`
    // entry for it, since an anonymous registration names nobody.
    let ev = json!({
        "eventId": event, "calendarId": "cal_CommunityCalendar01", "kind": "event",
        "status": "published", "title": "Quiet summit",
        "when": { "start": "2026-12-30T09:00:00", "timeZone": "Etc/UTC", "duration": "PT8H" },
        "audience": { "scope": "members" }, "registration": { "mode": "open" },
        "roster": "anonymous", "listed": true, "sequence": 0,
        "createdAt": "2026-11-20T09:00:01Z", "updatedAt": "2026-11-20T09:00:01Z",
        "anonymity": {
            "suite": vti_vetting_pcs::events::SUITE,
            "pcsIdentity": issuer.event_identity(event).unwrap(),
            "classes": [label], "period": period,
            "periodEndsAt": "2026-12-31T00:00:00Z", "holderCount": 10,
        },
    });
    let shown = ev.clone();
    test_seam::stand_in(&community, &member, move |ty, _| {
        if ty == EVENT_SHOW_TYPE {
            Asked::Answered(json!({ "event": shown.clone() }))
        } else {
            assert_eq!(
                ty, SESSION_SHOW_TYPE,
                "no seat request is sent from the VTA"
            );
            Asked::Answered(answered_session(session, event, Some(5), false))
        }
    });
    let p = json!({ "contextId": CTX, "community": community, "eventId": event,
                    "sessionId": session, "reserveSeat": true });
    let added = ok(&agenda_add(&state, p.clone()).await);
    assert_eq!(added["item"]["session"]["seat"], "requested", "{added}");
    let accepts = |d: &Value, ty: &str| {
        assert_eq!(d["type"], ty);
        let signer = d["issuer"].as_str().unwrap();
        assert!(
            signer.starts_with("did:key:") && signer != member,
            "a key made for it alone"
        );
        assert!(d["payload"].get("eventId").is_none());
        let att: EventAttestation =
            serde_json::from_value(d["payload"]["attestation"].clone()).unwrap();
        let binding = Binding {
            community: community.clone(),
            event_identity: issuer.event_identity(event).unwrap(),
            event_id: event.into(),
            operation: ty.into(),
            document_id: d["id"].as_str().unwrap().into(),
            signer: signer.into(),
            challenge: None,
        };
        issuer
            .verify(&binding, &att, std::slice::from_ref(&label))
            .expect("the community accepts the attestation")
            .tag()
            .to_string()
    };
    let reserve_tag = accepts(
        &added["document"],
        "https://trusttasks.org/spec/vtc/events/sessions/seats/anonymous/reserve/0.1",
    );

    // Removed: the release is made the same way and returned, under the same tag.
    let mut leave = p;
    leave.as_object_mut().unwrap().remove("reserveSeat");
    let removed = ok(&agenda_remove(&state, leave).await);
    assert_eq!(removed["removed"], true);
    let release_tag = accepts(
        &removed["document"],
        "https://trusttasks.org/spec/vtc/events/sessions/seats/anonymous/release/0.1",
    );
    assert_eq!(reserve_tag, release_tag, "one tag per registration");
}

/// A session goes on the agenda, and comes off it, only for a caller whose access is as
/// it was once the community answered. A seat that is reserved by then is recorded,
/// whatever changed while the community took the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agenda_changes_only_for_a_caller_who_still_stands() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    use crate::operations::agenda::{
        self as ag, Asked, EVENT_SHOW_TYPE, SEAT_RESERVE_TYPE, SESSION_SHOW_TYPE, Seat, test_seam,
    };
    use vti_common::acl::{AclEntry, Role, delete_acl_entry, store_acl_entry};
    const SESSION: &str = "ses_OpenWorkshop00000002";
    let event = "evt_AgendaSeatsSummit002";
    let member = "did:key:z6MkSeatMember";
    for ends_at in [
        None,
        Some(SESSION_SHOW_TYPE),
        Some(SEAT_RESERVE_TYPE),
        Some(EVENT_SHOW_TYPE),
    ] {
        let (state, _dir, _) = state().await;
        sync_on(&state, true).await;
        let community = did_for_seed(64).0;
        going_to(&state, &community, member, event).await;
        let caller = did_for_seed(65).0;
        let entry = AclEntry::new(&caller, Role::Admin, "test").with_contexts(vec![CTX.into()]);
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
        let auth =
            crate::messaging::auth::auth_from_did(&caller, &state.acl_ks, &state.sessions_ks)
                .await
                .unwrap();
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        test_seam::stand_in(&community, member, {
            let (acl_ks, caller, asked) = (state.acl_ks.clone(), caller.clone(), asked.clone());
            move |ty, _| {
                asked.lock().unwrap().push(ty.to_string());
                if ends_at == Some(ty) {
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current()
                            .block_on(delete_acl_entry(&acl_ks, &caller))
                    })
                    .unwrap();
                }
                if ty == EVENT_SHOW_TYPE {
                    return Asked::Answered(json!({ "event": { "roster": "anonymous" } }));
                }
                Asked::Answered(answered_session(
                    SESSION,
                    event,
                    Some(5),
                    ty == SEAT_RESERVE_TYPE,
                ))
            }
        });
        let p = json!({ "contextId": CTX, "community": community, "eventId": event,
                        "sessionId": SESSION });
        let items = async || ag::items(&state.calendar_ks, CTX).await.unwrap();

        if ends_at != Some(EVENT_SHOW_TYPE) {
            let mut p = p.clone();
            p["reserveSeat"] = json!(true);
            let add = handle_agenda_add(
                &state,
                &auth,
                task(uris::TASK_VTA_CALENDAR_AGENDA_ADD_0_1, p),
            );
            let out = with_dispatch(&state, ClaimsSource::Sender, &auth, Vec::new(), add).await;
            let refused = ends_at == Some(SESSION_SHOW_TYPE);
            assert_eq!(
                code(&out) == "permissionDenied",
                refused,
                "{ends_at:?}: {}",
                body(&out)
            );
            let reserved = asked.lock().unwrap().iter().any(|t| t == SEAT_RESERVE_TYPE);
            assert_eq!(reserved, !refused, "{ends_at:?}");
            let held = items().await;
            assert_eq!(held.len(), usize::from(!refused), "{ends_at:?}");
            assert!(held.iter().all(|i| i.seat == Seat::Held), "{ends_at:?}");
        }
        if ends_at.is_some_and(|ty| ty != EVENT_SHOW_TYPE) {
            continue;
        }

        // A seat asked for on an anonymous event is given back by a document signed here,
        // once the community shows the event.
        let now = crate::clock::now();
        ag::put(
            &state.calendar_ks,
            &ag::AgendaItem {
                context_id: CTX.into(),
                community: community.clone(),
                identifier: member.into(),
                event_id: event.into(),
                session_id: SESSION.into(),
                session: json!({}),
                seat: Seat::Requested,
                added_at: now,
                read_at: now,
                fired_for: None,
                fired: Vec::new(),
            },
        )
        .await
        .unwrap();
        let remove = handle_agenda_remove(
            &state,
            &auth,
            task(uris::TASK_VTA_CALENDAR_AGENDA_REMOVE_0_1, p),
        );
        let out = with_dispatch(&state, ClaimsSource::Sender, &auth, Vec::new(), remove).await;
        // With its access as it was, the engine is asked, and holds no class for the event.
        assert_eq!(
            code(&out) == "permissionDenied",
            ends_at.is_some(),
            "{ends_at:?}: {}",
            body(&out)
        );
        assert_eq!(items().await.len(), 1, "{ends_at:?}");
    }
}

/// What a stood-in community answers `vtc/events/mine/list` for `event`: one registration,
/// going.
fn answered_mine(event: &str) -> Value {
    let start = crate::clock::utc_layout(crate::clock::in_days(3), "%Y-%m-%dT%H:%M:%S");
    json!({ "items": [{
        "registration": { "status": "going" },
        "event": { "eventId": event, "title": "Quiet evening", "status": "published",
                   "sequence": 1,
                   "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT2H" } },
    }] })
}

/// VTI-CAL-011, 015: a persona this VTA made a registration for is read as that persona alone,
/// one identity per read and one persona per community per pass; what it answers is held as
/// `mine` under the persona, and a read as another identity never takes it over; a persona
/// the community refuses is read no more.
#[tokio::test]
async fn vti_cal_015_a_persona_is_read_as_itself_alone() {
    use crate::operations::agenda::{Asked, test_seam};
    let (state, _dir, _) = state().await;
    sync_on(&state, true).await;
    let community = did_for_seed(71).0;
    let persona = "did:key:z6MkPersonaOne";
    let second = "did:key:z6MkPersonaTwo";
    test_seam::stand_in(&community, "did:key:z6MkTheMember", |_, _| {
        Asked::Answered(answered_mine(EVENT))
    });
    cal::note_persona(&state, CTX, &community, persona)
        .await
        .unwrap();
    cal::note_persona(&state, CTX, &community, second)
        .await
        .unwrap();

    // One pass reads one persona at this community, signed as that persona and nothing else.
    let results = cal::sync_personas(&state, CTX, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(results.len(), 1, "one persona per community per pass");
    assert_eq!(results[0].status, "read");
    let asked = test_seam::signed_as(&community);
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].0, cal::MINE_LIST_TYPE);
    let first_read = asked[0].1.clone();
    assert!(first_read == persona || first_read == second);
    let held = cal::entries(&state.calendar_ks, CTX).await.unwrap();
    let e = held.iter().find(|e| e.event_id == EVENT).expect("held");
    assert_eq!(
        e.identifier, first_read,
        "attributed to the persona read as"
    );

    // The next pass reads the other persona; what the first holds is not taken over.
    cal::sync_personas(
        &state,
        CTX,
        crate::clock::now() + std::time::Duration::from_mins(15),
    )
    .await
    .unwrap();
    let asked = test_seam::signed_as(&community);
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_ne!(
        asked[1].1, first_read,
        "the other persona, in a pass of its own"
    );
    let held = cal::entries(&state.calendar_ks, CTX).await.unwrap();
    let e = held.iter().find(|e| e.event_id == EVENT).expect("held");
    assert_eq!(e.identifier, first_read);

    // A persona the community refuses is read no more.
    test_seam::stand_in(&community, "did:key:z6MkTheMember", |_, _| {
        Asked::Refused("permissionDenied".into())
    });
    cal::sync_personas(
        &state,
        CTX,
        crate::clock::now() + std::time::Duration::from_mins(30),
    )
    .await
    .unwrap();
    cal::sync_personas(
        &state,
        CTX,
        crate::clock::now() + std::time::Duration::from_mins(45),
    )
    .await
    .unwrap();
    assert!(
        cal::persona_reads(&state.calendar_ks, CTX)
            .await
            .unwrap()
            .is_empty(),
        "both refused, both forgotten"
    );

    // Sync off: nothing is read as anyone.
    cal::note_persona(&state, CTX, &community, persona)
        .await
        .unwrap();
    sync_on(&state, false).await;
    let before = test_seam::signed_as(&community).len();
    assert!(
        cal::sync_personas(&state, CTX, crate::clock::now())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(test_seam::signed_as(&community).len(), before);
}

/// VTI-CAL-081, 083 with VTI-CAL-015: a session of an event registered for as a persona goes on
/// the agenda, read and its seat reserved as the persona — never the membership.
#[tokio::test]
async fn vti_cal_083_a_persona_registration_on_the_agenda() {
    use crate::operations::agenda::{Asked, SEAT_RESERVE_TYPE, SESSION_SHOW_TYPE, test_seam};
    let (state, _dir, _) = state().await;
    sync_on(&state, true).await;
    let community = did_for_seed(72).0;
    let persona = "did:key:z6MkPersonaAtTheSummit";
    let member = "did:key:z6MkMemberBehindIt";
    let session = "ses_PersonaWorkshop00001";
    going_to(&state, &community, persona, EVENT).await;
    test_seam::stand_in(&community, member, move |ty, _| {
        Asked::Answered(answered_session(
            session,
            EVENT,
            Some(5),
            ty == SEAT_RESERVE_TYPE,
        ))
    });
    let added = ok(&agenda_add(
        &state,
        json!({ "contextId": CTX, "community": community, "eventId": EVENT,
                "sessionId": session, "reserveSeat": true }),
    )
    .await);
    assert_eq!(added["item"]["session"]["seat"], "held");
    assert_eq!(
        test_seam::signed_as(&community),
        vec![
            (SESSION_SHOW_TYPE.to_string(), persona.to_string()),
            (SEAT_RESERVE_TYPE.to_string(), persona.to_string()),
        ],
        "read and reserved as the persona alone"
    );
}

/// VTI-CAL-084: reading an agenda session again changes what the community answers of it, and
/// nothing else: one taken off meanwhile stays off, and a reminder fired meanwhile stays fired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vti_cal_084_reading_again_keeps_what_changed_meanwhile() {
    use crate::operations::agenda::{self as ag, Asked, test_seam};
    let session = "ses_ReadAgainMeanwhile01";
    for (seed, removed) in [(73, false), (74, true)] {
        let (state, _dir, _) = state().await;
        let community = did_for_seed(seed).0;
        let read = crate::clock::in_days(-1);
        let item = ag::AgendaItem {
            context_id: CTX.into(),
            community: community.clone(),
            identifier: "did:key:z6MkAgendaMember".into(),
            event_id: EVENT.into(),
            session_id: session.into(),
            session: answered_session(session, EVENT, None, false)["session"].clone(),
            seat: ag::Seat::None,
            added_at: read,
            read_at: read,
            fired_for: None,
            fired: Vec::new(),
        };
        ag::put(&state.calendar_ks, &item).await.unwrap();
        let ks = state.calendar_ks.clone();
        let on = tokio::runtime::Handle::current();
        test_seam::stand_in(&community, "did:key:z6MkAgendaMember", move |_, _| {
            let mut item = item.clone();
            item.fired = vec![15];
            let meanwhile = async {
                if removed {
                    ag::remove(&ks, &item).await.unwrap();
                } else {
                    ag::put(&ks, &item).await.unwrap();
                }
            };
            tokio::task::block_in_place(|| on.block_on(meanwhile));
            Asked::Answered(answered_session(session, EVENT, None, false))
        });
        let now = crate::clock::now();
        ag::refresh(&state, CTX, now).await.unwrap();
        let left = ag::items(&state.calendar_ks, CTX).await.unwrap();
        assert_eq!(left.is_empty(), removed);
        if let Some(item) = left.first() {
            assert_eq!(item.fired, [15]);
            assert!(item.read_at > read, "read again");
        }
    }
}
