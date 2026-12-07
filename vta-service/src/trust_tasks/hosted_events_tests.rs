//! Events hosted by a person through their own handlers (VTI-PEV-001 – 003, 043): standing
//! per context, the host held in that context, the lifecycle and every declared refusal.

use super::*;
use crate::operations::persona::test_fixture as personas;
use crate::test_support::admin_claims_for_context;
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_tasks as uris;

const CTX: &str = "friends";
const OTHER: &str = "work";

async fn state() -> (AppState, tempfile::TempDir, String, String) {
    let (state, dir) = crate::test_support::build_signing_test_app_state().await;
    for (id, name) in [(CTX, "Friends"), (OTHER, "Work")] {
        crate::contexts::create_context(&state.contexts_ks, id, name)
            .await
            .expect("create context");
    }
    let mut hosts = Vec::new();
    for (ctx, key) in [(CTX, "dinner-host"), (OTHER, "work-host")] {
        hosts.push(
            personas::did_key_persona(
                &state.keys_ks,
                &state.internal_ks,
                &state.contexts_ks,
                &state.acl_ks,
                &state.key_engine,
                &state.audit_sink,
                ctx,
                key,
            )
            .await
            .did,
        );
    }
    let other = hosts.pop().unwrap();
    let host = hosts.pop().unwrap();
    (state, dir, host, other)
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

/// "No such event", as each task declares it (tt-tf #1431) — and the same for an event held
/// where the caller has no standing (VTI-PEV-001).
fn assert_not_found(out: &TrustTaskOutcome, task: &str) {
    let b = body(out);
    assert_eq!(
        b["payload"]["code"],
        format!("vta/events/{task}:notFound"),
        "{b:#}"
    );
}

/// A local start `days` from now, in UTC.
fn start_in(days: i64) -> String {
    (Utc::now() + Duration::days(days))
        .naive_utc()
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string()
}

fn create_payload(ctx: &str, host: &str, days: i64) -> Value {
    json!({
        "contextId": ctx,
        "host": host,
        "title": "Friday dinner",
        "when": { "start": start_in(days), "timeZone": "Etc/UTC", "duration": "PT3H" },
        "placeSummary": "Leeds",
        "access": { "notes": "Ring the top bell." },
        "registration": { "mode": "open", "capacity": 6 },
        "roster": "visible",
    })
}

async fn create(state: &AppState, auth: &AuthClaims, payload: Value) -> TrustTaskOutcome {
    handle_create(state, auth, task(uris::TASK_VTA_EVENTS_CREATE_0_1, payload)).await
}

async fn created(state: &AppState, auth: &AuthClaims, ctx: &str, host: &str, days: i64) -> String {
    let out = create(state, auth, create_payload(ctx, host, days)).await;
    ok(&out)["event"]["eventId"].as_str().unwrap().to_string()
}

async fn publish(state: &AppState, auth: &AuthClaims, id: &str) -> TrustTaskOutcome {
    handle_publish(
        state,
        auth,
        task(uris::TASK_VTA_EVENTS_PUBLISH_0_1, json!({ "eventId": id })),
    )
    .await
}

async fn cancel(state: &AppState, auth: &AuthClaims, id: &str) -> TrustTaskOutcome {
    handle_cancel(
        state,
        auth,
        task(
            uris::TASK_VTA_EVENTS_CANCEL_0_1,
            json!({ "eventId": id, "reason": "Snowed in." }),
        ),
    )
    .await
}

async fn delete(state: &AppState, auth: &AuthClaims, id: &str) -> TrustTaskOutcome {
    handle_delete(
        state,
        auth,
        task(uris::TASK_VTA_EVENTS_DELETE_0_1, json!({ "eventId": id })),
    )
    .await
}

async fn update(state: &AppState, auth: &AuthClaims, payload: Value) -> TrustTaskOutcome {
    handle_update(state, auth, task(uris::TASK_VTA_EVENTS_UPDATE_0_1, payload)).await
}

async fn show(state: &AppState, auth: &AuthClaims, id: &str) -> TrustTaskOutcome {
    handle_show(
        state,
        auth,
        task(uris::TASK_VTA_EVENTS_SHOW_0_1, json!({ "eventId": id })),
    )
    .await
}

/// An event whose end is already past, written as a published event would be left.
async fn ended(state: &AppState, auth: &AuthClaims, host: &str, status: &str) -> String {
    let id = created(state, auth, CTX, host, 2).await;
    let mut e = crate::operations::hosted_events::get(&state.calendar_ks, &id)
        .await
        .unwrap()
        .unwrap();
    e.when = json!({ "start": start_in(-3), "timeZone": "Etc/UTC", "duration": "PT3H" });
    e.status = status.into();
    crate::operations::hosted_events::put(&state.calendar_ks, &e)
        .await
        .unwrap();
    id
}

#[tokio::test]
async fn vti_pev_001_the_host_is_an_identifier_held_in_the_context() {
    let (state, _dir, host, other) = state().await;
    let auth = admin_claims_for_context(CTX);
    // A persona held in another context is not a host here.
    let out = create(&state, &auth, create_payload(CTX, &other, 2)).await;
    assert_eq!(code(&out), "vta/events/create:hostUnknown");
    let out = create(
        &state,
        &auth,
        create_payload(CTX, "did:key:z6MkNotHeldHere", 2),
    )
    .await;
    assert_eq!(code(&out), "vta/events/create:hostUnknown");

    let event = ok(&create(&state, &auth, create_payload(CTX, &host, 2)).await)["event"].clone();
    assert_eq!(event["status"], "draft");
    assert_eq!(event["sequence"], 0);
    assert_eq!(event["host"], host.as_str());
    assert_eq!(event["contextId"], CTX);
}

#[tokio::test]
async fn vti_pev_003_only_standing_in_the_hosts_context_acts() {
    let (state, _dir, host, _) = state().await;
    let alice = admin_claims_for_context(CTX);
    let stranger = admin_claims_for_context(OTHER);
    // Standing elsewhere: the context answers like one holding nothing (VTI-PEV-001); no
    // standing anywhere: refused.
    let out = create(&state, &stranger, create_payload(CTX, &host, 2)).await;
    assert_eq!(code(&out), "vta/events/create:notFound");
    let nobody = AuthClaims {
        role: vti_common::acl::Role::Application,
        allowed_contexts: Vec::new(),
        ..crate::test_support::super_admin_claims()
    };
    let out = create(&state, &nobody, create_payload(CTX, &host, 2)).await;
    assert_eq!(code(&out), "permissionDenied");

    let id = created(&state, &alice, CTX, &host, 2).await;
    // Held where the caller has no standing: answered as if it did not exist (VTI-PEV-001).
    let missing = "evt_NoSuchEvent0000000";
    for (task, out) in [
        ("show", show(&state, &stranger, &id).await),
        ("publish", publish(&state, &stranger, &id).await),
        ("delete", delete(&state, &stranger, &id).await),
        ("cancel", cancel(&state, &stranger, &id).await),
        (
            "update",
            update(
                &state,
                &stranger,
                json!({ "eventId": id, "title": "Mine now" }),
            )
            .await,
        ),
        // And one that does not exist anywhere is answered the same way.
        ("show", show(&state, &alice, missing).await),
    ] {
        assert_not_found(&out, task);
    }
    // The declared codes, each driven (error-code census, #1600).
    let out = show(&state, &stranger, &id).await;
    assert_eq!(code(&out), "vta/events/show:notFound");
    let out = publish(&state, &stranger, &id).await;
    assert_eq!(code(&out), "vta/events/publish:notFound");
    let out = cancel(&state, &stranger, &id).await;
    assert_eq!(code(&out), "vta/events/cancel:notFound");
    let out = delete(&state, &stranger, &id).await;
    assert_eq!(code(&out), "vta/events/delete:notFound");
    let out = update(&state, &stranger, json!({ "eventId": id, "title": "x" })).await;
    assert_eq!(code(&out), "vta/events/update:notFound");
    // Naming a context the caller has no standing in: `notFound`, whatever it holds.
    let out = handle_list(
        &state,
        &stranger,
        task(
            uris::TASK_VTA_EVENTS_LIST_0_1,
            json!({ "contextIds": [CTX] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/events/list:notFound");
    // Naming none: only its own contexts, with no marked omission.
    let list = ok(&handle_list(
        &state,
        &stranger,
        task(uris::TASK_VTA_EVENTS_LIST_0_1, json!({})),
    )
    .await);
    assert_eq!(
        list,
        json!({ "items": [] }),
        "no count, no error, no marked omission"
    );
}

#[tokio::test]
async fn vti_evt_005_create_and_update_refuse_an_unusable_time() {
    let (state, _dir, host, _) = state().await;
    let auth = admin_claims_for_context(CTX);
    let mut p = create_payload(CTX, &host, 2);
    p["when"]["timeZone"] = json!("Mars/Olympus_Mons");
    assert_eq!(
        code(&create(&state, &auth, p).await),
        "vta/events/create:timeZoneUnknown"
    );
    let mut p = create_payload(CTX, &host, 2);
    p["when"]["duration"] = json!("P40D");
    assert_eq!(
        code(&create(&state, &auth, p).await),
        "vta/events/create:whenInvalid"
    );

    let id = created(&state, &auth, CTX, &host, 2).await;
    let out = update(
        &state,
        &auth,
        json!({ "eventId": id, "when": { "start": start_in(2), "timeZone": "Nowhere/Here", "duration": "PT1H" } }),
    )
    .await;
    assert_eq!(code(&out), "vta/events/update:timeZoneUnknown");
    let out = update(
        &state,
        &auth,
        json!({ "eventId": id, "registration": { "mode": "open",
                "opensAt": "2026-12-02T00:00:00Z", "closesAt": "2026-12-01T00:00:00Z" } }),
    )
    .await;
    assert_eq!(code(&out), "vta/events/update:whenInvalid");
}

#[tokio::test]
async fn vti_evt_051_publishing_fixes_the_roster_and_a_cancelled_event_changes_no_more() {
    let (state, _dir, host, _) = state().await;
    let auth = admin_claims_for_context(CTX);
    let id = created(&state, &auth, CTX, &host, 2).await;
    let published = ok(&publish(&state, &auth, &id).await)["event"].clone();
    assert_eq!(published["status"], "published");
    assert!(published["publishedAt"].is_string());

    let out = update(&state, &auth, json!({ "eventId": id, "roster": "hidden" })).await;
    assert_eq!(code(&out), "vta/events/update:rosterLocked");

    // VTI-EVT-006: a published event's sequence rises when its time changes.
    let moved = ok(&update(
        &state,
        &auth,
        json!({ "eventId": id, "when": { "start": start_in(3), "timeZone": "Etc/UTC", "duration": "PT3H" } }),
    )
    .await)["event"]
        .clone();
    assert_eq!(moved["sequence"], 1);

    let out = publish(&state, &auth, &id).await;
    assert_eq!(code(&out), "vta/events/publish:notDraft");
    let out = delete(&state, &auth, &id).await;
    assert_eq!(code(&out), "vta/events/delete:notDraft");

    let gone = ok(&cancel(&state, &auth, &id).await)["event"].clone();
    assert_eq!(gone["status"], "cancelled");
    assert_eq!(gone["sequence"], 2);
    assert_eq!(gone["cancelReason"], "Snowed in.");
    let out = update(&state, &auth, json!({ "eventId": id, "title": "Back on" })).await;
    assert_eq!(code(&out), "vta/events/update:eventCancelled");
    let out = cancel(&state, &auth, &id).await;
    assert_eq!(code(&out), "vta/events/cancel:notPublished");
}

#[tokio::test]
async fn vti_evt_004_an_ended_event_neither_publishes_nor_cancels() {
    let (state, _dir, host, _) = state().await;
    let auth = admin_claims_for_context(CTX);
    let draft = ended(&state, &auth, &host, "draft").await;
    assert_eq!(
        code(&publish(&state, &auth, &draft).await),
        "vta/events/publish:eventEnded"
    );
    let published = ended(&state, &auth, &host, "published").await;
    assert_eq!(
        code(&cancel(&state, &auth, &published).await),
        "vta/events/cancel:eventEnded"
    );
    // A draft is cancelled by deleting it, with nothing left of it.
    let draft = created(&state, &auth, CTX, &host, 2).await;
    assert_eq!(
        code(&cancel(&state, &auth, &draft).await),
        "vta/events/cancel:notPublished"
    );
    assert_eq!(
        ok(&delete(&state, &auth, &draft).await),
        json!({ "eventId": draft, "deleted": true })
    );
    assert_not_found(&show(&state, &auth, &draft).await, "show");
}

#[tokio::test]
async fn vti_pev_001_show_answers_access_and_a_listing_never_does() {
    let (state, _dir, host, _) = state().await;
    let auth = admin_claims_for_context(CTX);
    let soon = created(&state, &auth, CTX, &host, 2).await;
    let later = created(&state, &auth, CTX, &host, 30).await;
    ok(&publish(&state, &auth, &later).await);

    let shown = ok(&show(&state, &auth, &soon).await);
    assert_eq!(shown["event"]["access"]["notes"], "Ring the top bell.");
    assert_eq!(shown["invitations"], json!([]));

    let list = |p: Value| handle_list(&state, &auth, task(uris::TASK_VTA_EVENTS_LIST_0_1, p));
    let all = ok(&list(json!({})).await);
    let items = all["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["eventId"], soon.as_str(), "earliest first");
    assert!(items.iter().all(|i| i.get("access").is_none()));

    let published = ok(&list(json!({ "statuses": ["published"] })).await);
    assert_eq!(published["items"].as_array().unwrap().len(), 1);

    let paged = ok(&list(json!({ "limit": 1 })).await);
    let cursor = paged["nextCursor"].as_str().unwrap().to_string();
    let next = ok(&list(json!({ "limit": 1, "cursor": cursor.clone() })).await);
    assert_eq!(next["items"][0]["eventId"], later.as_str());
    // A cursor issued for other filters is refused.
    let out = list(json!({ "statuses": ["draft"], "cursor": cursor })).await;
    assert_eq!(code(&out), "malformedRequest");

    let from = (Utc::now() + Duration::days(10)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let window = ok(&list(json!({ "from": from })).await);
    assert_eq!(window["items"].as_array().unwrap().len(), 1);
    let to = (Utc::now() + Duration::days(500)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let out = list(json!({ "from": from, "to": to })).await;
    assert_eq!(code(&out), "vta/events/list:rangeInvalid");
}

#[tokio::test]
async fn vti_pev_001_deleting_the_context_takes_its_events() {
    let (state, _dir, host, _) = state().await;
    let auth = admin_claims_for_context(CTX);
    let id = created(&state, &auth, CTX, &host, 2).await;
    crate::operations::calendar::purge_context(&state.calendar_ks, CTX)
        .await
        .unwrap();
    assert!(
        crate::operations::hosted_events::get(&state.calendar_ks, &id)
            .await
            .unwrap()
            .is_none()
    );
}
