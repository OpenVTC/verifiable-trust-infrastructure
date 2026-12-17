//! Finding a time with contacts (`vta/findtime/*`, VTI-PEV-050 – 063) through the slice's own
//! handlers — and end to end between two VTAs: the invitee's VTA reads and answers over HTTPS a
//! host on a loopback port that answers with the **host VTA's own** `invitee/*` handlers, signed
//! as the host persona, as the collector would.

use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_sdk::trust_tasks as uris;

use super::*;
use crate::operations::findtime as ftop;
use crate::operations::notifications::{HeldRecord, HeldState};
use crate::operations::persona::test_fixture as personas;
use crate::test_support::admin_claims_for_context;

const CTX: &str = "friends";
const OTHER: &str = "work";
const STRANGER: &str = "did:key:z6MkStrangerStrangerStrangerStranger00000000";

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

fn day(days: i64, hour: u32) -> String {
    (Utc::now() + chrono::Duration::days(days))
        .date_naive()
        .and_hms_opt(hour, 0, 0)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string()
}

fn slot(id: &str, start: &str) -> Value {
    json!({ "slotId": id, "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT1H" } })
}

/// A VTA with contexts [`CTX`] and [`OTHER`] and a persona in [`CTX`].
async fn vta(persona: &str) -> (AppState, tempfile::TempDir, String) {
    let (state, dir) = crate::test_support::build_signing_test_app_state().await;
    for id in [CTX, OTHER] {
        crate::contexts::create_context(&state.contexts_ks, id, id)
            .await
            .unwrap();
    }
    let did = personas::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.key_engine,
        &state.audit_sink,
        CTX,
        persona,
    )
    .await
    .did;
    (state, dir, did)
}

async fn befriend(state: &AppState, host: &str, who: &str) {
    vta_persona::PersonaStore::new(state.persona_ks.clone(), state.persona_correlation_key)
        .file_contact(
            CTX,
            who,
            host,
            vta_persona::contact::ContactDocument {
                publisher: Some(who.to_string()),
                card_version: None,
                claims: Vec::new(),
            },
            Vec::new(),
            None,
        )
        .await
        .unwrap();
}

async fn create(state: &AppState, host: &str, invitees: &[&str], voters: &str) -> TrustTaskOutcome {
    handle_create(
        state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_FINDTIME_CREATE_0_1,
            json!({
                "contextId": CTX,
                "host": host,
                "title": "Coffee to plan the garden",
                "voters": voters,
                "slots": [slot("sat-am", &day(4, 10)), slot("sun-pm", &day(5, 15))],
                "invitees": invitees,
            }),
        ),
    )
    .await
}

fn call<'a>(host: &'a str, sender: &'a str) -> InviteeCall<'a> {
    InviteeCall {
        context_id: CTX,
        host,
        sender,
    }
}

// ─── the host ────────────────────────────────────────────────────────────

/// VTI-PEV-050, VTI-PEV-051: only with standing, under a persona held there, 2 – 30 times that
/// resolve, contacts only, none twice and never the host.
#[tokio::test]
async fn vti_pev_050_making_a_request_is_checked() {
    let (state, _d, host) = vta("garden-host").await;
    let friend = "did:key:z6MkGraceHopperPairwiseGraceHopperPairwise00";
    befriend(&state, &host, friend).await;

    let out = handle_create(
        &state,
        &admin_claims_for_context(OTHER),
        task(
            uris::TASK_VTA_FINDTIME_CREATE_0_1,
            json!({ "contextId": CTX, "host": host, "title": "x", "voters": "hidden",
                    "slots": [slot("a", &day(4, 10)), slot("b", &day(5, 10))],
                    "invitees": [friend] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");

    let out = create(
        &state,
        "did:key:z6MkNotHeldHereNotHeldHereNotHeldHere000000",
        &[friend],
        "hidden",
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/create:hostUnknown");

    let out = handle_create(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_FINDTIME_CREATE_0_1,
            json!({ "contextId": CTX, "host": host, "title": "x", "voters": "hidden",
                    "slots": [slot("a", &day(4, 10)), slot("a", &day(5, 10))],
                    "invitees": [friend] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/create:slotsInvalid");

    let out = create(&state, &host, &[STRANGER], "hidden").await;
    assert_eq!(code(&out), "vta/findtime/create:inviteeInvalid");
    let out = create(&state, &host, &[&host], "hidden").await;
    assert_eq!(code(&out), "vta/findtime/create:inviteeInvalid");

    let made = ok(&create(&state, &host, &[friend], "hostsOnly").await);
    assert_eq!(made["request"]["state"], "open");
    assert_eq!(made["request"]["invitees"][0]["answered"], false);
}

/// VTI-PEV-051: each invitation is recorded before anything is sent; closing withdraws it.
#[tokio::test]
async fn vti_pev_051_recorded_before_sent_and_withdrawn_on_close() {
    let (state, _d, host) = vta("garden-host").await;
    let friend = "did:key:z6MkGraceHopperPairwiseGraceHopperPairwise00";
    befriend(&state, &host, friend).await;
    let made = ok(&create(&state, &host, &[friend], "hidden").await);
    let id = made["request"]["requestId"].as_str().unwrap().to_string();
    let held = ftop::get(&state.calendar_ks, CTX, &id)
        .await
        .unwrap()
        .unwrap();
    let n = &held.invitees[0].notice;
    // No route to the invitee in this test: recorded, not sent; the sweeper owns the retry.
    assert_eq!((n.revision, n.sent_revision, n.withdrawn), (1, 0, false));

    let closed = ok(&handle_close(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_FINDTIME_CLOSE_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await);
    assert_eq!(closed["request"]["state"], "closed");
    let held = ftop::get(&state.calendar_ks, CTX, &id)
        .await
        .unwrap()
        .unwrap();
    assert!(held.invitees[0].notice.withdrawn);
}

/// VTI-PEV-050, 056: `show`, `close` and `delete` answer only with standing; closing names a
/// held time or refuses, makes a draft of it that invites nobody, and closes once.
#[tokio::test]
async fn vti_pev_056_close_makes_a_draft_and_closes_once() {
    let (state, _d, host) = vta("garden-host").await;
    let friend = "did:key:z6MkGraceHopperPairwiseGraceHopperPairwise00";
    befriend(&state, &host, friend).await;
    let id = ok(&create(&state, &host, &[friend], "visible").await)["request"]["requestId"]
        .as_str()
        .unwrap()
        .to_string();
    let auth = admin_claims_for_context(CTX);

    let out = handle_show(
        &state,
        &admin_claims_for_context(OTHER),
        task(
            uris::TASK_VTA_FINDTIME_SHOW_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/show:notFound");

    let out = handle_close(
        &state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_CLOSE_0_1,
            json!({ "contextId": CTX, "requestId": "ftr_NoSuchRequestHere00" }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/close:notFound");

    let out = handle_close(
        &state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_CLOSE_0_1,
            json!({ "contextId": CTX, "requestId": id, "chosenSlotId": "no-such" }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/close:slotUnknown");

    let closed = ok(&handle_close(
        &state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_CLOSE_0_1,
            json!({ "contextId": CTX, "requestId": id, "chosenSlotId": "sun-pm" }),
        ),
    )
    .await);
    assert_eq!(closed["request"]["chosenSlotId"], "sun-pm");
    let event_id = closed["request"]["eventId"].as_str().unwrap();
    let draft = crate::operations::hosted_events::get(&state.calendar_ks, event_id)
        .await
        .unwrap()
        .expect("a draft of the chosen time");
    assert_eq!(draft.status, "draft");
    assert_eq!(draft.host, host);
    // The draft is a hosted event like any other: it reads back against its schema.
    let shown = ok(&crate::trust_tasks::hosted_events::handle_show(
        &state,
        &auth,
        task(
            uris::TASK_VTA_EVENTS_SHOW_0_1,
            json!({ "eventId": event_id }),
        ),
    )
    .await);
    assert_eq!(shown["event"]["status"], "draft");
    assert!(
        crate::operations::hosted_invitations::invitations(&state.calendar_ks, &draft)
            .await
            .unwrap()
            .is_empty(),
        "closing invites nobody"
    );

    let out = handle_close(
        &state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_CLOSE_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/close:alreadyClosed");

    ok(&handle_delete(
        &state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_DELETE_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await);
    let out = handle_delete(
        &state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_DELETE_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/delete:notFound");
}

/// VTI-PEV-052 – 054: an invitee operation is answered only for an invitee the request names,
/// as if nothing existed otherwise; a closed request takes no answer; a time not held is
/// refused; and once the invitee answered themselves, their agent's answer is refused.
#[tokio::test]
async fn vti_pev_052_only_invitees_and_the_invitee_wins() {
    let (state, _d, host) = vta("garden-host").await;
    let friend = "did:key:z6MkGraceHopperPairwiseGraceHopperPairwise00";
    befriend(&state, &host, friend).await;
    let id = ok(&create(&state, &host, &[friend], "hidden").await)["request"]["requestId"]
        .as_str()
        .unwrap()
        .to_string();
    let out = handle_invitee_show(
        &state,
        &call(&host, STRANGER),
        task(
            uris::TASK_VTA_FINDTIME_INVITEE_SHOW_0_1,
            json!({ "requestId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/invitee/show:notFound");
    let out = handle_invitee_show(
        &state,
        &call(
            "did:key:z6MkSomeOtherHostSomeOtherHostSomeOther000000",
            friend,
        ),
        task(
            uris::TASK_VTA_FINDTIME_INVITEE_SHOW_0_1,
            json!({ "requestId": id }),
        ),
    )
    .await;
    assert_eq!(
        code(&out),
        "vta/findtime/invitee/show:notFound",
        "another host's"
    );
    let out = handle_invitee_answer(
        &state,
        &call(&host, STRANGER),
        task(
            uris::TASK_VTA_FINDTIME_INVITEE_ANSWER_0_1,
            json!({ "requestId": id, "answers": [{ "slotId": "sat-am", "choice": "yes" }] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/invitee/answer:notFound");

    let answer = |choice: &str, by: &str| {
        task(
            uris::TASK_VTA_FINDTIME_INVITEE_ANSWER_0_1,
            json!({ "requestId": id, "answeredBy": by,
                    "answers": [{ "slotId": "sat-am", "choice": choice }] }),
        )
    };
    let v = ok(&handle_invitee_answer(&state, &call(&host, friend), answer("yes", "agent")).await);
    assert_eq!(v["request"]["myAnswersBy"], "agent");
    let out = handle_invitee_answer(
        &state,
        &call(&host, friend),
        task(
            uris::TASK_VTA_FINDTIME_INVITEE_ANSWER_0_1,
            json!({ "requestId": id, "answers": [{ "slotId": "no-such", "choice": "yes" }] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/invitee/answer:slotUnknown");
    ok(&handle_invitee_answer(&state, &call(&host, friend), answer("no", "invitee")).await);
    let out = handle_invitee_answer(&state, &call(&host, friend), answer("yes", "agent")).await;
    assert_eq!(code(&out), "vta/findtime/invitee/answer:inviteeAnswered");

    // VTI-PEV-055: the host sees counts only under `hidden`, never who gave an answer.
    let shown = ok(&handle_show(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_FINDTIME_SHOW_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await);
    assert_eq!(shown["request"]["tallies"][0]["no"], 1);
    assert!(shown["request"]["tallies"][0].get("answers").is_none());
    assert_eq!(shown["request"]["invitees"][0]["answered"], true);

    ok(&handle_close(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_FINDTIME_CLOSE_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await);
    let out = handle_invitee_answer(&state, &call(&host, friend), answer("yes", "invitee")).await;
    assert_eq!(code(&out), "vta/findtime/invitee/answer:closed");
}

/// VTI-PEV-060: the choice takes standing, is refused while the calendar is not synced, and
/// counts only contexts the caller has standing in.
#[tokio::test]
async fn vti_pev_060_the_choice_per_host() {
    let (state, _d, _me) = vta("me").await;
    let set = |enabled: bool, also: Value| {
        task(
            uris::TASK_VTA_FINDTIME_SETTINGS_SET_0_1,
            json!({ "contextId": CTX, "host": "did:key:z6MkHostHostHostHostHostHostHostHost0000000",
                    "enabled": enabled, "alsoCount": also }),
        )
    };
    let auth = admin_claims_for_context(CTX);
    let out = handle_settings_set(&state, &auth, set(true, json!([]))).await;
    assert_eq!(code(&out), "vta/findtime/settings/set:syncOff");
    let out = handle_settings_set(&state, &auth, set(false, json!(["nowhere"]))).await;
    assert_eq!(code(&out), "vta/findtime/settings/set:contextUnknown");
    let out = handle_settings_set(&state, &auth, set(false, json!([OTHER]))).await;
    assert_eq!(
        code(&out),
        "vta/findtime/settings/set:contextUnknown",
        "a context the caller has no standing in"
    );
    let mut s = crate::operations::calendar::settings(&state.calendar_ks, CTX)
        .await
        .unwrap();
    s.sync = true;
    crate::operations::calendar::put_settings(&state.calendar_ks, &s)
        .await
        .unwrap();
    let v = ok(&handle_settings_set(&state, &auth, set(true, json!([]))).await);
    assert_eq!(v["choice"]["enabled"], true);
    let listed = ok(&handle_settings_show(
        &state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_SETTINGS_SHOW_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await);
    assert_eq!(listed["choices"].as_array().unwrap().len(), 1);
    let out = handle_settings_show(
        &state,
        &admin_claims_for_context(OTHER),
        task(
            uris::TASK_VTA_FINDTIME_SETTINGS_SHOW_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");
}

// ─── end to end: two VTAs ────────────────────────────────────────────────

/// The host VTA behind a loopback port, answering `vta/findtime/invitee/*` with its own handlers
/// as the collector would — the sender taken as proven — signed as the host persona.
struct HostVta {
    state: AppState,
    _dir: tempfile::TempDir,
    did: String,
    doc: Value,
    received: Arc<Mutex<Vec<Value>>>,
}

async fn start_host() -> HostVta {
    let (state, dir, did) = vta("garden-host").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = received.clone();
    let host_state = state.clone();
    let host_did = did.clone();
    let app = axum::Router::new().route(
        "/trust-tasks",
        axum::routing::post(move |bytes: axum::body::Bytes| {
            let state = host_state.clone();
            let host = host_did.clone();
            let log = log.clone();
            async move {
                let got: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                log.lock().unwrap().push(got.clone());
                let sender = got["issuer"].as_str().unwrap_or_default().to_string();
                let doc: TrustTask<Value> = serde_json::from_value(got.clone()).unwrap();
                let c = InviteeCall {
                    context_id: CTX,
                    host: &host,
                    sender: &sender,
                };
                let ty = got["type"].as_str().unwrap_or_default();
                let out = if ty == uris::TASK_VTA_FINDTIME_INVITEE_SHOW_0_1 {
                    handle_invitee_show(&state, &c, doc).await
                } else {
                    handle_invitee_answer(&state, &c, doc).await
                };
                let mut reply: Value = serde_json::from_slice(&out.body).unwrap();
                reply["recipient"] = json!(sender);
                let signed = crate::operations::room_act::sign_as(
                    &state,
                    &admin_claims_for_context(CTX),
                    &host,
                    reply,
                )
                .await
                .unwrap();
                signed.to_string()
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mb = did.strip_prefix("did:key:").unwrap().to_string();
    let vm = format!("{did}#{mb}");
    let doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": vm, "type": "Multikey", "controller": did, "publicKeyMultibase": mb,
        }],
        "authentication": [vm],
        "assertionMethod": [vm],
        "service": [{
            "id": format!("{did}#rest"), "type": "TrustTaskHTTPS",
            "serviceEndpoint": format!("http://127.0.0.1:{port}"),
        }],
    });
    HostVta {
        state,
        _dir: dir,
        did,
        doc,
        received,
    }
}

/// The invitee's VTA, with a resolver that knows the host and the calendar synced.
async fn invitee_vta(host: &HostVta) -> (AppState, tempfile::TempDir, String) {
    let (mut state, dir, me) = vta("garden-guest").await;
    let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
    )
    .await
    .unwrap();
    resolver
        .add_did_document(&host.did, serde_json::from_value(host.doc.clone()).unwrap())
        .await;
    state.did_resolver = Some(resolver);
    let mut s = crate::operations::calendar::settings(&state.calendar_ks, CTX)
        .await
        .unwrap();
    s.sync = true;
    crate::operations::calendar::put_settings(&state.calendar_ks, &s)
        .await
        .unwrap();
    (state, dir, me)
}

/// Hold the host's `findTime` notification of `r` for `me`, as the inbox would (VTI-PEV-061).
async fn hold(state: &AppState, r: &ftop::FindTime, me: &str) {
    let i = r.invitee(me).unwrap();
    let notification = ftop::notify_payload(r, i)["notification"].clone();
    let rec = HeldRecord {
        record_id: format!("rec_{}", r.request_id),
        context_id: CTX.into(),
        addressee: me.into(),
        originator: r.host.clone(),
        relayed_by: Vec::new(),
        delivered_by: r.host.clone(),
        notification,
        revision: 1,
        kind: "findTime".into(),
        held_by: r.host.clone(),
        withdrawn: false,
        valid_until: None,
        state: HeldState::Active,
        received_at: std::time::SystemTime::from(Utc::now()),
        dismissed_at: None,
        lapsed_at: None,
        document: json!({}),
    };
    state
        .notifications_ks
        .insert(format!("held:{CTX}\0{}", rec.record_id), &rec)
        .await
        .unwrap();
}

/// VTI-PEV-060 – 063 end to end: the invitee's VTA learns of the request only from the held
/// notification and sends nothing until asked; where the principal chose so for that host, it
/// reads the request and answers each time from the calendar, as the invited identifier, stated
/// as its own, one word per time; the principal's own answer then wins and the agent stops.
#[tokio::test]
async fn vti_pev_060_063_end_to_end_between_two_vtas() {
    let host = start_host().await;
    let (guest, _gd, me) = invitee_vta(&host).await;
    befriend(&host.state, &host.did, &me).await;
    let made = ok(&create(&host.state, &host.did, &[&me], "visible").await);
    let id = made["request"]["requestId"].as_str().unwrap().to_string();
    let r = ftop::get(&host.state.calendar_ks, CTX, &id)
        .await
        .unwrap()
        .unwrap();
    hold(&guest, &r, &me).await;

    // The guest hosts an event of its own at the first time: that time is `no`.
    let auth = admin_claims_for_context(CTX);
    let ev = ok(&crate::trust_tasks::hosted_events::handle_create(
        &guest,
        &auth,
        task(
            uris::TASK_VTA_EVENTS_CREATE_0_1,
            json!({ "contextId": CTX, "host": me, "title": "Busy",
                    "registration": { "mode": "open" }, "roster": "hidden",
                    "when": { "start": day(4, 10), "timeZone": "Etc/UTC", "duration": "PT2H" } }),
        ),
    )
    .await)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    ok(&crate::trust_tasks::hosted_events::handle_publish(
        &guest,
        &auth,
        task(uris::TASK_VTA_EVENTS_PUBLISH_0_1, json!({ "eventId": ev })),
    )
    .await);

    // VTI-PEV-063: listing reads what is held and sends nothing.
    let listed = ok(&handle_invited_list(
        &guest,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_INVITED_LIST_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await);
    assert_eq!(listed["requests"][0]["requestId"], id.as_str());
    assert_eq!(listed["requests"][0]["answeredBy"], "none");
    assert!(
        host.received.lock().unwrap().is_empty(),
        "list tells no host"
    );

    // VTI-PEV-060: nothing is answered until the principal chooses so for this host.
    assert_eq!(
        ftop::settle_invitee(&guest, CTX, std::time::SystemTime::from(Utc::now()))
            .await
            .unwrap(),
        0
    );
    ok(&handle_settings_set(
        &guest,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_SETTINGS_SET_0_1,
            json!({ "contextId": CTX, "host": host.did, "enabled": true }),
        ),
    )
    .await);
    let at_host = ftop::get(&host.state.calendar_ks, CTX, &id)
        .await
        .unwrap()
        .unwrap();
    let mine = at_host.invitee(&me).unwrap();
    assert_eq!(mine.answered_by.as_deref(), Some("agent"));
    assert_eq!(
        mine.answers["sat-am"], "no",
        "the guest hosts an event then"
    );
    assert_eq!(mine.answers["sun-pm"], "yes");
    // VTI-PEV-061, 062: read and answered as the invited identifier, one word per time.
    let sent = host.received.lock().unwrap().clone();
    assert!(sent.iter().all(|d| d["issuer"] == me.as_str()));
    let answer = sent
        .iter()
        .find(|d| d["type"] == uris::TASK_VTA_FINDTIME_INVITEE_ANSWER_0_1)
        .unwrap();
    let mut keys: Vec<&String> = answer["payload"].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["answeredBy", "answers", "requestId"]);

    // A second pass with nothing changed sends no new answer.
    let before = host.received.lock().unwrap().len();
    ftop::settle_invitee(&guest, CTX, std::time::SystemTime::from(Utc::now()))
        .await
        .unwrap();
    let after: Vec<Value> = host.received.lock().unwrap()[before..].to_vec();
    assert!(
        after
            .iter()
            .all(|d| d["type"] != uris::TASK_VTA_FINDTIME_INVITEE_ANSWER_0_1)
    );

    // VTI-PEV-063: the principal reads it and answers themselves, stated as theirs.
    let shown = ok(&handle_invited_show(
        &guest,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_INVITED_SHOW_0_1,
            json!({ "contextId": CTX, "host": host.did, "requestId": id }),
        ),
    )
    .await);
    assert_eq!(shown["request"]["myAnswersBy"], "agent");
    let mut answer_doc = task(
        uris::TASK_VTA_FINDTIME_INVITED_ANSWER_0_1,
        json!({ "contextId": CTX, "host": host.did, "requestId": id, "displayName": "Guest",
                "answers": [{ "slotId": "sat-am", "choice": "ifNeedBe" }] }),
    );
    answer_doc.id = "urn:uuid:00000000-0000-4000-8000-00000000f7a1".into();
    let answered = ok(&handle_invited_answer(&guest, &auth, answer_doc.clone()).await);
    assert_eq!(answered["request"]["myAnswersBy"], "invitee");
    // A resend under the same request sends nothing new (VTI-PEV-034).
    let before = host.received.lock().unwrap().len();
    ok(&handle_invited_answer(&guest, &auth, answer_doc).await);
    assert_eq!(host.received.lock().unwrap().len(), before);

    // VTI-PEV-062: the agent stops for good; the host would refuse it anyway.
    let listed = ok(&handle_invited_list(
        &guest,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_INVITED_LIST_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await);
    assert_eq!(listed["requests"][0]["answeredBy"], "invitee");
    let before = host.received.lock().unwrap().len();
    ftop::settle_invitee(&guest, CTX, std::time::SystemTime::from(Utc::now()))
        .await
        .unwrap();
    assert_eq!(
        host.received.lock().unwrap().len(),
        before,
        "the agent stopped"
    );

    // VTI-PEV-055: the host sees the invitee by identifier under `visible`.
    let shown = ok(&handle_show(
        &host.state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_SHOW_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await);
    assert_eq!(
        shown["request"]["tallies"][0]["answers"][0]["invitee"],
        me.as_str()
    );

    // Closed at the host: the principal's next answer is the host's refusal, unchanged.
    ok(&handle_close(
        &host.state,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_CLOSE_0_1,
            json!({ "contextId": CTX, "requestId": id }),
        ),
    )
    .await);
    let out = handle_invited_answer(
        &guest,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_INVITED_ANSWER_0_1,
            json!({ "contextId": CTX, "host": host.did, "requestId": id,
                    "answers": [{ "slotId": "sun-pm", "choice": "no" }] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/invited/answer:hostRefused");
    assert_eq!(
        body(&out)["payload"]["details"]["code"],
        "vta/findtime/invitee/answer:closed"
    );
}

/// VTI-PEV-063: only a request a held notification names, in a context the caller has standing
/// in, is read or answered; a host that cannot be reached, or shares no transport, is reported.
#[tokio::test]
async fn vti_pev_063_what_cannot_be_read_or_answered() {
    let host = start_host().await;
    let (guest, _gd, me) = invitee_vta(&host).await;
    befriend(&host.state, &host.did, &me).await;
    let made = ok(&create(&host.state, &host.did, &[&me], "hostsOnly").await);
    let id = made["request"]["requestId"].as_str().unwrap().to_string();
    let auth = admin_claims_for_context(CTX);
    let show = |ctx: &str, req: &str| {
        task(
            uris::TASK_VTA_FINDTIME_INVITED_SHOW_0_1,
            json!({ "contextId": ctx, "host": host.did, "requestId": req }),
        )
    };
    let answer = |ctx: &str, req: &str| {
        task(
            uris::TASK_VTA_FINDTIME_INVITED_ANSWER_0_1,
            json!({ "contextId": ctx, "host": host.did, "requestId": req,
                    "answers": [{ "slotId": "sat-am", "choice": "yes" }] }),
        )
    };
    // Nothing held for it yet.
    let out = handle_invited_show(&guest, &auth, show(CTX, &id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/show:notFound");
    let out = handle_invited_answer(&guest, &auth, answer(CTX, &id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/answer:notFound");
    let r = ftop::get(&host.state.calendar_ks, CTX, &id)
        .await
        .unwrap()
        .unwrap();
    hold(&guest, &r, &me).await;
    // No standing where it is held.
    let other = admin_claims_for_context(OTHER);
    let out = handle_invited_show(&guest, &other, show(CTX, &id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/show:notFound");
    let out = handle_invited_list(
        &guest,
        &other,
        task(
            uris::TASK_VTA_FINDTIME_INVITED_LIST_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");

    // The host refuses a request the invitee is not named in: reported unchanged.
    let mut forged = r.clone();
    forged.request_id = "ftr_NotARequestTheHostHolds".into();
    forged.invitees[0].notice.notification_id = "ntf-forged".into();
    hold(&guest, &forged, &me).await;
    let out = handle_invited_show(&guest, &auth, show(CTX, &forged.request_id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/show:hostRefused");

    // A host whose document names no transport in common, and one that does not answer.
    let mut silent = host.doc.clone();
    silent["service"][0]["type"] = json!("SomethingElse");
    let (mut lonely, _ld, me2) = invitee_vta(&host).await;
    let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
    )
    .await
    .unwrap();
    resolver
        .add_did_document(&host.did, serde_json::from_value(silent).unwrap())
        .await;
    lonely.did_resolver = Some(resolver);
    let mut r2 = r.clone();
    r2.invitees[0].invitee = me2.clone();
    hold(&lonely, &r2, &me2).await;
    let out = handle_invited_show(&lonely, &auth, show(CTX, &id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/show:noMatchingProtocol");
    let out = handle_invited_answer(&lonely, &auth, answer(CTX, &id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/answer:noMatchingProtocol");

    let mut unreachable = host.doc.clone();
    unreachable["service"][0]["serviceEndpoint"] = json!("http://127.0.0.1:9");
    let (mut away, _ad, me3) = invitee_vta(&host).await;
    let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
    )
    .await
    .unwrap();
    resolver
        .add_did_document(&host.did, serde_json::from_value(unreachable).unwrap())
        .await;
    away.did_resolver = Some(resolver);
    let mut r3 = r.clone();
    r3.invitees[0].invitee = me3.clone();
    hold(&away, &r3, &me3).await;
    let out = handle_invited_show(&away, &auth, show(CTX, &id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/show:hostUnreachable");
    let out = handle_invited_answer(&away, &auth, answer(CTX, &id)).await;
    assert_eq!(code(&out), "vta/findtime/invited/answer:hostUnreachable");

    // An answer the host refuses for the principal: reported with the host's code.
    let out = handle_invited_answer(
        &guest,
        &auth,
        task(
            uris::TASK_VTA_FINDTIME_INVITED_ANSWER_0_1,
            json!({ "contextId": CTX, "host": host.did, "requestId": forged.request_id,
                    "answers": [{ "slotId": "sat-am", "choice": "yes" }] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/findtime/invited/answer:hostRefused");
}
