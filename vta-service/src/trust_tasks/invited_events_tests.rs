//! Answering a person's invitation (`vta/events/invited/*`, VTI-PEV-032 – 036), through the
//! slice's own handlers against a host on a loopback port that answers as a host's VTA does:
//! its replies signed as the host, its refusals as `trust-task-error` documents. The host's
//! view of what it received is the test's evidence of what the invitee's VTA sent — and as
//! whom.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_sdk::trust_tasks as uris;
use vti_rooms_dtg::test_support::Party;

use super::*;
use crate::acl::Role;
use crate::operations::notifications::{HeldRecord, HeldState};

const CTX: &str = "friends";
const EVENT: &str = "evt_SupperClubDec2026";
const OTHER_EVENT: &str = "evt_PicnicJan2027Xyz";

fn claims(ctx: &str) -> AuthClaims {
    AuthClaims {
        did: "did:key:z6MkPrincipalClient".into(),
        role: Role::Admin,
        allowed_contexts: vec![ctx.to_string()],
        session_id: "internal:test".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    }
}

fn doc(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().expect("an invited uri");
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("response is JSON")
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b = body(out);
    assert!(out.status.is_success(), "expected success, got {b}");
    b["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn stamp(t: std::time::SystemTime) -> String {
    crate::clock::rfc3339_secs(t)
}

/// The event as the host shows it to the invitee (`VtaEventInviteeView`).
fn view(event_id: &str, host: &str) -> Value {
    json!({
        "eventId": event_id,
        "host": host,
        "kind": "event",
        "status": "published",
        "title": "Supper club",
        "when": { "start": "2026-12-10T19:00:00", "timeZone": "Europe/London", "duration": "PT3H" },
        "registration": { "mode": "open" },
        "roster": "visible",
        "sequence": 2,
        "full": false,
    })
}

/// How the fake host answers.
#[derive(Clone, Default)]
struct Behaviour {
    /// Events whose `invitee/show` the host refuses.
    refuse_show: Vec<String>,
    /// Whether the host refuses `invitee/withdraw`.
    refuse_withdraw: bool,
    /// Whose entry is removed, once, as the host is asked to register.
    ends: Arc<Mutex<Option<(vti_common::store::KeyspaceHandle, String)>>>,
}

/// A host on a loopback port, answering as its own DID.
struct Host {
    party: Party,
    doc: Value,
    received: Arc<Mutex<Vec<Value>>>,
}

impl Host {
    fn did(&self) -> &str {
        &self.party.did
    }

    /// Every document the host received of `task`.
    fn of(&self, task: &str) -> Vec<Value> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|d| d["type"] == task)
            .cloned()
            .collect()
    }
}

async fn start_host(behaviour: Behaviour) -> Host {
    let party = Party::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = received.clone();
    let host_did = party.did.clone();
    let secret = party.secret_multibase.clone();
    let app = axum::Router::new().route(
        "/trust-tasks",
        axum::routing::post(move |payload: axum::body::Bytes| {
            let log = log.clone();
            let host_did = host_did.clone();
            let secret = secret.clone();
            let behaviour = behaviour.clone();
            async move {
                let got: Value = serde_json::from_slice(&payload).unwrap_or(Value::Null);
                log.lock().unwrap().push(got.clone());
                let ty = got["type"].as_str().unwrap_or_default().to_string();
                let event_id = got["payload"]["eventId"].as_str().unwrap_or_default();
                // Signed as the host, like every answer: a member's VTA does not
                // believe an unsigned refusal (SEC-4254 VTI-B086).
                let refuse = |code: &str| {
                    json!({
                        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                        "type": "https://trusttasks.org/spec/trust-task-error/0.6",
                        "issuer": host_did,
                        "recipient": got["issuer"],
                        "threadId": got["id"],
                        "issuedAt": stamp(crate::clock::now()),
                        "payload": { "code": code, "message": "the host says no" },
                    })
                };
                let answer = if ty == uris::TASK_VTA_EVENTS_INVITEE_SHOW_0_1 {
                    if behaviour.refuse_show.iter().any(|e| e == event_id) {
                        return signed(refuse("vta/events/invitee/show:notFound"), &host_did, &secret).await;
                    }
                    json!({ "event": view(event_id, &host_did) })
                } else if ty == uris::TASK_VTA_EVENTS_INVITEE_REGISTER_0_1 {
                    let ends = behaviour.ends.lock().unwrap().take();
                    if let Some((acl_ks, did)) = ends {
                        vti_common::acl::delete_acl_entry(&acl_ks, &did).await.unwrap();
                    }
                    let now = stamp(crate::clock::now());
                    json!({
                        "registration": {
                            "registrationId": "reg_SupperClubGuest01",
                            "eventId": event_id,
                            "registrantDid": got["issuer"],
                            "status": got["payload"]["status"],
                            "guests": 0,
                            "roster": "visible",
                            "eventSequence": 2,
                            "createdAt": now,
                            "updatedAt": now,
                        },
                        "event": {
                            "eventId": event_id,
                            "status": "published",
                            "title": "Supper club",
                            "when": { "start": "2026-12-10T19:00:00", "timeZone": "Europe/London", "duration": "PT3H" },
                            "sequence": 3,
                        },
                        "wasCreated": true,
                    })
                } else if ty == uris::TASK_VTA_EVENTS_INVITEE_WITHDRAW_0_1 && behaviour.refuse_withdraw
                {
                    return signed(refuse("vta/events/invitee/withdraw:notFound"), &host_did, &secret).await;
                } else {
                    return signed(refuse("unsupportedType"), &host_did, &secret).await;
                };
                let mut reply: TrustTask<Value> = serde_json::from_value(json!({
                    "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                    "type": format!("{ty}#response"),
                    "issuer": host_did,
                    "recipient": got["issuer"],
                    "threadId": got["id"],
                    "issuedAt": stamp(crate::clock::now()),
                    "payload": answer,
                }))
                .unwrap();
                vta_sdk::trust_task_sign::sign_in_place(&mut reply, &host_did, &secret)
                    .await
                    .unwrap();
                serde_json::to_string(&reply).unwrap()
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mb = party.did.strip_prefix("did:key:").unwrap().to_string();
    let vm = format!("{}#{mb}", party.did);
    let doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": party.did,
        "verificationMethod": [{
            "id": vm, "type": "Multikey", "controller": party.did, "publicKeyMultibase": mb,
        }],
        "authentication": [vm],
        "assertionMethod": [vm],
        "service": [{
            "id": format!("{}#rest", party.did), "type": "TrustTaskHTTPS",
            "serviceEndpoint": format!("http://127.0.0.1:{port}"),
        }],
    });
    Host {
        party,
        doc,
        received,
    }
}

/// The invitee's VTA: a persona in [`CTX`] the host invited, and a resolver that knows `host`.
async fn invitee_vta(host_did: &str, host_doc: &Value) -> (AppState, tempfile::TempDir, String) {
    let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, CTX, CTX)
        .await
        .unwrap();
    let invitee = crate::operations::persona::test_fixture::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.key_engine,
        &state.audit_sink,
        CTX,
        "invited-key",
    )
    .await
    .did;
    let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
    )
    .await
    .unwrap();
    resolver
        .add_did_document(host_did, serde_json::from_value(host_doc.clone()).unwrap())
        .await;
    state.did_resolver = Some(resolver);
    (state, dir, invitee)
}

/// Hold `host`'s invitation of `invitee` to `event_id`, as the inbox would (VTI-PEV-011).
async fn hold(
    state: &AppState,
    host: &str,
    invitee: &str,
    event_id: &str,
    revision: u64,
    withdrawn: bool,
) {
    let now = crate::clock::now();
    let notification = json!({
        "notificationId": format!("ntf_{event_id}"),
        "revision": revision,
        "kind": "event",
        "subject": {
            "heldBy": host,
            "id": event_id,
            "openWith": crate::operations::hosted_invitations::INVITEE_OPEN_WITH,
        },
        "audience": invitee,
        "status": if withdrawn { "withdrawn" } else { "available" },
        "relayable": false,
        "validUntil": stamp(now + crate::clock::days(30)),
    });
    let rec = HeldRecord {
        record_id: format!("rec_{event_id}_{revision}"),
        context_id: CTX.into(),
        addressee: invitee.into(),
        originator: host.into(),
        relayed_by: Vec::new(),
        delivered_by: host.into(),
        notification,
        revision,
        kind: "event".into(),
        held_by: host.into(),
        withdrawn,
        valid_until: Some(now + crate::clock::days(30)),
        state: HeldState::Active,
        received_at: (now - std::time::Duration::from_mins(revision)),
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

/// A community's `event` notification, which is not a person's invitation.
async fn hold_community_event(state: &AppState, invitee: &str) {
    let now = crate::clock::now();
    let rec = HeldRecord {
        record_id: "rec_community".into(),
        context_id: CTX.into(),
        addressee: invitee.into(),
        originator: "did:web:vtc.example".into(),
        relayed_by: Vec::new(),
        delivered_by: "did:web:vtc.example".into(),
        notification: json!({
            "kind": "event",
            "revision": 1,
            "subject": { "heldBy": "did:web:vtc.example", "id": "evt_Community01",
                         "openWith": "https://trusttasks.org/spec/vtc/events/show/0.5" },
        }),
        revision: 1,
        kind: "event".into(),
        held_by: "did:web:vtc.example".into(),
        withdrawn: false,
        valid_until: None,
        state: HeldState::Active,
        received_at: now,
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

fn list(states: Option<Value>) -> TrustTask<Value> {
    let mut p = json!({ "contextId": CTX });
    if let Some(s) = states {
        p["states"] = s;
    }
    doc(uris::TASK_VTA_EVENTS_INVITED_LIST_0_1, p)
}

fn show(host: &str, event_id: &str) -> TrustTask<Value> {
    doc(
        uris::TASK_VTA_EVENTS_INVITED_SHOW_0_1,
        json!({ "contextId": CTX, "host": host, "eventId": event_id }),
    )
}

fn respond(host: &str, event_id: &str, answer: &str) -> TrustTask<Value> {
    doc(
        uris::TASK_VTA_EVENTS_INVITED_RESPOND_0_1,
        json!({ "contextId": CTX, "host": host, "eventId": event_id, "answer": answer }),
    )
}

/// VTI-PEV-032: the invitations held in a context, one per host and event at its latest
/// revision, in force unless asked otherwise — never a community's event, and never a context
/// the caller has no standing in. Listing sends nothing to any host.
#[tokio::test]
async fn vti_pev_032_list_reads_what_is_held_and_sends_nothing() {
    let host = start_host(Behaviour::default()).await;
    let (state, _dir, invitee) = invitee_vta(host.did(), &host.doc).await;
    hold(&state, host.did(), &invitee, EVENT, 1, false).await;
    hold(&state, host.did(), &invitee, EVENT, 2, false).await;
    hold(&state, host.did(), &invitee, OTHER_EVENT, 1, true).await;
    hold_community_event(&state, &invitee).await;
    let auth = claims(CTX);

    let items = ok(&handle_list(&state, &auth, list(None)).await)["items"].clone();
    assert_eq!(items.as_array().unwrap().len(), 1, "{items}");
    assert_eq!(items[0]["eventId"], EVENT);
    assert_eq!(items[0]["revision"], 2);
    assert_eq!(items[0]["state"], "inForce");
    assert_eq!(items[0]["invitee"], invitee.as_str());
    assert_eq!(items[0]["opened"], false);
    assert!(items[0].get("registration").is_none());

    let all =
        ok(&handle_list(&state, &auth, list(Some(json!(["inForce", "withdrawn"])))).await)["items"]
            .clone();
    assert_eq!(all.as_array().unwrap().len(), 2);

    assert!(
        host.received.lock().unwrap().is_empty(),
        "listing tells no host"
    );

    let out = handle_list(&state, &claims("elsewhere"), list(None)).await;
    assert_eq!(code(&out), "vta/events/invited/list:notFound");
}

/// VTI-PEV-033, 034: opening an invitation reads the event from its host as the invited
/// identifier — never as the VTA — and marks it opened; one that is not held, withdrawn, or
/// outside the caller's standing is refused.
#[tokio::test]
async fn vti_pev_033_show_opens_as_the_invited_identifier() {
    let host = start_host(Behaviour {
        refuse_show: vec![OTHER_EVENT.into()],
        ..Behaviour::default()
    })
    .await;
    let (state, _dir, invitee) = invitee_vta(host.did(), &host.doc).await;
    hold(&state, host.did(), &invitee, EVENT, 1, false).await;
    let auth = claims(CTX);

    let shown = ok(&handle_show(&state, &auth, show(host.did(), EVENT)).await);
    assert_eq!(shown["event"]["eventId"], EVENT);
    let sent = host.of(uris::TASK_VTA_EVENTS_INVITEE_SHOW_0_1);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0]["issuer"],
        invitee.as_str(),
        "sent as the invited identifier"
    );
    assert_eq!(sent[0]["recipient"], host.did());
    let proven = vta_sdk::trust_task_proof::verify_trust_task_issuer(
        &sent[0],
        &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .expect("signed as the invitee");
    assert_eq!(proven, invitee);
    let items = ok(&handle_list(&state, &auth, list(None)).await)["items"].clone();
    assert_eq!(items[0]["opened"], true);

    let out = handle_show(&state, &auth, show(host.did(), "evt_NeverInvited0001")).await;
    assert_eq!(code(&out), "vta/events/invited/show:notFound");
    let out = handle_show(&state, &claims("elsewhere"), show(host.did(), EVENT)).await;
    assert_eq!(code(&out), "vta/events/invited/show:notFound");

    hold(
        &state,
        host.did(),
        &invitee,
        "evt_WithdrawnDinner01",
        1,
        true,
    )
    .await;
    let out = handle_show(&state, &auth, show(host.did(), "evt_WithdrawnDinner01")).await;
    assert_eq!(code(&out), "vta/events/invited/show:invitationWithdrawn");

    // The host's own refusal, carried unchanged (VTI-PEV-035).
    hold(&state, host.did(), &invitee, OTHER_EVENT, 1, false).await;
    let out = handle_show(&state, &auth, show(host.did(), OTHER_EVENT)).await;
    assert_eq!(code(&out), "vta/events/invited/show:hostRefused");
    assert_eq!(
        body(&out)["payload"]["details"]["code"],
        "vta/events/invitee/show:notFound"
    );
}

/// VTI-PEV-034, 035: answering registers at the host as the invited identifier, keeps the
/// host's signed reply as a receipt, and a retry under the same key is answered from what was
/// kept — the host sees one registration, not two.
#[tokio::test]
async fn vti_pev_034_respond_registers_once_and_keeps_the_receipt() {
    let host = start_host(Behaviour {
        refuse_withdraw: true,
        ..Behaviour::default()
    })
    .await;
    let (state, _dir, invitee) = invitee_vta(host.did(), &host.doc).await;
    hold(&state, host.did(), &invitee, EVENT, 1, false).await;
    let auth = claims(CTX);

    let mut going = respond(host.did(), EVENT, "going");
    going.payload["guests"] = json!(1);
    going
        .extra
        .insert("idempotencyKey".into(), json!("answer-supper-club"));
    let done = ok(&handle_respond(&state, &auth, going.clone()).await);
    assert_eq!(done["registration"]["status"], "going");
    assert_eq!(
        done["event"]["sequence"], 3,
        "the reply's fields over the view"
    );
    assert_eq!(done["event"]["host"], host.did());
    let receipt = &done["receipt"];
    assert_eq!(receipt["issuer"], host.did());
    vta_sdk::trust_task_proof::verify_trust_task_issuer(
        receipt,
        &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .expect("the host's reply, kept as received");
    let sent = host.of(uris::TASK_VTA_EVENTS_INVITEE_REGISTER_0_1);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["issuer"], invitee.as_str());
    assert_eq!(sent[0]["payload"]["status"], "going");
    assert_eq!(sent[0]["payload"]["guests"], 1);

    // The receipt states the registration in the listing.
    let items = ok(&handle_list(&state, &auth, list(None)).await)["items"].clone();
    assert_eq!(items[0]["registration"], "going");

    // A retry under the same key: answered from what was kept, nothing sent again.
    let mut retry = going.clone();
    retry.id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let again = ok(&handle_respond(&state, &auth, retry).await);
    assert_eq!(again["receipt"], done["receipt"]);
    assert_eq!(host.of(uris::TASK_VTA_EVENTS_INVITEE_REGISTER_0_1).len(), 1);

    // The host refuses the withdrawal: its code, unchanged.
    let out = handle_respond(&state, &auth, respond(host.did(), EVENT, "withdraw")).await;
    assert_eq!(code(&out), "vta/events/invited/respond:hostRefused");
    assert_eq!(
        body(&out)["payload"]["details"]["code"],
        "vta/events/invitee/withdraw:notFound"
    );

    let out = handle_respond(
        &state,
        &auth,
        respond(host.did(), "evt_NeverInvited0001", "maybe"),
    )
    .await;
    assert_eq!(code(&out), "vta/events/invited/respond:notFound");
    hold(&state, host.did(), &invitee, OTHER_EVENT, 1, true).await;
    let out = handle_respond(&state, &auth, respond(host.did(), OTHER_EVENT, "going")).await;
    assert_eq!(code(&out), "vta/events/invited/respond:invitationWithdrawn");
}

/// VTI-TRN-023 through VTI-PEV-034: a host whose document shares no transport with the
/// invited identifier is refused, typed, and nothing is sent; a host that does not answer is
/// `hostUnreachable`.
#[tokio::test]
async fn vti_pev_034_no_common_transport_and_an_unreachable_host() {
    // Reachable only over DIDComm, which the invited identifier's document does not advertise.
    let party = Party::new();
    let mb = party.did.strip_prefix("did:key:").unwrap().to_string();
    let vm = format!("{}#{mb}", party.did);
    let messaging_only = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": party.did,
        "verificationMethod": [{
            "id": vm, "type": "Multikey", "controller": party.did, "publicKeyMultibase": mb,
        }],
        "authentication": [vm],
        "service": [{
            "id": format!("{}#didcomm", party.did), "type": "DIDCommMessaging",
            "serviceEndpoint": "did:web:mediator.example",
        }],
    });
    let (state, _dir, invitee) = invitee_vta(&party.did, &messaging_only).await;
    hold(&state, &party.did, &invitee, EVENT, 1, false).await;
    let auth = claims(CTX);
    let out = handle_show(&state, &auth, show(&party.did, EVENT)).await;
    assert_eq!(code(&out), "vta/events/invited/show:noMatchingProtocol");
    let out = handle_respond(&state, &auth, respond(&party.did, EVENT, "going")).await;
    assert_eq!(code(&out), "vta/events/invited/respond:noMatchingProtocol");

    // A host advertising an endpoint nobody answers at.
    let gone = Party::new();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mb = gone.did.strip_prefix("did:key:").unwrap().to_string();
    let vm = format!("{}#{mb}", gone.did);
    let silent = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": gone.did,
        "verificationMethod": [{
            "id": vm, "type": "Multikey", "controller": gone.did, "publicKeyMultibase": mb,
        }],
        "authentication": [vm],
        "service": [{
            "id": format!("{}#rest", gone.did), "type": "TrustTaskHTTPS",
            "serviceEndpoint": format!("http://127.0.0.1:{closed}"),
        }],
    });
    let (state, _dir, invitee) = invitee_vta(&gone.did, &silent).await;
    hold(&state, &gone.did, &invitee, EVENT, 1, false).await;
    let out = handle_show(&state, &auth, show(&gone.did, EVENT)).await;
    assert_eq!(code(&out), "vta/events/invited/show:hostUnreachable");
    let out = handle_respond(&state, &auth, respond(&gone.did, EVENT, "going")).await;
    assert_eq!(code(&out), "vta/events/invited/respond:hostUnreachable");
}

/// `doc`, signed in place as `host_did`, serialised.
async fn signed(doc: Value, host_did: &str, secret: &str) -> String {
    let mut doc: TrustTask<Value> = serde_json::from_value(doc).unwrap();
    vta_sdk::trust_task_sign::sign_in_place(&mut doc, host_did, secret)
        .await
        .unwrap();
    serde_json::to_string(&doc).unwrap()
}

/// The host's answer to a response is kept and handed back only for a caller whose access
/// is as it was once the host answered. The response sent again under the same key, by
/// then with access, is the same document, and its answer is kept.
#[tokio::test]
async fn a_response_is_kept_only_for_a_caller_who_still_stands() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    use vti_common::acl::{AclEntry, store_acl_entry};
    let behaviour = Behaviour::default();
    let host = start_host(behaviour.clone()).await;
    let (state, _dir, invitee) = invitee_vta(host.did(), &host.doc).await;
    hold(&state, host.did(), &invitee, EVENT, 1, false).await;
    let caller = Party::new().did;
    let entry = AclEntry::new(&caller, Role::Admin, "test").with_contexts(vec![CTX.into()]);
    *behaviour.ends.lock().unwrap() = Some((state.acl_ks.clone(), caller.clone()));

    let mut going = respond(host.did(), EVENT, "going");
    going
        .extra
        .insert("idempotencyKey".into(), json!("answer-once"));
    let mut outcomes = Vec::new();
    for _ in 0..2 {
        // The entry as it was, given back for the second request.
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
        let auth =
            crate::messaging::auth::auth_from_did(&caller, &state.acl_ks, &state.sessions_ks)
                .await
                .unwrap();
        going.id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        let ask = handle_respond(&state, &auth, going.clone());
        outcomes.push(with_dispatch(&state, ClaimsSource::Sender, &auth, Vec::new(), ask).await);
        let kept = crate::operations::calendar::receipts(&state.calendar_ks, CTX)
            .await
            .unwrap();
        assert_eq!(kept.len(), outcomes.len() - 1, "{:?}", body(&outcomes[0]));
    }
    assert_eq!(code(&outcomes[0]), "permissionDenied");
    assert_eq!(ok(&outcomes[1])["registration"]["status"], "going");
    let sent = host.of(uris::TASK_VTA_EVENTS_INVITEE_REGISTER_0_1);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["id"], sent[1]["id"], "the same document again");
}
