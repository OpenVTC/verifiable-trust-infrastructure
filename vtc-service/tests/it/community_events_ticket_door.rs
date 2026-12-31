//! The ticket door (`vtc/events/checkin/ticket-session/{start,status}/0.1`, VTI-EVT-173):
//! door staff open an OpenID4VP session asking for the event's ticket, a registrant's wallet
//! presents it at `response_uri`, and the door reads the outcome.
//!
//! The wallet here is the test, as in `wallet_session.rs`: it fetches the request object,
//! presents the ticket in a Data Integrity presentation bound to the request's nonce and
//! `client_id`, encrypts the response to the key the request published, and posts it. Tickets
//! are signed for real by an event identity whose DID is a `did:key`, so verification needs no
//! network. Every declared refusal of the two tasks is driven here and asserted by its code
//! (the error-code census names these tests).

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_oid4vc_core::jwe::{ContentEncryption, encrypt_compact};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::SystemTime;
use tower::ServiceExt;
use vtc_service::acl::VtcRole;
use vtc_service::clock;
use vtc_service::community_events as ce;
use vtc_service::test_support::{TEST_VERIFIER_DID, TestVtc, oid4vp_test_identity};
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, party_with_role, payload};

use vti_specs::vtc::events as e;

const DOOR_START_ERR_NOT_PUBLISHED: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::NOT_PUBLISHED.code;
const DOOR_START_ERR_EVENT_CANCELLED: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::EVENT_CANCELLED.code;
const DOOR_START_ERR_EVENT_ENDED: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::EVENT_ENDED.code;
const DOOR_START_ERR_TICKETS_NOT_ISSUED: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::TICKETS_NOT_ISSUED.code;
const DOOR_START_ERR_OCCURRENCE_REQUIRED: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::OCCURRENCE_REQUIRED.code;
const DOOR_START_ERR_OCCURRENCE_UNKNOWN: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;
const DOOR_START_ERR_OCCURRENCE_CANCELLED: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::OCCURRENCE_CANCELLED.code;
const DOOR_START_ERR_VERIFIER_NOT_CONFIGURED: &str =
    e::checkin::ticket_session::start::v0_1::error_codes::VERIFIER_NOT_CONFIGURED.code;
const DOOR_STATUS_ERR_SESSION_NOT_FOUND: &str =
    e::checkin::ticket_session::status::v0_1::error_codes::SESSION_NOT_FOUND.code;

const SPEC: &str = "https://trusttasks.org/spec/";
const PUBLIC_URL: &str = "https://vtc.example";
const STATUS_LIST: &str = "https://vtc.example/v1/status-lists/revocation";
const NOWHERE: &str = "2001-01-01T00:00:00";

fn uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" => "0.4",
        "registrations/register" | "registrations/withdraw" => "0.3",
        "checkin/list" | "checkin/record" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn local(t: SystemTime) -> String {
    clock::local_secs(t)
}

/// A `when` starting `days` from now, an hour long, in UTC.
fn when_in(days: i64) -> Value {
    json!({ "start": local(clock::shift_days(SystemTime::now(), days)), "timeZone": "Etc/UTC", "duration": "PT1H" })
}

// ─── fixtures ────────────────────────────────────────────────────────────

/// A community with events and, unless `verifier` is false, an OpenID4VP verifier identity.
async fn community_with(verifier: bool) -> TestVtc {
    let mut builder = TestVtc::builder()
        .with_public_url(PUBLIC_URL)
        .with_signers(true)
        .with_audit(true);
    if verifier {
        builder = builder.with_oid4vp_identity(oid4vp_test_identity("swiyu", 0x31));
    }
    let tv = builder.build().await;
    vtc_service::status_list::ensure_initial(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        STATUS_LIST.to_string(),
    )
    .await
    .unwrap();
    vtc_service::policy::default::install_defaults(
        &tv.state.policies_ks,
        &tv.state.active_policies_ks,
    )
    .await
    .unwrap();
    tv
}

async fn community() -> TestVtc {
    community_with(true).await
}

async fn entry_of(tv: &TestVtc, who: &Party) -> String {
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
async fn member(tv: &TestVtc) -> Party {
    let m = party_with_role(tv, VtcRole::Member, &[]).await;
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(m.did.clone()),
    )
    .await
    .unwrap();
    entry_of(tv, &m).await;
    m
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

/// Register `who`, going (for `occurrence`, on a series registered by occurrence).
async fn going(tv: &TestVtc, who: &Party, id: &str, occurrence: Option<&str>) {
    let mut body = json!({ "eventId": id, "status": "going" });
    if let Some(o) = occurrence {
        body["occurrence"] = json!(o);
    }
    let (status, doc) = call(tv, who, &uri("registrations/register"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// Give the stored event `id` an identity whose key `issuer` holds, as minting one would.
async fn give_identity(tv: &TestVtc, id: &str, issuer: &Party) {
    let ks = &tv.state.events_ks;
    let mut ev = ce::get_event(ks, id).await.unwrap().unwrap();
    ev.identity = Some(ce::EventIdentity {
        did: issuer.did.clone(),
        signing_key_id: format!("{}#key-1", issuer.did),
        did_log_path: None,
        authority: vtc_service::groups::Authority {
            credential_id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            valid_until: SystemTime::now() + clock::days(30),
            status_list_index: 0,
        },
        revoked_at: None,
    });
    ce::put_event(ks, &ev).await.unwrap();
}

/// Issue `holder` a ticket to event `id` signed by `issuer` (the event's identity, or a
/// forger), stored on their registration (`slot`) exactly as the sweeper stores one. Returns
/// the signed credential.
async fn ticket(tv: &TestVtc, id: &str, slot: &str, holder: &Party, issuer: &Party) -> Value {
    let ks = &tv.state.events_ks;
    let ev = ce::get_event(ks, id).await.unwrap().unwrap();
    let index = vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        |row| Ok(vtc_service::status_list::allocate(row)),
    )
    .await
    .unwrap()
    .unwrap();
    let status = vtc_service::credentials::vmc::CredentialStatusRef::revocation(STATUS_LIST, index);
    let now = SystemTime::now();
    let mut vc = ce::tickets::document(
        &ev,
        &issuer.did,
        vtc_service::test_support::TEST_VTC_DID,
        &holder.did,
        &format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        now - clock::minutes(1),
        now + clock::days(60),
        &status,
    );
    let proof = DataIntegrityProof::sign(
        &vc,
        &issuer.secret,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    vc["proof"] = serde_json::to_value(proof).unwrap();
    let mut reg = ce::get_registration(ks, id, slot).await.unwrap().unwrap();
    reg.ticket = Some(ce::Ticket {
        credential: vc.clone(),
        valid_until: now + clock::days(60),
        status_list_index: index,
        revoked: false,
    });
    ce::put_registration(ks, &reg).await.unwrap();
    vc
}

// ─── the wallet ──────────────────────────────────────────────────────────

/// A wallet's call, from an address of its own: each registrant's phone is a different
/// client to the per-address limiter in front of the wallet endpoints, as at a real door.
async fn send(tv: &TestVtc, mut req: Request<Body>) -> (StatusCode, Vec<u8>) {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let peer = std::net::SocketAddr::from(([198, 51, (n >> 8) as u8, n as u8], 40_000));
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    let res = tv.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, bytes)
}

/// The request object behind `session_id`, decoded (its signature is `wallet_session.rs`'s
/// subject).
async fn request_object(tv: &TestVtc, session_id: &str) -> Value {
    let req = Request::get(format!("/v1/oid4vp/request/{session_id}"))
        .body(Body::empty())
        .unwrap();
    let (status, bytes) = send(tv, req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let jar = String::from_utf8(bytes).unwrap();
    let segment = jar.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).unwrap()).unwrap()
}

/// `holder`'s presentation of `vc`, bound to `request`'s nonce and client identifier.
async fn presentation(holder: &Party, vc: &Value, request: &Value) -> Value {
    let mut vp = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiablePresentation"],
        "holder": holder.did,
        "verifiableCredential": [vc],
    });
    let proof = DataIntegrityProof::sign(
        &vp,
        &holder.secret,
        SignOptions::new()
            .with_proof_purpose("authentication")
            .with_challenge(request["nonce"].as_str().unwrap())
            .with_domain(request["client_id"].as_str().unwrap().to_string()),
    )
    .await
    .unwrap();
    vp["proof"] = serde_json::to_value(proof).unwrap();
    vp
}

/// The wallet answers `session_id` with `holder`'s presentation of `vc`. Returns the HTTP
/// status of the post.
async fn present(tv: &TestVtc, session_id: &str, holder: &Party, vc: &Value) -> StatusCode {
    let request = request_object(tv, session_id).await;
    let vp = presentation(holder, vc, &request).await;
    answer(tv, session_id, &request, vp).await
}

/// The wallet answers `session_id`'s `request` with `vp`. Returns the HTTP status of the post.
async fn answer(tv: &TestVtc, session_id: &str, request: &Value, vp: Value) -> StatusCode {
    let body = json!({ "vp_token": { "ticket": [vp] }, "state": request["state"] });
    let key = &request["client_metadata"]["jwks"]["keys"][0];
    let jwe = encrypt_compact(
        &serde_json::to_vec(&body).unwrap(),
        key,
        ContentEncryption::A256Gcm,
        b"",
        b"",
    )
    .unwrap();
    let req = Request::post(format!("/v1/oid4vp/response/{session_id}"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("response={jwe}")))
        .unwrap();
    send(tv, req).await.0
}

/// `door`'s `ticket-session/start` reply for `body`.
async fn starting(tv: &TestVtc, door: &Party, body: Value) -> Value {
    call(tv, door, &uri("checkin/ticket-session/start"), body)
        .await
        .1
}

/// Open a door session for `body`; the session id.
async fn open(tv: &TestVtc, door: &Party, body: Value) -> String {
    let (status, doc) = call(tv, door, &uri("checkin/ticket-session/start"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["sessionId"].as_str().unwrap().to_string()
}

async fn door_status(tv: &TestVtc, door: &Party, session_id: &str) -> (StatusCode, Value) {
    call(
        tv,
        door,
        &uri("checkin/ticket-session/status"),
        json!({ "sessionId": session_id }),
    )
    .await
}

/// Open a session for `event`, have `holder` present `vc` to it, and read the outcome.
async fn admit(tv: &TestVtc, door: &Party, event: Value, holder: &Party, vc: &Value) -> Value {
    let session = open(tv, door, event).await;
    present(tv, &session, holder, vc).await;
    let (status, doc) = door_status(tv, door, &session).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc).clone()
}

// ─── the door ────────────────────────────────────────────────────────────

/// VTI-EVT-173: door staff open a session; the registrant's wallet presents the ticket; the
/// ticket admits once, recording a check-in with method `ticket` that counts toward
/// attendance; a second presentation of it, in a new session, is `ticketUsed`; and reading a
/// session never admits.
#[tokio::test]
async fn vti_evt_173_a_ticket_admits_once_at_the_door() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let issuer = Party::new();
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    give_identity(&tv, &id, &issuer).await;
    going(&tv, &alice, &id, None).await;
    let entry = entry_of(&tv, &alice).await;
    let vc = ticket(&tv, &id, &entry, &alice, &issuer).await;

    let (status, doc) = call(
        &tv,
        &chair,
        &uri("checkin/ticket-session/start"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let started = payload(&doc);
    let session = started["sessionId"].as_str().unwrap().to_string();
    assert!(session.len() >= 22, "at least 128 bits: {session}");
    assert_eq!(started["eventId"], id.as_str());
    let client_id = format!("decentralized_identifier:{TEST_VERIFIER_DID}");
    assert_eq!(started["clientId"], client_id.as_str());
    assert!(
        started["walletUri"]
            .as_str()
            .unwrap()
            .contains(&format!("request%2F{session}")),
        "{started}"
    );

    let (_, doc) = door_status(&tv, &chair, &session).await;
    assert_eq!(payload(&doc)["state"], "pending", "{doc}");

    // The request asks for this event's ticket, bound to its holder, under a fresh nonce.
    let request = request_object(&tv, &session).await;
    assert_eq!(request["client_id"], client_id.as_str());
    let query = &request["dcql_query"]["credentials"][0];
    assert_eq!(query["format"], "ldp_vc", "{request}");
    assert!(
        query.to_string().contains("EventTicketCredential"),
        "{query}"
    );

    // A fresh session for the wallet to answer (the request object is handed out once).
    let session = open(&tv, &chair, json!({ "eventId": id })).await;
    assert_eq!(
        present(&tv, &session, &alice, &vc).await,
        StatusCode::OK,
        "an admitted ticket is accepted"
    );
    for _ in 0..2 {
        // Every read answers the same outcome (status consumer rule 3).
        let (status, doc) = door_status(&tv, &chair, &session).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        let read = payload(&doc);
        assert_eq!(read["state"], "admitted", "{doc}");
        assert_eq!(read["checkIn"]["method"], "ticket");
        assert_eq!(read["checkIn"]["entryId"], entry.as_str());
        assert_eq!(read["checkIn"]["counts"], true);
        assert!(read.get("refusal").is_none(), "{doc}");
        // Nothing of the presentation beyond the check-in (consumer rule 8).
        assert!(!doc.to_string().contains(&alice.did), "{doc}");
    }

    // The check-in is recorded as any other.
    let (_, doc) = call(&tv, &chair, &uri("checkin/list"), json!({ "eventId": id })).await;
    assert_eq!(payload(&doc)["checkedIn"], 1, "{doc}");
    assert_eq!(payload(&doc)["items"][0]["method"], "ticket", "{doc}");

    // A second presentation of the same ticket, in a new session, admits nobody.
    let read = admit(&tv, &chair, json!({ "eventId": id }), &alice, &vc).await;
    assert_eq!(read["state"], "refused", "{read}");
    assert_eq!(read["refusal"], "ticketUsed", "{read}");
    assert!(read.get("checkIn").is_none(), "{read}");
}

/// VTI-EVT-173, VTI-EVT-171, VTI-EVT-140: a presented ticket is refused for the first reason
/// that applies — not one this community or the event's identity issued, or held by somebody
/// other than its subject (`ticketInvalid`); a ticket to another event (`wrongEvent`); one
/// revoked in the community's shared list (`ticketRevoked`); one whose registration is no
/// longer going (`notGoing`). A session no wallet answers reads `expired`.
#[tokio::test]
async fn vti_evt_173_a_ticket_is_refused_for_the_first_reason_that_applies() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let carol = member(&tv).await;
    let issuer = Party::new();
    let body = |title: &str| json!({ "title": title, "when": when_in(7), "tickets": true });
    let gala = published(&tv, &chair, body("Gala")).await;
    let fair = published(&tv, &chair, body("Fair")).await;
    for id in [&gala, &fair] {
        give_identity(&tv, id, &issuer).await;
    }
    for who in [&alice, &bob, &carol] {
        going(&tv, who, &gala, None).await;
    }
    going(&tv, &alice, &fair, None).await;
    let door = json!({ "eventId": gala });

    // Signed by a key that is neither the community's nor the event's identity.
    let forger = Party::new();
    let forged = ticket(&tv, &gala, &entry_of(&tv, &alice).await, &alice, &forger).await;
    let read = admit(&tv, &chair, door.clone(), &alice, &forged).await;
    assert_eq!(read["refusal"], "ticketInvalid", "{read}");

    // Alice's real ticket, presented by Bob: he is not its subject.
    let alices = ticket(&tv, &gala, &entry_of(&tv, &alice).await, &alice, &issuer).await;
    let read = admit(&tv, &chair, door.clone(), &bob, &alices).await;
    assert_eq!(read["refusal"], "ticketInvalid", "{read}");

    // A ticket to the fair, at the gala's door.
    let to_fair = ticket(&tv, &fair, &entry_of(&tv, &alice).await, &alice, &issuer).await;
    let read = admit(&tv, &chair, door.clone(), &alice, &to_fair).await;
    assert_eq!(read["refusal"], "wrongEvent", "{read}");

    // Revoked in the community's list.
    let bobs = ticket(&tv, &gala, &entry_of(&tv, &bob).await, &bob, &issuer).await;
    let index: u32 = bobs["credentialStatus"]["statusListIndex"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    vtc_service::status_list::with_locked(
        &tv.state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        move |row| {
            vtc_service::status_list::flip(row, index, true)
                .map_err(|e| vti_common::error::AppError::Internal(e.into()))
        },
    )
    .await
    .unwrap();
    let read = admit(&tv, &chair, door.clone(), &bob, &bobs).await;
    assert_eq!(read["refusal"], "ticketRevoked", "{read}");

    // Withdrawn before the sweeper revoked the ticket: not going.
    let carols = ticket(&tv, &gala, &entry_of(&tv, &carol).await, &carol, &issuer).await;
    let (status, doc) = call(
        &tv,
        &carol,
        &uri("registrations/withdraw"),
        json!({ "eventId": gala }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let read = admit(&tv, &chair, door.clone(), &carol, &carols).await;
    assert_eq!(read["refusal"], "notGoing", "{read}");

    // Nobody checked in.
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/list"),
        json!({ "eventId": gala }),
    )
    .await;
    assert_eq!(payload(&doc)["checkedIn"], 0, "{doc}");

    // Alice's own ticket still admits her: no refusal above used it.
    let read = admit(&tv, &chair, door.clone(), &alice, &alices).await;
    assert_eq!(read["state"], "admitted", "{read}");

    // A session nobody answers expires.
    let session = open(&tv, &chair, door).await;
    let ks = &tv.state.oid4vp_sessions_ks;
    let mut s = vtc_service::oid4vp::session::get(ks, &session)
        .await
        .unwrap()
        .unwrap();
    s.expires_at = SystemTime::now() - clock::seconds(1);
    ks.insert(format!("session:{session}"), &s).await.unwrap();
    let (_, doc) = door_status(&tv, &chair, &session).await;
    assert_eq!(payload(&doc)["state"], "expired", "{doc}");
}

/// VTI-EVT-173, VTI-EVT-160: the start task's declared refusals, in its order; only the
/// event's door opens or reads a session; and the status task's one refusal for a session
/// unknown, somebody else's to read, or a join session.
#[tokio::test]
async fn vti_evt_173_the_door_tasks_answer_with_their_declared_codes() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let start = |id: &str| json!({ "eventId": id });

    let draft = create(
        &tv,
        &chair,
        json!({ "title": "Draft", "when": when_in(7), "tickets": true }),
    )
    .await;
    let doc = starting(&tv, &chair, start(&draft)).await;
    assert_eq!(tt_error_code(&doc), DOOR_START_ERR_NOT_PUBLISHED, "{doc}");

    let gone = published(
        &tv,
        &chair,
        json!({ "title": "Gone", "when": when_in(7), "tickets": true }),
    )
    .await;
    let (status, doc) = call(&tv, &chair, &uri("cancel"), json!({ "eventId": gone })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let doc = starting(&tv, &chair, start(&gone)).await;
    assert_eq!(tt_error_code(&doc), DOOR_START_ERR_EVENT_CANCELLED, "{doc}");

    let past = published(
        &tv,
        &chair,
        json!({ "title": "Past", "when": when_in(7), "tickets": true }),
    )
    .await;
    let ks = &tv.state.events_ks;
    let mut ev = ce::get_event(ks, &past).await.unwrap().unwrap();
    ev.when = serde_json::from_value(
        json!({ "start": local(SystemTime::now() - clock::hours(3)), "timeZone": "Etc/UTC", "duration": "PT1H" }),
    )
    .unwrap();
    ce::put_event(ks, &ev).await.unwrap();
    let doc = starting(&tv, &chair, start(&past)).await;
    assert_eq!(tt_error_code(&doc), DOOR_START_ERR_EVENT_ENDED, "{doc}");

    let plain = published(&tv, &chair, json!({ "title": "Plain", "when": when_in(7) })).await;
    let doc = starting(&tv, &chair, start(&plain)).await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_START_ERR_TICKETS_NOT_ISSUED,
        "{doc}"
    );

    let gala = published(
        &tv,
        &chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    // An occurrence named on an event that is no series.
    let doc = starting(
        &tv,
        &chair,
        json!({ "eventId": gala, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_START_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    // An identity of a kind the community does not hold.
    let doc = starting(
        &tv,
        &chair,
        json!({ "eventId": gala, "clientIdPrefix": "x509_hash" }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_START_ERR_VERIFIER_NOT_CONFIGURED,
        "{doc}"
    );
    // A member who is not its door: as for an event they may not see.
    let (status, _) = call(
        &tv,
        &alice,
        &uri("checkin/ticket-session/start"),
        start(&gala),
    )
    .await;
    assert_ne!(status, StatusCode::OK);

    // No verifier identity at all.
    let bare = community_with(false).await;
    let bare_chair = admin(&bare).await;
    let id = published(
        &bare,
        &bare_chair,
        json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
    )
    .await;
    let doc = starting(&bare, &bare_chair, start(&id)).await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_START_ERR_VERIFIER_NOT_CONFIGURED,
        "{doc}"
    );

    // The status task: unknown, and somebody else's, alike.
    let session = open(&tv, &chair, start(&gala)).await;
    let (_, doc) = door_status(&tv, &chair, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_STATUS_ERR_SESSION_NOT_FOUND,
        "{doc}"
    );
    let (_, doc) = door_status(&tv, &alice, &session).await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_STATUS_ERR_SESSION_NOT_FOUND,
        "{doc}"
    );
    let (status, _) = door_status(&tv, &chair, &session).await;
    assert_eq!(status, StatusCode::OK);
}

/// VTI-EVT-195, VTI-EVT-196: on a series a door session is for one occurrence. A series
/// registered by occurrence must name it; a name the rule does not give, or a cancelled
/// occurrence, is refused. A ticket to a series registered as a whole admits once per
/// occurrence; a ticket to one occurrence admits only there.
#[tokio::test]
async fn vti_evt_195_a_series_ticket_admits_once_per_occurrence() {
    let tv = community().await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let issuer = Party::new();
    let first = SystemTime::now() + clock::days(1);
    let name = |k: i64| local(first + clock::days(k));
    let series = |scope: &str| {
        json!({
            "title": "Build night",
            "when": { "start": local(first), "timeZone": "Etc/UTC", "duration": "PT2H" },
            "recurrence": { "recurrenceRules": [{ "frequency": "daily", "count": 4 }] },
            "registrationScope": scope,
            "tickets": true,
        })
    };

    // Registered by occurrence.
    let by_occ = published(&tv, &chair, series("occurrence")).await;
    give_identity(&tv, &by_occ, &issuer).await;
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/ticket-session/start"),
        json!({ "eventId": by_occ }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_START_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/ticket-session/start"),
        json!({ "eventId": by_occ, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_START_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("occurrences/update"),
        json!({ "eventId": by_occ, "occurrence": name(3), "cancelled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &chair,
        &uri("checkin/ticket-session/start"),
        json!({ "eventId": by_occ, "occurrence": name(3) }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        DOOR_START_ERR_OCCURRENCE_CANCELLED,
        "{doc}"
    );

    going(&tv, &alice, &by_occ, Some(&name(0))).await;
    let entry = entry_of(&tv, &alice).await;
    let vc = ticket(
        &tv,
        &by_occ,
        &ce::slot(&entry, Some(&name(0))),
        &alice,
        &issuer,
    )
    .await;
    // Not the occurrence it is for.
    let read = admit(
        &tv,
        &chair,
        json!({ "eventId": by_occ, "occurrence": name(1) }),
        &alice,
        &vc,
    )
    .await;
    assert_eq!(read["refusal"], "wrongEvent", "{read}");
    let read = admit(
        &tv,
        &chair,
        json!({ "eventId": by_occ, "occurrence": name(0) }),
        &alice,
        &vc,
    )
    .await;
    assert_eq!(read["state"], "admitted", "{read}");

    // Registered as a whole: the door names the occurrence, and the ticket admits once to
    // each.
    let whole = published(&tv, &chair, series("series")).await;
    give_identity(&tv, &whole, &issuer).await;
    going(&tv, &alice, &whole, None).await;
    let vc = ticket(&tv, &whole, &entry, &alice, &issuer).await;
    for k in [0, 1] {
        let session = open(
            &tv,
            &chair,
            json!({ "eventId": whole, "occurrence": name(k) }),
        )
        .await;
        present(&tv, &session, &alice, &vc).await;
        let (_, doc) = door_status(&tv, &chair, &session).await;
        let read = payload(&doc);
        assert_eq!(read["state"], "admitted", "{doc}");
        assert_eq!(read["occurrence"], name(k).as_str(), "{doc}");
    }
    let read = admit(
        &tv,
        &chair,
        json!({ "eventId": whole, "occurrence": name(1) }),
        &alice,
        &vc,
    )
    .await;
    assert_eq!(read["refusal"], "ticketUsed", "{read}");
    let reg = ce::get_registration(&tv.state.events_ks, &whole, &entry)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        reg.occurrence_check_ins.len(),
        2,
        "one check-in per occurrence"
    );
}

/// VTI-EVT-170: a ticket admits whoever proves its subject's key. A bbs-2023 document around it
/// proves no key of the DID it names, so it is no valid ticket.
#[cfg(feature = "bbs")]
#[tokio::test]
async fn vti_evt_170_a_bbs_document_is_no_valid_ticket() {
    use crate::common::bbs::{Issuer, KINDS};
    let tv = community().await;
    let chair = admin(&tv).await;
    let bbs = Issuer::new();
    for kind in KINDS {
        let alice = member(&tv).await;
        let mut identity = Party::new();
        identity.did = bbs.did.clone();
        let id = published(
            &tv,
            &chair,
            json!({ "title": "Gala", "when": when_in(7), "tickets": true }),
        )
        .await;
        give_identity(&tv, &id, &identity).await;
        going(&tv, &alice, &id, None).await;
        let entry = entry_of(&tv, &alice).await;
        let mut vc = ticket(&tv, &id, &entry, &alice, &identity).await;
        vc["@context"] = json!(["https://www.w3.org/ns/credentials/v2", {
            "EventTicketCredential": "https://community.example/terms#Ticket",
            "event": { "@id": "https://community.example/terms#event", "@type": "@json" },
            "verifiableCredential": {
                "@id": "https://community.example/terms#credentials", "@type": "@json"
            },
        }]);
        vc.as_object_mut().unwrap().remove("proof");
        vc["verifiableCredential"] = json!([{ "id": vc["id"] }]);

        let session = open(&tv, &chair, json!({ "eventId": id })).await;
        let request = request_object(&tv, &session).await;
        let vp = bbs.presented(
            kind,
            vc,
            request["nonce"].as_str().unwrap(),
            request["client_id"].as_str().unwrap(),
        );
        answer(&tv, &session, &request, vp).await;
        let (_, doc) = door_status(&tv, &chair, &session).await;
        assert_eq!(payload(&doc)["state"], "refused", "{kind:?}: {doc}");
        assert_eq!(payload(&doc)["refusal"], "ticketInvalid", "{kind:?}: {doc}");
    }
}
