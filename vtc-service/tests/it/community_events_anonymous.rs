//! Anonymous and persona registration (`vtc/events/{classes,anonymous,personas}/*` 0.1,
//! VTI-EVT-210 – 218, 230 – 232), end to end against the community's predicate credential
//! system: class credentials issued blind, an `anonymous` event published once its audience's
//! holders reach the floor, registrations kept by tag alone, a fresh attestation to withdraw
//! and check in, a carried attestation refused, and persona registration.
//!
//! The member's half runs here from `vti_vetting_pcs::events` directly — what the member's VTA
//! does (`vta/pcs/member/*`, tested in `vta-service`). Every refusal these tasks declare is
//! driven and asserted by its code; the error-code census names these tests.
#![cfg(feature = "vetting-pcs")]

use axum::http::StatusCode;
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vtc_service::acl::VtcRole;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;
use vti_vetting_pcs::events::{Binding, MemberEngine};

use crate::common::signed::{admin, assert_conforms, call, party_with_role, payload, post};

use vti_specs::vtc::events as e;

const CLASSES_SHOW_ERR_ANONYMITY_UNAVAILABLE: &str =
    e::classes::show::v0_1::error_codes::ANONYMITY_UNAVAILABLE.code;
const CLASSES_ENROL_ERR_ANONYMITY_UNAVAILABLE: &str =
    e::classes::enrol::v0_1::error_codes::ANONYMITY_UNAVAILABLE.code;
const CLASSES_ENROL_ERR_PERIOD_NOT_CURRENT: &str =
    e::classes::enrol::v0_1::error_codes::PERIOD_NOT_CURRENT.code;
const CLASSES_ENROL_ERR_CLASS_NOT_HELD: &str =
    e::classes::enrol::v0_1::error_codes::CLASS_NOT_HELD.code;
const CLASSES_ENROL_ERR_ALREADY_ISSUED: &str =
    e::classes::enrol::v0_1::error_codes::ALREADY_ISSUED.code;
const CLASSES_ENROL_ERR_REQUEST_INVALID: &str =
    e::classes::enrol::v0_1::error_codes::REQUEST_INVALID.code;

const ANON_REGISTER_ERR_NOT_ANONYMOUS: &str =
    e::anonymous::register::v0_1::error_codes::NOT_ANONYMOUS.code;
const ANON_REGISTER_ERR_ATTESTATION_INVALID: &str =
    e::anonymous::register::v0_1::error_codes::ATTESTATION_INVALID.code;
const ANON_REGISTER_ERR_CLASS_NOT_IN_AUDIENCE: &str =
    e::anonymous::register::v0_1::error_codes::CLASS_NOT_IN_AUDIENCE.code;
const ANON_REGISTER_ERR_ATTESTATION_REPLAYED: &str =
    e::anonymous::register::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const ANON_REGISTER_ERR_EVENT_CANCELLED: &str =
    e::anonymous::register::v0_1::error_codes::EVENT_CANCELLED.code;
const ANON_REGISTER_ERR_NOT_OPEN: &str = e::anonymous::register::v0_1::error_codes::NOT_OPEN.code;
const ANON_REGISTER_ERR_WINDOW_CLOSED: &str =
    e::anonymous::register::v0_1::error_codes::WINDOW_CLOSED.code;
const ANON_REGISTER_ERR_FULL: &str = e::anonymous::register::v0_1::error_codes::FULL.code;
const ANON_REGISTER_ERR_TOO_MANY_GUESTS: &str =
    e::anonymous::register::v0_1::error_codes::TOO_MANY_GUESTS.code;
const ANON_REGISTER_ERR_OCCURRENCE_REQUIRED: &str =
    e::anonymous::register::v0_1::error_codes::OCCURRENCE_REQUIRED.code;
const ANON_REGISTER_ERR_OCCURRENCE_UNKNOWN: &str =
    e::anonymous::register::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;
const ANON_REGISTER_ERR_OCCURRENCE_CANCELLED: &str =
    e::anonymous::register::v0_1::error_codes::OCCURRENCE_CANCELLED.code;

const ANON_WITHDRAW_ERR_NOT_ANONYMOUS: &str =
    e::anonymous::withdraw::v0_1::error_codes::NOT_ANONYMOUS.code;
const ANON_WITHDRAW_ERR_ATTESTATION_INVALID: &str =
    e::anonymous::withdraw::v0_1::error_codes::ATTESTATION_INVALID.code;
const ANON_WITHDRAW_ERR_CLASS_NOT_IN_AUDIENCE: &str =
    e::anonymous::withdraw::v0_1::error_codes::CLASS_NOT_IN_AUDIENCE.code;
const ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED: &str =
    e::anonymous::withdraw::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const ANON_WITHDRAW_ERR_NOT_REGISTERED: &str =
    e::anonymous::withdraw::v0_1::error_codes::NOT_REGISTERED.code;
const ANON_WITHDRAW_ERR_OCCURRENCE_REQUIRED: &str =
    e::anonymous::withdraw::v0_1::error_codes::OCCURRENCE_REQUIRED.code;
const ANON_WITHDRAW_ERR_OCCURRENCE_UNKNOWN: &str =
    e::anonymous::withdraw::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;

const ANON_CHECKIN_ERR_NOT_ANONYMOUS: &str =
    e::anonymous::checkin::v0_1::error_codes::NOT_ANONYMOUS.code;
const ANON_CHECKIN_ERR_ATTESTATION_INVALID: &str =
    e::anonymous::checkin::v0_1::error_codes::ATTESTATION_INVALID.code;
const ANON_CHECKIN_ERR_CLASS_NOT_IN_AUDIENCE: &str =
    e::anonymous::checkin::v0_1::error_codes::CLASS_NOT_IN_AUDIENCE.code;
const ANON_CHECKIN_ERR_ATTESTATION_REPLAYED: &str =
    e::anonymous::checkin::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const ANON_CHECKIN_ERR_CHALLENGE_INVALID: &str =
    e::anonymous::checkin::v0_1::error_codes::CHALLENGE_INVALID.code;
const ANON_CHECKIN_ERR_NOT_GOING: &str = e::anonymous::checkin::v0_1::error_codes::NOT_GOING.code;
const ANON_CHECKIN_ERR_ALREADY_CHECKED_IN: &str =
    e::anonymous::checkin::v0_1::error_codes::ALREADY_CHECKED_IN.code;
const ANON_CHECKIN_ERR_NOT_DURING_EVENT: &str =
    e::anonymous::checkin::v0_1::error_codes::NOT_DURING_EVENT.code;
const ANON_CHECKIN_ERR_OCCURRENCE_REQUIRED: &str =
    e::anonymous::checkin::v0_1::error_codes::OCCURRENCE_REQUIRED.code;
const ANON_CHECKIN_ERR_OCCURRENCE_UNKNOWN: &str =
    e::anonymous::checkin::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;

const PERSONA_ERR_IDENTIFIED_REQUIRED: &str =
    e::personas::register::v0_1::error_codes::IDENTIFIED_REQUIRED.code;
const PERSONA_ERR_AUDIENCE_NOT_PROVABLE: &str =
    e::personas::register::v0_1::error_codes::AUDIENCE_NOT_PROVABLE.code;
const PERSONA_ERR_ATTESTATION_INVALID: &str =
    e::personas::register::v0_1::error_codes::ATTESTATION_INVALID.code;
const PERSONA_ERR_CLASS_NOT_IN_AUDIENCE: &str =
    e::personas::register::v0_1::error_codes::CLASS_NOT_IN_AUDIENCE.code;
const PERSONA_ERR_ATTESTATION_REPLAYED: &str =
    e::personas::register::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const PERSONA_ERR_ALREADY_REGISTERED: &str =
    e::personas::register::v0_1::error_codes::ALREADY_REGISTERED.code;
const PERSONA_ERR_EVENT_CANCELLED: &str =
    e::personas::register::v0_1::error_codes::EVENT_CANCELLED.code;
const PERSONA_ERR_NOT_OPEN: &str = e::personas::register::v0_1::error_codes::NOT_OPEN.code;
const PERSONA_ERR_WINDOW_CLOSED: &str =
    e::personas::register::v0_1::error_codes::WINDOW_CLOSED.code;
const PERSONA_ERR_FULL: &str = e::personas::register::v0_1::error_codes::FULL.code;
const PERSONA_ERR_TOO_MANY_GUESTS: &str =
    e::personas::register::v0_1::error_codes::TOO_MANY_GUESTS.code;
const PERSONA_ERR_ANSWERS_INVALID: &str =
    e::personas::register::v0_1::error_codes::ANSWERS_INVALID.code;
const PERSONA_ERR_CODE_OF_CONDUCT_REQUIRED: &str =
    e::personas::register::v0_1::error_codes::CODE_OF_CONDUCT_REQUIRED.code;
const PERSONA_ERR_MAYBE_NOT_ACCEPTED: &str =
    e::personas::register::v0_1::error_codes::MAYBE_NOT_ACCEPTED.code;
const PERSONA_ERR_HOST_DECIDED: &str = e::personas::register::v0_1::error_codes::HOST_DECIDED.code;
const PERSONA_ERR_OCCURRENCE_REQUIRED: &str =
    e::personas::register::v0_1::error_codes::OCCURRENCE_REQUIRED.code;
const PERSONA_ERR_OCCURRENCE_UNKNOWN: &str =
    e::personas::register::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;
const PERSONA_ERR_OCCURRENCE_CANCELLED: &str =
    e::personas::register::v0_1::error_codes::OCCURRENCE_CANCELLED.code;
const PERSONA_WITHDRAW_ERR_NOT_REGISTERED: &str =
    e::personas::withdraw::v0_1::error_codes::NOT_REGISTERED.code;
const PERSONA_WITHDRAW_ERR_OCCURRENCE_UNKNOWN: &str =
    e::personas::withdraw::v0_1::error_codes::OCCURRENCE_UNKNOWN.code;

const SPEC: &str = "https://trusttasks.org/spec/";
const NOWHERE: &str = "1999-01-01T00:00:00";

fn uri(task: &str) -> String {
    let v = match task {
        "create" | "update" | "show" | "list" | "publish" | "cancel" | "registrations/list" => {
            "0.4"
        }
        "registrations/register" | "registrations/decide" => "0.3",
        "checkin/challenge" => "0.2",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn stamp(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn local(t: chrono::DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S").to_string()
}

// ─── fixtures ────────────────────────────────────────────────────────────

async fn community(anonymous: bool) -> TestVtc {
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
    tv.state.config.write().await.events.anonymous = anonymous;
    tv
}

async fn community_did(tv: &TestVtc) -> String {
    tv.state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_default()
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

/// A member holding the membership's class credential for this period: what their agent keeps.
struct Holder {
    party: Party,
    engine: MemberEngine,
    key: String,
    label: String,
    credential: String,
}

async fn show_classes(tv: &TestVtc, who: &Party) -> Value {
    let (status, doc) = call(tv, who, &uri("classes/show"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc).clone()
}

/// Enrol `seed`'s member for the membership's class this period (VTI-EVT-212).
async fn holder(tv: &TestVtc, seed: u8) -> Holder {
    let party = member(tv).await;
    let params = show_classes(tv, &party).await;
    let key = params["verificationKey"].as_str().unwrap().to_string();
    let period = params["period"].as_str().unwrap().to_string();
    let label = format!("member/{period}");
    let engine = MemberEngine::from_seed(&community_did(tv).await, &[seed; 32]).unwrap();
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let (request, blinding) = engine.enrol_request(&key, &label, &mut rng).unwrap();
    let (status, doc) = call(
        tv,
        &party,
        &uri("classes/enrol"),
        json!({
            "period": period,
            "pcsIdentity": engine.identity().unwrap(),
            "requests": [{ "classLabel": label, "request": request }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let pre = payload(&doc)["preCredentials"][0]["preCredential"]
        .as_str()
        .unwrap()
        .to_string();
    let credential = engine.accept(&key, &label, &pre, &blinding).unwrap();
    Holder {
        party,
        engine,
        key,
        label,
        credential,
    }
}

async fn holders(tv: &TestVtc, n: u8) -> Vec<Holder> {
    let mut out = Vec::new();
    for i in 0..n {
        out.push(holder(tv, 100 + i).await);
    }
    out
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

async fn shown(tv: &TestVtc, who: &Party, id: &str) -> Value {
    let (status, doc) = call(tv, who, &uri("show"), json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["event"].clone()
}

fn when_in(days: i64) -> Value {
    json!({ "start": local(Utc::now() + Duration::days(days)), "timeZone": "Etc/UTC", "duration": "PT1H" })
}

fn running() -> Value {
    json!({ "start": local(Utc::now() - Duration::minutes(30)), "timeZone": "Etc/UTC", "duration": "PT2H" })
}

fn open_until(days: i64) -> Value {
    json!({ "mode": "open", "closesAt": stamp(Utc::now() + Duration::days(days)) })
}

/// What a tampered attestation changes.
#[derive(Clone, Copy)]
enum Tamper {
    None,
    /// Bound to another document than the one carrying it.
    OtherDocument,
    /// Claims another class than the one it was made under.
    OtherClass,
}

/// An anonymous or persona document from `signer`, carrying `h`'s attestation to the event
/// `ev` shows, bound to it — unsigned, so a test can resend it changed.
async fn attested(
    tv: &TestVtc,
    h: &Holder,
    signer: &Party,
    task: &str,
    ev: &Value,
    mut body: Value,
    tamper: Tamper,
) -> TrustTask<Value> {
    let community = community_did(tv).await;
    let type_uri = uri(task);
    let mut doc =
        vta_sdk::trust_task_sign::build_unsigned(&type_uri, body.take(), &signer.did, &community)
            .unwrap();
    let mut binding = Binding {
        community,
        // An event that shows no identity is attested to some other identifier: refused before
        // the attestation is looked at, which is what those tests assert.
        event_identity: ev["anonymity"]["pcsIdentity"]
            .as_str()
            .map_or_else(|| h.engine.identity().unwrap(), str::to_string),
        event_id: ev["eventId"].as_str().unwrap().to_string(),
        operation: doc.type_uri.to_string(),
        document_id: doc.id.to_string(),
        signer: signer.did.clone(),
        challenge: doc
            .payload
            .get("challenge")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    if let Tamper::OtherDocument = tamper {
        binding.document_id = "urn:uuid:00000000-0000-4000-8000-000000000000".into();
    }
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let mut att = serde_json::to_value(
        h.engine
            .attest(&h.key, &h.label, &h.credential, &binding, &mut rng)
            .unwrap(),
    )
    .unwrap();
    if let Tamper::OtherClass = tamper {
        let period = h.label.trim_start_matches("member/");
        att["classLabel"] = json!(format!("group/grp_elsewhere/{period}"));
    }
    doc.payload["attestation"] = att;
    doc
}

async fn send(tv: &TestVtc, signer: &Party, mut doc: TrustTask<Value>) -> (StatusCode, Value) {
    let key =
        vta_sdk::trust_task_sign::HolderKey::from_did_key(&signer.did, &signer.secret_multibase)
            .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    let type_uri = doc.type_uri.to_string();
    let (status, reply) = post(tv, &serde_json::to_value(&doc).unwrap()).await;
    if reply["type"].as_str() == Some(format!("{type_uri}#response").as_str()) {
        assert_conforms(&type_uri, &reply);
    }
    (status, reply)
}

/// `h` does `task` anonymously: a fresh one-time key, a fresh attestation.
async fn anon(
    tv: &TestVtc,
    h: &Holder,
    task: &str,
    ev: &Value,
    body: Value,
    tamper: Tamper,
) -> (StatusCode, Value) {
    let signer = Party::new();
    let doc = attested(tv, h, &signer, task, ev, body, tamper).await;
    send(tv, &signer, doc).await
}

/// `h` does `task` as `persona`.
async fn as_persona(
    tv: &TestVtc,
    h: &Holder,
    persona: &Party,
    task: &str,
    ev: &Value,
    body: Value,
    tamper: Tamper,
) -> (StatusCode, Value) {
    let doc = attested(tv, h, persona, task, ev, body, tamper).await;
    send(tv, persona, doc).await
}

// ─── classes ─────────────────────────────────────────────────────────────

/// VTI-EVT-212: class credentials are issued blind, only to an active member of the class, once
/// per class and period, for the current period, to the one identifier the member is bound to —
/// and not at all where the community does not run anonymous registration.
#[tokio::test]
async fn vti_evt_212_classes_are_issued_once_per_class_and_period() {
    let tv = community(false).await;
    let alice = member(&tv).await;
    let (_, doc) = call(&tv, &alice, &uri("classes/show"), json!({})).await;
    assert_eq!(
        tt_error_code(&doc),
        CLASSES_SHOW_ERR_ANONYMITY_UNAVAILABLE,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("classes/enrol"),
        json!({ "period": "2026-01", "pcsIdentity": "z1111", "requests": [{ "classLabel": "member/2026-01", "request": "z1111" }] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CLASSES_ENROL_ERR_ANONYMITY_UNAVAILABLE,
        "{doc}"
    );

    tv.state.config.write().await.events.anonymous = true;
    let params = show_classes(&tv, &alice).await;
    let period = params["period"].as_str().unwrap().to_string();
    let label = format!("member/{period}");
    assert_eq!(params["classes"], json!([label]), "{params}");
    assert_eq!(params["floor"], 10, "{params}");
    // VTI-EVT-218: the period's end is stated.
    assert!(params["periodEndsAt"].as_str().is_some(), "{params}");
    let key = params["verificationKey"].as_str().unwrap().to_string();
    let engine = MemberEngine::from_seed(&community_did(&tv).await, &[1; 32]).unwrap();
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let (request, blinding) = engine.enrol_request(&key, &label, &mut rng).unwrap();
    let enrol = |period: String, label: String, request: String, identity: String| json!({ "period": period, "pcsIdentity": identity, "requests": [{ "classLabel": label, "request": request }] });
    let id = engine.identity().unwrap();

    let (_, doc) = call(
        &tv,
        &alice,
        &uri("classes/enrol"),
        enrol(
            "2000-01".into(),
            "member/2000-01".into(),
            request.clone(),
            id.clone(),
        ),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CLASSES_ENROL_ERR_PERIOD_NOT_CURRENT,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("classes/enrol"),
        enrol(
            period.clone(),
            format!("group/grp_notamember/{period}"),
            request.clone(),
            id.clone(),
        ),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CLASSES_ENROL_ERR_CLASS_NOT_HELD,
        "{doc}"
    );
    // A request that does not verify for the identifier it names.
    let other = MemberEngine::from_seed(&community_did(&tv).await, &[2; 32]).unwrap();
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("classes/enrol"),
        enrol(
            period.clone(),
            label.clone(),
            request.clone(),
            other.identity().unwrap(),
        ),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CLASSES_ENROL_ERR_REQUEST_INVALID,
        "{doc}"
    );

    let (status, doc) = call(
        &tv,
        &alice,
        &uri("classes/enrol"),
        enrol(period.clone(), label.clone(), request.clone(), id.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let pre = payload(&doc)["preCredentials"][0]["preCredential"]
        .as_str()
        .unwrap();
    engine.accept(&key, &label, pre, &blinding).unwrap();

    // Once per class and period.
    let (again, _) = engine.enrol_request(&key, &label, &mut rng).unwrap();
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("classes/enrol"),
        enrol(period.clone(), label.clone(), again, id),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CLASSES_ENROL_ERR_ALREADY_ISSUED,
        "{doc}"
    );
    // And the membership is bound to its identifier for life.
    let (other_req, _) = other.enrol_request(&key, &label, &mut rng).unwrap();
    let (_, doc) = call(
        &tv,
        &alice,
        &uri("classes/enrol"),
        enrol(period, label, other_req, other.identity().unwrap()),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        CLASSES_ENROL_ERR_REQUEST_INVALID,
        "{doc}"
    );
}

// ─── anonymous registration ─────────────────────────────────────────────

/// VTI-EVT-213 – 218, end to end: published once ten members hold a credential, the event
/// shows its identity, live classes, holder count and period; a registration is kept by its tag
/// alone, a second attestation from the same member is the same registration, a fresh one
/// withdraws it, and an attestation carried before is refused.
#[tokio::test]
async fn vti_evt_213_anonymous_register_reprove_withdraw_and_replay() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 10).await;
    let body = json!({
        "title": "Quiet meeting",
        "when": when_in(3),
        "roster": "anonymous",
        "registration": { "mode": "open", "capacity": 3 },
    });
    let id = published(&tv, &chair, body).await;
    let ev = shown(&tv, &chair, &id).await;
    let a = &ev["anonymity"];
    assert_eq!(a["holderCount"], 10, "{ev}");
    assert_eq!(a["classes"], json!([hs[0].label]), "{ev}");
    assert!(
        a["pcsIdentity"]
            .as_str()
            .is_some_and(|s| s.starts_with('z')),
        "{ev}"
    );
    // VTI-EVT-218.
    assert!(a["periodEndsAt"].as_str().is_some(), "{ev}");

    let (status, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        json!({ "eventId": id, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let tag = payload(&doc)["tag"].as_str().unwrap().to_string();
    assert_eq!(payload(&doc)["status"], "going", "{doc}");

    // The same member again: a fresh key and attestation, the same tag, one registration.
    let (status, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        json!({ "eventId": id, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["tag"], tag.as_str(), "{doc}");
    let regs = vtc_service::community_events::registrations_of(&tv.state.events_ks, &id)
        .await
        .unwrap();
    assert_eq!(regs.len(), 1);
    // VTI-EVT-210: nothing that names the registrant is kept.
    assert!(regs[0].registrant_did.is_none());
    assert_eq!(regs[0].entry_id, format!("tag:{tag}"));
    // Hosts see a count only.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("registrations/list"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["registrations"], json!([]), "{doc}");

    // VTI-EVT-215: a fresh attestation with the same tag withdraws it.
    let (status, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/withdraw",
        &ev,
        json!({ "eventId": id }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["tag"], tag.as_str(), "{doc}");
    assert_eq!(payload(&doc)["changed"], true, "{doc}");

    // VTI-EVT-214: refused for one reason after it was checked, the same attestation resent
    // (the same document id and signer, a corrected payload) is refused as carried before.
    let signer = Party::new();
    let first = attested(
        &tv,
        &hs[1],
        &signer,
        "anonymous/register",
        &ev,
        json!({ "eventId": id, "status": "going", "guests": 2 }),
        Tamper::None,
    )
    .await;
    let mut corrected = first.clone();
    corrected.payload["guests"] = json!(0);
    let (_, doc) = send(&tv, &signer, first).await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_TOO_MANY_GUESTS,
        "{doc}"
    );
    let (_, doc) = send(&tv, &signer, corrected).await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_ATTESTATION_REPLAYED,
        "{doc}"
    );

    // Bound to another document; made under a class the audience does not name.
    let (_, doc) = anon(
        &tv,
        &hs[1],
        "anonymous/register",
        &ev,
        json!({ "eventId": id, "status": "going" }),
        Tamper::OtherDocument,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_ATTESTATION_INVALID,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[1],
        "anonymous/register",
        &ev,
        json!({ "eventId": id, "status": "going" }),
        Tamper::OtherClass,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_CLASS_NOT_IN_AUDIENCE,
        "{doc}"
    );

    // Capacity counts tags (VTI-EVT-031).
    for h in &hs[1..4] {
        let (status, doc) = anon(
            &tv,
            h,
            "anonymous/register",
            &ev,
            json!({ "eventId": id, "status": "going" }),
            Tamper::None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
    let (_, doc) = anon(
        &tv,
        &hs[4],
        "anonymous/register",
        &ev,
        json!({ "eventId": id, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), ANON_REGISTER_ERR_FULL, "{doc}");

    // Withdraw's own refusals.
    let (_, doc) = anon(
        &tv,
        &hs[5],
        "anonymous/withdraw",
        &ev,
        json!({ "eventId": id }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_WITHDRAW_ERR_NOT_REGISTERED,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[1],
        "anonymous/withdraw",
        &ev,
        json!({ "eventId": id }),
        Tamper::OtherDocument,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_WITHDRAW_ERR_ATTESTATION_INVALID,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[1],
        "anonymous/withdraw",
        &ev,
        json!({ "eventId": id }),
        Tamper::OtherClass,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_WITHDRAW_ERR_CLASS_NOT_IN_AUDIENCE,
        "{doc}"
    );
    let signer = Party::new();
    let refused = attested(
        &tv,
        &hs[6],
        &signer,
        "anonymous/withdraw",
        &ev,
        json!({ "eventId": id }),
        Tamper::None,
    )
    .await;
    let (_, doc) = send(&tv, &signer, refused.clone()).await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_WITHDRAW_ERR_NOT_REGISTERED,
        "{doc}"
    );
    let (_, doc) = send(&tv, &signer, refused).await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED,
        "{doc}"
    );

    // An event that is not anonymous takes none of the three.
    let plain = published(&tv, &chair, json!({ "title": "Plain", "when": when_in(3) })).await;
    let plain_ev = shown(&tv, &chair, &plain).await;
    for (task, code, body) in [
        (
            "anonymous/register",
            ANON_REGISTER_ERR_NOT_ANONYMOUS,
            json!({ "eventId": plain, "status": "going" }),
        ),
        (
            "anonymous/withdraw",
            ANON_WITHDRAW_ERR_NOT_ANONYMOUS,
            json!({ "eventId": plain }),
        ),
        (
            "anonymous/checkin",
            ANON_CHECKIN_ERR_NOT_ANONYMOUS,
            json!({ "eventId": plain, "challenge": "AAAAAAAAAAAAAAAAAAAAAA" }),
        ),
    ] {
        let (_, doc) = anon(&tv, &hs[0], task, &plain_ev, body, Tamper::None).await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }

    // A key the community knows never signs an anonymous document (VTI-EVT-214).
    let doc = attested(
        &tv,
        &hs[7],
        &hs[7].party,
        "anonymous/register",
        &ev,
        json!({ "eventId": id, "status": "going" }),
        Tamper::None,
    )
    .await;
    let (status, _) = send_as_member(&tv, &hs[7].party, doc).await;
    assert_ne!(status, StatusCode::OK);
}

async fn send_as_member(tv: &TestVtc, who: &Party, doc: TrustTask<Value>) -> (StatusCode, Value) {
    let key = if who.did.starts_with("did:key:") {
        vta_sdk::trust_task_sign::HolderKey::from_did_key(&who.did, &who.secret_multibase).unwrap()
    } else {
        vta_sdk::trust_task_sign::HolderKey::new(who.secret.id.clone(), &who.secret_multibase)
            .unwrap()
    };
    let mut doc = doc;
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    post(tv, &serde_json::to_value(&doc).unwrap()).await
}

/// VTI-EVT-213, 038, 194, 196: the registration rules an anonymous registration is held to —
/// cancelled, closed, out of its window, and by occurrence on a series.
#[tokio::test]
async fn vti_evt_216_anonymous_registration_keeps_the_event_rules() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 10).await;
    let reg = |eid: &str| json!({ "eventId": eid, "status": "going" });

    let closed = published(
        &tv,
        &chair,
        json!({ "title": "Info", "when": when_in(3), "roster": "anonymous", "registration": { "mode": "closed" } }),
    )
    .await;
    let ev = shown(&tv, &chair, &closed).await;
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        reg(&closed),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), ANON_REGISTER_ERR_NOT_OPEN, "{doc}");

    let later = published(
        &tv,
        &chair,
        json!({ "title": "Later", "when": when_in(9), "roster": "anonymous", "registration": { "mode": "open", "opensAt": stamp(Utc::now() + Duration::days(5)) } }),
    )
    .await;
    let ev = shown(&tv, &chair, &later).await;
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        reg(&later),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_WINDOW_CLOSED,
        "{doc}"
    );

    let off = published(
        &tv,
        &chair,
        json!({ "title": "Off", "when": when_in(3), "roster": "anonymous" }),
    )
    .await;
    let ev = shown(&tv, &chair, &off).await;
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("cancel"),
        json!({ "eventId": off, "reason": "Rain." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        reg(&off),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_EVENT_CANCELLED,
        "{doc}"
    );

    // A series registered by occurrence.
    let start = Utc::now() + Duration::days(2);
    let series = published(
        &tv,
        &chair,
        json!({
            "title": "Weekly quiet",
            "when": { "start": local(start), "timeZone": "Etc/UTC", "duration": "PT1H" },
            "recurrence": { "recurrenceRules": [{ "frequency": "weekly", "count": 4 }] },
            "registrationScope": "occurrence",
            "roster": "anonymous",
        }),
    )
    .await;
    let ev = shown(&tv, &chair, &series).await;
    let second = local(start + Duration::weeks(1));
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("occurrences/update"),
        json!({ "eventId": series, "occurrence": second, "cancelled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ev = json!({ "eventId": series, "anonymity": ev["anonymity"] });
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        reg(&series),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        json!({ "eventId": series, "status": "going", "occurrence": NOWHERE }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        json!({ "eventId": series, "status": "going", "occurrence": second }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_REGISTER_ERR_OCCURRENCE_CANCELLED,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/withdraw",
        &ev,
        json!({ "eventId": series }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_WITHDRAW_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/withdraw",
        &ev,
        json!({ "eventId": series, "occurrence": NOWHERE }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_WITHDRAW_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/checkin",
        &ev,
        json!({ "eventId": series, "challenge": "AAAAAAAAAAAAAAAAAAAAAA" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_OCCURRENCE_REQUIRED,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/checkin",
        &ev,
        json!({ "eventId": series, "occurrence": NOWHERE, "challenge": "AAAAAAAAAAAAAAAAAAAAAA" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );
}

/// VTI-EVT-215, 216: check-in with a fresh attestation bound to the door's challenge, while the
/// event runs, once — and never counted toward anyone's attendance.
#[tokio::test]
async fn vti_evt_215_anonymous_check_in_is_bound_to_the_door() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 10).await;
    let now_id = published(
        &tv,
        &chair,
        json!({ "title": "Now", "when": running(), "roster": "anonymous", "registration": open_until(1) }),
    )
    .await;
    let ev = shown(&tv, &chair, &now_id).await;
    let (status, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/register",
        &ev,
        json!({ "eventId": now_id, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let tag = payload(&doc)["tag"].as_str().unwrap().to_string();
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": now_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let challenge = payload(&doc)["challenge"].as_str().unwrap().to_string();
    let at_door = || json!({ "eventId": now_id, "challenge": challenge });

    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/checkin",
        &ev,
        json!({ "eventId": now_id, "challenge": "AAAAAAAAAAAAAAAAAAAAAA" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_CHALLENGE_INVALID,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/checkin",
        &ev,
        at_door(),
        Tamper::OtherDocument,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_ATTESTATION_INVALID,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/checkin",
        &ev,
        at_door(),
        Tamper::OtherClass,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_CLASS_NOT_IN_AUDIENCE,
        "{doc}"
    );
    // Not registered; and the same document resent after its refusal.
    let signer = Party::new();
    let refused = attested(
        &tv,
        &hs[1],
        &signer,
        "anonymous/checkin",
        &ev,
        at_door(),
        Tamper::None,
    )
    .await;
    let (_, doc) = send(&tv, &signer, refused.clone()).await;
    assert_eq!(tt_error_code(&doc), ANON_CHECKIN_ERR_NOT_GOING, "{doc}");
    let (_, doc) = send(&tv, &signer, refused).await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_ATTESTATION_REPLAYED,
        "{doc}"
    );

    let (status, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/checkin",
        &ev,
        at_door(),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["tag"], tag.as_str(), "{doc}");
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "anonymous/checkin",
        &ev,
        at_door(),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_ALREADY_CHECKED_IN,
        "{doc}"
    );
    // VTI-EVT-216: no attendance tally names a tag.
    let tallies = tv
        .state
        .events_ks
        .prefix_iter_raw(b"att:".to_vec())
        .await
        .unwrap();
    assert!(
        tallies.is_empty(),
        "an anonymous check-in counts toward nobody"
    );

    // Not while the event is not running.
    let later = published(
        &tv,
        &chair,
        json!({ "title": "Later", "when": when_in(3), "roster": "anonymous" }),
    )
    .await;
    let ev = shown(&tv, &chair, &later).await;
    let (status, doc) = anon(
        &tv,
        &hs[2],
        "anonymous/register",
        &ev,
        json!({ "eventId": later, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("checkin/challenge"),
        json!({ "eventId": later }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let code = payload(&doc)["challenge"].as_str().unwrap().to_string();
    let (_, doc) = anon(
        &tv,
        &hs[2],
        "anonymous/checkin",
        &ev,
        json!({ "eventId": later, "challenge": code }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ANON_CHECKIN_ERR_NOT_DURING_EVENT,
        "{doc}"
    );
}

// ─── persona registration ───────────────────────────────────────────────

/// VTI-EVT-230 – 232: a member registers under a persona, proven a member of the audience by an
/// attestation whose tag keeps them to one place; the hosts see the persona, never the member;
/// it never counts toward attendance. Refused on an identified event and where the audience
/// cannot be proven anonymously.
#[tokio::test]
async fn vti_evt_230_persona_registration() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 2).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Open evening", "when": when_in(3), "registration": { "mode": "open", "capacity": 2 } }),
    )
    .await;
    let ev = shown(&tv, &chair, &id).await;
    assert!(ev["anonymity"]["pcsIdentity"].as_str().is_some(), "{ev}");
    let reg = json!({ "eventId": id, "status": "going" });

    let p1 = Party::new();
    let (status, doc) = as_persona(
        &tv,
        &hs[0],
        &p1,
        "personas/register",
        &ev,
        reg.clone(),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let r = &payload(&doc)["registration"];
    assert_eq!(r["registrantDid"], p1.did.as_str(), "{doc}");
    assert!(r.get("entryId").is_none(), "{doc}");
    assert_eq!(payload(&doc)["wasCreated"], true, "{doc}");

    // The same member under a second persona: one member, one place.
    let p2 = Party::new();
    let (_, doc) = as_persona(
        &tv,
        &hs[0],
        &p2,
        "personas/register",
        &ev,
        reg.clone(),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_ALREADY_REGISTERED, "{doc}");
    // The hosts see the persona.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("registrations/list"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["registrations"][0]["registrantDid"],
        p1.did.as_str(),
        "{doc}"
    );
    // VTI-EVT-232: a persona's registration never counts toward attendance.
    let regs = vtc_service::community_events::registrations_of(&tv.state.events_ks, &id)
        .await
        .unwrap();
    let ev_rec = vtc_service::community_events::get_event(&tv.state.events_ks, &id)
        .await
        .unwrap()
        .unwrap();
    assert!(!vtc_service::community_events::door::check_in_counts(
        &ev_rec,
        None,
        &regs[0],
        vtc_service::community_events::CheckInMethod::Challenge
    ));

    // Attestation refusals.
    let p3 = Party::new();
    let (_, doc) = as_persona(
        &tv,
        &hs[1],
        &p3,
        "personas/register",
        &ev,
        reg.clone(),
        Tamper::OtherDocument,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_ERR_ATTESTATION_INVALID,
        "{doc}"
    );
    let (_, doc) = as_persona(
        &tv,
        &hs[1],
        &p3,
        "personas/register",
        &ev,
        reg.clone(),
        Tamper::OtherClass,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_ERR_CLASS_NOT_IN_AUDIENCE,
        "{doc}"
    );
    let first = attested(
        &tv,
        &hs[1],
        &p3,
        "personas/register",
        &ev,
        json!({ "eventId": id, "status": "going", "guests": 3 }),
        Tamper::None,
    )
    .await;
    let mut corrected = first.clone();
    corrected.payload["guests"] = json!(0);
    let (_, doc) = send(&tv, &p3, first).await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_TOO_MANY_GUESTS, "{doc}");
    let (_, doc) = send(&tv, &p3, corrected).await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_ERR_ATTESTATION_REPLAYED,
        "{doc}"
    );

    // Withdraw: always allowed; refused only for what is not held.
    let (status, doc) = call(
        &tv,
        &p1,
        &uri("personas/withdraw"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["changed"], true, "{doc}");
    let (_, doc) = call(
        &tv,
        &p3,
        &uri("personas/withdraw"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_WITHDRAW_ERR_NOT_REGISTERED,
        "{doc}"
    );
    let (_, doc) = call(
        &tv,
        &p1,
        &uri("personas/withdraw"),
        json!({ "eventId": id, "occurrence": NOWHERE }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_WITHDRAW_ERR_OCCURRENCE_UNKNOWN,
        "{doc}"
    );

    // VTI-EVT-231: an identified event refuses a persona.
    let identified = published(
        &tv,
        &chair,
        json!({ "title": "Quorum", "when": when_in(3), "identified": true }),
    )
    .await;
    let shown_identified = shown(&tv, &chair, &identified).await;
    assert!(
        shown_identified.get("anonymity").is_none(),
        "{shown_identified}"
    );
    let iev = json!({ "eventId": identified, "anonymity": ev["anonymity"] });
    let (_, doc) = as_persona(
        &tv,
        &hs[1],
        &Party::new(),
        "personas/register",
        &iev,
        json!({ "eventId": identified, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_ERR_IDENTIFIED_REQUIRED,
        "{doc}"
    );
    // VTI-EVT-232: an audience that names roles cannot be proven anonymously.
    let roles = published(
        &tv,
        &chair,
        json!({ "title": "Members only", "when": when_in(3), "audience": { "scope": "roles", "roles": ["member"] } }),
    )
    .await;
    let rev = json!({ "eventId": roles, "anonymity": ev["anonymity"] });
    let (_, doc) = as_persona(
        &tv,
        &hs[1],
        &Party::new(),
        "personas/register",
        &rev,
        json!({ "eventId": roles, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_ERR_AUDIENCE_NOT_PROVABLE,
        "{doc}"
    );
}

/// VTI-EVT-230 (the roster half), VTI-EVT-053: on a `visible` roster a persona registration is
/// named by its persona identifier, never by the member's entry, and is not folded into
/// `othersGoing`, which counts only partners' members and guests (VTI-EVT-134, VTI-EVT-153).
#[tokio::test]
async fn vti_evt_230_a_visible_roster_names_a_persona_by_its_identifier() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 2).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Show and tell", "when": when_in(3), "roster": "visible", "registration": { "mode": "open" } }),
    )
    .await;
    let ev = shown(&tv, &chair, &id).await;

    // hs[0] registers under a persona; hs[1] registers as themselves.
    let persona = Party::new();
    let (status, doc) = as_persona(
        &tv,
        &hs[0],
        &persona,
        "personas/register",
        &ev,
        json!({ "eventId": id, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, doc) = call(
        &tv,
        &hs[1].party,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let own_entry = payload(&doc)["registration"]["entryId"]
        .as_str()
        .expect("a member's registration names their entry")
        .to_string();

    let type_uri = uri("registrations/list");
    let (status, doc) = call(&tv, &hs[1].party, &type_uri, json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_conforms(&type_uri, &doc);
    let body = payload(&doc);
    assert_eq!(body["view"], "roster", "{doc}");
    let roster = body["roster"].as_array().expect("a roster");
    assert_eq!(roster.len(), 2, "{doc}");
    // Those named by `entryId` first, then personas by `registrantDid`.
    assert_eq!(roster[0]["entryId"], own_entry.as_str(), "{doc}");
    assert!(roster[0].get("registrantDid").is_none(), "{doc}");
    assert_eq!(roster[1]["registrantDid"], persona.did.as_str(), "{doc}");
    assert!(roster[1].get("entryId").is_none(), "{doc}");
    // Nothing on the roster leads to the persona's member.
    let text = doc.to_string();
    assert!(!text.contains(hs[0].party.did.as_str()), "{doc}");
    assert_eq!(body["othersGoing"], 0, "{doc}");
}

/// VTI-EVT-230 with the registration rules of `register` (VTI-EVT-030 – 038, 194, 196): a persona
/// registration is held to every one of them.
#[tokio::test]
async fn vti_evt_232_persona_registration_keeps_the_event_rules() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 1).await;
    let h = &hs[0];
    let other = member(&tv).await;
    async fn persona_on(tv: &TestVtc, h: &Holder, chair: &Party, body: Value, reg: Value) -> Value {
        let id = published(tv, chair, body).await;
        let ev = shown(tv, chair, &id).await;
        let mut p = reg;
        p["eventId"] = json!(id);
        as_persona(
            tv,
            h,
            &Party::new(),
            "personas/register",
            &ev,
            p,
            Tamper::None,
        )
        .await
        .1
    }
    let going = json!({ "status": "going" });

    let doc = persona_on(
        &tv,
        h,
        &chair,
        json!({ "title": "Info", "when": when_in(3), "registration": { "mode": "closed" } }),
        going.clone(),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_NOT_OPEN, "{doc}");
    let doc = persona_on(&tv, h, &chair, json!({ "title": "Later", "when": when_in(9), "registration": { "mode": "open", "opensAt": stamp(Utc::now() + Duration::days(5)) } }), going.clone()).await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_WINDOW_CLOSED, "{doc}");
    let doc = persona_on(&tv, h, &chair, json!({ "title": "Asks", "when": when_in(3), "registration": { "mode": "open", "questions": [{ "questionId": "diet", "label": "Diet?", "kind": "text", "required": true }] } }), going.clone()).await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_ANSWERS_INVALID, "{doc}");
    let doc = persona_on(&tv, h, &chair, json!({ "title": "Rules", "when": when_in(3), "registration": { "mode": "open", "codeOfConduct": { "url": "https://example.com/coc", "sha256": "a".repeat(64) } } }), going.clone()).await;
    assert_eq!(
        tt_error_code(&doc),
        PERSONA_ERR_CODE_OF_CONDUCT_REQUIRED,
        "{doc}"
    );
    let doc = persona_on(
        &tv,
        h,
        &chair,
        json!({ "title": "Vetted", "when": when_in(3), "registration": { "mode": "approval" } }),
        json!({ "status": "maybe" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_MAYBE_NOT_ACCEPTED, "{doc}");

    // Full: another member holds the one place.
    let small = published(&tv, &chair, json!({ "title": "Small", "when": when_in(3), "registration": { "mode": "open", "capacity": 1 } })).await;
    let (status, doc) = call(
        &tv,
        &other,
        &uri("registrations/register"),
        json!({ "eventId": small, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let ev = shown(&tv, &chair, &small).await;
    let (_, doc) = as_persona(
        &tv,
        h,
        &Party::new(),
        "personas/register",
        &ev,
        json!({ "eventId": small, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_FULL, "{doc}");

    // A host's decision is not re-opened by the persona.
    let vetted = published(
        &tv,
        &chair,
        json!({ "title": "Decided", "when": when_in(3), "registration": { "mode": "approval" } }),
    )
    .await;
    let ev = shown(&tv, &chair, &vetted).await;
    let p = Party::new();
    let (status, doc) = as_persona(
        &tv,
        h,
        &p,
        "personas/register",
        &ev,
        json!({ "eventId": vetted, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let rid = payload(&doc)["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("registrations/decide"),
        json!({ "registrationId": rid, "decision": "decline" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = as_persona(
        &tv,
        h,
        &p,
        "personas/register",
        &ev,
        json!({ "eventId": vetted, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_HOST_DECIDED, "{doc}");

    // Cancelled.
    let off = published(&tv, &chair, json!({ "title": "Off", "when": when_in(3) })).await;
    let ev = shown(&tv, &chair, &off).await;
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("cancel"),
        json!({ "eventId": off, "reason": "Rain." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = as_persona(
        &tv,
        h,
        &Party::new(),
        "personas/register",
        &ev,
        json!({ "eventId": off, "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), PERSONA_ERR_EVENT_CANCELLED, "{doc}");

    // By occurrence on a series.
    let start = Utc::now() + Duration::days(2);
    let series = published(
        &tv,
        &chair,
        json!({
            "title": "Weekly",
            "when": { "start": local(start), "timeZone": "Etc/UTC", "duration": "PT1H" },
            "recurrence": { "recurrenceRules": [{ "frequency": "weekly", "count": 4 }] },
            "registrationScope": "occurrence",
        }),
    )
    .await;
    let ev = shown(&tv, &chair, &series).await;
    let second = local(start + Duration::weeks(1));
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("occurrences/update"),
        json!({ "eventId": series, "occurrence": second, "cancelled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    for (occ, code) in [
        (None, PERSONA_ERR_OCCURRENCE_REQUIRED),
        (Some(NOWHERE.to_string()), PERSONA_ERR_OCCURRENCE_UNKNOWN),
        (Some(second.clone()), PERSONA_ERR_OCCURRENCE_CANCELLED),
    ] {
        let mut body = json!({ "eventId": series, "status": "going" });
        if let Some(o) = occ {
            body["occurrence"] = json!(o);
        }
        let (_, doc) = as_persona(
            &tv,
            h,
            &Party::new(),
            "personas/register",
            &ev,
            body,
            Tamper::None,
        )
        .await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }
}
