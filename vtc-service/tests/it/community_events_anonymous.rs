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
use serde_json::{Value, json};
use std::time::SystemTime;
use trust_tasks_rs::TrustTask;
use vtc_service::acl::VtcRole;
use vtc_service::clock;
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
const ANON_REGISTER_ERR_NOT_FOUND: &str = e::anonymous::register::v0_1::error_codes::NOT_FOUND.code;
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
    // A board task (`boards/anonymous/*`, `boards/show`), at the version the tests speak.
    if let Some(board) = task.strip_prefix("boards/") {
        let v = if board.starts_with("anonymous/") {
            "0.1"
        } else {
            "0.2"
        };
        return format!("{SPEC}vtc/boards/{board}/{v}");
    }
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" | "registrations/list" => "0.4",
        "registrations/register" | "registrations/decide" | "mine/list" => "0.3",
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

fn stamp(t: SystemTime) -> String {
    clock::secs(t)
}

fn local(t: SystemTime) -> String {
    clock::local_secs(t)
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
    let credential = engine.accept(&key, &label, &pre, blinding).unwrap();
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
    json!({ "start": local(clock::shift_days(SystemTime::now(), days)), "timeZone": "Etc/UTC", "duration": "PT1H" })
}

fn running() -> Value {
    json!({ "start": local(SystemTime::now() - clock::minutes(30)), "timeZone": "Etc/UTC", "duration": "PT2H" })
}

fn open_until(days: i64) -> Value {
    json!({ "mode": "open", "closesAt": stamp(clock::shift_days(SystemTime::now(), days)) })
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
    engine.accept(&key, &label, pre, blinding).unwrap();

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

/// VTI-EVT-212: an answer names 33 classes at most. A member of more groups is told how many
/// are left out, and only how many; and a class left out is held, so enrolling for it is not
/// refused as one that is not.
#[tokio::test]
async fn vti_evt_212_a_member_of_many_groups_is_told_what_is_left_out() {
    let tv = community(true).await;
    let alice = member(&tv).await;
    let ks = tv.state.directory.ks();
    let entry = vtc_service::directory::cards::ensure(
        ks,
        &alice.did,
        &vtc_service::directory::model::Settings::default(),
        None,
    )
    .await
    .unwrap()
    .entry_id;
    let join = |n: u32, state: &str| vtc_service::groups::Membership {
        group_id: format!("grp-{n:04}"),
        entry_id: entry.clone(),
        source: "added".into(),
        since: SystemTime::now(),
        state: state.into(),
        credential_id: None,
        credential_valid_until: None,
    };
    for n in 0..32 {
        vtc_service::groups::put_membership(ks, &join(n, "active"))
            .await
            .unwrap();
    }
    // A request that is not decided yet is not a class, shown or left out.
    vtc_service::groups::put_membership(ks, &join(90, "pending"))
        .await
        .unwrap();
    let all = show_classes(&tv, &alice).await;
    assert_eq!(all["classes"].as_array().unwrap().len(), 33, "{all}");
    assert!(all.get("ext").is_none(), "{all}");

    for n in 32..35 {
        vtc_service::groups::put_membership(ks, &join(n, "active"))
            .await
            .unwrap();
    }
    let (_, doc) = call(&tv, &alice, &uri("classes/show"), json!({})).await;
    assert_conforms(&uri("classes/show"), &doc);
    let params = payload(&doc);
    assert_eq!(params["classes"], all["classes"], "{params}");
    assert_eq!(
        params["ext"],
        json!({ "org.openvtc.events": { "classesOmitted": 3 } }),
        "{params}"
    );

    let period = params["period"].as_str().unwrap();
    let engine = MemberEngine::from_seed(&community_did(&tv).await, &[1; 32]).unwrap();
    for (group, code) in [
        ("grp-0034", CLASSES_ENROL_ERR_REQUEST_INVALID),
        ("grp-0090", CLASSES_ENROL_ERR_CLASS_NOT_HELD),
    ] {
        let (_, doc) = call(
            &tv,
            &alice,
            &uri("classes/enrol"),
            json!({
                "period": period,
                "pcsIdentity": engine.identity().unwrap(),
                "requests": [{ "classLabel": format!("group/{group}/{period}"), "request": "z1111" }],
            }),
        )
        .await;
        assert_eq!(tt_error_code(&doc), code, "{group}: {doc}");
    }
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

    // An event nobody may see answers as one that does not exist (VTI-EVT-023).
    let (_, doc) = anon(
        &tv,
        &hs[1],
        "anonymous/register",
        &ev,
        json!({ "eventId": "evt_NoSuchEventAnywhere0001", "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), ANON_REGISTER_ERR_NOT_FOUND, "{doc}");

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
        json!({ "title": "Later", "when": when_in(9), "roster": "anonymous", "registration": { "mode": "open", "opensAt": stamp(SystemTime::now() + clock::days(5)) } }),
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
    let start = SystemTime::now() + clock::days(2);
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
    let second = local(start + 7 * clock::days(1));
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

/// VTI-EVT-233: `mine/list` signed as a persona identifier answers that persona's registrations
/// alone, naming nothing of the member; the member's own read does not carry them; a signer
/// holding no persona registration is refused as a stranger is.
#[tokio::test]
async fn vti_evt_233_a_persona_reads_its_own_registrations() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 1).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Quiet evening", "when": when_in(3), "registration": { "mode": "open" } }),
    )
    .await;
    let ev = shown(&tv, &chair, &id).await;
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

    // The persona reads its own registration, and nothing names the member.
    let (status, doc) = call(&tv, &persona, &uri("mine/list"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let items = payload(&doc)["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{doc}");
    assert_eq!(
        items[0]["registration"]["registrantDid"],
        persona.did.as_str(),
        "{doc}"
    );
    assert_eq!(items[0]["event"]["eventId"], id.as_str(), "{doc}");
    assert!(!doc.to_string().contains(hs[0].party.did.as_str()), "{doc}");

    // The member's own read carries only the member's own registrations.
    let (status, doc) = call(&tv, &hs[0].party, &uri("mine/list"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(
        payload(&doc)["items"].as_array().unwrap().is_empty(),
        "{doc}"
    );

    // A signer with no persona registration is refused, as any stranger is.
    let stranger = Party::new();
    let (status, doc) = call(&tv, &stranger, &uri("mine/list"), json!({})).await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("items").is_none(), "{doc}");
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
    let doc = persona_on(&tv, h, &chair, json!({ "title": "Later", "when": when_in(9), "registration": { "mode": "open", "opensAt": stamp(SystemTime::now() + clock::days(5)) } }), going.clone()).await;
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
    let start = SystemTime::now() + clock::days(2);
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
    let second = local(start + 7 * clock::days(1));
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

// ─── an anonymous event's board (VTI-EVT-251, 252) ──────────────────────

use vti_specs::vtc::boards::anonymous as ba;

const BOARD_ANON_PROPOSE_ERR_NOT_FOUND: &str = ba::propose::v0_1::error_codes::NOT_FOUND.code;
const BOARD_ANON_PROPOSE_ERR_NOT_ANONYMOUS: &str =
    ba::propose::v0_1::error_codes::NOT_ANONYMOUS.code;
const BOARD_ANON_PROPOSE_ERR_ATTESTATION_INVALID: &str =
    ba::propose::v0_1::error_codes::ATTESTATION_INVALID.code;
const BOARD_ANON_PROPOSE_ERR_ATTESTATION_REPLAYED: &str =
    ba::propose::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const BOARD_ANON_PROPOSE_ERR_NOT_GOING: &str = ba::propose::v0_1::error_codes::NOT_GOING.code;
const BOARD_ANON_PROPOSE_ERR_PROPOSALS_CLOSED: &str =
    ba::propose::v0_1::error_codes::PROPOSALS_CLOSED.code;
const BOARD_ANON_PROPOSE_ERR_LIMIT_REACHED: &str =
    ba::propose::v0_1::error_codes::LIMIT_REACHED.code;
const BOARD_ANON_PROPOSE_ERR_TOPIC_UNKNOWN: &str =
    ba::propose::v0_1::error_codes::TOPIC_UNKNOWN.code;
const BOARD_ANON_PROPOSE_ERR_FORMAT_UNKNOWN: &str =
    ba::propose::v0_1::error_codes::FORMAT_UNKNOWN.code;
const BOARD_ANON_NOTE_ERR_NOT_FOUND: &str = ba::note::v0_1::error_codes::NOT_FOUND.code;
const BOARD_ANON_NOTE_ERR_NOT_ANONYMOUS: &str = ba::note::v0_1::error_codes::NOT_ANONYMOUS.code;
const BOARD_ANON_NOTE_ERR_ATTESTATION_INVALID: &str =
    ba::note::v0_1::error_codes::ATTESTATION_INVALID.code;
const BOARD_ANON_NOTE_ERR_ATTESTATION_REPLAYED: &str =
    ba::note::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const BOARD_ANON_NOTE_ERR_NOT_GOING: &str = ba::note::v0_1::error_codes::NOT_GOING.code;
const BOARD_ANON_NOTE_ERR_IDEA_NOT_FOUND: &str = ba::note::v0_1::error_codes::IDEA_NOT_FOUND.code;
const BOARD_ANON_NOTE_ERR_BOARD_CLOSED: &str = ba::note::v0_1::error_codes::BOARD_CLOSED.code;
const BOARD_ANON_NOTE_ERR_IDEA_WITHDRAWN: &str = ba::note::v0_1::error_codes::IDEA_WITHDRAWN.code;
const BOARD_ANON_NOTE_ERR_RATE_LIMITED: &str = ba::note::v0_1::error_codes::RATE_LIMITED.code;
const BOARD_ANON_WITHDRAW_ERR_NOT_FOUND: &str = ba::withdraw::v0_1::error_codes::NOT_FOUND.code;
const BOARD_ANON_WITHDRAW_ERR_NOT_ANONYMOUS: &str =
    ba::withdraw::v0_1::error_codes::NOT_ANONYMOUS.code;
const BOARD_ANON_WITHDRAW_ERR_ATTESTATION_INVALID: &str =
    ba::withdraw::v0_1::error_codes::ATTESTATION_INVALID.code;
const BOARD_ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED: &str =
    ba::withdraw::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const BOARD_ANON_WITHDRAW_ERR_IDEA_NOT_FOUND: &str =
    ba::withdraw::v0_1::error_codes::IDEA_NOT_FOUND.code;
const BOARD_ANON_WITHDRAW_ERR_NOTE_NOT_FOUND: &str =
    ba::withdraw::v0_1::error_codes::NOTE_NOT_FOUND.code;
const BOARD_ANON_WITHDRAW_ERR_NOT_AUTHOR: &str = ba::withdraw::v0_1::error_codes::NOT_AUTHOR.code;
const BOARD_ANON_WITHDRAW_ERR_NOT_PROPOSED: &str =
    ba::withdraw::v0_1::error_codes::NOT_PROPOSED.code;
const BOARD_ANON_WITHDRAW_ERR_ALREADY_WITHDRAWN: &str =
    ba::withdraw::v0_1::error_codes::ALREADY_WITHDRAWN.code;

/// A board stored directly, whose audience is `event_id`, open for proposals now unless `open`
/// is false.
async fn board_of(
    tv: &TestVtc,
    event_id: &str,
    status: vtc_service::boards::BoardStatus,
    open: bool,
    topics: Vec<String>,
    max: Option<u32>,
) -> String {
    use vtc_service::boards::{Board, BoardAudience, Window};
    let now = SystemTime::now();
    let proposals = if open {
        Window {
            opens_at: now - clock::hours(1),
            closes_at: now + clock::days(3),
        }
    } else {
        Window {
            opens_at: now - clock::days(3),
            closes_at: now - clock::days(2),
        }
    };
    let board = Board {
        board_id: vtc_service::boards::new_board_id(),
        title: "Topics for the circle".into(),
        description: None,
        status,
        audience: BoardAudience::Event {
            event_id: event_id.into(),
        },
        proposals,
        voting: Window {
            opens_at: now + clock::days(4),
            closes_at: now + clock::days(5),
        },
        formats: topics.clone(),
        topics,
        max_ideas_per_member: max,
        selection_rule: None,
        timetable: Vec::new(),
        template: json!({
            "questions": [{ "key": "ask", "type": "choice", "text": "Take this topic?",
                "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
                "minSelections": 1, "maxSelections": 1, "optional": false }],
            "secrecy": "open", "revote": "replace",
            "board": { "visibility": "public", "auditors": [] },
            "ballotBox": "did:example:ballot-box", "allowEarlyClose": true,
            "resultsBeforeClose": false, "textReleaseThreshold": 10
        }),
        created_at: now,
        created_by: "did:key:z6MkBoardCreator".into(),
    };
    vtc_service::boards::put_board(&tv.state.boards_ks, &board)
        .await
        .unwrap();
    board.board_id
}

/// `h` registers for `ev` anonymously, going; the tag.
async fn anon_going(tv: &TestVtc, h: &Holder, ev: &Value) -> String {
    let (status, doc) = anon(
        tv,
        h,
        "anonymous/register",
        ev,
        json!({ "eventId": ev["eventId"], "status": "going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["tag"].as_str().unwrap().to_string()
}

/// VTI-EVT-251, 252: on an anonymous event's board a registrant going proposes, notes and
/// withdraws by a fresh attestation, held to the board's limits by their tag, shown without an
/// author to everyone, the hosts included — and never from a key the community knows.
#[tokio::test]
async fn vti_evt_252_an_anonymous_events_board_takes_posts_by_tag() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 10).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Quiet circle", "when": when_in(3), "roster": "anonymous" }),
    )
    .await;
    let ev = shown(&tv, &chair, &id).await;
    let board = board_of(
        &tv,
        &id,
        vtc_service::boards::BoardStatus::Open,
        true,
        Vec::new(),
        Some(1),
    )
    .await;
    let tag = anon_going(&tv, &hs[0], &ev).await;

    // Proposed by the tag, shown with no author.
    let (status, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/propose",
        &ev,
        json!({ "boardId": board, "title": "Coping with the holidays", "description": "What helps when the season is hard." }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let idea = payload(&doc)["idea"]["ideaId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(payload(&doc)["idea"]["proposer"], json!({}), "{doc}");
    let stored = vtc_service::boards::get_idea(&tv.state.boards_ks, &idea)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.proposer,
        format!("tag:{tag}"),
        "kept by its tag alone"
    );

    // The board's limit is counted per tag.
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/propose",
        &ev,
        json!({ "boardId": board, "title": "Another", "description": "A second idea." }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_PROPOSE_ERR_LIMIT_REACHED,
        "{doc}"
    );
    // A tag no registration going holds.
    let (_, doc) = anon(
        &tv,
        &hs[1],
        "boards/anonymous/propose",
        &ev,
        json!({ "boardId": board, "title": "Not going", "description": "x" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_PROPOSE_ERR_NOT_GOING,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[1],
        "boards/anonymous/note",
        &ev,
        json!({ "boardId": board, "text": "Not going" }),
        Tamper::None,
    )
    .await;
    assert_eq!(tt_error_code(&doc), BOARD_ANON_NOTE_ERR_NOT_GOING, "{doc}");
    // Never from a key the community knows (VTI-EVT-252).
    let doc = attested(
        &tv,
        &hs[0],
        &hs[0].party,
        "boards/anonymous/propose",
        &ev,
        json!({ "boardId": board, "title": "Mine", "description": "x" }),
        Tamper::None,
    )
    .await;
    let (status, doc) = send(&tv, &hs[0].party, doc).await;
    assert_ne!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("idea").is_none(), "{doc}");

    // A note on it, by the tag.
    let (status, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/note",
        &ev,
        json!({ "boardId": board, "ideaId": idea, "text": "Walks help." }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["note"]["author"], json!({}), "{doc}");
    let note = payload(&doc)["note"]["noteId"]
        .as_str()
        .unwrap()
        .to_string();

    // The hosts see neither an author nor the tag (VTI-EVT-251, 252).
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("boards/show"),
        json!({ "boardId": board }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["ideas"][0]["proposer"], json!({}), "{doc}");
    assert!(
        !doc.to_string().contains(&tag),
        "the tag is never shown: {doc}"
    );

    // Another tag is not the author.
    let tag2 = anon_going(&tv, &hs[2], &ev).await;
    assert_ne!(tag, tag2);
    let (_, doc) = anon(
        &tv,
        &hs[2],
        "boards/anonymous/withdraw",
        &ev,
        json!({ "boardId": board, "ideaId": idea }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_WITHDRAW_ERR_NOT_AUTHOR,
        "{doc}"
    );
    // The author withdraws the note, then the idea.
    let (status, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/withdraw",
        &ev,
        json!({ "boardId": board, "noteId": note }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["note"]["state"], "withdrawn", "{doc}");
    assert_eq!(payload(&doc)["note"]["author"], json!({}), "{doc}");
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/withdraw",
        &ev,
        json!({ "boardId": board, "noteId": note }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_WITHDRAW_ERR_ALREADY_WITHDRAWN,
        "{doc}"
    );
    let (status, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/withdraw",
        &ev,
        json!({ "boardId": board, "ideaId": idea }),
        Tamper::None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["idea"]["state"], "withdrawn", "{doc}");
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/withdraw",
        &ev,
        json!({ "boardId": board, "ideaId": idea }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_WITHDRAW_ERR_NOT_PROPOSED,
        "{doc}"
    );
    // A note on the withdrawn idea: its proposer is told; anyone else finds no idea.
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/note",
        &ev,
        json!({ "boardId": board, "ideaId": idea, "text": "Still here?" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_NOTE_ERR_IDEA_WITHDRAWN,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[2],
        "boards/anonymous/note",
        &ev,
        json!({ "boardId": board, "ideaId": idea, "text": "Still here?" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_NOTE_ERR_IDEA_NOT_FOUND,
        "{doc}"
    );
    // Withdraw names a post made by a tag on this board.
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/withdraw",
        &ev,
        json!({ "boardId": board, "ideaId": "ida_NoSuchIdeaAAAAAAAAAA" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_WITHDRAW_ERR_IDEA_NOT_FOUND,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/withdraw",
        &ev,
        json!({ "boardId": board, "noteId": "bnt_NoSuchNoteAAAAAAAAAA" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_WITHDRAW_ERR_NOTE_NOT_FOUND,
        "{doc}"
    );

    // Notes are bounded per tag (VTI-BRD-020).
    let mut limited = None;
    for i in 0..12 {
        let (status, doc) = anon(
            &tv,
            &hs[2],
            "boards/anonymous/note",
            &ev,
            json!({ "boardId": board, "text": format!("Note {i}") }),
            Tamper::None,
        )
        .await;
        if status != StatusCode::OK {
            limited = Some(doc);
            break;
        }
    }
    let doc = limited.expect("a tag adding notes quickly is bounded");
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_NOTE_ERR_RATE_LIMITED,
        "{doc}"
    );
}

/// VTI-EVT-252: the anonymous board tasks' refusals before and around the attestation — an
/// unknown board, an event that is not anonymous, an attestation that does not verify or was
/// carried before, a board closed to proposals or notes, and a topic or format it does not state.
#[tokio::test]
async fn vti_evt_252_anonymous_board_refusals() {
    use vtc_service::boards::BoardStatus;
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 10).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Quiet circle", "when": when_in(3), "roster": "anonymous" }),
    )
    .await;
    let ev = shown(&tv, &chair, &id).await;
    let board = board_of(&tv, &id, BoardStatus::Open, true, Vec::new(), None).await;
    anon_going(&tv, &hs[0], &ev).await;

    // No such board.
    let nowhere = "brd_NoSuchBoardAAAAAAAAAA";
    for (task, body, code) in [
        (
            "boards/anonymous/propose",
            json!({ "boardId": nowhere, "title": "t", "description": "d" }),
            BOARD_ANON_PROPOSE_ERR_NOT_FOUND,
        ),
        (
            "boards/anonymous/note",
            json!({ "boardId": nowhere, "text": "t" }),
            BOARD_ANON_NOTE_ERR_NOT_FOUND,
        ),
        (
            "boards/anonymous/withdraw",
            json!({ "boardId": nowhere, "noteId": "bnt_NoSuchNoteAAAAAAAAAA" }),
            BOARD_ANON_WITHDRAW_ERR_NOT_FOUND,
        ),
    ] {
        let (_, doc) = anon(&tv, &hs[0], task, &ev, body, Tamper::None).await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }

    // An event that is not anonymous: post with the board's ordinary tasks.
    let visible = published(
        &tv,
        &chair,
        json!({ "title": "Open evening", "when": when_in(3) }),
    )
    .await;
    let visible_ev = shown(&tv, &chair, &visible).await;
    let open_board = board_of(&tv, &visible, BoardStatus::Open, true, Vec::new(), None).await;
    for (task, body, code) in [
        (
            "boards/anonymous/propose",
            json!({ "boardId": open_board, "title": "t", "description": "d" }),
            BOARD_ANON_PROPOSE_ERR_NOT_ANONYMOUS,
        ),
        (
            "boards/anonymous/note",
            json!({ "boardId": open_board, "text": "t" }),
            BOARD_ANON_NOTE_ERR_NOT_ANONYMOUS,
        ),
        (
            "boards/anonymous/withdraw",
            json!({ "boardId": open_board, "noteId": "bnt_NoSuchNoteAAAAAAAAAA" }),
            BOARD_ANON_WITHDRAW_ERR_NOT_ANONYMOUS,
        ),
    ] {
        let (_, doc) = anon(&tv, &hs[0], task, &visible_ev, body, Tamper::None).await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }

    // Attestations that do not verify: bound to another document, or under a class the
    // audience does not name.
    for tamper in [Tamper::OtherDocument, Tamper::OtherClass] {
        for (task, body, code) in [
            (
                "boards/anonymous/propose",
                json!({ "boardId": board, "title": "t", "description": "d" }),
                BOARD_ANON_PROPOSE_ERR_ATTESTATION_INVALID,
            ),
            (
                "boards/anonymous/note",
                json!({ "boardId": board, "text": "t" }),
                BOARD_ANON_NOTE_ERR_ATTESTATION_INVALID,
            ),
            (
                "boards/anonymous/withdraw",
                json!({ "boardId": board, "noteId": "bnt_NoSuchNoteAAAAAAAAAA" }),
                BOARD_ANON_WITHDRAW_ERR_ATTESTATION_INVALID,
            ),
        ] {
            let (_, doc) = anon(&tv, &hs[0], task, &ev, body, tamper).await;
            assert_eq!(tt_error_code(&doc), code, "{doc}");
        }
    }

    // Carried before: refused once for a later reason, the same attestation resent with a
    // corrected payload is refused as replayed.
    let topical = board_of(
        &tv,
        &id,
        BoardStatus::Open,
        true,
        vec!["grief".into()],
        None,
    )
    .await;
    for (task, first_body, field, value, first_code, code) in [
        (
            "boards/anonymous/propose",
            json!({ "boardId": topical, "title": "t", "description": "d", "topic": "nothing", "format": "grief" }),
            "title",
            "corrected",
            BOARD_ANON_PROPOSE_ERR_TOPIC_UNKNOWN,
            BOARD_ANON_PROPOSE_ERR_ATTESTATION_REPLAYED,
        ),
        (
            "boards/anonymous/note",
            json!({ "boardId": board, "text": "t", "ideaId": "ida_NoSuchIdeaAAAAAAAAAA" }),
            "text",
            "corrected",
            BOARD_ANON_NOTE_ERR_IDEA_NOT_FOUND,
            BOARD_ANON_NOTE_ERR_ATTESTATION_REPLAYED,
        ),
        (
            "boards/anonymous/withdraw",
            json!({ "boardId": board, "noteId": "bnt_NoSuchNoteAAAAAAAAAA" }),
            "noteId",
            "bnt_AnotherMissingNoteAAA",
            BOARD_ANON_WITHDRAW_ERR_NOTE_NOT_FOUND,
            BOARD_ANON_WITHDRAW_ERR_ATTESTATION_REPLAYED,
        ),
    ] {
        let signer = Party::new();
        let first = attested(&tv, &hs[0], &signer, task, &ev, first_body, Tamper::None).await;
        let mut corrected = first.clone();
        corrected.payload[field] = json!(value);
        let (_, doc) = send(&tv, &signer, first).await;
        assert_eq!(tt_error_code(&doc), first_code, "{doc}");
        let (_, doc) = send(&tv, &signer, corrected).await;
        assert_eq!(tt_error_code(&doc), code, "{doc}");
    }

    // Closed to proposals; closed to notes; a topic or a format the board does not state.
    let closed = board_of(&tv, &id, BoardStatus::Open, false, Vec::new(), None).await;
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/propose",
        &ev,
        json!({ "boardId": closed, "title": "t", "description": "d" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_PROPOSE_ERR_PROPOSALS_CLOSED,
        "{doc}"
    );
    let shut = board_of(&tv, &id, BoardStatus::Closed, true, Vec::new(), None).await;
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/note",
        &ev,
        json!({ "boardId": shut, "text": "t" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_NOTE_ERR_BOARD_CLOSED,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/propose",
        &ev,
        json!({ "boardId": topical, "title": "t", "description": "d", "topic": "other", "format": "grief" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_PROPOSE_ERR_TOPIC_UNKNOWN,
        "{doc}"
    );
    let (_, doc) = anon(
        &tv,
        &hs[0],
        "boards/anonymous/propose",
        &ev,
        json!({ "boardId": topical, "title": "t", "description": "d", "topic": "grief", "format": "other" }),
        Tamper::None,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        BOARD_ANON_PROPOSE_ERR_FORMAT_UNKNOWN,
        "{doc}"
    );
}

// ─── seats in an anonymous event's sessions (VTI-EVT-309, 310) ──────────

use vti_specs::vtc::events::sessions::seats::anonymous as sa;

const SEAT_ANON_RESERVE_ERR_EVENTS_OFF: &str = sa::reserve::v0_1::error_codes::EVENTS_OFF.code;
const SEAT_ANON_RESERVE_ERR_NOT_FOUND: &str = sa::reserve::v0_1::error_codes::NOT_FOUND.code;
const SEAT_ANON_RESERVE_ERR_NOT_ANONYMOUS: &str =
    sa::reserve::v0_1::error_codes::NOT_ANONYMOUS.code;
const SEAT_ANON_RESERVE_ERR_ATTESTATION_INVALID: &str =
    sa::reserve::v0_1::error_codes::ATTESTATION_INVALID.code;
const SEAT_ANON_RESERVE_ERR_CLASS_NOT_IN_AUDIENCE: &str =
    sa::reserve::v0_1::error_codes::CLASS_NOT_IN_AUDIENCE.code;
const SEAT_ANON_RESERVE_ERR_ATTESTATION_REPLAYED: &str =
    sa::reserve::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const SEAT_ANON_RESERVE_ERR_SIGNER_KNOWN: &str = sa::reserve::v0_1::error_codes::SIGNER_KNOWN.code;
const SEAT_ANON_RESERVE_ERR_NOT_GOING: &str = sa::reserve::v0_1::error_codes::NOT_GOING.code;
const SEAT_ANON_RESERVE_ERR_SESSION_CANCELLED: &str =
    sa::reserve::v0_1::error_codes::SESSION_CANCELLED.code;
const SEAT_ANON_RESERVE_ERR_NO_SEATS: &str = sa::reserve::v0_1::error_codes::NO_SEATS.code;
const SEAT_ANON_RESERVE_ERR_SESSION_FULL: &str = sa::reserve::v0_1::error_codes::SESSION_FULL.code;
const SEAT_ANON_RESERVE_ERR_SEAT_OVERLAP: &str = sa::reserve::v0_1::error_codes::SEAT_OVERLAP.code;
const SEAT_ANON_RESERVE_ERR_SESSION_ENDED: &str =
    sa::reserve::v0_1::error_codes::SESSION_ENDED.code;
const SEAT_ANON_RELEASE_ERR_EVENTS_OFF: &str = sa::release::v0_1::error_codes::EVENTS_OFF.code;
const SEAT_ANON_RELEASE_ERR_NOT_FOUND: &str = sa::release::v0_1::error_codes::NOT_FOUND.code;
const SEAT_ANON_RELEASE_ERR_NOT_ANONYMOUS: &str =
    sa::release::v0_1::error_codes::NOT_ANONYMOUS.code;
const SEAT_ANON_RELEASE_ERR_ATTESTATION_INVALID: &str =
    sa::release::v0_1::error_codes::ATTESTATION_INVALID.code;
const SEAT_ANON_RELEASE_ERR_CLASS_NOT_IN_AUDIENCE: &str =
    sa::release::v0_1::error_codes::CLASS_NOT_IN_AUDIENCE.code;
const SEAT_ANON_RELEASE_ERR_ATTESTATION_REPLAYED: &str =
    sa::release::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const SEAT_ANON_RELEASE_ERR_SIGNER_KNOWN: &str = sa::release::v0_1::error_codes::SIGNER_KNOWN.code;

/// A session of `event`, made by its host: `body` overrides the defaults (the first hour, no
/// seats).
async fn programme_session(tv: &TestVtc, host: &Party, event: &str, body: Value) -> String {
    let mut b = json!({ "eventId": event, "title": "Talk", "startsAfterMinutes": 0,
                        "durationMinutes": 60 });
    for (k, v) in body.as_object().into_iter().flatten() {
        b[k] = v.clone();
    }
    let (status, doc) = call(tv, host, &uri("sessions/create"), b).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["session"]["sessionId"]
        .as_str()
        .unwrap()
        .to_string()
}

/// `h` asks for `task` on `session` anonymously.
async fn seat(tv: &TestVtc, h: &Holder, task: &str, ev: &Value, session: &str) -> Value {
    anon(
        tv,
        h,
        task,
        ev,
        json!({ "sessionId": session }),
        Tamper::None,
    )
    .await
    .1
}

/// VTI-EVT-309, 310: on an anonymous event a registrant going reserves and releases a seat by a
/// fresh attestation carrying their registration's tag, under the same seat rules as an
/// identified registrant; the hosts see a count and never which registration holds a seat.
#[tokio::test]
async fn vti_evt_309_an_anonymous_registrant_holds_a_seat_by_tag() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 10).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Quiet summit", "when": when_in(3), "roster": "anonymous" }),
    )
    .await;
    let ev = shown(&tv, &chair, &id).await;
    let one = programme_session(&tv, &chair, &id, json!({ "capacity": 1 })).await;
    let overlapping = programme_session(
        &tv,
        &chair,
        &id,
        json!({ "title": "Workshop", "durationMinutes": 30, "capacity": 5 }),
    )
    .await;
    let open = programme_session(&tv, &chair, &id, json!({ "title": "Plenary" })).await;
    let tag = anon_going(&tv, &hs[0], &ev).await;
    anon_going(&tv, &hs[1], &ev).await;

    // Reserved by the tag; a repeat changes nothing.
    let doc = seat(&tv, &hs[0], "sessions/seats/anonymous/reserve", &ev, &one).await;
    assert_eq!(payload(&doc)["changed"], json!(true), "{doc}");
    assert_eq!(
        payload(&doc)["session"]["seats"]["mine"],
        json!(true),
        "{doc}"
    );
    let doc = seat(&tv, &hs[0], "sessions/seats/anonymous/reserve", &ev, &one).await;
    assert_eq!(payload(&doc)["changed"], json!(false), "{doc}");

    // The hosts see a count, and nothing that says which registration holds the seat.
    let (status, shown_to_host) = call(
        &tv,
        &chair,
        &uri("sessions/show"),
        json!({ "sessionId": one }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{shown_to_host}");
    let seats = &payload(&shown_to_host)["session"]["seats"];
    assert_eq!(seats["taken"], json!({ "exact": 1 }), "{shown_to_host}");
    assert!(seats.get("holders").is_none(), "{shown_to_host}");
    assert!(
        !shown_to_host.to_string().contains(&tag),
        "the tag is never shown"
    );

    // The seat rules, as for an identified registrant (VTI-EVT-308).
    let doc = seat(&tv, &hs[1], "sessions/seats/anonymous/reserve", &ev, &one).await;
    assert_eq!(
        tt_error_code(&doc),
        SEAT_ANON_RESERVE_ERR_SESSION_FULL,
        "{doc}"
    );
    let doc = seat(
        &tv,
        &hs[0],
        "sessions/seats/anonymous/reserve",
        &ev,
        &overlapping,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        SEAT_ANON_RESERVE_ERR_SEAT_OVERLAP,
        "{doc}"
    );
    let doc = seat(&tv, &hs[1], "sessions/seats/anonymous/reserve", &ev, &open).await;
    assert_eq!(tt_error_code(&doc), SEAT_ANON_RESERVE_ERR_NO_SEATS, "{doc}");
    // A tag no registration going holds.
    let doc = seat(
        &tv,
        &hs[2],
        "sessions/seats/anonymous/reserve",
        &ev,
        &overlapping,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        SEAT_ANON_RESERVE_ERR_NOT_GOING,
        "{doc}"
    );

    // Released by the same tag; releasing again changes nothing.
    let doc = seat(&tv, &hs[0], "sessions/seats/anonymous/release", &ev, &one).await;
    assert_eq!(payload(&doc)["changed"], json!(true), "{doc}");
    let doc = seat(&tv, &hs[0], "sessions/seats/anonymous/release", &ev, &one).await;
    assert_eq!(payload(&doc)["changed"], json!(false), "{doc}");
    let doc = seat(&tv, &hs[1], "sessions/seats/anonymous/reserve", &ev, &one).await;
    assert_eq!(
        payload(&doc)["changed"],
        json!(true),
        "the seat is free again: {doc}"
    );

    // A cancelled session takes no seat.
    let (status, doc) = call(
        &tv,
        &chair,
        &uri("sessions/remove"),
        json!({ "sessionId": overlapping }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let doc = seat(
        &tv,
        &hs[1],
        "sessions/seats/anonymous/reserve",
        &ev,
        &overlapping,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        SEAT_ANON_RESERVE_ERR_SESSION_CANCELLED,
        "{doc}"
    );

    // An ended session takes no seat.
    let ended = programme_session(
        &tv,
        &chair,
        &id,
        json!({ "title": "Breakfast", "capacity": 4 }),
    )
    .await;
    let mut stored = vtc_service::community_events::get_event(&tv.state.events_ks, &id)
        .await
        .unwrap()
        .unwrap();
    stored.when = serde_json::from_value(json!({
        "start": local(SystemTime::now() - clock::hours(4)), "timeZone": "Etc/UTC", "duration": "PT8H"
    }))
    .unwrap();
    vtc_service::community_events::put_event(&tv.state.events_ks, &stored)
        .await
        .unwrap();
    let doc = seat(&tv, &hs[1], "sessions/seats/anonymous/reserve", &ev, &ended).await;
    assert_eq!(
        tt_error_code(&doc),
        SEAT_ANON_RESERVE_ERR_SESSION_ENDED,
        "{doc}"
    );
}

/// VTI-EVT-309: each refusal the anonymous seat tasks declare before the seat rules — the
/// session, the roster, the attestation and its signer, events off.
#[tokio::test]
async fn vti_evt_309_anonymous_seats_are_refused_where_they_do_not_fit() {
    let tv = community(true).await;
    let chair = admin(&tv).await;
    let hs = holders(&tv, 10).await;
    let id = published(
        &tv,
        &chair,
        json!({ "title": "Quiet summit", "when": when_in(3), "roster": "anonymous" }),
    )
    .await;
    let ev = shown(&tv, &chair, &id).await;
    let s = programme_session(&tv, &chair, &id, json!({ "capacity": 5 })).await;
    anon_going(&tv, &hs[0], &ev).await;
    let visible = published(
        &tv,
        &chair,
        json!({ "title": "Open summit", "when": when_in(3), "roster": "visible" }),
    )
    .await;
    let visible_session = programme_session(&tv, &chair, &visible, json!({ "capacity": 5 })).await;

    for (task, codes) in [
        (
            "sessions/seats/anonymous/reserve",
            [
                SEAT_ANON_RESERVE_ERR_NOT_FOUND,
                SEAT_ANON_RESERVE_ERR_NOT_ANONYMOUS,
                SEAT_ANON_RESERVE_ERR_ATTESTATION_INVALID,
                SEAT_ANON_RESERVE_ERR_CLASS_NOT_IN_AUDIENCE,
                SEAT_ANON_RESERVE_ERR_ATTESTATION_REPLAYED,
                SEAT_ANON_RESERVE_ERR_SIGNER_KNOWN,
                SEAT_ANON_RESERVE_ERR_EVENTS_OFF,
            ],
        ),
        (
            "sessions/seats/anonymous/release",
            [
                SEAT_ANON_RELEASE_ERR_NOT_FOUND,
                SEAT_ANON_RELEASE_ERR_NOT_ANONYMOUS,
                SEAT_ANON_RELEASE_ERR_ATTESTATION_INVALID,
                SEAT_ANON_RELEASE_ERR_CLASS_NOT_IN_AUDIENCE,
                SEAT_ANON_RELEASE_ERR_ATTESTATION_REPLAYED,
                SEAT_ANON_RELEASE_ERR_SIGNER_KNOWN,
                SEAT_ANON_RELEASE_ERR_EVENTS_OFF,
            ],
        ),
    ] {
        let [
            not_found,
            not_anonymous,
            invalid,
            class,
            replayed,
            known,
            events_off,
        ] = codes;
        let doc = seat(&tv, &hs[0], task, &ev, "ses_NoSuchSessionHere01").await;
        assert_eq!(tt_error_code(&doc), not_found, "{task}: {doc}");
        let doc = seat(&tv, &hs[0], task, &ev, &visible_session).await;
        assert_eq!(tt_error_code(&doc), not_anonymous, "{task}: {doc}");
        let (_, doc) = anon(
            &tv,
            &hs[0],
            task,
            &ev,
            json!({ "sessionId": s }),
            Tamper::OtherDocument,
        )
        .await;
        assert_eq!(tt_error_code(&doc), invalid, "{task}: {doc}");
        let (_, doc) = anon(
            &tv,
            &hs[0],
            task,
            &ev,
            json!({ "sessionId": s }),
            Tamper::OtherClass,
        )
        .await;
        assert_eq!(tt_error_code(&doc), class, "{task}: {doc}");
        // The same attestation, carried twice.
        let signer = Party::new();
        let once = attested(
            &tv,
            &hs[0],
            &signer,
            task,
            &ev,
            json!({ "sessionId": s }),
            Tamper::None,
        )
        .await;
        let (status, doc) = send(&tv, &signer, once.clone()).await;
        assert_eq!(status, StatusCode::OK, "{task}: {doc}");
        // Past the duplicate-execution record (VTI-OPS-025), as a redelivery after it lapsed
        // would be: the attestation's own record still refuses it (VTI-EVT-214).
        for key in tv
            .state
            .accepted_ids_ks
            .prefix_keys(Vec::new())
            .await
            .unwrap()
        {
            tv.state.accepted_ids_ks.remove(key).await.unwrap();
        }
        let (_, doc) = send(&tv, &signer, once).await;
        assert_eq!(tt_error_code(&doc), replayed, "{task}: {doc}");
        // Signed by a key the community knows: a member's own.
        let (_, doc) = as_persona(
            &tv,
            &hs[0],
            &hs[3].party,
            task,
            &ev,
            json!({ "sessionId": s }),
            Tamper::None,
        )
        .await;
        assert_eq!(tt_error_code(&doc), known, "{task}: {doc}");
        // Events off.
        tv.state.config.write().await.events.enabled = false;
        let doc = seat(&tv, &hs[0], task, &ev, &s).await;
        assert_eq!(tt_error_code(&doc), events_off, "{task}: {doc}");
        tv.state.config.write().await.events.enabled = true;
    }
}
