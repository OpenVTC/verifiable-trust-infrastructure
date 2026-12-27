//! `anonymous` feedback forms (`vtc/events/feedback/{enrol,anonymous/answer}` 0.1,
//! VTI-EVT-295, 296), end to end against the community's predicate credential system: a form
//! held below the floor, a respondent enrolling for the form's class blind — as the identifier
//! their check-in was recorded under, or on an `anonymous` event by an attestation — and
//! answering under a key made for that document alone, by tag.
//!
//! The respondent's half runs here from `vti_vetting_pcs::events` directly — what their VTA
//! does. Every refusal these tasks declare is driven and asserted by its code; the error-code
//! census names this test.
#![cfg(feature = "vetting-pcs")]

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use trust_tasks_rs::TrustTask;
use vtc_service::clock;
use vtc_service::community_events::{self as ce, anonymity as anon};
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;
use vti_vetting_pcs::events::{Binding, MemberEngine};

use crate::common::signed::{admin, assert_conforms, call, payload, post};
use crate::community_events_feedback::{ended_event, questions, tt_error_code, uri};
use crate::community_events_meetings::{meeting, member, start_ago};

use vti_specs::vtc::events::feedback as f;

const FB_ENROL_ERR_EVENTS_OFF: &str = f::enrol::v0_1::error_codes::EVENTS_OFF.code;
const FB_ENROL_ERR_NOT_FOUND: &str = f::enrol::v0_1::error_codes::NOT_FOUND.code;
const FB_ENROL_ERR_NOT_ANONYMOUS_FORM: &str = f::enrol::v0_1::error_codes::NOT_ANONYMOUS_FORM.code;
const FB_ENROL_ERR_FORM_NOT_OPEN: &str = f::enrol::v0_1::error_codes::FORM_NOT_OPEN.code;
const FB_ENROL_ERR_NOT_RESPONDENT: &str = f::enrol::v0_1::error_codes::NOT_RESPONDENT.code;
const FB_ENROL_ERR_ALREADY_ISSUED: &str = f::enrol::v0_1::error_codes::ALREADY_ISSUED.code;
const FB_ENROL_ERR_REQUEST_INVALID: &str = f::enrol::v0_1::error_codes::REQUEST_INVALID.code;
const FB_ENROL_ERR_ATTESTATION_INVALID: &str =
    f::enrol::v0_1::error_codes::ATTESTATION_INVALID.code;
const FB_ENROL_ERR_ATTESTATION_REPLAYED: &str =
    f::enrol::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const FB_ANON_ERR_EVENTS_OFF: &str = f::anonymous::answer::v0_1::error_codes::EVENTS_OFF.code;
const FB_ANON_ERR_NOT_FOUND: &str = f::anonymous::answer::v0_1::error_codes::NOT_FOUND.code;
const FB_ANON_ERR_NOT_ANONYMOUS_FORM: &str =
    f::anonymous::answer::v0_1::error_codes::NOT_ANONYMOUS_FORM.code;
const FB_ANON_ERR_FORM_NOT_OPEN: &str = f::anonymous::answer::v0_1::error_codes::FORM_NOT_OPEN.code;
const FB_ANON_ERR_ATTESTATION_INVALID: &str =
    f::anonymous::answer::v0_1::error_codes::ATTESTATION_INVALID.code;
const FB_ANON_ERR_ATTESTATION_REPLAYED: &str =
    f::anonymous::answer::v0_1::error_codes::ATTESTATION_REPLAYED.code;
const FB_ANON_ERR_ANSWER_INVALID: &str =
    f::anonymous::answer::v0_1::error_codes::ANSWER_INVALID.code;
const FB_ANON_ERR_NOT_ANSWERED: &str = f::anonymous::answer::v0_1::error_codes::NOT_ANSWERED.code;

async fn community_did(tv: &TestVtc) -> String {
    tv.state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_default()
}

/// The community's class key, as `vtc/events/classes/show` answers it to a member.
async fn class_key(tv: &TestVtc, who: &Party) -> (String, String) {
    let (status, doc) = call(
        tv,
        who,
        "https://trusttasks.org/spec/vtc/events/classes/show/0.1",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let p = payload(&doc);
    (
        p["verificationKey"].as_str().unwrap().to_string(),
        p["period"].as_str().unwrap().to_string(),
    )
}

/// An `anonymous` form's own class key (`feedback/<formId>`), as `feedback/show/0.2` answers it
/// to a member: each form is its own class, so its key is not the membership's.
async fn form_key(tv: &TestVtc, who: &Party, form_id: &str) -> String {
    let (status, doc) = call(
        tv,
        who,
        "https://trusttasks.org/spec/vtc/events/feedback/show/0.2",
        json!({ "formId": form_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["forms"][0]["anonymity"]["verificationKey"]
        .as_str()
        .unwrap_or_else(|| panic!("{doc}"))
        .to_string()
}

/// A form `host` makes for `event` in `mode`; the form as answered.
async fn form(tv: &TestVtc, host: &Party, event: &str, mode: &str) -> Value {
    let (status, doc) = call(
        tv,
        host,
        &uri("create"),
        json!({ "eventId": event, "mode": mode, "questions": questions() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    payload(&doc)["form"].clone()
}

async fn enrol(
    tv: &TestVtc,
    who: &Party,
    form: &str,
    engine: &MemberEngine,
    request: &str,
) -> Value {
    let body = json!({ "formId": form, "pcsIdentity": engine.identity().unwrap(),
                       "request": request });
    call(tv, who, &uri("enrol"), body).await.1
}

/// What a respondent's agent holds for a form: its engine and the form's credential.
struct Respondent {
    engine: MemberEngine,
    key: String,
    label: String,
    credential: String,
}

async fn sign_and_post(tv: &TestVtc, signer: &Party, mut doc: TrustTask<Value>) -> Value {
    let key =
        vta_sdk::trust_task_sign::HolderKey::from_did_key(&signer.did, &signer.secret_multibase)
            .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    let type_uri = doc.type_uri.to_string();
    let (_, reply) = post(tv, &serde_json::to_value(&doc).unwrap()).await;
    if reply["type"].as_str() == Some(format!("{type_uri}#response").as_str()) {
        assert_conforms(&type_uri, &reply);
    }
    reply
}

/// An unsigned `anonymous/answer` from `signer`, carrying `r`'s attestation to `form`, bound to
/// it (or, with `other_doc`, to another document).
async fn answer_doc(
    tv: &TestVtc,
    r: &Respondent,
    signer: &Party,
    form: &Value,
    body: Value,
    other_doc: bool,
) -> TrustTask<Value> {
    let community = community_did(tv).await;
    let mut doc = vta_sdk::trust_task_sign::build_unsigned(
        &uri("anonymous/answer"),
        body,
        &signer.did,
        &community,
    )
    .unwrap();
    let binding = Binding {
        community,
        event_identity: form["anonymity"]["pcsIdentity"]
            .as_str()
            .unwrap()
            .to_string(),
        event_id: form["formId"].as_str().unwrap().to_string(),
        operation: doc.type_uri.to_string(),
        document_id: if other_doc {
            "urn:uuid:00000000-0000-4000-8000-000000000000".into()
        } else {
            doc.id.to_string()
        },
        signer: signer.did.clone(),
        challenge: None,
    };
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let att = r
        .engine
        .attest(&r.key, &r.label, &r.credential, &binding, &mut rng)
        .unwrap();
    doc.payload["attestation"] = serde_json::to_value(att).unwrap();
    doc
}

/// VTI-EVT-313: `feedback/show/0.2` shows an `anonymous` form's verification key and
/// deployment — the very values `vtc/events/classes/show` answers — and a respondent enrols for
/// the form's class with them alone; 0.1 carries neither, and a non-anonymous form neither.
#[tokio::test]
async fn vti_evt_313_an_anonymous_form_shows_its_verification_key() {
    let tv = crate::community_events_meetings::community().await;
    tv.state.config.write().await.events.anonymous = true;
    let host = admin(&tv).await;
    let mut people = Vec::new();
    for _ in 0..10 {
        people.push(member(&tv).await);
    }
    let refs: Vec<&Party> = people.iter().collect();
    let id = ended_event(&tv, &host, &refs).await;
    let anon_form = form(&tv, &host, &id, "anonymous").await;
    let hosts_only = form(&tv, &host, &id, "hostsOnly").await;
    let form_id = anon_form["formId"].as_str().unwrap().to_string();
    let show_02 = "https://trusttasks.org/spec/vtc/events/feedback/show/0.2";

    // What `classes/show` answers.
    let (status, doc) = call(
        &tv,
        &people[0],
        "https://trusttasks.org/spec/vtc/events/classes/show/0.1",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let classes = payload(&doc).clone();

    // 0.2: beside the form's identity, class and floor.
    let (status, doc) = call(&tv, &people[0], show_02, json!({ "formId": form_id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let shown = payload(&doc)["forms"][0]["anonymity"].clone();
    // The form is its own class: its key list holds its label alone, never the membership's.
    let shown_keys =
        vti_vetting_pcs::events::ClassKeys::from_text(shown["verificationKey"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        shown_keys.labels().collect::<Vec<_>>(),
        vec![format!("feedback/{form_id}").as_str()],
        "{doc}"
    );
    assert_ne!(
        shown["verificationKey"], classes["verificationKey"],
        "{doc}"
    );
    assert_eq!(shown["deployment"], classes["deployment"], "{doc}");
    assert!(shown["pcsIdentity"].is_string() && shown["classLabel"].is_string());
    // An event's forms at 0.2: the key on the anonymous one only.
    let (status, doc) = call(&tv, &host, show_02, json!({ "eventId": id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    for f in payload(&doc)["forms"].as_array().unwrap() {
        if f["formId"] == hosts_only["formId"] {
            assert!(f.get("anonymity").is_none(), "{f}");
        } else {
            assert_eq!(
                f["anonymity"]["verificationKey"], shown["verificationKey"],
                "{f}"
            );
        }
    }
    // 0.1 carries neither.
    let (status, doc) = call(&tv, &people[0], &uri("show"), json!({ "formId": form_id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let old = &payload(&doc)["forms"][0]["anonymity"];
    assert!(
        old.get("verificationKey").is_none() && old.get("deployment").is_none(),
        "{doc}"
    );

    // What 0.2 shows is enough to enrol for the form's class.
    let key = shown["verificationKey"].as_str().unwrap();
    let label = shown["classLabel"].as_str().unwrap();
    let community = community_did(&tv).await;
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let engine = MemberEngine::from_seed(&community, &[43; 32]).unwrap();
    let (request, blinding) = engine.enrol_request(key, label, &mut rng).unwrap();
    let doc = enrol(&tv, &people[1], &form_id, &engine, &request).await;
    let pre = payload(&doc)["preCredential"]
        .as_str()
        .unwrap_or_else(|| panic!("{doc}"))
        .to_string();
    engine.accept(key, label, &pre, blinding).unwrap();
}

/// VTI-EVT-295, 296: an `anonymous` form opens only at the floor; a respondent enrols once,
/// blind, as their check-in's identifier (or on an `anonymous` event by an attestation), and
/// answers, changes and withdraws by tag under a key made for each document; every declared
/// refusal of `enrol` and `anonymous/answer`.
#[tokio::test]
async fn vti_evt_295_anonymous_feedback_end_to_end() {
    let tv = crate::community_events_meetings::community().await;
    tv.state.config.write().await.events.anonymous = true;
    let host = admin(&tv).await;
    let mut people = Vec::new();
    for _ in 0..10 {
        people.push(member(&tv).await);
    }
    let refs: Vec<&Party> = people.iter().collect();
    let id = ended_event(&tv, &host, &refs).await;
    let stay_home = member(&tv).await;

    // VTI-EVT-292: absent `mode` is `anonymous` where the community runs PCS.
    let (status, doc) = call(
        &tv,
        &host,
        &uri("create"),
        json!({ "eventId": id, "questions": questions() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let anon_form = payload(&doc)["form"].clone();
    assert_eq!(anon_form["mode"], "anonymous", "{doc}");
    assert_eq!(anon_form["state"], "open", "{doc}");
    assert_eq!(anon_form["anonymity"]["checkedIn"], 10, "{doc}");
    let form_id = anon_form["formId"].as_str().unwrap().to_string();
    let label = anon_form["anonymity"]["classLabel"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(label, format!("feedback/{form_id}"));
    let hosts_only = form(&tv, &host, &id, "hostsOnly").await;

    // VTI-EVT-296: below the floor, never opened.
    let small = ended_event(&tv, &host, &[&people[0]]).await;
    let below = form(&tv, &host, &small, "anonymous").await;
    assert_eq!(below["state"], "belowFloor", "{below}");

    let community = community_did(&tv).await;
    let key = form_key(&tv, &people[0], &form_id).await;
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let ada = MemberEngine::from_seed(&community, &[41; 32]).unwrap();
    let (request, blinding) = ada.enrol_request(&key, &label, &mut rng).unwrap();

    // Refusals before anything is issued.
    let doc = enrol(&tv, &stay_home, &form_id, &ada, &request).await;
    assert_eq!(tt_error_code(&doc), FB_ENROL_ERR_NOT_RESPONDENT, "{doc}");
    let doc = enrol(
        &tv,
        &people[0],
        hosts_only["formId"].as_str().unwrap(),
        &ada,
        &request,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        FB_ENROL_ERR_NOT_ANONYMOUS_FORM,
        "{doc}"
    );
    let doc = enrol(
        &tv,
        &people[0],
        below["formId"].as_str().unwrap(),
        &ada,
        &request,
    )
    .await;
    assert_eq!(tt_error_code(&doc), FB_ENROL_ERR_FORM_NOT_OPEN, "{doc}");
    let doc = enrol(&tv, &people[0], "fbk_NoSuchFormHere0000000", &ada, &request).await;
    assert_eq!(tt_error_code(&doc), FB_ENROL_ERR_NOT_FOUND, "{doc}");
    let doc = enrol(&tv, &people[0], &form_id, &ada, "z1111").await;
    assert_eq!(tt_error_code(&doc), FB_ENROL_ERR_REQUEST_INVALID, "{doc}");
    tv.state.config.write().await.events.enabled = false;
    let doc = enrol(&tv, &people[0], &form_id, &ada, &request).await;
    assert_eq!(tt_error_code(&doc), FB_ENROL_ERR_EVENTS_OFF, "{doc}");
    tv.state.config.write().await.events.enabled = true;

    // Issued blind, once.
    let doc = enrol(&tv, &people[0], &form_id, &ada, &request).await;
    let pre = payload(&doc)["preCredential"]
        .as_str()
        .unwrap_or_else(|| panic!("{doc}"))
        .to_string();
    assert_eq!(payload(&doc)["classLabel"], label.as_str(), "{doc}");
    let credential = ada.accept(&key, &label, &pre, blinding).unwrap();
    let doc = enrol(&tv, &people[0], &form_id, &ada, &request).await;
    assert_eq!(tt_error_code(&doc), FB_ENROL_ERR_ALREADY_ISSUED, "{doc}");
    let r = Respondent {
        engine: ada,
        key: key.clone(),
        label: label.clone(),
        credential,
    };

    // VTI-EVT-296: one credential issued is below the floor — an answer is hidden only among
    // those issued the form's class — so no answer is taken yet, however many checked in.
    let one = Party::new();
    let doc = answer_doc(
        &tv,
        &r,
        &one,
        &anon_form,
        json!({ "formId": form_id, "answers": { "overall": 4 } }),
        false,
    )
    .await;
    let reply = sign_and_post(&tv, &one, doc).await;
    assert_eq!(tt_error_code(&reply), FB_ANON_ERR_FORM_NOT_OPEN, "{reply}");
    // Nine more attendees enrol (recorded directly: each issuance is the one above), reaching
    // the floor.
    for i in 1..10 {
        assert!(
            vtc_service::community_events::feedback::record_issued(
                &tv.state.events_ks,
                &form_id,
                &vtc_service::community_events::feedback::Respondent::Did(format!(
                    "did:key:z6MkFloorFiller{i}"
                )),
                SystemTime::now(),
            )
            .await
            .unwrap()
        );
    }

    // A member's own key is never an anonymous answer's signer.
    let doc = answer_doc(
        &tv,
        &r,
        &people[0],
        &anon_form,
        json!({ "formId": form_id, "answers": { "overall": 4 } }),
        false,
    )
    .await;
    let reply = sign_and_post(&tv, &people[0], doc).await;
    assert_eq!(tt_error_code(&reply), "permissionDenied", "{reply}");

    // Bound to another document: invalid.
    let one = Party::new();
    let doc = answer_doc(
        &tv,
        &r,
        &one,
        &anon_form,
        json!({ "formId": form_id, "answers": { "overall": 4 } }),
        true,
    )
    .await;
    let reply = sign_and_post(&tv, &one, doc).await;
    assert_eq!(
        tt_error_code(&reply),
        FB_ANON_ERR_ATTESTATION_INVALID,
        "{reply}"
    );
    // Refused after the attestation was checked, the same document corrected is a replay.
    let one = Party::new();
    let first = answer_doc(
        &tv,
        &r,
        &one,
        &anon_form,
        json!({ "formId": form_id, "answers": { "overall": 9 } }),
        false,
    )
    .await;
    let mut corrected = first.clone();
    corrected.payload["answers"] = json!({ "overall": 4 });
    let reply = sign_and_post(&tv, &one, first).await;
    assert_eq!(tt_error_code(&reply), FB_ANON_ERR_ANSWER_INVALID, "{reply}");
    let reply = sign_and_post(&tv, &one, corrected).await;
    assert_eq!(
        tt_error_code(&reply),
        FB_ANON_ERR_ATTESTATION_REPLAYED,
        "{reply}"
    );

    let answer = |body: Value| {
        let tv = &tv;
        let r = &r;
        let anon_form = &anon_form;
        async move {
            let one = Party::new();
            let doc = answer_doc(tv, r, &one, anon_form, body, false).await;
            sign_and_post(tv, &one, doc).await
        }
    };
    let reply = answer(json!({ "formId": form_id, "withdraw": true })).await;
    assert_eq!(tt_error_code(&reply), FB_ANON_ERR_NOT_ANSWERED, "{reply}");
    let reply = answer(json!({ "formId": form_id, "answers": { "overall": 2 } })).await;
    assert_eq!(payload(&reply)["answered"], true, "{reply}");
    // The same tag replaces it.
    let reply = answer(json!({ "formId": form_id,
        "answers": { "overall": 5, "best": "nobody knows I said this" } }))
    .await;
    assert_eq!(payload(&reply)["answered"], true, "{reply}");
    assert_eq!(
        vtc_service::community_events::feedback::answers_of(&tv.state.events_ks, &form_id)
            .await
            .unwrap()
            .len(),
        1,
        "one answer per tag"
    );

    // The form's other refusals.
    let reply =
        answer(json!({ "formId": hosts_only["formId"], "answers": { "overall": 2 } })).await;
    assert_eq!(
        tt_error_code(&reply),
        FB_ANON_ERR_NOT_ANONYMOUS_FORM,
        "{reply}"
    );
    let reply = answer(json!({ "formId": below["formId"], "answers": { "overall": 2 } })).await;
    assert_eq!(tt_error_code(&reply), FB_ANON_ERR_FORM_NOT_OPEN, "{reply}");
    let reply =
        answer(json!({ "formId": "fbk_NoSuchFormHere0000000", "answers": { "overall": 2 } })).await;
    assert_eq!(tt_error_code(&reply), FB_ANON_ERR_NOT_FOUND, "{reply}");
    tv.state.config.write().await.events.enabled = false;
    let reply = answer(json!({ "formId": form_id, "answers": { "overall": 2 } })).await;
    assert_eq!(tt_error_code(&reply), FB_ANON_ERR_EVENTS_OFF, "{reply}");
    tv.state.config.write().await.events.enabled = true;

    // VTI-EVT-296: an anonymous form that opened (ten checked in) but closed with fewer
    // credentials issued than the floor never shows its results.
    let thin = form(&tv, &host, &id, "anonymous").await;
    let (status, doc) = call(
        &tv,
        &host,
        &uri("close"),
        json!({ "formId": thin["formId"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &uri("results"),
        json!({ "formId": thin["formId"] }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        f::results::v0_1::error_codes::RESULTS_WITHHELD.code,
        "{doc}"
    );

    // Closed, results name nobody.
    let (status, doc) = call(&tv, &host, &uri("close"), json!({ "formId": form_id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, doc) = call(&tv, &host, &uri("results"), json!({ "formId": form_id })).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let texts = &payload(&doc)["results"]["questions"][2]["texts"];
    assert_eq!(texts[0]["text"], "nobody knows I said this", "{doc}");
    assert!(texts[0].get("respondent").is_none(), "{doc}");

    anonymous_event_enrolment(&tv, &host, &people[1]).await;
}

/// On an `anonymous` event, whose registrations have no identifier, a respondent enrols by an
/// attestation to the event's identity whose tag a checked-in registration holds (VTI-EVT-295).
async fn anonymous_event_enrolment(tv: &TestVtc, host: &Party, holder: &Party) {
    let community = community_did(tv).await;
    let (key, period) = class_key(tv, holder).await;
    let member_label = format!("member/{period}");
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let engine = MemberEngine::from_seed(&community, &[77; 32]).unwrap();
    let (request, blinding) = engine.enrol_request(&key, &member_label, &mut rng).unwrap();
    let (status, doc) = call(
        tv,
        holder,
        "https://trusttasks.org/spec/vtc/events/classes/enrol/0.1",
        json!({ "period": period, "pcsIdentity": engine.identity().unwrap(),
                "requests": [{ "classLabel": member_label, "request": request }] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let pre = payload(&doc)["preCredentials"][0]["preCredential"]
        .as_str()
        .unwrap()
        .to_string();
    let member_cred = engine.accept(&key, &member_label, &pre, blinding).unwrap();

    // An event whose roster is `anonymous`, ended, with ten check-ins held by tag — this
    // holder's among them. Stored directly: publishing one needs the audience's holders at the
    // floor, which `community_events_anonymous.rs` covers.
    let id = meeting(tv, host, "event", true).await;
    start_ago(tv, &id, 180).await;
    let ks = &tv.state.events_ks;
    let mut ev = ce::get_event(ks, &id).await.unwrap().unwrap();
    ev.roster = ce::Roster::Anonymous;
    ce::put_event(ks, &ev).await.unwrap();
    let identity = anon::event_identity(&tv.state, &ev).await.unwrap();
    let bind = |doc: &TrustTask<Value>, signer: &Party, other: bool| Binding {
        community: community.clone(),
        event_identity: identity.clone(),
        event_id: id.clone(),
        operation: doc.type_uri.to_string(),
        document_id: if other {
            "urn:uuid:00000000-0000-4000-8000-000000000000".into()
        } else {
            doc.id.to_string()
        },
        signer: signer.did.clone(),
        challenge: None,
    };
    let probe = engine
        .attest(
            &key,
            &member_label,
            &member_cred,
            &Binding {
                community: community.clone(),
                event_identity: identity.clone(),
                event_id: id.clone(),
                operation: "probe".into(),
                document_id: "probe".into(),
                signer: "probe".into(),
                challenge: None,
            },
            &mut rng,
        )
        .unwrap();
    let now = clock::rfc3339_offset(SystemTime::now());
    for (i, tag) in std::iter::once(probe.tag.clone())
        .chain((1..10).map(|n| format!("zStandInTag{n}")))
        .enumerate()
    {
        let reg: ce::Registration = serde_json::from_value(json!({
            "registrationId": format!("reg_StandIn{i:010}"),
            "eventId": id,
            "entryId": format!("tag:{tag}"),
            "status": "going",
            "guests": 0,
            "roster": "anonymous",
            "eventSequence": 0,
            "checkedIn": { "at": now, "method": "challenge", "counts": false },
            "createdAt": now,
            "updatedAt": now,
        }))
        .unwrap();
        ce::put_registration(ks, &reg).await.unwrap();
    }
    let form = form(tv, host, &id, "anonymous").await;
    assert_eq!(form["state"], "open", "{form}");
    let form_id = form["formId"].as_str().unwrap().to_string();
    let label = format!("feedback/{form_id}");
    let fkey = form_key(tv, holder, &form_id).await;
    let (form_request, form_blinding) = engine.enrol_request(&fkey, &label, &mut rng).unwrap();
    let enrol_doc = |signer: &Party, request: &str, other: bool| {
        let mut doc = vta_sdk::trust_task_sign::build_unsigned(
            &uri("enrol"),
            json!({ "formId": form_id, "pcsIdentity": engine.identity().unwrap(),
                    "request": request }),
            &signer.did,
            &community,
        )
        .unwrap();
        let mut rng = vti_vetting_pcs::rand::thread_rng();
        let att = engine
            .attest(
                &key,
                &member_label,
                &member_cred,
                &bind(&doc, signer, other),
                &mut rng,
            )
            .unwrap();
        doc.payload["attestation"] = serde_json::to_value(att).unwrap();
        doc
    };
    let one = Party::new();
    let reply = sign_and_post(tv, &one, enrol_doc(&one, &form_request, true)).await;
    assert_eq!(
        tt_error_code(&reply),
        FB_ENROL_ERR_ATTESTATION_INVALID,
        "{reply}"
    );
    // Refused after the attestation was checked, the same document corrected is a replay.
    let one = Party::new();
    let first = enrol_doc(&one, "z1111", false);
    let mut corrected = first.clone();
    corrected.payload["request"] = json!(form_request);
    let reply = sign_and_post(tv, &one, first).await;
    assert_eq!(
        tt_error_code(&reply),
        FB_ENROL_ERR_REQUEST_INVALID,
        "{reply}"
    );
    let reply = sign_and_post(tv, &one, corrected).await;
    assert_eq!(
        tt_error_code(&reply),
        FB_ENROL_ERR_ATTESTATION_REPLAYED,
        "{reply}"
    );
    let one = Party::new();
    let reply = sign_and_post(tv, &one, enrol_doc(&one, &form_request, false)).await;
    let pre = payload(&reply)["preCredential"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
        .to_string();
    engine.accept(&fkey, &label, &pre, form_blinding).unwrap();
}
