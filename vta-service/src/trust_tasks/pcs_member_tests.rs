//! The member's events engine end to end, through the slice's own handlers (VTI-EVT-212 – 215,
//! 230): enrol for the community's classes blind, accept the answer, and make anonymous and
//! persona documents whose attestations the community's own verifier accepts — every key held
//! by the VTA, an anonymous document signed by a key made for it alone. Then every code the
//! member specifications declare.

use super::*;
use crate::acl::Role;
use crate::test_support::build_signing_test_app_state;
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_tasks as uris;
use vti_vetting_pcs::events::{Binding, ClassIssuer, EventAttestation};

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const EVENT: &str = "evt_QuietMeetingNov2026";

fn claims(did: &str, role: Role, ctx: &str) -> AuthClaims {
    AuthClaims {
        did: did.to_string(),
        role,
        allowed_contexts: vec![ctx.to_string()],
        session_id: "test-session".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: Vec::new(),
        acr: String::new(),
    }
}

fn doc(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().expect("member uri");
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

fn period() -> String {
    chrono::Utc::now().format("%Y-%m").to_string()
}

/// What `vtc/events/classes/show` answers, from the community's own key.
fn params(issuer: &ClassIssuer) -> Value {
    json!({
        "suite": "ps-ddh-bls12381",
        "verificationKey": issuer.verification_key(&[format!("member/{}", period())]).unwrap(),
        "deployment": format!("{COMMUNITY}#events-pcs"),
        "period": period(),
        "periodEndsAt": (chrono::Utc::now() + chrono::Duration::days(20))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "classes": [format!("member/{}", period())],
        "floor": 10,
    })
}

/// The event as the community shows it, with its anonymity.
fn event(issuer: &ClassIssuer) -> Value {
    json!({
        "eventId": EVENT,
        "calendarId": "cal_CommunityCalendar01",
        "kind": "event",
        "status": "published",
        "title": "Quiet meeting",
        "when": { "start": "2026-11-30T18:30:00", "timeZone": "Europe/London", "duration": "PT1H" },
        "audience": { "scope": "members" },
        "registration": { "mode": "open" },
        "roster": "anonymous",
        "listed": true,
        "goingCount": { "exact": 0 },
        "full": false,
        "sequence": 0,
        "createdAt": "2026-11-20T09:00:01Z",
        "updatedAt": "2026-11-20T09:00:01Z",
        "publishedAt": "2026-11-20T09:30:01Z",
        "anonymity": {
            "suite": "ps-ddh-bls12381",
            "pcsIdentity": issuer.event_identity(EVENT).unwrap(),
            "classes": [format!("member/{}", period())],
            "period": period(),
            "periodEndsAt": "2026-12-01T00:00:00Z",
            "holderCount": 10,
        },
    })
}

async fn persona(state: &AppState, label: &str) -> String {
    crate::operations::persona::test_fixture::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.seed_store,
        &state.audit_sink,
        "member",
        label,
    )
    .await
    .did
}

/// The community's check of a document the engine made (VTI-EVT-213, 214).
fn community_accepts(issuer: &ClassIssuer, d: &Value) -> String {
    let att: EventAttestation =
        serde_json::from_value(d["payload"]["attestation"].clone()).expect("an attestation");
    let binding = Binding {
        community: COMMUNITY.into(),
        event_identity: issuer.event_identity(EVENT).unwrap(),
        event_id: EVENT.into(),
        operation: d["type"].as_str().unwrap().into(),
        document_id: d["id"].as_str().unwrap().into(),
        signer: d["issuer"].as_str().unwrap().into(),
        challenge: d["payload"]["challenge"].as_str().map(str::to_string),
    };
    issuer
        .verify(&binding, &att, &[format!("member/{}", period())])
        .expect("the community accepts the attestation")
        .tag()
        .to_string()
}

#[tokio::test]
async fn vti_evt_212_a_member_enrols_and_attests_through_the_vta() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let alias = persona(&state, "persona-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    let label = format!("member/{}", period());
    let enrol = |member: &str, classes: Value, params: Value| {
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1,
            json!({ "contextId": "member", "community": COMMUNITY, "memberDid": member,
                    "parameters": params, "classes": classes }),
        )
    };

    // Refusals before anything is made.
    let mut bad_suite = params(&issuer);
    bad_suite["suite"] = json!("other-suite");
    let out =
        handle_member_enrol_request(&state, &auth, enrol(&member, json!([label]), bad_suite)).await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:unsupportedSuite");
    let mut no_key = params(&issuer);
    no_key["verificationKey"] = json!("");
    let out =
        handle_member_enrol_request(&state, &auth, enrol(&member, json!([label]), no_key)).await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:parametersInvalid");
    let out = handle_member_enrol_request(
        &state,
        &auth,
        enrol(
            &member,
            json!(["group/grp_elsewhere/2026-11"]),
            params(&issuer),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:classNotOffered");
    let out = handle_member_enrol_request(
        &state,
        &auth,
        enrol("did:key:z6MkNotHeldHere", json!([label]), params(&issuer)),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:memberUnknown");

    // Nothing to accept yet.
    let accept = |response: Value| {
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1,
            json!({ "contextId": "member", "community": COMMUNITY, "response": response }),
        )
    };
    let out = handle_member_enrol_accept(
        &state,
        &auth,
        accept(json!({ "period": period(), "preCredentials": [{ "classLabel": label, "preCredential": "z1111" }] })),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-accept:noEnrolmentPending");

    // The request, signed as the member.
    let request = ok(&handle_member_enrol_request(
        &state,
        &auth,
        enrol(&member, json!([label]), params(&issuer)),
    )
    .await)["document"]
        .clone();
    assert_eq!(
        request["type"],
        "https://trusttasks.org/spec/vtc/events/classes/enrol/0.1"
    );
    assert_eq!(request["issuer"], member.as_str());
    let signer = vta_sdk::trust_task_proof::verify_trust_task_proof_value(
        &request,
        &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .expect("the member's proof verifies");
    assert_eq!(signer, member);
    let identity = request["payload"]["pcsIdentity"]
        .as_str()
        .unwrap()
        .to_string();
    let req = request["payload"]["requests"][0]["request"]
        .as_str()
        .unwrap();

    // The community issues blind; the VTA unblinds.
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let pre = issuer.issue(&label, &identity, req, &mut rng).unwrap();
    let out = handle_member_enrol_accept(
        &state,
        &auth,
        accept(json!({ "period": period(), "preCredentials": [{ "classLabel": label, "preCredential": "z3yZe7d4yBMmB6ifs9NAJ3Z6z1pkcvXq5j3HLMdjU8uK" }] })),
    )
    .await;
    assert_eq!(
        code(&out),
        "vta/pcs/member/enrol-accept:preCredentialInvalid"
    );
    // An answer for another period than the one enrolled for.
    let out = handle_member_enrol_accept(
        &state,
        &auth,
        accept(json!({ "period": "2000-01", "preCredentials": [{ "classLabel": label, "preCredential": pre }] })),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-accept:parametersInvalid");
    let held = ok(&handle_member_enrol_accept(
        &state,
        &auth,
        accept(json!({ "period": period(), "preCredentials": [{ "classLabel": label, "preCredential": pre }] })),
    )
    .await);
    assert_eq!(held["classes"], json!([label]));
    // The blinding state is gone once used.
    let out = handle_member_enrol_accept(
        &state,
        &auth,
        accept(json!({ "period": period(), "preCredentials": [{ "classLabel": label, "preCredential": pre }] })),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-accept:noEnrolmentPending");

    // Anonymous documents: a one-time key, an attestation the community accepts, one tag.
    let attest = |operation: &str, payload: Value, persona: Option<&str>, event: Value| {
        let mut p = json!({ "contextId": "member", "community": COMMUNITY, "event": event,
                            "operation": operation, "payload": payload });
        if let Some(did) = persona {
            p["personaDid"] = json!(did);
        }
        doc(uris::TASK_VTA_PCS_MEMBER_ATTEST_0_1, p)
    };
    let first = ok(&handle_member_attest(
        &state,
        &auth,
        attest(
            "anonymousRegister",
            json!({ "status": "going" }),
            None,
            event(&issuer),
        ),
    )
    .await);
    let d = &first["document"];
    assert_eq!(
        d["type"],
        "https://trusttasks.org/spec/vtc/events/anonymous/register/0.1"
    );
    let issuer_did = d["issuer"].as_str().unwrap();
    assert!(issuer_did.starts_with("did:key:") && issuer_did != member && issuer_did != alias);
    let proven = vta_sdk::trust_task_proof::verify_trust_task_proof_value(
        d,
        &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .expect("the one-time key's proof verifies");
    assert_eq!(proven, issuer_did);
    let tag = community_accepts(&issuer, d);
    assert_eq!(first["tag"], tag.as_str());
    // VTI-EVT-215: withdraw and check in carry the same tag, from another one-time key.
    let again = ok(&handle_member_attest(
        &state,
        &auth,
        attest("anonymousWithdraw", json!({}), None, event(&issuer)),
    )
    .await);
    assert_ne!(again["document"]["issuer"], d["issuer"]);
    assert_eq!(community_accepts(&issuer, &again["document"]), tag);
    let door = ok(&handle_member_attest(
        &state,
        &auth,
        attest(
            "anonymousCheckin",
            json!({ "challenge": "q7Lm2pXv9Rt4Bn8Wc3Jk1A" }),
            None,
            event(&issuer),
        ),
    )
    .await);
    assert_eq!(community_accepts(&issuer, &door["document"]), tag);

    // A persona document is signed as the persona, with the same tag (VTI-EVT-230).
    let as_alias = ok(&handle_member_attest(
        &state,
        &auth,
        attest(
            "personaRegister",
            json!({ "status": "going" }),
            Some(&alias),
            event(&issuer),
        ),
    )
    .await);
    assert_eq!(as_alias["document"]["issuer"], alias.as_str());
    assert_eq!(community_accepts(&issuer, &as_alias["document"]), tag);
    // VTI-CAL-011, 015: the calendar now reads that persona's registrations as the persona.
    let noted = crate::operations::calendar::persona_reads(&state.calendar_ks, "member")
        .await
        .unwrap();
    assert_eq!(noted.len(), 1, "{noted:?}");
    assert_eq!(noted[0].persona, alias);
    assert_eq!(noted[0].community, COMMUNITY);
    // An anonymous document is no persona's: nothing more is noted.
    assert!(
        crate::operations::calendar::persona_reads(&state.calendar_ks, "member")
            .await
            .unwrap()
            .iter()
            .all(|p| p.persona == alias)
    );

    // Attest's refusals.
    let out = handle_member_attest(
        &state,
        &auth,
        attest(
            "personaRegister",
            json!({}),
            Some("did:key:z6MkNotHeldHere"),
            event(&issuer),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:personaUnknown");
    let mut shows_none = event(&issuer);
    shows_none.as_object_mut().unwrap().remove("anonymity");
    let out = handle_member_attest(
        &state,
        &auth,
        attest("anonymousRegister", json!({}), None, shows_none),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:parametersInvalid");
    // A persona document names its persona.
    let out = handle_member_attest(
        &state,
        &auth,
        attest("personaRegister", json!({}), None, event(&issuer)),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:operationInvalid");
    for (operation, payload, persona_did, ev, expected) in [
        (
            "personaRegister",
            json!({}),
            None,
            event(&issuer),
            "vta/pcs/member/attest:operationInvalid",
        ),
        (
            "anonymousRegister",
            json!({}),
            Some(alias.clone()),
            event(&issuer),
            "vta/pcs/member/attest:operationInvalid",
        ),
        (
            "anonymousCheckin",
            json!({}),
            None,
            event(&issuer),
            "vta/pcs/member/attest:operationInvalid",
        ),
        (
            "personaRegister",
            json!({}),
            Some(member.clone()),
            event(&issuer),
            "vta/pcs/member/attest:operationInvalid",
        ),
        (
            "anonymousRegister",
            json!({ "attestation": {} }),
            None,
            event(&issuer),
            "vta/pcs/member/attest:operationInvalid",
        ),
        (
            "personaRegister",
            json!({}),
            Some("did:key:z6MkNotHeldHere".into()),
            event(&issuer),
            "vta/pcs/member/attest:personaUnknown",
        ),
        (
            "anonymousRegister",
            json!({}),
            None,
            {
                let mut e = event(&issuer);
                e.as_object_mut().unwrap().remove("anonymity");
                e
            },
            "vta/pcs/member/attest:parametersInvalid",
        ),
    ] {
        let out = handle_member_attest(
            &state,
            &auth,
            attest(operation, payload, persona_did.as_deref(), ev),
        )
        .await;
        assert_eq!(code(&out), expected);
    }
    let mut other_suite = event(&issuer);
    other_suite["anonymity"]["suite"] = json!("other-suite");
    let out = handle_member_attest(
        &state,
        &auth,
        attest("anonymousRegister", json!({}), None, other_suite),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:unsupportedSuite");
    let mut other_class = event(&issuer);
    other_class["anonymity"]["classes"] = json!([format!("group/grp_elsewhere/{}", period())]);
    let out = handle_member_attest(
        &state,
        &auth,
        attest("anonymousRegister", json!({}), None, other_class),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:noCredential");
    let mut bad = attest("anonymousRegister", json!({}), None, event(&issuer));
    bad.payload["operation"] = json!("somethingElse");
    let out = handle_member_attest(&state, &auth, bad).await;
    assert_eq!(
        code(&out),
        "malformedRequest",
        "the schema refuses an operation it does not name"
    );
}

/// VTI-EVT-212: the events key is derived for events alone — a second engine in the same
/// context for the same community is the same key (so one member is one tag), and the stored
/// state holds no key.
#[tokio::test]
async fn vti_evt_212_the_events_key_is_its_own_and_never_stored() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    let label = format!("member/{}", period());
    let ask = || {
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1,
            json!({ "contextId": "member", "community": COMMUNITY, "memberDid": member,
                    "parameters": params(&issuer), "classes": [label] }),
        )
    };
    let a = ok(&handle_member_enrol_request(&state, &auth, ask()).await);
    let b = ok(&handle_member_enrol_request(&state, &auth, ask()).await);
    assert_eq!(
        a["document"]["payload"]["pcsIdentity"], b["document"]["payload"]["pcsIdentity"],
        "one key per context and community"
    );
    // Nothing in the engine's keyspace spells a key or the state in the clear.
    for (k, v) in state
        .pcs_engine_ks
        .prefix_iter_raw(b"".to_vec())
        .await
        .unwrap()
    {
        let text = String::from_utf8_lossy(&v);
        assert!(
            !text.contains("enrolments") && !text.contains("credentials"),
            "{}",
            String::from_utf8_lossy(&k)
        );
    }
}

/// An engine recorded under a suite this build does not implement is refused, not read.
#[tokio::test]
async fn an_engine_of_another_suite_is_refused() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    let label = format!("member/{}", period());
    ok(&handle_member_enrol_request(
        &state,
        &auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1,
            json!({ "contextId": "member", "community": COMMUNITY, "memberDid": member,
                    "parameters": params(&issuer), "classes": [label] }),
        ),
    )
    .await);
    let (key, raw) = state
        .pcs_engine_ks
        .prefix_iter_raw(b"member:".to_vec())
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("the engine's record");
    let mut record: Value = serde_json::from_slice(&raw).unwrap();
    record["suite"] = json!("some-later-suite");
    state.pcs_engine_ks.insert(key, &record).await.unwrap();
    let out = handle_member_enrol_accept(
        &state,
        &auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1,
            json!({ "contextId": "member", "community": COMMUNITY,
                    "response": { "period": period(), "preCredentials": [{ "classLabel": label, "preCredential": "z1111" }] } }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-accept:unsupportedSuite");
}

#[tokio::test]
async fn the_member_tasks_need_the_voter_capability() {
    let (state, _dir) = build_signing_test_app_state().await;
    let auth = claims("did:key:z6MkAgent", Role::Application, "member");
    let out = handle_member_attest(
        &state,
        &auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ATTEST_0_1,
            json!({ "contextId": "member", "community": COMMUNITY }),
        ),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");
}

/// Enrol `member` for this period's membership class through the handlers, as the first test
/// does, so an attestation can be made.
async fn enrolled(state: &AppState, auth: &AuthClaims, member: &str, issuer: &ClassIssuer) {
    let label = format!("member/{}", period());
    let request = ok(&handle_member_enrol_request(
        state,
        auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_1,
            json!({ "contextId": "member", "community": COMMUNITY, "memberDid": member,
                    "parameters": params(issuer), "classes": [label] }),
        ),
    )
    .await)["document"]
        .clone();
    let identity = request["payload"]["pcsIdentity"].as_str().unwrap();
    let req = request["payload"]["requests"][0]["request"]
        .as_str()
        .unwrap();
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let pre = issuer.issue(&label, identity, req, &mut rng).unwrap();
    ok(&handle_member_enrol_accept(
        state,
        auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1,
            json!({ "contextId": "member", "community": COMMUNITY,
                    "response": { "period": period(),
                                  "preCredentials": [{ "classLabel": label, "preCredential": pre }] } }),
        ),
    )
    .await);
}

fn attest_v0_2(operation: &str, payload: Value, event: Value) -> TrustTask<Value> {
    doc(
        uris::TASK_VTA_PCS_MEMBER_ATTEST_0_2,
        json!({ "contextId": "member", "community": COMMUNITY, "event": event,
                "operation": operation, "payload": payload }),
    )
}

/// VTI-EVT-253: the member's agent makes the attestation for a post to an anonymous event's
/// board — bound to the board operation, the document's `id` and a key made for that document
/// alone, under the same tag the member's registration holds — and the community's own
/// verifier accepts it. The payload names the board and never the event.
#[tokio::test]
async fn vti_evt_253_an_anonymous_board_post_is_attested_and_verifies() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    enrolled(&state, &auth, &member, &issuer).await;

    let registered = ok(&handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2(
            "anonymousRegister",
            json!({ "status": "going" }),
            event(&issuer),
        ),
    )
    .await);
    let reg_tag = community_accepts(&issuer, &registered["document"]);

    for (operation, ty, payload) in [
        (
            "boardPropose",
            "https://trusttasks.org/spec/vtc/boards/anonymous/propose/0.1",
            json!({ "boardId": "brd_QuietBoard01", "title": "Start at seven" }),
        ),
        (
            "boardNote",
            "https://trusttasks.org/spec/vtc/boards/anonymous/note/0.1",
            json!({ "boardId": "brd_QuietBoard01", "ideaId": "idea_StartAtSeven01", "text": "+1" }),
        ),
        (
            "boardWithdraw",
            "https://trusttasks.org/spec/vtc/boards/anonymous/withdraw/0.1",
            json!({ "boardId": "brd_QuietBoard01", "ideaId": "idea_StartAtSeven01" }),
        ),
    ] {
        let made = ok(&handle_member_attest_v0_2(
            &state,
            &auth,
            attest_v0_2(operation, payload.clone(), event(&issuer)),
        )
        .await);
        let d = &made["document"];
        assert_eq!(d["type"], ty, "{operation}");
        assert!(
            d["payload"].get("eventId").is_none(),
            "{operation}: no eventId"
        );
        assert_eq!(d["payload"]["boardId"], payload["boardId"]);
        let signer = d["issuer"].as_str().unwrap();
        assert!(
            signer.starts_with("did:key:") && signer != member,
            "{operation}"
        );
        let proven = vta_sdk::trust_task_proof::verify_trust_task_proof_value(
            d,
            &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
        )
        .await
        .expect("the one-time key's proof verifies");
        assert_eq!(proven, signer);
        // The same tag as the registration: the community finds the registration `going`.
        assert_eq!(community_accepts(&issuer, d), reg_tag, "{operation}");
        assert_eq!(made["tag"], reg_tag.as_str());
    }
}

/// VTI-EVT-253 and every code `vta/pcs/member/attest/0.2` adds or keeps for a board post.
#[tokio::test]
async fn vti_evt_253_a_board_post_is_refused_where_it_does_not_fit() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let alias = persona(&state, "persona-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    enrolled(&state, &auth, &member, &issuer).await;
    let post = json!({ "boardId": "brd_QuietBoard01", "title": "Start at seven" });

    // A board whose event is not anonymous.
    let mut visible = event(&issuer);
    visible["roster"] = json!("visible");
    let out = handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2("boardPropose", post.clone(), visible),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:notAnonymous");

    // A post naming the event, or no board.
    let mut with_event = post.clone();
    with_event["eventId"] = json!(EVENT);
    let out = handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2("boardPropose", with_event, event(&issuer)),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:operationInvalid");
    let out = handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2("boardPropose", json!({ "title": "x" }), event(&issuer)),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:operationInvalid");

    // A board post signed as a persona: never — a key made for it alone.
    let mut as_persona = attest_v0_2("boardNote", post.clone(), event(&issuer));
    as_persona.payload["personaDid"] = json!(alias);
    let out = handle_member_attest_v0_2(&state, &auth, as_persona).await;
    assert_eq!(code(&out), "vta/pcs/member/attest:operationInvalid");

    // 0.1 declares no board operation.
    let out = handle_member_attest(
        &state,
        &auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ATTEST_0_1,
            json!({ "contextId": "member", "community": COMMUNITY, "event": event(&issuer),
                    "operation": "boardPropose", "payload": post }),
        ),
    )
    .await;
    assert!(!out.status.is_success(), "0.1 refuses a board operation");
}

const FORM: &str = "fbk_QuietMeetingForm01";

/// A feedback form as `vtc/events/feedback/show` answers it, in `mode`.
fn form(issuer: &ClassIssuer, mode: &str) -> Value {
    let mut f = json!({
        "formId": FORM,
        "eventId": EVENT,
        "questions": [{ "questionId": "overall", "label": "How was it?", "kind": "rating",
                        "scale": 5 }],
        "mode": mode,
        "state": "open",
        "closesAt": (chrono::Utc::now() + chrono::Duration::days(10))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    if mode == "anonymous" {
        f["anonymity"] = json!({
            "suite": "ps-ddh-bls12381",
            "pcsIdentity": issuer.form_identity(FORM).unwrap(),
            "classLabel": vti_vetting_pcs::events::feedback_class(FORM),
            "floor": 10,
        });
    }
    f
}

fn feedback_answer(issuer: &ClassIssuer, mode: &str) -> TrustTask<Value> {
    doc(
        uris::TASK_VTA_PCS_MEMBER_ATTEST_0_2,
        json!({ "contextId": "member", "community": COMMUNITY,
                "operation": "feedbackAnswer", "form": form(issuer, mode),
                "payload": { "answers": { "overall": 4 } } }),
    )
}

fn form_enrol(issuer: &ClassIssuer, member: &str, extra: Value) -> TrustTask<Value> {
    // `parameters` as `feedback/show/0.2` shows the form's anonymity: with the form's own class
    // key, which the membership's key never covers.
    let mut parameters = form(issuer, "anonymous")["anonymity"].clone();
    parameters["verificationKey"] = json!(
        issuer
            .verification_key(&[vti_vetting_pcs::events::feedback_class(FORM)])
            .unwrap()
    );
    let mut p = json!({ "contextId": "member", "community": COMMUNITY, "memberDid": member,
                        "parameters": parameters, "form": form(issuer, "anonymous") });
    for (k, v) in extra.as_object().into_iter().flatten() {
        p[k] = v.clone();
    }
    doc(uris::TASK_VTA_PCS_MEMBER_ENROL_REQUEST_0_2, p)
}

/// VTI-EVT-295: the member's agent enrols for an anonymous feedback form's class blind — signed
/// as the member, or on an anonymous event by a key made for it alone under the registration's
/// tag — accepts the community's answer, and makes the anonymous answer: attested to the form's
/// identity under the form's class, bound to the answer task, its `id` and a one-time key, which
/// the community's own verifier accepts. Every code the two 0.2 versions add.
#[tokio::test]
async fn vti_evt_295_an_anonymous_feedback_answer_is_made_through_the_vta() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    enrolled(&state, &auth, &member, &issuer).await;
    let label = vti_vetting_pcs::events::feedback_class(FORM);

    // A form that is not anonymous is answered by its own task.
    let out = handle_member_attest_v0_2(&state, &auth, feedback_answer(&issuer, "hostsOnly")).await;
    assert_eq!(code(&out), "vta/pcs/member/attest:notAnonymousForm");
    let mut not_anon = form_enrol(&issuer, &member, json!({}));
    not_anon.payload["form"] = form(&issuer, "hostsOnly");
    let out = handle_member_enrol_request_v0_2(&state, &auth, not_anon).await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:notAnonymousForm");
    // No credential for the form yet.
    let out = handle_member_attest_v0_2(&state, &auth, feedback_answer(&issuer, "anonymous")).await;
    assert_eq!(code(&out), "vta/pcs/member/attest:noCredential");
    // A persona the VTA holds no keys of.
    let out = handle_member_enrol_request_v0_2(
        &state,
        &auth,
        form_enrol(
            &issuer,
            &member,
            json!({ "signAs": "did:key:z6MkNotHeldHere" }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:personaUnknown");
    // Nothing pending for a form never enrolled for.
    let out = handle_member_enrol_accept_v0_2(
        &state,
        &auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_2,
            json!({ "contextId": "member", "community": COMMUNITY,
                    "response": { "formId": "fbk_NeverEnrolledForm001",
                                  "classLabel": "feedback/fbk_NeverEnrolledForm001",
                                  "preCredential": "z1" } }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-accept:noEnrolmentPending");

    // Enrolled, signed as the member, as the identified event's check-in names them.
    let request = ok(&handle_member_enrol_request_v0_2(
        &state,
        &auth,
        form_enrol(&issuer, &member, json!({})),
    )
    .await)["document"]
        .clone();
    assert_eq!(
        request["type"],
        "https://trusttasks.org/spec/vtc/events/feedback/enrol/0.1"
    );
    assert_eq!(request["issuer"], member.as_str());
    assert_eq!(request["payload"]["formId"], FORM);
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    let pre = issuer
        .issue(
            &label,
            request["payload"]["pcsIdentity"].as_str().unwrap(),
            request["payload"]["request"].as_str().unwrap(),
            &mut rng,
        )
        .unwrap();
    let held = ok(&handle_member_enrol_accept_v0_2(
        &state,
        &auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_2,
            json!({ "contextId": "member", "community": COMMUNITY,
                    "response": { "formId": FORM, "classLabel": label, "preCredential": pre } }),
        ),
    )
    .await);
    assert_eq!(held["classes"], json!([label]));
    // 0.1 takes no feedback form's answer.
    let out = handle_member_enrol_accept(
        &state,
        &auth,
        doc(
            uris::TASK_VTA_PCS_MEMBER_ENROL_ACCEPT_0_1,
            json!({ "contextId": "member", "community": COMMUNITY,
                    "response": { "formId": FORM, "classLabel": label, "preCredential": pre } }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-accept:parametersInvalid");

    // The anonymous answer: the community accepts it under the form's class alone.
    let made =
        ok(&handle_member_attest_v0_2(&state, &auth, feedback_answer(&issuer, "anonymous")).await);
    let d = &made["document"];
    assert_eq!(
        d["type"],
        "https://trusttasks.org/spec/vtc/events/feedback/anonymous/answer/0.1"
    );
    assert_eq!(d["payload"]["formId"], FORM);
    let signer = d["issuer"].as_str().unwrap();
    assert!(signer.starts_with("did:key:") && signer != member);
    vta_sdk::trust_task_proof::verify_trust_task_proof_value(
        d,
        &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
    )
    .await
    .expect("the one-time key's proof verifies");
    let att: EventAttestation =
        serde_json::from_value(d["payload"]["attestation"].clone()).unwrap();
    let binding = Binding {
        community: COMMUNITY.into(),
        event_identity: issuer.form_identity(FORM).unwrap(),
        event_id: FORM.into(),
        operation: d["type"].as_str().unwrap().into(),
        document_id: d["id"].as_str().unwrap().into(),
        signer: signer.into(),
        challenge: None,
    };
    let verified = issuer
        .verify(&binding, &att, std::slice::from_ref(&label))
        .expect("the community accepts the answer");
    assert_eq!(made["tag"], verified.tag());

    // On an anonymous event: signed by a key made for it alone, attested to the event under the
    // registration's tag.
    let registered = ok(&handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2(
            "anonymousRegister",
            json!({ "status": "going" }),
            event(&issuer),
        ),
    )
    .await);
    let reg_tag = community_accepts(&issuer, &registered["document"]);
    let anon_request = ok(&handle_member_enrol_request_v0_2(
        &state,
        &auth,
        form_enrol(&issuer, &member, json!({ "event": event(&issuer) })),
    )
    .await)["document"]
        .clone();
    let anon_signer = anon_request["issuer"].as_str().unwrap();
    assert!(anon_signer.starts_with("did:key:") && anon_signer != member);
    assert_eq!(community_accepts(&issuer, &anon_request), reg_tag);
    // signAs is never used with event.
    let out = handle_member_enrol_request_v0_2(
        &state,
        &auth,
        form_enrol(
            &issuer,
            &member,
            json!({ "event": event(&issuer), "signAs": member }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:parametersInvalid");
}

/// VTI-EVT-313: the form's `anonymity` as `feedback/show/0.2` shows it — the community's
/// verification key and deployment beside its identity and class — passed as the parameters is
/// enough to enrol for the form's class, with no credential of the period, as a guest's or a
/// persona's agent would have none. A form read at 0.1 shows no key, and then nothing names one.
#[tokio::test]
async fn vti_evt_313_the_forms_own_key_is_enough_to_enrol() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    let label = vti_vetting_pcs::events::feedback_class(FORM);

    // At 0.1 the form names no key, and nothing else does here.
    let mut at_0_1 = form_enrol(&issuer, &member, json!({}));
    at_0_1.payload["parameters"] = json!({});
    let out = handle_member_enrol_request_v0_2(&state, &auth, at_0_1).await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:parametersInvalid");

    // At 0.2 the form's own anonymity is enough.
    let mut shown = form(&issuer, "anonymous")["anonymity"].clone();
    shown["verificationKey"] = json!(
        issuer
            .verification_key(std::slice::from_ref(&label))
            .unwrap()
    );
    shown["deployment"] = json!(format!("vtc-events:{COMMUNITY}"));
    let mut at_0_2 = form_enrol(&issuer, &member, json!({}));
    at_0_2.payload["parameters"] = shown;
    let request =
        ok(&handle_member_enrol_request_v0_2(&state, &auth, at_0_2).await)["document"].clone();
    let mut rng = vti_vetting_pcs::rand::thread_rng();
    issuer
        .issue(
            &label,
            request["payload"]["pcsIdentity"].as_str().unwrap(),
            request["payload"]["request"].as_str().unwrap(),
            &mut rng,
        )
        .expect("the community issues against the form's key");
}

/// VTI-EVT-295: on an anonymous event, enrolling for its form needs a credential for a live
/// class of the event's audience.
#[tokio::test]
async fn vti_evt_295_an_anonymous_events_form_needs_a_class_credential() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    let mut p = form_enrol(&issuer, &member, json!({ "event": event(&issuer) }));
    p.payload["parameters"]["verificationKey"] = json!(
        issuer
            .verification_key(&[vti_vetting_pcs::events::feedback_class(FORM)])
            .unwrap()
    );
    let out = handle_member_enrol_request_v0_2(&state, &auth, p).await;
    assert_eq!(code(&out), "vta/pcs/member/enrol-request:noCredential");
}

/// VTI-EVT-309: the member's agent makes the attestation for a seat in a session of an
/// anonymous event — bound to the seat operation, the document's `id` and a key made for that
/// document alone, under the tag the member's registration holds — and the community's own
/// verifier accepts it. The payload names the session and never the event.
#[tokio::test]
async fn vti_evt_309_an_anonymous_seat_is_attested_and_verifies() {
    let (state, _dir) = build_signing_test_app_state().await;
    crate::contexts::create_context(&state.contexts_ks, "member", "member")
        .await
        .unwrap();
    let auth = claims("did:key:z6MkMember", Role::Admin, "member");
    let member = persona(&state, "membership-key").await;
    let issuer = ClassIssuer::derive(COMMUNITY, &[7; 32]).unwrap();
    enrolled(&state, &auth, &member, &issuer).await;
    let registered = ok(&handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2(
            "anonymousRegister",
            json!({ "status": "going" }),
            event(&issuer),
        ),
    )
    .await);
    let reg_tag = community_accepts(&issuer, &registered["document"]);
    let seat = json!({ "sessionId": "ses_RustWorkshopRoomB001" });
    for (operation, ty) in [
        (
            "seatReserve",
            "https://trusttasks.org/spec/vtc/events/sessions/seats/anonymous/reserve/0.1",
        ),
        (
            "seatRelease",
            "https://trusttasks.org/spec/vtc/events/sessions/seats/anonymous/release/0.1",
        ),
    ] {
        let made = ok(&handle_member_attest_v0_2(
            &state,
            &auth,
            attest_v0_2(operation, seat.clone(), event(&issuer)),
        )
        .await);
        let d = &made["document"];
        assert_eq!(d["type"], ty, "{operation}");
        assert!(d["payload"].get("eventId").is_none(), "{operation}");
        assert_eq!(d["payload"]["sessionId"], seat["sessionId"]);
        let signer = d["issuer"].as_str().unwrap();
        assert!(
            signer.starts_with("did:key:") && signer != member,
            "{operation}"
        );
        vta_sdk::trust_task_proof::verify_trust_task_proof_value(
            d,
            &vta_sdk::trust_task_proof::TrustTaskVmResolver::did_key_only(),
        )
        .await
        .expect("the one-time key's proof verifies");
        assert_eq!(community_accepts(&issuer, d), reg_tag, "{operation}");
    }

    // A seat on an event that is not anonymous is reserved with the identified task.
    let mut visible = event(&issuer);
    visible["roster"] = json!("visible");
    let out = handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2("seatReserve", seat.clone(), visible),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:notAnonymous");
    // A seat names its session, never the event.
    let out = handle_member_attest_v0_2(
        &state,
        &auth,
        attest_v0_2("seatReserve", json!({ "eventId": EVENT }), event(&issuer)),
    )
    .await;
    assert_eq!(code(&out), "vta/pcs/member/attest:operationInvalid");
}
