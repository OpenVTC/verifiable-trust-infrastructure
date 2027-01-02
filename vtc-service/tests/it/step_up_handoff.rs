//! The step-up hand-off — `auth/step-up/requests/show/0.2` (and 0.1),
//! VTI-LNK-125 – VTI-LNK-131.
//!
//! A key the subject delegated (an assistant's, here a console key) is refused
//! a gated act with the step-up inline and a single-use handle beside it. The
//! subject's wallet reads the handle **as the subject** (VTI-LNK-129), gets the
//! request as a document this community signs to the subject plus the
//! operation as received, answers as the subject, and the delegated key's
//! identical resend goes through. A reading by anyone else — a fresh key, the
//! delegated key, the subject's key not signing for `authentication` — gets the
//! `notFound` an unknown handle gets, and leaves the handle live (VTI-LNK-126).

use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::clock;
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::VtcRole;
use vtc_service::test_support::TestVtc;

use crate::common::signed::{error_code, party_with_role, payload, post, seed_role, signed_to};

const RP_ORIGIN: &str = "https://vtc.example.com";
const INVITE: &str = "https://trusttasks.org/spec/auth/step-up/approver/invite/0.2";
const ATTEST: &str = "https://trusttasks.org/spec/auth/step-up/approver/attest/0.1";
const APPROVE: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";
const APPROVE_V0_8: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.8";
const APPROVE_REQUEST: &str = "https://trusttasks.org/spec/auth/step-up/approve-request/0.7";
const APPROVE_REQUEST_V0_5: &str = "https://trusttasks.org/spec/auth/step-up/approve-request/0.5";
const SHOW: &str = "https://trusttasks.org/spec/auth/step-up/requests/show/0.2";
const SHOW_V0_1: &str = "https://trusttasks.org/spec/auth/step-up/requests/show/0.1";
const NOT_FOUND: &str = "auth/step-up/requests/show:notFound";

async fn vtc() -> TestVtc {
    TestVtc::builder()
        .with_public_url(RP_ORIGIN)
        .with_audit(true)
        .with_signers(true)
        .build()
        .await
}

async fn vtc_did(vtc: &TestVtc) -> String {
    vtc.state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .expect("the test VTC has a DID")
}

/// An administrator with a step-up approver, and a console key delegated to act
/// for them — the shape of an assistant over `vtc-mcp`.
async fn delegated_admin(vtc: &TestVtc) -> (Party, Party, Party) {
    let admin = party_with_role(vtc, VtcRole::Admin, &[]).await;
    let (approver, delegated) = delegate_for(vtc, &admin.did).await;
    (admin, approver, delegated)
}

/// `admin_did`'s step-up approver, and a console key delegated to act for them.
async fn delegate_for(vtc: &TestVtc, admin_did: &str) -> (Party, Party) {
    let approver = Party::new();
    vtc_service::acl::approver::bind_for_test(&vtc.state, admin_did, &approver.did)
        .await
        .unwrap();
    let delegated = Party::new();
    let now = SystemTime::now();
    vtc_service::acl::console_key::store_delegation(
        &vtc.state.console_keys_ks,
        &vtc_service::acl::console_key::ConsoleKeyDelegation {
            console_did: delegated.did.clone(),
            admin_did: admin_did.into(),
            scope: vtc_service::acl::console_key::DelegationScope::Console,
            label: Some("assistant".into()),
            created_at: now,
            expires_at: now + clock::days(1),
            last_used_at: None,
            revoked_at: None,
            revoked_by: None,
        },
    )
    .await
    .unwrap();
    (approver, delegated)
}

/// `reader`'s `requests/show/0.2` for `handle`, carrying the handle as
/// `parentThreadId` too (VTI-LNK-054).
async fn show(vtc: &TestVtc, reader: &Party, handle: &str) -> Value {
    show_as(vtc, SHOW, reader, handle).await
}

/// `reader`'s `requests/show` of version `show_type` for `handle`.
async fn show_as(vtc: &TestVtc, show_type: &str, reader: &Party, handle: &str) -> Value {
    let mut doc = vta_sdk::trust_task_sign::build_unsigned(
        show_type,
        json!({ "handle": handle }),
        &reader.did,
        &vtc_did(vtc).await,
    )
    .unwrap();
    doc.parent_thread_id = Some(handle.to_string());
    let key =
        vta_sdk::trust_task_sign::HolderKey::from_did_key(&reader.did, &reader.secret_multibase)
            .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    post(vtc, &serde_json::to_value(doc).unwrap()).await.1
}

/// The approver's statement over `request`, carried in the approve-response
/// 0.7 the subject signs.
async fn approve(vtc: &TestVtc, subject: &Party, approver: &Party, request: &Value) -> Value {
    approve_as(vtc, APPROVE, subject, approver, request).await.1
}

/// As [`approve`], as approve-response `approve_type`: the document sent and
/// the reply.
async fn approve_as(
    vtc: &TestVtc,
    approve_type: &str,
    subject: &Party,
    approver: &Party,
    request: &Value,
) -> (Value, Value) {
    let audience = vtc_did(vtc).await;
    let statement = signed_to(
        approver,
        &audience,
        ATTEST,
        json!({
            "purpose": "stepUp",
            "subject": subject.did,
            "audience": audience,
            "challenge": request["challenge"],
            "boundTo": request["boundTo"],
        }),
    )
    .await;
    let sent = signed_to(
        subject,
        &audience,
        approve_type,
        json!({
            "subject": request["subject"],
            "challenge": request["challenge"],
            "decision": "approved",
            "evidence": { "kind": "approverSigned", "statement": statement },
        }),
    )
    .await;
    let (_, reply) = post(vtc, &sent).await;
    (sent, reply)
}

#[tokio::test]
async fn vti_lnk_130_a_delegated_keys_step_up_is_answered_from_the_subjects_wallet() {
    let vtc = vtc().await;
    let community = vtc_did(&vtc).await;
    let (admin, approver, delegated) = delegated_admin(&vtc).await;
    let member = party_with_role(&vtc, VtcRole::Member, &[]).await;
    let op_payload = json!({ "subject": member.did });
    let doc = signed_to(&delegated, &community, INVITE, op_payload.clone()).await;

    // Refused, with the step-up inline and the hand-off beside it.
    let (_, first) = post(&vtc, &doc).await;
    assert_eq!(error_code(&first), Some("permissionDenied"), "{first}");
    let details = &first["payload"]["details"];
    let inline = details["stepUpRequest"].clone();
    let handoff = details["stepUpHandoff"].clone();
    assert_eq!(handoff["show"], SHOW_V0_1, "{details}");
    let handle = handoff["handle"].as_str().expect("a handle").to_string();
    assert_eq!(handle.len(), 22, "a 16-byte handle (VTI-LNK-126)");
    assert!(handoff["expiresAt"].is_string());

    // The wallet reads it as the subject (VTI-LNK-129).
    let shown = show(&vtc, &admin, &handle).await;
    assert!(error_code(&shown).is_none(), "{shown}");
    let request_doc = &payload(&shown)["request"];
    assert_eq!(request_doc["type"], APPROVE_REQUEST);
    assert_eq!(request_doc["issuer"], community);
    assert_eq!(
        request_doc["recipient"], admin.did,
        "addressed to the subject"
    );
    assert_eq!(request_doc["payload"], inline, "the request given inline");
    assert!(
        request_doc["proof"]["verificationMethod"]
            .as_str()
            .is_some_and(|vm| vm.starts_with(&format!("{community}#"))),
        "signed by the community: {request_doc}"
    );
    let operation = &payload(&shown)["operation"];
    assert_eq!(operation["type"], INVITE);
    assert_eq!(
        operation["payload"], op_payload,
        "the operation as received"
    );

    // The wallet can recompute the binding from what it was shown.
    let recomputed = vtc_service::acl::bound_step_up::wire_digest(
        operation["type"].as_str().unwrap(),
        &operation["payload"],
        inline["challenge"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(json!(recomputed), inline["boundTo"]);

    // Read once (consumer item 2).
    let again = show(&vtc, &admin, &handle).await;
    assert_eq!(error_code(&again), Some(NOT_FOUND), "{again}");

    // The subject answers; the delegated key's identical resend goes through.
    let ack = approve(&vtc, &admin, &approver, &request_doc["payload"]).await;
    assert_eq!(payload(&ack)["status"], "recorded", "{ack}");
    let (_, done) = post(&vtc, &doc).await;
    assert!(error_code(&done).is_none(), "{done}");
    assert!(payload(&done)["claimCode"].is_string(), "{done}");
}

#[tokio::test]
async fn vti_lnk_126_every_handle_that_answers_nothing_gets_the_same_refusal() {
    let vtc = vtc().await;
    let community = vtc_did(&vtc).await;
    let (admin, approver, delegated) = delegated_admin(&vtc).await;
    let member = party_with_role(&vtc, VtcRole::Member, &[]).await;

    // Never minted.
    let unknown = show(&vtc, &Party::new(), "AAAAAAAAAAAAAAAAAAAAAA").await;
    assert_eq!(error_code(&unknown), Some(NOT_FOUND), "{unknown}");

    // Minted, but its step-up answered before anyone read it.
    let doc = signed_to(
        &delegated,
        &community,
        INVITE,
        json!({ "subject": member.did }),
    )
    .await;
    let (_, first) = post(&vtc, &doc).await;
    let inline = first["payload"]["details"]["stepUpRequest"].clone();
    let handle = first["payload"]["details"]["stepUpHandoff"]["handle"]
        .as_str()
        .unwrap()
        .to_string();
    let ack = approve(&vtc, &admin, &approver, &inline).await;
    assert_eq!(payload(&ack)["status"], "recorded", "{ack}");
    let settled = show(&vtc, &admin, &handle).await;
    assert_eq!(error_code(&settled), Some(NOT_FOUND), "{settled}");
    assert_eq!(settled["payload"]["message"], unknown["payload"]["message"]);
}

#[tokio::test]
async fn no_hand_off_where_only_a_passkey_could_answer() {
    let vtc = vtc().await;
    // An administrator with neither an approver nor a passkey is refused
    // without a ceremony at all; one with only approvers gets a hand-off
    // (above). The enrolment step-up never carries one: it reaches only its
    // requester.
    let admin = party_with_role(&vtc, VtcRole::Admin, &[]).await;
    let member = party_with_role(&vtc, VtcRole::Member, &[]).await;
    let doc = signed_to(
        &admin,
        &vtc_did(&vtc).await,
        INVITE,
        json!({ "subject": member.did }),
    )
    .await;
    let (_, first) = post(&vtc, &doc).await;
    assert!(
        first["payload"]["details"].get("stepUpHandoff").is_none(),
        "{first}"
    );
}

/// A refused operation's hand-off handle, and the inline request beside it.
async fn refused_with_handoff(vtc: &TestVtc, delegated: &Party) -> (String, Value) {
    let member = party_with_role(vtc, VtcRole::Member, &[]).await;
    let doc = signed_to(
        delegated,
        &vtc_did(vtc).await,
        INVITE,
        json!({ "subject": member.did }),
    )
    .await;
    let (_, first) = post(vtc, &doc).await;
    let details = &first["payload"]["details"];
    let handle = details["stepUpHandoff"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("a hand-off: {first}"))
        .to_string();
    (handle, details["stepUpRequest"].clone())
}

#[tokio::test]
async fn vti_lnk_126_a_reading_by_anyone_but_the_subject_is_refused_and_spends_nothing() {
    let vtc = vtc().await;
    let (admin, _approver, delegated) = delegated_admin(&vtc).await;
    let (handle, inline) = refused_with_handoff(&vtc, &delegated).await;
    let unknown = show(&vtc, &Party::new(), "AAAAAAAAAAAAAAAAAAAAAA").await;
    assert_eq!(error_code(&unknown), Some(NOT_FOUND), "{unknown}");

    // Someone who saw the link, with a key of their own — in either version.
    for show_type in [SHOW, SHOW_V0_1] {
        let onlooker = show_as(&vtc, show_type, &Party::new(), &handle).await;
        assert_eq!(error_code(&onlooker), Some(NOT_FOUND), "{onlooker}");
        assert_eq!(
            onlooker["payload"]["message"], unknown["payload"]["message"],
            "the same refusal as an unknown handle"
        );
        assert!(onlooker["payload"].get("details").is_none(), "{onlooker}");
    }
    // The delegated key that made the link, which acts for the subject.
    let assistant = show(&vtc, &delegated, &handle).await;
    assert_eq!(error_code(&assistant), Some(NOT_FOUND), "{assistant}");
    assert_eq!(
        assistant["payload"]["message"],
        unknown["payload"]["message"]
    );

    // None of them spent it: the subject still reads it, once.
    let shown = show(&vtc, &admin, &handle).await;
    assert!(error_code(&shown).is_none(), "{shown}");
    assert_eq!(payload(&shown)["request"]["payload"], inline);
    let again = show(&vtc, &admin, &handle).await;
    assert_eq!(error_code(&again), Some(NOT_FOUND), "{again}");
}

#[tokio::test]
async fn vti_lnk_126_the_subjects_proof_must_be_made_for_authentication() {
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    let vtc = vtc().await;
    let (admin, _approver, delegated) = delegated_admin(&vtc).await;
    let (handle, _) = refused_with_handoff(&vtc, &delegated).await;

    // The subject's own key, but signing for `assertionMethod`.
    let mut doc = serde_json::to_value(
        vta_sdk::trust_task_sign::build_unsigned(
            SHOW,
            json!({ "handle": handle }),
            &admin.did,
            &vtc_did(&vtc).await,
        )
        .unwrap(),
    )
    .unwrap();
    doc["parentThreadId"] = json!(handle);
    let proof = DataIntegrityProof::sign(
        &doc,
        &admin.secret,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    doc["proof"] = serde_json::to_value(proof).unwrap();
    let (_, refused) = post(&vtc, &doc).await;
    assert_eq!(error_code(&refused), Some(NOT_FOUND), "{refused}");

    // Unspent: the subject's reading for `authentication` still gets it.
    let shown = show(&vtc, &admin, &handle).await;
    assert!(error_code(&shown).is_none(), "{shown}");
}

/// A subject with an Ed25519 and an ML-DSA key signs the reading with both. It
/// is answered when every proof is made for `authentication` and verifies, and
/// any other set spends nothing.
#[tokio::test]
async fn vti_lnk_126_a_subject_that_signs_with_two_keys_reads_its_hand_off() {
    // An approver counts only while the subject's document resolves.
    let mut vtc = TestVtc::builder()
        .with_public_url(RP_ORIGIN)
        .with_audit(true)
        .with_signers(true)
        .with_did_resolver(true)
        .build()
        .await;
    let community = vtc_did(&vtc).await;
    // The keys of a `did:peer`, under a `did:web` whose document the resolver holds.
    let did = "did:web:administrator.example";
    let cache = vtc.state.did_resolver.as_mut().unwrap();
    let mut bundle = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
    let peer = std::mem::replace(&mut bundle.did, did.to_string());
    for secret in &mut bundle.secrets {
        secret.key_id = secret.key_id.replace(&peer, did);
    }
    let document = serde_json::to_string(&cache.resolve(&peer).await.unwrap().doc).unwrap();
    let document = serde_json::from_str(&document.replace(&peer, did)).unwrap();
    cache.add_did_document(did, document).await;
    let key = vta_sdk::did_peer::pq_client_holder_key(&bundle).unwrap();
    seed_role(&vtc, &bundle.did, VtcRole::Admin, &[]).await;
    let (_approver, delegated) = delegate_for(&vtc, &bundle.did).await;
    let (handle, inline) = refused_with_handoff(&vtc, &delegated).await;

    let unsigned = || {
        let mut doc = vta_sdk::trust_task_sign::build_unsigned(
            SHOW,
            json!({ "handle": handle }),
            &bundle.did,
            &community,
        )
        .unwrap();
        doc.parent_thread_id = Some(handle.clone());
        doc
    };
    let signed = || async {
        let mut doc = unsigned();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
            .await
            .unwrap();
        serde_json::to_value(doc).unwrap()
    };

    // Both proofs made as an assertion.
    let mut assertion = serde_json::to_value(unsigned()).unwrap();
    vta_sdk::trust_task_sign::sign_object_for_assertion(&mut assertion, &key)
        .await
        .unwrap();
    let (_, refused) = post(&vtc, &assertion).await;
    assert_eq!(error_code(&refused), Some(NOT_FOUND), "{refused}");

    for i in 0..2 {
        // The same key's proof over another document.
        let mut broken = signed().await;
        broken["proof"][i] = signed().await["proof"][i].clone();
        let mut unknown = signed().await;
        unknown["proof"][i]["cryptosuite"] = json!("made-up-2099");
        // One proof made as an assertion, over the same document.
        let mut mixed = signed().await;
        let mut other = mixed.clone();
        other.as_object_mut().unwrap().remove("proof");
        vta_sdk::trust_task_sign::sign_object_for_assertion(&mut other, &key)
            .await
            .unwrap();
        mixed["proof"][i] = other["proof"][i].clone();
        for bad in [broken, unknown, mixed] {
            let (_, refused) = post(&vtc, &bad).await;
            assert!(error_code(&refused).is_some(), "proof {i}: {refused}");
        }
    }

    // None of them spent it.
    let doc = signed().await;
    assert_eq!(doc["proof"].as_array().map(Vec::len), Some(2));
    let (_, shown) = post(&vtc, &doc).await;
    assert!(error_code(&shown).is_none(), "{shown}");
    assert_eq!(payload(&shown)["request"]["payload"], inline);
}

#[tokio::test]
async fn vti_lnk_126_show_0_1_is_answered_to_the_subject_alone_with_approve_request_0_5() {
    let vtc = vtc().await;
    let (admin, _approver, delegated) = delegated_admin(&vtc).await;
    let (handle, inline) = refused_with_handoff(&vtc, &delegated).await;
    let onlooker = show_as(&vtc, SHOW_V0_1, &Party::new(), &handle).await;
    assert_eq!(error_code(&onlooker), Some(NOT_FOUND), "{onlooker}");
    let shown = show_as(&vtc, SHOW_V0_1, &admin, &handle).await;
    assert!(error_code(&shown).is_none(), "{shown}");
    let request_doc = &payload(&shown)["request"];
    assert_eq!(request_doc["type"], APPROVE_REQUEST_V0_5);
    assert_eq!(request_doc["recipient"], admin.did);
    assert_eq!(request_doc["payload"], inline);
    // Spent across versions: one handle, one read.
    let again = show(&vtc, &admin, &handle).await;
    assert_eq!(error_code(&again), Some(NOT_FOUND), "{again}");
}

/// The hold names approve-response 0.7 and then 0.8 in `expects`, each with
/// the inline request as its `hint` (requests/show 0.2 consumer item 6,
/// approve-response 0.8 consumer item 6a; VTI-KEY-089).
#[tokio::test]
async fn vti_key_089_the_hold_names_approve_response_0_7_then_0_8() {
    let vtc = vtc().await;
    let (_admin, _approver, delegated) = delegated_admin(&vtc).await;
    let member = party_with_role(&vtc, VtcRole::Member, &[]).await;
    let doc = signed_to(
        &delegated,
        &vtc_did(&vtc).await,
        INVITE,
        json!({ "subject": member.did }),
    )
    .await;
    let (_, first) = post(&vtc, &doc).await;
    let details = &first["payload"]["details"];
    let expects = details["expects"].as_array().expect("expects");
    let types: Vec<_> = expects.iter().map(|e| e["typeUri"].clone()).collect();
    assert_eq!(types, [json!(APPROVE), json!(APPROVE_V0_8)], "{details}");
    for entry in expects {
        assert_eq!(entry["hint"], details["stepUpRequest"], "{entry}");
    }
}

/// On the 0.2 path, the subject's wallet answers with approve-response 0.8
/// signed for `authentication` (show 0.2 producer item 5), and the community
/// records it (consumer item 6).
#[tokio::test]
async fn vti_lnk_130_a_0_2_hand_off_is_answered_with_approve_response_0_8_under_authentication() {
    let vtc = vtc().await;
    let (admin, approver, delegated) = delegated_admin(&vtc).await;
    let member = party_with_role(&vtc, VtcRole::Member, &[]).await;
    let doc = signed_to(
        &delegated,
        &vtc_did(&vtc).await,
        INVITE,
        json!({ "subject": member.did }),
    )
    .await;
    let (_, first) = post(&vtc, &doc).await;
    let handle = first["payload"]["details"]["stepUpHandoff"]["handle"]
        .as_str()
        .expect("a hand-off")
        .to_string();
    let shown = show(&vtc, &admin, &handle).await;
    assert!(error_code(&shown).is_none(), "{shown}");
    let request = &payload(&shown)["request"];
    assert_eq!(request["type"], APPROVE_REQUEST);

    let (sent, ack) = approve_as(&vtc, APPROVE_V0_8, &admin, &approver, &request["payload"]).await;
    assert_eq!(sent["proof"]["proofPurpose"], "authentication", "{sent}");
    assert_eq!(payload(&ack)["status"], "recorded", "{ack}");
    let (_, done) = post(&vtc, &doc).await;
    assert!(error_code(&done).is_none(), "{done}");
}

/// On the 0.2 path, a subject at key level 1 (a `did:key`, whose one key is
/// listed under `assertionMethod` too) may answer with approve-response 0.7
/// signed for `assertionMethod` (show 0.2 producer item 5), and the community
/// still records it (consumer item 6).
#[tokio::test]
async fn vti_lnk_130_a_0_2_hand_off_is_answered_with_approve_response_0_7_from_a_level_1_approver()
{
    let vtc = vtc().await;
    let (admin, approver, delegated) = delegated_admin(&vtc).await;
    assert!(admin.did.starts_with("did:key:"), "a level-1 identity");
    let member = party_with_role(&vtc, VtcRole::Member, &[]).await;
    let doc = signed_to(
        &delegated,
        &vtc_did(&vtc).await,
        INVITE,
        json!({ "subject": member.did }),
    )
    .await;
    let (_, first) = post(&vtc, &doc).await;
    let handle = first["payload"]["details"]["stepUpHandoff"]["handle"]
        .as_str()
        .expect("a hand-off")
        .to_string();
    let shown = show(&vtc, &admin, &handle).await;
    assert!(error_code(&shown).is_none(), "{shown}");
    let request = &payload(&shown)["request"];

    let (sent, ack) = approve_as(&vtc, APPROVE, &admin, &approver, &request["payload"]).await;
    assert_eq!(sent["proof"]["proofPurpose"], "assertionMethod", "{sent}");
    assert_eq!(payload(&ack)["status"], "recorded", "{ack}");
    let (_, done) = post(&vtc, &doc).await;
    assert!(error_code(&done).is_none(), "{done}");
}
