use super::*;
use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use trust_tasks_rs::Proof;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, PlanDraft, PlanState, PlanSubject, request_digest,
};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
use vti_common::auth::step_up::get_pending_step_up;

use crate::auth::AuthClaims;
use crate::operations::dids::plans::PlanStore;
use crate::trust_tasks::step_up::handle_approve_response;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.2";
const NEXT_STEP: &str = "https://trusttasks.org/spec/trust-task-next-step/0.1";
const APPROVE_RESPONSE: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";

fn did_key(sk: &SigningKey) -> (String, String) {
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(sk.verifying_key().as_bytes());
    let mb = multibase::encode(Base::Base58Btc, mc);
    (format!("did:key:{mb}"), mb)
}

fn payload() -> Value {
    json!({
        "contextId": "vtc-example",
        "method": "webvh",
        "template": "vtc-host-key-roles",
        "templateVars": { "VTC_URL": "https://vtc.example" },
        "assuranceLevel": 2,
    })
}

fn create_doc(caller: &str) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": CREATE,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": caller,
        "recipient": "did:web:vta.example",
        "payload": payload(),
    }))
    .unwrap()
}

fn draft(caller: &str, subject: PlanSubject) -> PlanDraft {
    PlanDraft {
        type_uri: CREATE.into(),
        subject,
        caller: caller.into(),
        roles: vec![IdentityKeyRole::Attestation, IdentityKeyRole::Update],
        assurance_level: KeyAssuranceLevel::RoleSeparated,
        request_digest: request_digest(CREATE, &payload()).unwrap(),
        base_version_id: None,
        identity_keys: vec![],
        preview: json!({}),
        pending_keys: vec![],
    }
}

fn creation() -> PlanSubject {
    PlanSubject::Creation {
        context_id: "vtc-example".into(),
    }
}

fn auth_for(did: &str) -> AuthClaims {
    AuthClaims {
        did: did.to_string(),
        role: crate::acl::Role::Admin,
        allowed_contexts: vec!["vtc-example".into()],
        session_id: "sess-admin".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec![],
        acr: String::new(),
    }
}

/// A did-signed approve-response by `sk` as `issuer`, for a step-up with no
/// session.
fn answer_doc(sk: &SigningKey, issuer: &str, payload: Value) -> TrustTask<Value> {
    answer_doc_as(sk, issuer, payload, APPROVE_RESPONSE, "assertionMethod")
}

/// [`answer_doc`] at `type_uri`, its proof made for `purpose`.
fn answer_doc_as(
    sk: &SigningKey,
    issuer: &str,
    payload: Value,
    type_uri: &str,
    purpose: &str,
) -> TrustTask<Value> {
    let (_, mb) = did_key(sk);
    let vm = format!("{issuer}#{mb}");
    let mut doc: TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": issuer,
        "recipient": "did:web:vta.example",
        "payload": payload,
    }))
    .unwrap();
    let mut di = DataIntegrityProof::new(
        CryptoSuite::EddsaJcs2022,
        vm,
        purpose.to_string(),
        None,
        Some("2026-05-31T00:00:00Z".to_string()),
        None,
    );
    let input = prepare_sign_input(&doc, &di, CryptoSuite::EddsaJcs2022).unwrap();
    di.proof_value = Some(multibase::encode(
        Base::Base58Btc,
        sk.sign(&input).to_bytes(),
    ));
    doc.proof = Some(
        serde_json::from_value::<Proof>(serde_json::to_value(&di).unwrap())
            .unwrap()
            .into(),
    );
    doc
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).unwrap()
}

/// Hold `plan` for its step-up and return the inline approve-request.
async fn held(state: &AppState, caller: &str, plan: &Plan) -> Value {
    let out = hold_for_step_up(
        state,
        &create_doc(caller),
        plan,
        "Create the identity of vtc.example at level 2",
    )
    .await;
    let b = body(&out);
    assert_eq!(out.status, axum::http::StatusCode::ACCEPTED, "{b}");
    b["payload"]["expects"][0]["hint"].clone()
}

/// `vta/dids/create/1.2`, *A step-up hold is a next step*, item 2: a request
/// with no `previewId` that policy holds is answered with a next step that
/// names the task itself, its hint the dry run's response — never an error.
#[tokio::test]
async fn create_1_2_a_request_without_a_preview_is_held_with_the_preview() {
    let doc = create_doc("did:key:z6MkCaller");
    let response = json!({ "did": "did:webvh:pending", "outcome": "preview", "preview": { "previewId": "pv_0123456789abcdef" } });
    let out = hold_with_preview(&doc, response.clone());
    assert_eq!(out.status, axum::http::StatusCode::ACCEPTED);
    let b = body(&out);
    assert_eq!(b["type"], NEXT_STEP);
    assert_eq!(b["payload"]["continuation"], "proceed");
    let expects = b["payload"]["expects"].as_array().unwrap();
    assert_eq!(expects.len(), 1);
    assert_eq!(expects[0]["typeUri"], CREATE);
    assert_eq!(expects[0]["hint"], response);
    assert_eq!(b["payload"]["inResponseTo"]["id"], json!(doc.id));
}

/// `vta/dids/create/1.2` item 1 and CONVENTIONS §6.2: a request whose plan
/// needs a step-up is answered with a next step naming `approve-response/0.7`,
/// its hint an `approve-request/0.6` payload bound to the plan — `boundTo` the
/// task type and `previewId` salted with the challenge, and no `sessionId`.
#[tokio::test]
async fn create_1_2_a_plan_is_held_for_a_step_up_bound_to_it() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let caller = did_key(&SigningKey::from_bytes(&[81u8; 32])).0;
    let plan = PlanStore::new(&state.dids_plans_ks)
        .preview(
            draft(&caller, creation()),
            affinidi_time::unix_seconds(crate::clock::now()),
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let out = hold_for_step_up(&state, &create_doc(&caller), &plan, "Create vtc.example").await;
    let b = body(&out);
    assert_eq!(b["type"], NEXT_STEP, "{b}");
    assert_eq!(b["payload"]["continuation"], "resubmit");
    let expects = b["payload"]["expects"].as_array().unwrap();
    // approve-response/0.8 item 6a, VTI-KEY-234: 0.8 beside 0.7, with the same
    // hint, so an approver at key level 2 or 3 can answer the hold.
    assert_eq!(expects.len(), 2, "{b}");
    assert_eq!(expects[0]["typeUri"], APPROVE_RESPONSE);
    assert_eq!(
        expects[1]["typeUri"],
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.8"
    );
    assert_eq!(expects[1]["hint"], expects[0]["hint"]);

    let hint = &expects[0]["hint"];
    #[allow(deprecated)] // the hold issues approve-request 0.6
    vta_sdk::schema_cache::check_payload::<approve_request::Payload>(hint).unwrap();
    assert!(hint.get("sessionId").is_none(), "{hint}");
    assert_eq!(hint["subject"], json!(caller));
    let challenge = hint["challenge"].as_str().unwrap();
    assert_eq!(
        hint["boundTo"],
        json!(step_up_binding(CREATE, &plan.preview_id, challenge).unwrap())
    );
    assert_eq!(hint["webauthn"]["challenge"], json!(challenge));

    let pending = get_pending_step_up(&state.sessions_ks, challenge)
        .await
        .unwrap()
        .unwrap();
    assert!(pending.session_id.is_empty(), "sessionless");
    assert_eq!(
        pending.bound_to.as_deref(),
        Some(format!("{PLAN_BINDING}{}", plan.preview_id).as_str())
    );
}

/// VTI-KEY-180, CONVENTIONS §6.2: the approver's answer marks the plan it was
/// bound to — acknowledged `recorded` with the `boundTo` it was shown — and
/// raises no session.
#[tokio::test]
async fn vti_key_180_an_approval_marks_the_plan_and_elevates_no_session() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let sk = SigningKey::from_bytes(&[82u8; 32]);
    let caller = did_key(&sk).0;
    let session = vti_common::auth::session::Session {
        session_id: "sess-admin".into(),
        did: caller.clone(),
        challenge: String::new(),
        state: vti_common::auth::session::SessionState::Authenticated,
        created_at: crate::auth::session::now_epoch(),
        last_seen: crate::auth::session::now_epoch(),
        refresh_token: None,
        refresh_expires_at: None,
        tee_attested: false,
        amr: vec!["did".into()],
        acr: "aal1".into(),
        acr_expires_at: None,
        token_id: None,
        session_pubkey_b58btc: None,
        not_after: None,
    };
    vti_common::auth::session::store_session(&state.sessions_ks, &session)
        .await
        .unwrap();
    let plans = PlanStore::new(&state.dids_plans_ks);
    let plan = plans
        .preview(
            draft(&caller, creation()),
            affinidi_time::unix_seconds(crate::clock::now()),
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let hint = held(&state, &caller, &plan).await;
    let challenge = hint["challenge"].as_str().unwrap().to_string();

    let doc = answer_doc(
        &sk,
        &caller,
        json!({ "subject": caller, "challenge": challenge, "decision": "approved" }),
    );
    let out = handle_approve_response(&state, &auth_for(&caller), doc).await;
    let b = body(&out);
    assert_eq!(b["payload"]["status"], "recorded", "{b}");
    assert_eq!(b["payload"]["boundTo"], hint["boundTo"]);

    assert!(
        plans
            .get(&plan.preview_id)
            .await
            .unwrap()
            .unwrap()
            .is_approved()
    );
    let after = vti_common::auth::session::get_session(&state.sessions_ks, "sess-admin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.acr, "aal1", "a bound step-up elevates nothing");
}

/// `vta/dids/create/1.2` item 3: a declined step-up ends the hold — the plan
/// is marked declined, and the approver is told nothing was approved.
#[tokio::test]
async fn create_1_2_a_declined_step_up_marks_the_plan_declined() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let sk = SigningKey::from_bytes(&[83u8; 32]);
    let caller = did_key(&sk).0;
    let plans = PlanStore::new(&state.dids_plans_ks);
    let plan = plans
        .preview(
            draft(&caller, creation()),
            affinidi_time::unix_seconds(crate::clock::now()),
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let hint = held(&state, &caller, &plan).await;
    let doc = answer_doc(
        &sk,
        &caller,
        json!({
            "subject": caller,
            "challenge": hint["challenge"],
            "decision": "denied",
            "deniedReason": "not what I asked for",
        }),
    );
    let out = handle_approve_response(&state, &auth_for(&caller), doc).await;
    let b = body(&out);
    assert_eq!(b["payload"]["status"], "rejected", "{b}");
    assert!(matches!(
        plans.get(&plan.preview_id).await.unwrap().unwrap().state,
        PlanState::Declined { .. }
    ));
}

/// VTI-KEY-180 (adversarial): an approval that arrives after its plan was
/// replaced authorizes nothing — neither the replaced plan nor the new one —
/// and the approver is told so.
#[tokio::test]
async fn vti_key_180_an_approval_for_a_replaced_plan_authorizes_nothing() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let sk = SigningKey::from_bytes(&[84u8; 32]);
    let caller = did_key(&sk).0;
    let plans = PlanStore::new(&state.dids_plans_ks);
    let now = affinidi_time::unix_seconds(crate::clock::now());
    let first = plans
        .preview(draft(&caller, creation()), now, DEFAULT_PLAN_TTL_SECS)
        .await
        .unwrap();
    let hint = held(&state, &caller, &first).await;
    let second = plans
        .preview(draft(&caller, creation()), now, DEFAULT_PLAN_TTL_SECS)
        .await
        .unwrap();

    let doc = answer_doc(
        &sk,
        &caller,
        json!({ "subject": caller, "challenge": hint["challenge"], "decision": "approved" }),
    );
    let out = handle_approve_response(&state, &auth_for(&caller), doc).await;
    assert_eq!(body(&out)["payload"]["status"], "rejected");
    assert!(
        !plans
            .get(&second.preview_id)
            .await
            .unwrap()
            .unwrap()
            .is_approved()
    );
    assert!(matches!(
        plans.get(&first.preview_id).await.unwrap().unwrap().state,
        PlanState::Aborted { .. }
    ));
}

/// CONVENTIONS §6.2 (adversarial): a step-up bound to something else — a
/// persona disclosure naming the same id, or no operation at all — never marks
/// a plan. Only a step-up minted for the plan does.
#[tokio::test]
async fn conventions_6_2_only_a_step_up_bound_to_the_plan_marks_it() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let sk = SigningKey::from_bytes(&[85u8; 32]);
    let caller = did_key(&sk).0;
    let plans = PlanStore::new(&state.dids_plans_ks);
    let plan = plans
        .preview(
            draft(&caller, creation()),
            affinidi_time::unix_seconds(crate::clock::now()),
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    for bound_to in [Some(plan.preview_id.clone()), None] {
        let challenge = fresh_challenge();
        let mut pending = new_pending_step_up(
            challenge.clone(),
            "",
            &caller,
            &caller,
            false,
            STEP_UP_TARGET_ACR,
            vec!["did-signed".into()],
            STEP_UP_TTL_SECS,
        );
        pending.bound_to = bound_to;
        store_pending_step_up(&state.sessions_ks, &pending)
            .await
            .unwrap();
        let doc = answer_doc(
            &sk,
            &caller,
            json!({ "subject": caller, "challenge": challenge, "decision": "approved" }),
        );
        handle_approve_response(&state, &auth_for(&caller), doc).await;
        assert!(
            !plans
                .get(&plan.preview_id)
                .await
                .unwrap()
                .unwrap()
                .is_approved()
        );
    }
}

/// CONVENTIONS §6.3 item 2: the identity being changed may not approve its
/// own change, so it is not offered a step-up it could never satisfy.
#[tokio::test]
async fn conventions_6_3_the_identity_itself_is_not_offered_a_step_up() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let caller = did_key(&SigningKey::from_bytes(&[86u8; 32])).0;
    let plan = PlanStore::new(&state.dids_plans_ks)
        .preview(
            draft(
                &caller,
                PlanSubject::Identity {
                    did: caller.clone(),
                },
            ),
            affinidi_time::unix_seconds(crate::clock::now()),
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let out = hold_for_step_up(&state, &create_doc(&caller), &plan, "Rotate").await;
    let b = body(&out);
    assert_ne!(b["type"], NEXT_STEP, "{b}");
    assert!(b.to_string().contains("permissionDenied"), "{b}");
}

/// #3281 review, L2: words that do not fit even shortened are never cut —
/// a cut could drop the clause the approver consents to. `fit_reason` returns
/// them whole, and the hold refuses them (`internalError`): fail closed.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn a_reason_that_never_fits_is_refused_never_cut() {
    use crate::trust_tasks::dids_step_up::{REASON_MAX_CHARS, fit_reason};
    let fixed = "x".repeat(REASON_MAX_CHARS + 10);
    let words = fit_reason(Some("1-QmBase"), |f| {
        format!("{fixed} {}", f.id("did:webvh:a"))
    });
    assert!(words.chars().count() > REASON_MAX_CHARS);
    assert!(words.ends_with("did:webvh:a"), "returned whole: {words}");

    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let caller = did_key(&SigningKey::from_bytes(&[87u8; 32])).0;
    let plan = PlanStore::new(&state.dids_plans_ks)
        .preview(
            draft(&caller, creation()),
            affinidi_time::unix_seconds(crate::clock::now()),
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let b = body(&hold_for_step_up(&state, &create_doc(&caller), &plan, &words).await);
    assert_ne!(b["type"], NEXT_STEP, "{b}");
    assert!(b.to_string().contains("internalError"), "{b}");
}

/// #3281 review, nit: the base version id is kept through the first elision,
/// so a medium-length DID still names the version the change is made over.
#[cfg(feature = "webvh")]
#[test]
fn the_base_version_survives_the_first_elision() {
    use crate::trust_tasks::dids_step_up::{REASON_MAX_CHARS, fit_reason};
    let did = format!("did:webvh:{}", "q".repeat(300));
    let words = fit_reason(Some("7-QmBaseVersion"), |f| {
        let mut s = format!("Revoke a key of {} for compromise", f.id(&did));
        if let Some(base) = f.base() {
            s.push_str(&format!(" over version {base}"));
        }
        if !f.terse() {
            s.push_str(&format!(" {}", "detail ".repeat(30)));
        }
        s
    });
    assert!(words.chars().count() <= REASON_MAX_CHARS, "{words}");
    assert!(words.contains("7-QmBaseVersion"), "{words}");
}

/// VTI-KEY-089, VTI-KEY-234: approve-response 0.8 — what an approver at key
/// level 2 or 3 signs, with its `operational` key for `authentication` —
/// answers the same hold as 0.7. Signed for `assertionMethod`, 0.7's
/// relationship, it is refused and the plan stays unapproved.
#[tokio::test]
async fn vti_key_234_approve_response_0_8_signed_for_authentication_answers_the_hold() {
    const APPROVE_RESPONSE_0_8: &str =
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.8";
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let sk = SigningKey::from_bytes(&[91u8; 32]);
    let caller = did_key(&sk).0;
    let plans = PlanStore::new(&state.dids_plans_ks);
    let plan = plans
        .preview(
            draft(&caller, creation()),
            affinidi_time::unix_seconds(crate::clock::now()),
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let hint = held(&state, &caller, &plan).await;
    let challenge = hint["challenge"].as_str().unwrap().to_string();
    let answer = json!({ "subject": caller, "challenge": challenge, "decision": "approved" });

    let wrong = answer_doc_as(
        &sk,
        &caller,
        answer.clone(),
        APPROVE_RESPONSE_0_8,
        "assertionMethod",
    );
    let out = handle_approve_response(&state, &auth_for(&caller), wrong).await;
    assert_ne!(
        body(&out)["payload"]["status"],
        "recorded",
        "{}",
        body(&out)
    );
    assert!(
        !plans
            .get(&plan.preview_id)
            .await
            .unwrap()
            .unwrap()
            .is_approved()
    );

    let doc = answer_doc_as(&sk, &caller, answer, APPROVE_RESPONSE_0_8, "authentication");
    let out = handle_approve_response(&state, &auth_for(&caller), doc).await;
    let b = body(&out);
    assert_eq!(b["payload"]["status"], "recorded", "{b}");
    assert_eq!(b["payload"]["boundTo"], hint["boundTo"]);
    assert!(
        plans
            .get(&plan.preview_id)
            .await
            .unwrap()
            .unwrap()
            .is_approved()
    );
}
