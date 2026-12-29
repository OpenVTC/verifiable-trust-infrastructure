//! An access control entry's own step-up requirement (`stepUp.require`),
//! end to end over HTTPS (VTI-ACL-002, VTI-CTX-036).
//!
//! With no approval rule and `[policy] enforcement` off, an entry requiring
//! `self` is refused on `/trust-tasks` with `auth:step_up_required` and the
//! VTA-signed approve-request; the subject answers it with a did-signed
//! `auth/step-up/approve-response`, and the same request then runs. The
//! passkey-VM REST routes, which never reach the Trust Task gate, refuse the
//! same way.
//!
//! Before this, the requirement was stored, echoed on every read, and read by
//! nothing: #914 retired the floor that used to carry it. A write may set
//! `self` again (`acl/grant/0.3`, `acl/update/0.3`), and `null` clears it;
//! `delegated` and `delegated-any` stay refused on write (VTI-APV-005).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_data_integrity::{DataIntegrityProof, prepare_sign_input};
use ed25519_dalek::{Signer, SigningKey};
use multibase::Base;
use trust_tasks_rs::{Proof, TrustTask};

use vta_service::test_support::{TestAppContext, build_provisionable_test_app};
use vti_common::acl::{get_acl_entry, store_acl_entry};
use vti_common::auth::session::{Session, SessionState, now_epoch, store_session};
use vti_common::auth::step_up::StepUpMode;

/// A task an admin may run with nothing seeded, and no rule names.
const TASK: &str = vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_1;

fn did_key(sk: &SigningKey) -> (String, String) {
    let pk = sk.verifying_key();
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(pk.as_bytes());
    let mb = multibase::encode(Base::Base58Btc, mc);
    (format!("did:key:{mb}"), mb)
}

/// An admin whose entry requires `self` step-up, with an aal1 bearer session.
async fn subject_requiring_step_up(
    ctx: &TestAppContext,
    seed: u8,
    session_id: &str,
) -> (SigningKey, String, String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let (did, _) = did_key(&sk);
    ctx.ensure_acl_entry(&did, "admin", vec![]).await;
    let mut entry = get_acl_entry(&ctx.acl_ks, &did).await.unwrap().unwrap();
    // Stored directly, as an entry from before #914 or a restored backup
    // carries it — exactly the entries that were left ungated. The tests below
    // write it through `acl/grant/0.3` and `acl/update/0.3`.
    entry.step_up_require = Some(StepUpMode::SelfApprove);
    store_acl_entry(&ctx.acl_ks, &entry).await.unwrap();
    let token = session_token(ctx, &did, session_id).await;
    (sk, did, token)
}

/// An aal1 bearer session for `did`, as an admin.
async fn session_token(ctx: &TestAppContext, did: &str, session_id: &str) -> String {
    store_session(
        &ctx.sessions_ks,
        &Session {
            session_id: session_id.into(),
            did: did.to_string(),
            challenge: String::new(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: Some(now_epoch() + 86_400),
            tee_attested: false,
            amr: vec!["did".into()],
            acr: "aal1".into(),
            acr_expires_at: None,
            token_id: Some("test-jti".into()),
            session_pubkey_b58btc: None,
            not_after: None,
        },
    )
    .await
    .unwrap();
    let claims = ctx
        .jwt_keys
        .new_claims(
            did.to_string(),
            session_id.into(),
            "admin".into(),
            vec![],
            900,
            false,
        )
        .with_jti("test-jti");
    ctx.jwt_keys.encode(&claims).unwrap()
}

async fn send(router: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn post_task(
    router: &axum::Router,
    token: &str,
    vta_did: &str,
    issuer: &str,
    type_uri: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": issuer,
        "recipient": vta_did,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    });
    post_doc(router, token, &doc).await
}

async fn post_doc(router: &axum::Router, token: &str, doc: &Value) -> (StatusCode, Value) {
    send(
        router,
        Request::builder()
            .method("POST")
            .uri("/trust-tasks")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(doc).unwrap()))
            .unwrap(),
    )
    .await
}

fn is_success_response(body: &Value, type_uri: &str) -> bool {
    body["type"] == format!("{type_uri}#response")
}

/// The did-signed approve-response answering `approve_request`.
fn answer(sk: &SigningKey, did: &str, vta_did: &str, approve_request: &Value) -> Value {
    let (_, mb) = did_key(sk);
    let doc_json = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": did,
        "recipient": vta_did,
        "payload": {
            "subject": did,
            "sessionId": approve_request["payload"]["sessionId"],
            "challenge": approve_request["payload"]["challenge"],
            "decision": "approved",
            "grantedAcr": "aal2",
        },
    });
    let mut doc: TrustTask<Value> = serde_json::from_value(doc_json).unwrap();
    let mut di = DataIntegrityProof::new(
        CryptoSuite::EddsaJcs2022,
        format!("{did}#{mb}"),
        "assertionMethod".to_string(),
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
    serde_json::to_value(&doc).unwrap()
}

#[tokio::test]
async fn vti_acl_002_an_entry_requiring_step_up_acts_only_after_satisfying_it() {
    let (router, ctx) = build_provisionable_test_app().await;
    assert!(
        !ctx.config.read().await.policy.enforcement,
        "no approval rule may be what refuses this"
    );
    let (sk, did, token) = subject_requiring_step_up(&ctx, 61, "sess-entry-step-up").await;

    // 1. Refused, with the approve-request to answer.
    let (status, body) = post_task(&router, &token, &ctx.vta_did, &did, TASK, json!({})).await;
    assert!(
        !is_success_response(&body, TASK),
        "an entry requiring step-up acted without it: {status} {body}"
    );
    let payload = body.get("payload").unwrap_or(&body);
    assert_eq!(payload["code"], "taskFailed", "{body}");
    assert!(
        body.to_string().contains("auth:step_up_required"),
        "the refusal does not say a step-up is what is missing: {body}"
    );
    let approve_request = payload["details"]["approveRequest"].clone();
    assert_eq!(approve_request["recipient"], did.as_str(), "{body}");
    assert_eq!(
        approve_request["payload"]["sessionId"], "sess-entry-step-up",
        "{body}"
    );

    // 2. The subject answers it.
    let (status, ack) = post_doc(
        &router,
        &token,
        &answer(&sk, &did, &ctx.vta_did, &approve_request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    assert_eq!(ack["payload"]["status"], "elevated", "{ack}");

    // 3. The same request now runs.
    let (status, body) = post_task(&router, &token, &ctx.vta_did, &did, TASK, json!({})).await;
    assert!(
        is_success_response(&body, TASK),
        "a satisfied step-up was not honoured: {status} {body}"
    );
}

#[cfg(feature = "webvh")]
#[tokio::test]
async fn vti_acl_002_the_passkey_vm_rest_routes_apply_the_entry_step_up() {
    let (router, ctx) = build_provisionable_test_app().await;
    let (sk, did, token) = subject_requiring_step_up(&ctx, 62, "sess-entry-step-up-rest").await;
    let list = || {
        Request::builder()
            .method("GET")
            .uri(format!("/did/verification-methods/passkey?did={did}"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    };

    let (status, body) = send(&router, list()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "auth:step_up_required", "{body}");
    let approve_request = body["approveRequest"].clone();
    assert_eq!(approve_request["recipient"], did.as_str(), "{body}");

    let (status, ack) = post_doc(
        &router,
        &token,
        &answer(&sk, &did, &ctx.vta_did, &approve_request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ack}");

    // Past the step-up: whatever the operation answers, it is not a step-up.
    let (_, body) = send(&router, list()).await;
    assert_ne!(body["error"], "auth:step_up_required", "{body}");
}

/// A super-admin writer with no step-up requirement of its own.
struct Writer {
    seed: u8,
    did: String,
    token: String,
}

async fn writer(ctx: &TestAppContext, seed: u8, session_id: &str) -> Writer {
    let (did, _) = vta_service::test_support::did_for_seed(seed);
    ctx.ensure_acl_entry(&did, "admin", vec![]).await;
    let token = session_token(ctx, &did, session_id).await;
    Writer { seed, did, token }
}

/// An ACL write, signed by the writer: `acl/*` writes require a proof.
async fn write(
    router: &axum::Router,
    ctx: &TestAppContext,
    w: &Writer,
    type_uri: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let mut doc: TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": w.did,
        "recipient": ctx.vta_did,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    }))
    .unwrap();
    vta_service::test_support::sign_as(w.seed, &mut doc);
    post_doc(router, &w.token, &serde_json::to_value(&doc).unwrap()).await
}

fn grant_payload(subject: &str, require: Value) -> Value {
    json!({
        "entry": {
            "purposes": {"scope": "any"},
            "subject": subject,
            "role": "admin",
            "act": {"scope": "all"},
            "keys": {"scope": "all"},
            "capabilities": {"scope": "ceiling"},
            "stepUp": {"require": require},
        }
    })
}

/// Refused with `auth:step_up_required` until answered, then runs.
async fn assert_gated_until_stepped_up(
    router: &axum::Router,
    ctx: &TestAppContext,
    sk: &SigningKey,
    did: &str,
    token: &str,
) {
    let (status, body) = post_task(router, token, &ctx.vta_did, did, TASK, json!({})).await;
    assert!(
        !is_success_response(&body, TASK),
        "an entry written with `self` acted without a step-up: {status} {body}"
    );
    assert!(
        body.to_string().contains("auth:step_up_required"),
        "the refusal does not say a step-up is what is missing: {body}"
    );
    let payload = body.get("payload").unwrap_or(&body);
    let approve_request = payload["details"]["approveRequest"].clone();
    let (status, ack) = post_doc(
        router,
        token,
        &answer(sk, did, &ctx.vta_did, &approve_request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    let (status, body) = post_task(router, token, &ctx.vta_did, did, TASK, json!({})).await;
    assert!(
        is_success_response(&body, TASK),
        "a satisfied step-up was not honoured: {status} {body}"
    );
}

/// `acl/grant/0.3` with `stepUp.require: "self"` stores the requirement, and
/// the subject is then gated by it (VTI-ACL-002, VTI-CTX-036).
#[tokio::test]
async fn vti_acl_002_a_grant_may_write_self_and_it_is_enforced() {
    let (router, ctx) = build_provisionable_test_app().await;
    let admin = writer(&ctx, 70, "sess-writer-grant").await;
    let sk = SigningKey::from_bytes(&[71; 32]);
    let (did, _) = did_key(&sk);

    let grant = vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3;
    let (status, body) = write(
        &router,
        &ctx,
        &admin,
        grant,
        grant_payload(&did, json!("self")),
    )
    .await;
    assert!(is_success_response(&body, grant), "grant: {status} {body}");
    assert_eq!(
        body["payload"]["entry"]["stepUp"]["require"], "self",
        "{body}"
    );
    let entry = get_acl_entry(&ctx.acl_ks, &did).await.unwrap().unwrap();
    assert_eq!(entry.step_up_require, Some(StepUpMode::SelfApprove));

    let token = session_token(&ctx, &did, "sess-granted-self").await;
    assert_gated_until_stepped_up(&router, &ctx, &sk, &did, &token).await;
}

/// `acl/update/0.3` sets `self` on an entry that had none — enforced from the
/// subject's next request — and `null` clears it again.
#[tokio::test]
async fn vti_acl_002_an_update_may_write_self_and_null_clears_it() {
    let (router, ctx) = build_provisionable_test_app().await;
    let admin = writer(&ctx, 72, "sess-writer-update").await;
    let sk = SigningKey::from_bytes(&[73; 32]);
    let (did, _) = did_key(&sk);
    ctx.ensure_acl_entry(&did, "admin", vec![]).await;
    let token = session_token(&ctx, &did, "sess-updated-self").await;

    // No requirement yet: the subject acts.
    let (status, body) = post_task(&router, &token, &ctx.vta_did, &did, TASK, json!({})).await;
    assert!(is_success_response(&body, TASK), "{status} {body}");

    let update = vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3;
    let (status, body) = write(
        &router,
        &ctx,
        &admin,
        update,
        json!({ "subject": did, "stepUp": { "require": "self" } }),
    )
    .await;
    assert!(
        is_success_response(&body, update),
        "update: {status} {body}"
    );
    assert_eq!(
        get_acl_entry(&ctx.acl_ks, &did)
            .await
            .unwrap()
            .unwrap()
            .step_up_require,
        Some(StepUpMode::SelfApprove)
    );
    assert_gated_until_stepped_up(&router, &ctx, &sk, &did, &token).await;

    let (status, body) = write(
        &router,
        &ctx,
        &admin,
        update,
        json!({ "subject": did, "stepUp": { "require": null } }),
    )
    .await;
    assert!(is_success_response(&body, update), "clear: {status} {body}");
    assert_eq!(
        get_acl_entry(&ctx.acl_ks, &did)
            .await
            .unwrap()
            .unwrap()
            .step_up_require,
        None,
        "`stepUp.require: null` must clear the requirement"
    );
}

/// `delegated` is refused by the handler, with the replacement named;
/// `delegated-any` is not in the 0.3 schema's enum, so the schema refuses it
/// first.
fn refused_as_delegated(body: &Value) -> bool {
    let text = body.to_string();
    text.contains("not accepted on a new write") || text.contains("is not one of")
}

/// `delegated` and `delegated-any` stay refused on every write (VTI-APV-005):
/// a stored one would refuse every request the subject sends.
#[tokio::test]
async fn vti_apv_005_a_delegated_step_up_is_refused_on_write() {
    let (router, ctx) = build_provisionable_test_app().await;
    let admin = writer(&ctx, 74, "sess-writer-delegated").await;
    let existing = did_key(&SigningKey::from_bytes(&[75; 32])).0;
    ctx.ensure_acl_entry(&existing, "admin", vec![]).await;

    for mode in ["delegated", "delegated-any"] {
        let fresh = did_key(&SigningKey::from_bytes(&[76 + mode.len() as u8; 32])).0;
        let grant = vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3;
        let (_, body) = write(
            &router,
            &ctx,
            &admin,
            grant,
            grant_payload(&fresh, json!(mode)),
        )
        .await;
        assert!(!is_success_response(&body, grant), "grant {mode}: {body}");
        assert!(refused_as_delegated(&body), "grant {mode}: {body}");
        assert!(
            get_acl_entry(&ctx.acl_ks, &fresh).await.unwrap().is_none(),
            "a refused grant wrote an entry"
        );

        let update = vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3;
        let (_, body) = write(
            &router,
            &ctx,
            &admin,
            update,
            json!({ "subject": existing, "stepUp": { "require": mode } }),
        )
        .await;
        assert!(!is_success_response(&body, update), "update {mode}: {body}");
        assert!(refused_as_delegated(&body), "update {mode}: {body}");
        assert_eq!(
            get_acl_entry(&ctx.acl_ks, &existing)
                .await
                .unwrap()
                .unwrap()
                .step_up_require,
            None,
            "a refused update changed the entry"
        );
    }
}
