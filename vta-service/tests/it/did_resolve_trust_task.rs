//! `vta/dids/resolve/0.1` through the router: an authenticated holder gets a
//! DID Resolution result, and an unauthenticated sender is refused before the
//! handler — an open resolver would be an open proxy (the spec's
//! Authorization section).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use vta_service::test_support::{TestAppContext, build_test_app};
use vti_common::auth::session::{Session, SessionState, now_epoch, store_session};

const DID_KEY: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
const HOLDER_SEED: u8 = 0xD5;

fn envelope(issuer: &str) -> trust_tasks_rs::TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": issuer,
        "recipient": "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD",
        "payload": { "did": DID_KEY },
    }))
    .expect("envelope deserialises")
}

async fn post(router: &axum::Router, doc: &Value, bearer: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri("/trust-tasks")
        .header("content-type", "application/json");
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let resp = router
        .clone()
        .oneshot(
            req.body(Body::from(serde_json::to_vec(doc).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A holder with an ordinary (non-admin) ACL entry and a live session.
async fn holder_token(ctx: &TestAppContext, did: &str) -> String {
    let entry = vti_common::acl::AclEntry::new(did, vti_common::acl::Role::Application, "test")
        .with_contexts(vec!["wallet".into()])
        .with_created_at(1);
    vti_common::acl::store_acl_entry(&ctx.acl_ks, &entry)
        .await
        .expect("seed ACL");
    let session_id = "sess-did-resolve";
    let session = Session {
        session_id: session_id.into(),
        did: did.into(),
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
    };
    store_session(&ctx.sessions_ks, &session).await.unwrap();
    let claims = ctx
        .jwt_keys
        .new_claims(
            did.into(),
            session_id.into(),
            "application".into(),
            vec!["wallet".into()],
            900,
            false,
        )
        .with_jti("test-jti");
    ctx.jwt_keys.encode(&claims).unwrap()
}

#[tokio::test]
async fn an_authenticated_holder_resolves_a_did() {
    let (router, ctx) = build_test_app().await;
    let did = vta_service::test_support::did_for_seed(HOLDER_SEED).0;
    let token = holder_token(&ctx, &did).await;
    let mut typed = envelope(&did);
    vta_service::test_support::sign_as(HOLDER_SEED, &mut typed);
    let doc = serde_json::to_value(&typed).unwrap();

    let (status, v) = post(&router, &doc, Some(&token)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        v["type"],
        format!(
            "{}#response",
            vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1
        )
    );
    assert_eq!(v["payload"]["didDocument"]["id"], DID_KEY, "{v}");
    assert_eq!(
        v["payload"]["didResolutionMetadata"]["contentType"],
        "application/did+json"
    );
}

#[tokio::test]
async fn an_unauthenticated_sender_is_refused() {
    let (router, _ctx) = build_test_app().await;
    let did = vta_service::test_support::did_for_seed(HOLDER_SEED).0;
    let mut typed = envelope(&did);
    vta_service::test_support::sign_as(HOLDER_SEED, &mut typed);
    let doc = serde_json::to_value(&typed).unwrap();

    let (status, v) = post(&router, &doc, None).await;
    assert_ne!(status, StatusCode::OK, "{v}");
    assert!(
        v["payload"].get("didDocument").is_none(),
        "no resolution for an unauthenticated sender: {v}"
    );

    let (status, v) = post(&router, &doc, Some("not-a-token")).await;
    assert_ne!(status, StatusCode::OK, "{v}");
    assert!(v["payload"].get("didDocument").is_none(), "{v}");
}
