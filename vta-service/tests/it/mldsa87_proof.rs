//! `mldsa87-jcs-2024` Data Integrity proofs from a `did:webvh` signer whose
//! document publishes an ML-DSA-87 Multikey, on `auth/authenticate` and on a
//! signed Trust Task after login — and refused when forged or when the suite
//! is retired by `[crypto]` configuration (VTI-KEY-013).
//!
//! Retirement is process-wide, so every test here holds [`SUITE_POLICY`]: the
//! retirement test cannot then race one that expects the suite accepted.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use affinidi_secrets_resolver::secrets::Secret;

use vta_service::test_support::{TestAppContext, TestAppOptions, build_test_app_with};

/// Serialises the tests that depend on whether `mldsa87-jcs-2024` is retired.
static SUITE_POLICY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SIGNER: &str = "did:webvh:QmMlDsa87SignerScidQmZwdGm4Ux8bPEZ9kXqvTvKDZ:signer.example";
const VTA_RECIPIENT: &str = "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD";

fn vm() -> String {
    format!("{SIGNER}#key-0")
}

fn ml_dsa_87(seed: u8) -> Secret {
    Secret::generate_ml_dsa_87(Some(&vm()), Some(&[seed; 32]))
}

/// The signer's document: one ML-DSA-87 Multikey, for authentication and
/// assertion.
fn signer_document(key: &Secret) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": SIGNER,
        "verificationMethod": [{
            "id": vm(),
            "type": "Multikey",
            "controller": SIGNER,
            "publicKeyMultibase": key.get_public_keymultibase().expect("an ML-DSA-87 Multikey"),
        }],
        "authentication": [vm()],
        "assertionMethod": [vm()],
    })
}

/// A test app whose resolver knows the signer's document, and the signer an
/// admin there.
async fn app(key: &Secret) -> (axum::Router, TestAppContext) {
    let (router, ctx) = build_test_app_with(TestAppOptions {
        preseed_did_docs: vec![(SIGNER.to_string(), signer_document(key))],
        ..Default::default()
    })
    .await;
    ctx.ensure_acl_entry(SIGNER, "admin", vec![]).await;
    (router, ctx)
}

/// Attach a `mldsa87-jcs-2024` proof by `key` over `doc` (without `proof`).
async fn sign(mut doc: Value, key: &Secret, purpose: &str) -> Value {
    // The suite is opt-in: an ML-DSA-87 key has no default one.
    let options = SignOptions::new()
        .with_cryptosuite(CryptoSuite::MlDsa87Jcs2024)
        .with_proof_purpose(purpose);
    let proof = DataIntegrityProof::sign(&doc, key, options)
        .await
        .expect("sign mldsa87-jcs-2024");
    assert_eq!(proof.cryptosuite.to_string(), "mldsa87-jcs-2024");
    doc["proof"] = serde_json::to_value(&proof).unwrap();
    doc
}

fn post(body: &Value, bearer: Option<&str>) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri("/trust-tasks")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.87");
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    req.body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

async fn send(router: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = router.clone().oneshot(req).await.expect("request");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes).to_string()}));
    (status, v)
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// `(session_id, challenge)` from a real `auth/challenge/0.1`.
async fn obtain_challenge(router: &axum::Router) -> (String, String) {
    let doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/auth/challenge/0.1",
        "issuedAt": now(),
        "issuer": SIGNER,
        "recipient": VTA_RECIPIENT,
        "payload": { "subject": SIGNER },
    });
    let (status, body) = send(router, post(&doc, None)).await;
    assert_eq!(status, StatusCode::OK, "challenge must issue: {body}");
    (
        body["payload"]["sessionId"].as_str().unwrap().to_string(),
        body["payload"]["challenge"].as_str().unwrap().to_string(),
    )
}

fn authenticate_doc(challenge: &str, session_id: &str) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/auth/authenticate/0.3",
        "issuedAt": now(),
        "issuer": SIGNER,
        "recipient": VTA_RECIPIENT,
        "payload": { "challenge": challenge, "sessionId": session_id },
    })
}

/// Sign an authenticate document with `key` and post it.
async fn log_in(router: &axum::Router, key: &Secret) -> (StatusCode, Value) {
    let (session_id, challenge) = obtain_challenge(router).await;
    let doc = sign(
        authenticate_doc(&challenge, &session_id),
        key,
        "authentication",
    )
    .await;
    send(router, post(&doc, None)).await
}

async fn no_session(ctx: &TestAppContext) -> bool {
    vti_common::auth::session::get_session(&ctx.sessions_ks, SIGNER)
        .await
        .unwrap()
        .is_none()
}

#[tokio::test]
async fn mldsa87_webvh_signer_logs_in() {
    let _policy = SUITE_POLICY.lock().await;
    let key = ml_dsa_87(0x87);
    let (router, ctx) = app(&key).await;

    let (status, body) = log_in(&router, &key).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "ML-DSA-87 login must succeed: {body}"
    );
    assert_eq!(body["payload"]["session"]["subject"], SIGNER, "{body}");
    assert!(
        body["payload"]["tokens"]["accessToken"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "an access token is issued: {body}"
    );
    assert!(!no_session(&ctx).await, "the session is stored");
}

/// A proof by another ML-DSA-87 key claiming the signer's `#key-0` is
/// refused, with the generic refusal and no session.
#[tokio::test]
async fn mldsa87_forged_proof_is_refused_without_session() {
    let _policy = SUITE_POLICY.lock().await;
    let key = ml_dsa_87(0x87);
    let forger = ml_dsa_87(0x66);
    let (router, ctx) = app(&key).await;

    let (status, body) = log_in(&router, &forger).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body.to_string().contains("proof verification failed"),
        "the generic refusal: {body}"
    );
    assert!(no_session(&ctx).await, "no session for a forged proof");

    // A genuine proof over a document edited after signing fails the same way.
    let (session_id, challenge) = obtain_challenge(&router).await;
    let mut tampered = sign(
        authenticate_doc(&challenge, &session_id),
        &key,
        "authentication",
    )
    .await;
    tampered["issuedAt"] = json!(now());
    tampered["id"] = json!(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
    let (status, body) = send(&router, post(&tampered, None)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(no_session(&ctx).await, "no session for a tampered document");
}

/// Restores the accepted suites when the retirement test ends, pass or fail.
struct Unretire;

impl Drop for Unretire {
    fn drop(&mut self) {
        vta_sdk::data_integrity_suites::retire(&[]).expect("restore the accepted suites");
    }
}

/// VTI-KEY-013: retired by `[crypto] retired_cryptosuites`, a proof that
/// would otherwise log in is refused exactly as a forged one is — the refusal
/// does not say the suite was the reason.
#[tokio::test]
async fn mldsa87_retired_by_config_is_refused_like_a_forgery() {
    let _policy = SUITE_POLICY.lock().await;
    let key = ml_dsa_87(0x87);
    let forger = ml_dsa_87(0x66);
    let (router, ctx) = app(&key).await;
    let (_, forged) = log_in(&router, &forger).await;

    let policy: vti_common::config::CryptoPolicyConfig =
        serde_json::from_value(json!({ "retired_cryptosuites": ["mldsa87-jcs-2024"] }))
            .expect("a [crypto] section");
    policy.apply().expect("mldsa87-jcs-2024 can be retired");
    let _restore = Unretire;

    let (status, body) = log_in(&router, &key).await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(no_session(&ctx).await, "no session under a retired suite");
    // Only `inResponseTo` (the document's own id) may differ.
    let refusal = |v: &Value| {
        let mut p = v["payload"].clone();
        p.as_object_mut().map(|o| o.remove("inResponseTo"));
        p
    };
    assert_eq!(
        refusal(&body),
        refusal(&forged),
        "a retired suite is refused as a forged proof is"
    );
}

/// After an ML-DSA-87 login, a signed Trust Task other than login
/// (`auth/sessions/list/0.1`, `proof` required) is accepted on its
/// `mldsa87-jcs-2024` proof, and refused when the document is edited after
/// signing.
#[tokio::test]
async fn mldsa87_signed_trust_task_is_accepted() {
    let _policy = SUITE_POLICY.lock().await;
    let key = ml_dsa_87(0x87);
    let (router, _ctx) = app(&key).await;
    let (status, body) = log_in(&router, &key).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["payload"]["tokens"]["accessToken"]
        .as_str()
        .expect("an access token")
        .to_string();

    let list = |id: &str| {
        json!({
            "id": id,
            "type": "https://trusttasks.org/spec/auth/sessions/list/0.1",
            "issuedAt": now(),
            "issuer": SIGNER,
            "recipient": VTA_RECIPIENT,
            "payload": {},
        })
    };
    let signed = sign(list("urn:uuid:mldsa87-list-1"), &key, "assertionMethod").await;
    let (status, body) = send(&router, post(&signed, Some(&token))).await;
    assert_eq!(status, StatusCode::OK, "a signed sessions/list: {body}");
    assert!(
        body["payload"]["sessions"]
            .as_array()
            .is_some_and(|s| s.iter().any(|s| s["id"] == SIGNER)),
        "the ML-DSA-87 login's session is listed: {body}"
    );

    let mut tampered = sign(list("urn:uuid:mldsa87-list-2"), &key, "assertionMethod").await;
    tampered["id"] = json!("urn:uuid:mldsa87-list-3");
    let (status, body) = send(&router, post(&tampered, Some(&token))).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "an edited document is refused: {body}"
    );
}
