//! Integration test for the **jti pin** — an access token authenticates only
//! while its `jti` matches the session's `token_id`. Minting a fresh token
//! rotates `token_id`, so every previously-issued token for the same session is
//! superseded. This is the mechanism that keeps a session revocable even when
//! its `session_id` does not rotate. A session with no `token_id` issued no
//! token — a DIDComm or TSP session is one — so no token authenticates as it.
//!
//! Exercises the real `AuthClaims` extractor through the trust-task dispatcher.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use vta_service::test_support::{TestAppContext, build_test_app};
use vti_common::auth::session::{Session, SessionState, now_epoch, store_session};

async fn seed_admin_acl(ctx: &TestAppContext, did: &str) {
    let entry = vti_common::acl::AclEntry::new(did, vti_common::acl::Role::Admin, "test")
        .with_created_at(1);
    vti_common::acl::store_acl_entry(&ctx.acl_ks, &entry)
        .await
        .expect("seed admin ACL");
}

async fn seed_session(ctx: &TestAppContext, session_id: &str, did: &str, token_id: Option<&str>) {
    let session = Session {
        session_id: session_id.into(),
        did: did.into(),
        challenge: String::new(),
        state: SessionState::Authenticated,
        created_at: now_epoch(),
        last_seen: now_epoch(),
        refresh_token: Some(format!("rt-{session_id}")),
        refresh_expires_at: Some(now_epoch() + 86_400),
        tee_attested: false,
        amr: vec!["did".into()],
        acr: "aal1".into(),
        acr_expires_at: None,
        token_id: token_id.map(str::to_string),
        session_pubkey_b58btc: None,
        not_after: None,
    };
    store_session(&ctx.sessions_ks, &session).await.unwrap();
}

/// A `whoami` request bearing `did`/`session_id`/`jti`; returns the HTTP status
/// the extractor + dispatcher produced.
async fn whoami_status(
    ctx: &TestAppContext,
    router: &axum::Router,
    did: &str,
    session_id: &str,
    jti: &str,
) -> StatusCode {
    let claims = ctx
        .jwt_keys
        .new_claims(
            did.into(),
            session_id.into(),
            "admin".into(),
            vec![],
            900,
            false,
        )
        .with_jti(jti);
    let token = ctx.jwt_keys.encode(&claims).unwrap();
    // `auth/whoami/0.1` declares `proof` REQUIRED, and the seed is what ties the
    // `issuer` to a key that can produce one — item 6 rejects a document whose
    // issuer disagrees with the identity its token authenticates.
    let seed = seed_for(did);
    let mut typed: trust_tasks_rs::TrustTask<serde_json::Value> =
        serde_json::from_value(serde_json::json!({
            // A fresh id per call. These are distinct requests, not replays, and
            // SPEC §7.2 item 11 keys the duplicate-execution record on the document
            // `id` **alone** — "transport request identifiers, transport message
            // identifiers, and execution handles MUST NOT substitute". Reusing one
            // literal across calls worked only while this service keyed on
            // `(actor, id)`, which is the deviation the `ReplayGuard` adoption
            // closed; a real producer mints a fresh id per request anyway.
            "id": format!("urn:uuid:jti-pin-itest-{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/auth/whoami/0.1",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "issuer": did,
            "recipient": "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD",
            "payload": {},
        }))
        .expect("envelope deserialises");
    vta_service::test_support::sign_as(seed, &mut typed);
    let doc = serde_json::to_value(&typed).expect("envelope serialises");
    let req = Request::builder()
        .method("POST")
        .uri("/trust-tasks")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&doc).unwrap()))
        .unwrap();
    router.clone().oneshot(req).await.unwrap().status()
}

/// The signing seed behind a test DID.
///
/// These tests use two identities and care which one a token names, so the map
/// is explicit rather than derived — a wrong answer here signs as the wrong
/// party and is refused for that instead of for the jti pin under test.
fn seed_for(did: &str) -> u8 {
    for seed in [0x80u8, 0x81] {
        if vta_service::test_support::did_for_seed(seed).0 == did {
            return seed;
        }
    }
    panic!("no signing seed for {did}");
}

#[tokio::test]
async fn matching_jti_authenticates_but_superseded_jti_is_rejected() {
    let (router, ctx) = build_test_app().await;
    let did = &vta_service::test_support::did_for_seed(0x80).0;
    seed_admin_acl(&ctx, did).await;
    seed_session(&ctx, "sess-pin", did, Some("jti-A")).await;

    // Matching jti → authenticated (the route runs).
    let ok = whoami_status(&ctx, &router, did, "sess-pin", "jti-A").await;
    assert_eq!(
        ok,
        StatusCode::OK,
        "token whose jti matches token_id must authenticate"
    );

    // Superseded jti (a token minted before the last rotation) → 401.
    let stale = whoami_status(&ctx, &router, did, "sess-pin", "jti-OLD").await;
    assert_eq!(
        stale,
        StatusCode::UNAUTHORIZED,
        "token whose jti != session.token_id must be rejected as superseded"
    );
}

/// A session that issued no token admits none, whatever `jti` it carries: a
/// row with no pin, and the session a DIDComm or TSP sender has, whose id is
/// the DID.
#[tokio::test]
async fn a_session_that_issued_no_token_admits_none() {
    let (router, ctx) = build_test_app().await;
    let did = &vta_service::test_support::did_for_seed(0x81).0;
    seed_admin_acl(&ctx, did).await;
    seed_session(&ctx, "sess-unpinned", did, None).await;
    vti_common::auth::session::resolve_did_session(&ctx.sessions_ks, did, now_epoch())
        .await
        .unwrap();

    for session_id in [did, "sess-unpinned"] {
        for jti in ["", "whatever"] {
            let status = whoami_status(&ctx, &router, did, session_id, jti).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{session_id} {jti:?}");
        }
    }
}

/// A session stored without a pin recovers by refreshing: the token it is
/// issued then is pinned, and authenticates.
#[tokio::test]
async fn a_refresh_gives_an_unpinned_session_a_token_that_works() {
    use http_body_util::BodyExt;
    let (router, ctx) = build_test_app().await;
    let did = &vta_service::test_support::did_for_seed(0x80).0;
    seed_admin_acl(&ctx, did).await;
    seed_session(&ctx, "sess-old", did, None).await;
    vti_common::auth::session::store_refresh_index(&ctx.sessions_ks, "rt-sess-old", "sess-old")
        .await
        .unwrap();

    let doc = serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/auth/refresh/0.2",
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": did,
        "recipient": "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD",
        "payload": { "refreshToken": "rt-sess-old" },
    });
    let req = Request::builder()
        .method("POST")
        .uri("/trust-tasks")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.9")
        .body(Body::from(doc.to_string()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let token = body["payload"]["tokens"]["accessToken"].as_str().unwrap();

    let claims = ctx.jwt_keys.decode(token).unwrap();
    let status = whoami_status(&ctx, &router, did, &claims.session_id, &claims.jti).await;
    assert_eq!(status, StatusCode::OK);
}

/// A token authenticates only as its session's own subject, whatever else in
/// it matches: here both identities hold an entry, and the token carries the
/// session's id and current `jti`.
#[tokio::test]
async fn a_token_naming_a_subject_its_session_does_not_is_refused() {
    let (router, ctx) = build_test_app().await;
    let own = &vta_service::test_support::did_for_seed(0x80).0;
    let other = &vta_service::test_support::did_for_seed(0x81).0;
    seed_admin_acl(&ctx, own).await;
    seed_admin_acl(&ctx, other).await;
    seed_session(&ctx, "sess-own", own, Some("jti-A")).await;

    let same = whoami_status(&ctx, &router, own, "sess-own", "jti-A").await;
    assert_eq!(same, StatusCode::OK);
    let differs = whoami_status(&ctx, &router, other, "sess-own", "jti-A").await;
    assert_eq!(differs, StatusCode::UNAUTHORIZED);
}
