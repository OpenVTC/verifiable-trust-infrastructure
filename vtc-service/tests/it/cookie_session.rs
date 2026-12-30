//! Cookie-bearing admin session integration tests (Phase 5 M5.2.3
//! + M5.3.1).
//!
//! Covers:
//!
//! - The `vti_common::auth::extractor::AuthClaims` cookie fallback:
//!   a request that carries the `vtc_admin_session` cookie (but no
//!   `Authorization` header) authenticates exactly like a bearer
//!   request would.
//! - Wrong cookie name → 401.
//! - Bearer + cookie both present → bearer wins (documented
//!   precedence per `AuthClaims::from_request_parts`).
//! - The cookie value carrying a foreign-audience JWT is rejected
//!   the same way a bearer foreign-audience JWT is — the cookie
//!   path doesn't widen the audience-isolation invariant
//!   (§9.7 / CLAUDE.md).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use vti_common::auth::extractor::ADMIN_SESSION_COOKIE;
use vti_common::auth::jwt::JwtKeys;
use vti_common::auth::session::{Session, SessionState, now_epoch, store_session};

use vtc_service::acl::{VtcAclEntry, VtcRole, store_acl_entry};
use vtc_service::server::AppState;
use vtc_service::test_support::TestVtc;

const ADMIN_DID: &str = "did:key:z6MkAdminCookie";

use crate::common::session_probe::probe;

struct Fixture {
    router: axum::Router,
    state: AppState,
    jwt_keys: Arc<JwtKeys>,
    // Owns the temp data dir + serves `router`'s state; must outlive them.
    // Held only for Drop (this suite mints tokens via `jwt_keys` directly).
    _vtc: TestVtc,
}

async fn build_fixture() -> Fixture {
    let vtc = TestVtc::builder()
        .vtc_did("did:key:z6MkTestVTC")
        .build()
        .await;
    let state = vtc.state.clone();

    // Insert admin ACL entry so the protected route doesn't 403.
    store_acl_entry(
        &state.acl_ks,
        &VtcAclEntry {
            did: ADMIN_DID.into(),
            role: VtcRole::Admin,
            label: None,
            admin: VtcRole::Admin.implied_authority(),
            delegated_by: None,
            created_at: now_epoch(),
            created_by: "test".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        },
    )
    .await
    .expect("acl insert");

    Fixture {
        router: vtc.router.clone(),
        state,
        jwt_keys: vtc.jwt_keys.clone(),
        _vtc: vtc,
    }
}

/// Mint a session row + JWT for `did:key:z6MkAdminCookie` with
/// admin role. The token is bound to the session ID so the
/// extractor's `get_session` lookup succeeds.
async fn mint_session(fix: &Fixture, audience: &str) -> String {
    let session_id = format!("sess-{}", uuid::Uuid::new_v4());
    store_session(
        &fix.state.sessions_ks,
        &Session {
            session_id: session_id.clone(),
            did: ADMIN_DID.into(),
            challenge: "test".into(),
            state: SessionState::Authenticated,
            created_at: now_epoch(),
            last_seen: now_epoch(),
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: Vec::new(),
            acr: String::new(),
            acr_expires_at: None,
            token_id: Some("test-jti".into()),
            session_pubkey_b58btc: None,
            not_after: None,
        },
    )
    .await
    .expect("store session");

    // For the foreign-audience tests, mint with a different
    // JwtKeys; otherwise reuse the fixture's VTC keys.
    let keys = if audience == "VTC" {
        fix.jwt_keys.clone()
    } else {
        Arc::new(JwtKeys::from_ed25519_bytes(&[0x42u8; 32], audience).unwrap())
    };
    let claims = keys
        .new_claims(
            ADMIN_DID.to_string(),
            session_id,
            "admin".to_string(),
            vec![],
            900,
            false,
        )
        .with_jti("test-jti");
    keys.encode(&claims).expect("encode")
}

async fn request(router: &axum::Router, req: Request<Body>) -> (StatusCode, String) {
    let resp = router.clone().oneshot(req).await.expect("request");
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn admin_cookie_authenticates_protected_route() {
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    let (status, body) = probe(
        &fix._vtc,
        &[("Cookie", format!("{ADMIN_SESSION_COOKIE}={jwt}"))],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "cookie-bearing request must authenticate the admin route: {body}"
    );
    assert_eq!(body["did"], ADMIN_DID);
}

#[tokio::test]
async fn wrong_cookie_name_returns_401() {
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    // Wrong cookie name — the fallback path requires the exact
    // `vtc_admin_session` cookie. A bare `session=<jwt>` value must not
    // authenticate.
    let (status, _) = probe(
        &fix._vtc,
        &[("Cookie", format!("session={jwt}; other=foo"))],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cookie_alongside_other_cookies_authenticates() {
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    // Order + presence of other cookies must not break the session-cookie
    // parser.
    let (status, _) = probe(
        &fix._vtc,
        &[(
            "Cookie",
            format!("csrf=abc123; {ADMIN_SESSION_COOKIE}={jwt}; analytics=enabled"),
        )],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn bearer_takes_precedence_over_cookie() {
    let fix = build_fixture().await;
    // Bearer with a valid VTC token; cookie with an invalid
    // (foreign-audience) token. The extractor must prefer the
    // bearer and authenticate.
    let valid_bearer = mint_session(&fix, "VTC").await;
    let foreign_cookie = mint_session(&fix, "EVIL-AUD").await;
    let (status, _) = probe(
        &fix._vtc,
        &[
            ("Authorization", format!("Bearer {valid_bearer}")),
            ("Cookie", format!("{ADMIN_SESSION_COOKIE}={foreign_cookie}")),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Bearer header takes precedence; cookie ignored when bearer is present"
    );
}

#[tokio::test]
async fn foreign_audience_cookie_rejected() {
    // The cookie path does NOT widen the audience-isolation
    // invariant. A foreign-audience JWT in the
    // `vtc_admin_session` cookie must be rejected at decode
    // time, same as a foreign-audience bearer token would be.
    let fix = build_fixture().await;
    let foreign = mint_session(&fix, "EVIL-AUD").await;
    let (status, _) = probe(
        &fix._vtc,
        &[("Cookie", format!("{ADMIN_SESSION_COOKIE}={foreign}"))],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

// ─── CSRF enforcement through the real router (P3.2) ─────────
//
// These assert that the CSRF layer is actually wired into the
// assembled router the harness builds (it used to be attached only in
// `server.rs`, so CSRF was invisible to integration tests). They also
// pin the cookie-session gate: a mutating *cookie-session* request is
// gated, while bearer and no-cookie requests are not. The mutation is
// sign-out, a cookie-session POST the console really sends.

fn sign_out(headers: &[(&str, String)]) -> Request<Body> {
    let mut req = Request::builder().method("POST").uri("/v1/auth/sign-out");
    for (name, value) in headers {
        req = req.header(*name, value.as_str());
    }
    req.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn cookie_session_mutation_without_csrf_token_is_forbidden() {
    // A cookie session POSTing with neither a same-origin stamp nor a
    // matching csrf double-submit is the genuine CSRF-exposed case.
    // The CSRF layer must reject it with `CsrfFailed` *before* the
    // handler runs.
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    let (status, body) = request(
        &fix.router,
        sign_out(&[("Cookie", format!("{ADMIN_SESSION_COOKIE}={jwt}"))]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "cookie-session POST: {body}");
    assert!(
        body.contains("CsrfFailed"),
        "expected a CSRF rejection, got: {body}"
    );
}

#[tokio::test]
async fn cookie_session_mutation_with_same_origin_passes_csrf() {
    // The same cookie session with a `Sec-Fetch-Site: same-origin`
    // stamp clears CSRF and reaches the handler.
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    let (_status, body) = request(
        &fix.router,
        sign_out(&[
            ("Cookie", format!("{ADMIN_SESSION_COOKIE}={jwt}")),
            ("Sec-Fetch-Site", "same-origin".to_string()),
        ]),
    )
    .await;
    assert!(
        !body.contains("CsrfFailed"),
        "same-origin cookie POST must clear CSRF, got: {body}"
    );
}

#[tokio::test]
async fn bearer_mutation_bypasses_csrf() {
    // A bearer-authenticated POST carries no ambient cookie to forge,
    // so it bypasses CSRF entirely even with no stamp / token — the
    // programmatic-client case the P3.2 exemption fixes.
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    let (_status, body) = request(
        &fix.router,
        sign_out(&[("Authorization", format!("Bearer {jwt}"))]),
    )
    .await;
    assert!(
        !body.contains("CsrfFailed"),
        "bearer POST must bypass CSRF, got: {body}"
    );
}

/// A session that issued no token admits none.
#[tokio::test]
async fn a_session_that_issued_no_token_admits_none() {
    let fix = build_fixture().await;
    let token = mint_session(&fix, "VTC").await;
    let bearer = [("Authorization", format!("Bearer {token}"))];
    let (status, body) = probe(&fix._vtc, &bearer).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let session_id = fix.jwt_keys.decode(&token).unwrap().session_id;
    vti_common::auth::session::update_session_with(&fix.state.sessions_ks, &session_id, |s| {
        s.token_id = None;
        true
    })
    .await
    .unwrap();
    let (status, body) = probe(&fix._vtc, &bearer).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// A token authenticates only as its session's own subject, presented as a
/// bearer or as the cookie.
#[tokio::test]
async fn a_token_naming_a_subject_its_session_does_not_is_refused() {
    let fix = build_fixture().await;
    let own = mint_session(&fix, "VTC").await;
    let mut claims = fix.jwt_keys.decode(&own).expect("decode");
    claims.sub = "did:key:z6MkAnotherSubject".into();
    let differs = fix.jwt_keys.encode(&claims).expect("encode");

    for (token, want) in [(own, StatusCode::OK), (differs, StatusCode::UNAUTHORIZED)] {
        for header in [
            ("Authorization", format!("Bearer {token}")),
            ("Cookie", format!("{ADMIN_SESSION_COOKIE}={token}")),
        ] {
            let name = header.0;
            let (status, body) = probe(&fix._vtc, &[header]).await;
            assert_eq!(status, want, "{name}: {body}");
        }
    }
}

fn tt_error_code(doc: &serde_json::Value) -> &str {
    doc["payload"]["code"].as_str().unwrap_or_default()
}

/// `vtc/auth/admin-session/0.2` declares `invalidToken`, and this is the
/// refusal it names: a token that does not decode — wrong signature, wrong
/// audience, or expired — is answered with the code rather than prose alone,
/// so a console can tell "sign in again" from "something else broke".
///
/// The task is a signed document on `POST /v1/trust-tasks` (#1641); the token
/// is checked before its subject is compared with the signer, so any signer
/// reaches this refusal, and none gets a cookie.
#[tokio::test]
async fn the_admin_session_task_answers_with_the_invalid_token_code_its_spec_declares() {
    use vtc_service::routes::auth::ADMIN_SESSION_ERR_INVALID_TOKEN;

    let fix = build_fixture().await;
    let signer = vti_rooms_dtg::test_support::Party::new();

    for (token, why) in [
        ("not-a-jwt".to_string(), "not a token at all"),
        (
            mint_session(&fix, "SOMEONE-ELSE").await,
            "a token minted for another audience",
        ),
    ] {
        let doc = crate::common::signed::signed_to(
            &signer,
            "did:key:z6MkTestVTC",
            "https://trusttasks.org/spec/vtc/auth/admin-session/0.2",
            serde_json::json!({ "accessToken": token }),
        )
        .await;
        let (status, cookies, body) =
            crate::common::signed::post_for_cookies(&fix._vtc, &doc).await;
        assert_ne!(status, StatusCode::OK, "{why}: {body}");
        assert_eq!(
            tt_error_code(&body),
            ADMIN_SESSION_ERR_INVALID_TOKEN,
            "{why}"
        );
        assert!(cookies.is_empty(), "{why}: no cookie on refusal");
    }
}

// ─── #2661: the CSRF gate's path lists name live routes ─────────

/// A `POST` to `path` with no credential: the status the assembled router
/// answers. A route that is not mounted answers `404`, or `405` where the
/// website's `GET` wildcard catches the path.
async fn post_status(router: &axum::Router, path: &str) -> StatusCode {
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    router.clone().oneshot(req).await.expect("request").status()
}

fn is_unrouted(status: StatusCode) -> bool {
    status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED
}

/// Every CSRF exemption, and every route the gate treats as reading its
/// cookie, is a route the router serves: an exemption outliving its route
/// would quietly cover whatever is mounted at that path next.
#[tokio::test]
async fn every_csrf_exemption_names_a_live_route() {
    let fix = build_fixture().await;
    for path in vtc_service::routing::csrf::CSRF_EXEMPT_PATHS
        .iter()
        .chain(vtc_service::routing::csrf::COOKIE_READING_PATHS)
    {
        let status = post_status(&fix.router, path).await;
        assert!(
            !is_unrouted(status),
            "{path} is not a live route ({status})"
        );
    }
    // The check can tell: an exemption removed with its route is unrouted.
    for gone in [
        "/v1/auth/challenge",
        "/v1/install/claim/start",
        "/v1/admin/bootstrap",
        "/v1/join-requests",
        "/v1/join-requests/req-1/accept",
        "/v1/join-requests/req-1/status",
    ] {
        let status = post_status(&fix.router, gone).await;
        assert!(is_unrouted(status), "{gone} answered {status}");
    }
}

/// A malformed `Authorization` header — one the extractor does not read —
/// opens no CSRF skip for the cookie session beside it.
#[tokio::test]
async fn issue_2661_a_bearer_the_extractor_ignores_leaves_the_cookie_gated() {
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    let (status, body) = request(
        &fix.router,
        sign_out(&[
            ("Authorization", format!(" Bearer {jwt}")),
            ("Cookie", format!("{ADMIN_SESSION_COOKIE}={jwt}")),
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("CsrfFailed"), "{body}");
}

/// A console signed in before the `__Host-` rename still authenticates with
/// the cookie name it holds.
#[tokio::test]
async fn issue_2661_the_legacy_admin_cookie_still_authenticates() {
    let fix = build_fixture().await;
    let jwt = mint_session(&fix, "VTC").await;
    let (status, body) = probe(
        &fix._vtc,
        &[(
            "Cookie",
            format!(
                "{}={jwt}",
                vti_common::auth::extractor::LEGACY_ADMIN_SESSION_COOKIE
            ),
        )],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
