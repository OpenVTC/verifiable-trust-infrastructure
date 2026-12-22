//! Task 1b': the QR route, the sign-in page and its assets (plan §4).

mod support;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use affinidi_rate_limit::KeyedRateLimiterState;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::json;
use support::*;
use tower::ServiceExt;
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::http::router;
use vti_oidc_provider::oob_host::OnlyAudience;
use vti_oidc_provider::qr;
use vti_oidc_provider::signin::{self, PAGE_CSP, SigninState};
use vti_oob_server::{OobHost, OobRequest, record_key, trigger_link};

const BROWSER_IP: &str = "192.0.2.10";
const LINK_HOST: &str = "link.trustoverip.org";

struct Got {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

async fn get(app: &Router, ip: &str, path: &str) -> Got {
    let mut request = Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let addr = SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 50_000);
    request.extensions_mut().insert(ConnectInfo(addr));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Got {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn app_with(h: &Harness, link_host: &str, limit: Option<KeyedRateLimiterState<IpAddr>>) -> Router {
    let state = match limit {
        Some(limit) => SigninState::with_limit(h.door.clone(), link_host.into(), limit),
        None => SigninState::new(h.door.clone(), link_host.into()),
    };
    router(h.door.clone()).merge(signin::routes(Arc::new(state)))
}

/// A request the browser opened, still waiting for a wallet.
async fn open_request(h: &Harness, seed: u8) -> String {
    let authz = h.new_authz().await;
    let (reply, id) = request(h, &party(seed), &Conn::browser(BROWSER_IP, Some(&authz))).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    id.expect("a request id")
}

async fn held(h: &Harness, id: &str) -> OobRequest<OnlyAudience> {
    h.host
        .records()
        .get(record_key(id))
        .await
        .unwrap()
        .expect("the request is stored")
}

#[tokio::test]
async fn qr_renders_only_held_requests() {
    let h = harness();
    let app = app_with(&h, LINK_HOST, None);

    // Unknown (well formed) and malformed ids are 404, with the same answer.
    let unknown = get(&app, BROWSER_IP, "/signin/qr/AAAAAAAAAAAAAAAAAAAAAA").await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    for bad in ["x", "AAAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAA%2FAAA"] {
        let got = get(&app, BROWSER_IP, &format!("/signin/qr/{bad}")).await;
        assert_eq!(got.status, StatusCode::NOT_FOUND, "{bad}");
        assert_eq!(got.body, unknown.body);
    }

    // A held request that no wallet has claimed is an SVG.
    let id = open_request(&h, 31).await;
    let got = get(&app, BROWSER_IP, &format!("/signin/qr/{id}")).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    assert_eq!(got.headers[header::CONTENT_TYPE], "image/svg+xml");
    assert_eq!(got.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(got.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        got.headers[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'"
    );
    assert!(got.body.contains("<svg"));

    // Once a wallet claims it there is nothing left to scan.
    let claimed = send(
        &h.app,
        &Conn::phone("192.0.2.77"),
        &doc(&party(40), "claim", json!({ "requestId": id }), Some(&id)).await,
    )
    .await;
    assert_eq!(claimed.status, StatusCode::OK, "{}", claimed.body);
    let after = get(&app, BROWSER_IP, &format!("/signin/qr/{id}")).await;
    assert_eq!(after.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_qr_link_uses_the_configured_link_host() {
    let h = harness();
    let id = open_request(&h, 32).await;
    let row = held(&h, &id).await;
    let now = now_epoch();

    let default = qr::link_for(LINK_HOST, SERVICE_DID, &row, now).unwrap();
    let custom = qr::link_for("link.example.org", SERVICE_DID, &row, now).unwrap();
    assert!(default.starts_with("https://link.trustoverip.org/t#_from="));
    assert!(custom.starts_with("https://link.example.org/t#_from="));
    assert_eq!(
        custom,
        trigger_link("link.example.org", SERVICE_DID, &id, row.claim_deadline)
    );

    // What the route draws is the QR of that link, nothing else.
    let path = format!("/signin/qr/{id}");
    let drawn = get(&app_with(&h, "link.example.org", None), BROWSER_IP, &path).await;
    assert_eq!(drawn.body, qr::qr_svg(&custom).unwrap());
    let other = get(&app_with(&h, LINK_HOST, None), BROWSER_IP, &path).await;
    assert_eq!(other.body, qr::qr_svg(&default).unwrap());
    assert_ne!(drawn.body, other.body);
}

#[tokio::test]
async fn an_expired_request_has_no_qr() {
    let h = harness();
    let id = open_request(&h, 33).await;
    let row = held(&h, &id).await;
    assert!(qr::link_for(LINK_HOST, SERVICE_DID, &row, row.claim_deadline).is_none());
}

#[tokio::test]
async fn rate_limit_applies_per_ip_to_the_qr_route() {
    let h = harness();
    let limit = KeyedRateLimiterState::per_period(Duration::from_secs(3600), 2);
    let app = app_with(&h, LINK_HOST, Some(limit));
    let path = "/signin/qr/AAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(
        get(&app, "192.0.2.1", path).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&app, "192.0.2.1", path).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&app, "192.0.2.1", path).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Another address has its own allowance.
    assert_eq!(
        get(&app, "192.0.2.2", path).await.status,
        StatusCode::NOT_FOUND
    );
}

#[test]
fn the_page_forbids_framing_and_runs_no_inline_code() {
    let page = signin::page_response("app-1", "Example sign-in", SERVICE_DID, LINK_HOST);
    let headers = page.headers();
    assert_eq!(headers[header::CONTENT_SECURITY_POLICY], PAGE_CSP);
    assert!(PAGE_CSP.contains("frame-ancestors 'none'"));
    assert!(PAGE_CSP.contains("script-src 'self'"));
    assert!(!PAGE_CSP.contains("unsafe-inline"));
    assert_eq!(headers["x-frame-options"], "DENY");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));

    let html = signin::page_html("app-1", "Example sign-in", SERVICE_DID, LINK_HOST);
    // Every script has a `src`; no handler attributes; no inline style.
    for script in html.match_indices("<script") {
        let tag = &html[script.0..html[script.0..].find('>').unwrap() + script.0];
        assert!(tag.contains(" src=\"/signin/signin.js\""), "{tag}");
    }
    for forbidden in [
        " onclick=",
        " onload=",
        " onerror=",
        "javascript:",
        " style=",
        "<style",
    ] {
        assert!(!html.contains(forbidden), "{forbidden}");
    }
    assert!(html.contains("data-oob-request-id"));
    assert!(html.contains("data-oob-match-number"));
    assert!(html.contains(&format!("data-service-did=\"{SERVICE_DID}\"")));
    assert!(html.contains(&format!("data-link-host=\"{LINK_HOST}\"")));
}

#[tokio::test]
async fn the_page_assets_are_served_with_the_page_headers() {
    let h = harness();
    let app = app_with(&h, LINK_HOST, None);
    let script = get(&app, BROWSER_IP, "/signin/signin.js").await;
    assert_eq!(script.status, StatusCode::OK);
    assert_eq!(
        script.headers[header::CONTENT_TYPE],
        "text/javascript; charset=utf-8"
    );
    assert_eq!(script.headers[header::CONTENT_SECURITY_POLICY], PAGE_CSP);
    assert_eq!(script.headers["x-frame-options"], "DENY");
    assert!(script.body.contains("auth/oob/request/0.2"));
    let style = get(&app, BROWSER_IP, "/signin/signin.css").await;
    assert_eq!(style.status, StatusCode::OK);
    assert_eq!(
        style.headers[header::CONTENT_TYPE],
        "text/css; charset=utf-8"
    );
}

/// The page's JCS is held to the Rust canonicaliser: `web/jcs.vectors.json` is
/// what `vta_signing` produces, and `signin.test.js` checks the script against
/// the same file.
#[test]
fn the_jcs_vectors_are_what_the_rust_canonicaliser_produces() {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../web/jcs.vectors.json")).unwrap();
    assert!(vectors.len() >= 5);
    for v in vectors {
        let got = vta_signing::canonical::canonicalize(&v["input"]).unwrap();
        assert_eq!(got, v["canonical"].as_str().unwrap(), "{}", v["name"]);
    }
}
