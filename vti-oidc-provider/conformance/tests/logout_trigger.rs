//! The harness-only logout trigger (plan step 5 run): off unless configured,
//! and, when on, a withdrawn DID makes the PRODUCTION sweeper deliver a logout
//! token whose `sub` and `sid` are the ones the app's ID token carried.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::logout::{Delivery, LogoutTransport};
use vti_oidc_provider_conformance::app::{Built, build, build_with};
use vti_oidc_provider_conformance::config::HarnessConfig;

const ISSUER: &str = "https://oidc.harness.test";
const CB: &str = "https://suite.test/test/a/bcl/callback";
const BCL: &str = "https://suite.test/test/a/bcl/backchannel_logout";
const POST_LOGOUT: &str = "https://suite.test/test/a/bcl/post_logout_redirect";

fn config(trigger: bool) -> HarnessConfig {
    let trigger = if trigger {
        format!(
            "[logout_trigger]\npost_logout_redirect_uris = [\"{POST_LOGOUT}\"]\nwait_secs = 20\n"
        )
    } else {
        String::new()
    };
    HarnessConfig::parse(&format!(
        r#"
issuer = "{ISSUER}"

{trigger}
[[clients]]
client_id = "bcl"
client_secret = "bcl-secret-0123456789"
redirect_uris = ["{CB}"]
require_pkce = false
backchannel_logout_uri = "{BCL}"
backchannel_logout_session_secs = 3600
"#
    ))
    .unwrap()
}

#[derive(Default)]
struct FakeApp {
    got: Mutex<Vec<(String, String)>>,
}

#[async_trait::async_trait]
impl LogoutTransport for FakeApp {
    async fn deliver(&self, uri: &str, token: &str) -> Delivery {
        self.got.lock().unwrap().push((uri.into(), token.into()));
        Delivery::Delivered
    }
}

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn location(&self) -> url::Url {
        url::Url::parse(self.headers[header::LOCATION].to_str().unwrap()).unwrap()
    }
    fn param(&self, name: &str) -> Option<String> {
        self.location()
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Reply {
    let mut b = Request::builder()
        .method("GET")
        .uri(uri)
        .header(header::HOST, "oidc.harness.test");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let mut req = b.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(
        "203.0.113.5:4000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    Reply {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes().to_vec(),
    }
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn segment(jwt: &str, i: usize) -> Value {
    let part = jwt.split('.').nth(i).unwrap();
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .unwrap(),
    )
    .unwrap()
}

/// Sign in, exchange the code; returns the ID token and the cookie jar.
async fn sign_in(app: &Router) -> (String, String) {
    let r = get(
        app,
        &format!(
            "/authorize?client_id=bcl&redirect_uri={}&response_type=code&scope=openid&state=s1",
            enc(CB)
        ),
        None,
    )
    .await;
    let code = r.param("code").expect("a code");
    let cookies = r
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next().map(str::to_string))
        .collect::<Vec<_>>()
        .join("; ");
    let auth = base64::engine::general_purpose::STANDARD.encode("bcl:bcl-secret-0123456789");
    let mut req = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::HOST, "oidc.harness.test")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, format!("Basic {auth}"))
        .body(Body::from(format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}",
            enc(CB)
        )))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(
        "203.0.113.5:4000".parse::<std::net::SocketAddr>().unwrap(),
    ));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let t: Value = serde_json::from_slice(&body).unwrap();
    (t["id_token"].as_str().unwrap().to_string(), cookies)
}

/// Run the production sweeper often, as `serve` does every 15 s.
fn run_sweeper(built: &Built) {
    let sweeper = built.sweeper.clone();
    tokio::spawn(async move {
        loop {
            let _ = sweeper.tick(now_epoch()).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
}

#[tokio::test]
async fn without_the_trigger_there_is_no_route_and_discovery_is_unchanged() {
    let built = build(&config(false)).await.unwrap();
    let doc = get(&built.router, "/.well-known/openid-configuration", None).await;
    let doc: Value = serde_json::from_slice(&doc.body).unwrap();
    assert!(doc.get("end_session_endpoint").is_none());
    assert_eq!(doc["backchannel_logout_supported"], true);
    let r = get(&built.router, "/harness/end-session", None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn with_the_trigger_discovery_names_the_harness_end_session_endpoint() {
    let built = build(&config(true)).await.unwrap();
    let doc = get(&built.router, "/.well-known/openid-configuration", None).await;
    assert_eq!(doc.status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&doc.body).unwrap();
    assert_eq!(
        doc["end_session_endpoint"],
        format!("{ISSUER}/harness/end-session")
    );
    // Everything else is the production document.
    assert_eq!(doc["issuer"], ISSUER);
    assert_eq!(doc["backchannel_logout_session_supported"], true);
}

#[tokio::test]
async fn an_unregistered_post_logout_redirect_is_refused_and_withdraws_nobody() {
    let fake = Arc::new(FakeApp::default());
    let built = build_with(&config(true), fake.clone()).await.unwrap();
    run_sweeper(&built);
    let (_id, _cookies) = sign_in(&built.router).await;
    let r = get(
        &built.router,
        &format!(
            "/harness/end-session?post_logout_redirect_uri={}",
            enc("https://evil.test/x")
        ),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fake.got.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nothing_to_log_out_is_a_gateway_error_not_a_silent_redirect() {
    let built = build(&config(true)).await.unwrap();
    let r = get(&built.router, "/harness/end-session", None).await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn withdrawing_the_did_makes_the_sweeper_deliver_a_matching_logout_token() {
    let fake = Arc::new(FakeApp::default());
    let built = build_with(&config(true), fake.clone()).await.unwrap();
    run_sweeper(&built);
    let (id_token, cookies) = sign_in(&built.router).await;
    let id = segment(&id_token, 1);
    let sid = id["sid"].as_str().expect("the ID token carries sid");

    let r = get(
        &built.router,
        &format!(
            "/harness/end-session?post_logout_redirect_uri={}&state=abc123",
            enc(POST_LOGOUT)
        ),
        None,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::FOUND,
        "{}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(r.param("state").as_deref(), Some("abc123"));
    assert!(r.location().as_str().starts_with(POST_LOGOUT));

    // The redirect came only after delivery: exactly one token, to the app's URI.
    let got = fake.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, BCL);
    let head = segment(&got[0].1, 0);
    let claims = segment(&got[0].1, 1);
    assert_eq!(head["typ"], "logout+jwt");
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], "bcl");
    assert_eq!(claims["sub"], id["sub"]);
    assert_eq!(claims["sid"], sid);
    assert!(claims["events"]["http://schemas.openid.net/event/backchannel-logout"].is_object());
    assert!(claims.get("nonce").is_none());
    assert!(claims["jti"].is_string());

    // The person is withdrawn: prompt=none with the session no longer yields a code.
    let none = get(
        &built.router,
        &format!(
            "/authorize?client_id=bcl&redirect_uri={}&response_type=code&scope=openid&state=s2&prompt=none",
            enc(CB)
        ),
        Some(&cookies),
    )
    .await;
    assert!(none.param("code").is_none(), "{}", none.location());
    assert!(none.param("error").is_some(), "{}", none.location());
}
