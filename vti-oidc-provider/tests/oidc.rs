//! Task 1d: the OIDC endpoints, in-process, against the fake wallet of task
//! 1b and a small test client built on `tower` `oneshot` (plan §4, task 1d).

mod support;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use affinidi_rate_limit::KeyedRateLimiterState;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::*;
use tower::ServiceExt;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::admission::{Admission, Decision, Unavailable};
use vti_oidc_provider::config::{ClientConfig, TokensConfig};
use vti_oidc_provider::cookie::{AUTHZ_COOKIE, SESSION_COOKIE};
use vti_oidc_provider::http::{Door, router};
use vti_oidc_provider::keys::ProviderKeyring;
use vti_oidc_provider::oob_host::OnlyAudience;
use vti_oidc_provider::op::rows::digest_hex;
use vti_oidc_provider::op::{self, OpSettings, OpState};
use vti_oidc_provider::qr;
use vti_oidc_provider::signer::TokenKeys;
use vti_oidc_provider::signin::{PAGE_CSP, SigninState, routes as signin_routes};
use vti_oidc_provider::store::{AuthzApproval, CodeRecord};
use vti_oidc_provider::subject::synthetic_email;
use vti_oob_server::{OobHost, OobRequest, record_key};

const APP: &str = "app-1";
const APP_CB: &str = "https://app.example.org/oidc/callback";
const POST_APP: &str = "app-post";
const POST_CB: &str = "https://other.example.org/cb";
const PUB: &str = "pub-1";
const PUB_CB: &str = "https://pub.example.org/cb";
const SP: &str = "app-sp";
const SP_SECRET: &str = "a b+c&d/e=f";
const SECRET: &str = "secret-one-0123456789-0123456789-abcdef";
const POST_SECRET: &str = "secret-two-0123456789-0123456789-abcdef";
const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ0123456789";
const EMAIL_DOMAIN: &str = "users.signin.example.org";
const IP: &str = "192.0.2.10";
const LINK_HOST: &str = "link.trustoverip.org";

fn challenge() -> String {
    B64.encode(Sha256::digest(VERIFIER.as_bytes()))
}

fn client(id: &str, method: &str, secret: Option<&str>, uri: &str) -> ClientConfig {
    ClientConfig {
        client_id: id.into(),
        client_secret_sha256: secret.map(digest_hex),
        token_endpoint_auth_method: method.into(),
        redirect_uris: vec![uri.into()],
        require_pkce: true,
        sector_identifier: None,
        id_token_signed_response_alg: "ES256".into(),
        refresh_tokens: false,
        groups: false,
        email: "none".into(),
        synthetic_email_domain: None,
        backchannel_logout_uri: None,
        backchannel_logout_session_required: true,
        backchannel_logout_session_secs: None,
        app_name: None,
    }
}

fn clients() -> Vec<ClientConfig> {
    let mut app = client(APP, "client_secret_basic", Some(SECRET), APP_CB);
    app.refresh_tokens = true;
    app.groups = true;
    app.email = "synthetic".into();
    app.synthetic_email_domain = Some(EMAIL_DOMAIN.into());
    let mut post = client(POST_APP, "client_secret_post", Some(POST_SECRET), POST_CB);
    post.require_pkce = false;
    post.id_token_signed_response_alg = "Ed25519".into();
    let public = client(PUB, "none", None, PUB_CB);
    let sp = client(
        SP,
        "client_secret_basic",
        Some(SP_SECRET),
        "https://sp.example.org/cb",
    );
    vec![app, post, public, sp]
}

fn bundle() -> DidSecretsBundle {
    let entry = |frag: &str, kt: KeyType, b: u8| {
        let mut bytes = kt.multicodec_private().to_vec();
        bytes.extend_from_slice(&[b; 32]);
        SecretEntry {
            key_id: format!("{SERVICE_DID}#{frag}"),
            key_type: kt,
            private_key_multibase: multibase::encode(multibase::Base::Base58Btc, bytes),
        }
    };
    DidSecretsBundle {
        did: SERVICE_DID.into(),
        secrets: vec![
            entry("key-0", KeyType::Ed25519, 1),
            entry("key-1", KeyType::X25519, 2),
            entry("id-token-es256", KeyType::P256, 3),
            entry("id-token-eddsa", KeyType::Ed25519, 4),
        ],
    }
}

/// Alice's groups, when a test asks for them.
struct Grouped(Arc<Switch>);

#[async_trait::async_trait]
impl Admission for Grouped {
    fn known(&self, did: &str) -> bool {
        self.0.known(did)
    }
    async fn decide(&self, did: &str) -> Result<Decision, Unavailable> {
        Ok(match self.0.decide(did).await? {
            Decision::Admit { subject_key, .. } => Decision::Admit {
                groups: vec!["staff".into()],
                subject_key,
            },
            refuse => refuse,
        })
    }
}

fn unlimited(host: vti_oidc_provider::oob_host::ProviderOobHost) -> Door {
    Door::with_limits(
        host,
        Vec::new(),
        KeyedRateLimiterState::new(0, 0),
        KeyedRateLimiterState::new(0, 0),
        1_000,
    )
    .unwrap()
}

fn authorize_limited(host: vti_oidc_provider::oob_host::ProviderOobHost) -> Door {
    Door::with_limits(
        host,
        Vec::new(),
        KeyedRateLimiterState::new(0, 0),
        KeyedRateLimiterState::per_period(std::time::Duration::from_secs(3600), 2),
        1_000,
    )
    .unwrap()
}

struct Op {
    h: Harness,
    app: Router,
    st: Arc<OpState>,
}

fn op() -> Op {
    build(3600, unlimited, clients(), false)
}

fn build(
    session_max_secs: u64,
    door: fn(vti_oidc_provider::oob_host::ProviderOobHost) -> Door,
    clients: Vec<ClientConfig>,
    grouped: bool,
) -> Op {
    let h = harness_with(session_max_secs, Some(door));
    let ring = ProviderKeyring::new(bundle()).unwrap();
    let admission: Arc<dyn Admission> = if grouped {
        Arc::new(Grouped(h.admission.clone()))
    } else {
        h.admission.clone()
    };
    let st = Arc::new(
        OpState::new(
            OpSettings {
                issuer: ORIGIN.into(),
                tokens: TokensConfig {
                    session_max_secs,
                    ..TokensConfig::default()
                },
                clients,
                service_did: SERVICE_DID.into(),
                service_name: "Example sign-in".into(),
                link_host: LINK_HOST.into(),
            },
            h.store.clone(),
            admission,
            TokenKeys::from_keyring(&ring).unwrap(),
            ring.subject_secret().clone(),
            h.door.clone(),
        )
        .with_metrics(h.host.metrics().clone()),
    );
    let signin = Arc::new(SigninState::new(h.door.clone(), LINK_HOST.into()));
    let app = router(h.door.clone())
        .merge(signin_routes(signin))
        .merge(op::router(st.clone()));
    Op { h, app, st }
}

// ── a small HTTP client ─────────────────────────────────────────────────────

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }
    fn location(&self) -> Option<url::Url> {
        url::Url::parse(self.headers.get(header::LOCATION)?.to_str().ok()?).ok()
    }
    /// A query parameter of the redirect.
    fn param(&self, name: &str) -> Option<String> {
        self.location()?
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }
    fn is_no_store(&self) -> bool {
        self.header("cache-control").contains("no-store") && self.header("pragma") == "no-cache"
    }
}

async fn raw(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, String)],
    body: Option<String>,
) -> Resp {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, HOST);
    for (n, v) in headers {
        b = b.header(*n, v);
    }
    let mut req = b.body(Body::from(body.unwrap_or_default())).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(std::net::SocketAddr::new(
            IP.parse().unwrap(),
            50_000,
        )));
    let response = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Resp {
        status,
        headers,
        body,
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

/// A browser: a cookie jar and an address.
#[derive(Default)]
struct Browser {
    jar: BTreeMap<String, String>,
}

impl Browser {
    fn absorb(&mut self, set_cookies: impl Iterator<Item = String>) {
        for c in set_cookies {
            let (nv, rest) = c.split_once(';').unwrap_or((c.as_str(), ""));
            let (n, v) = nv.split_once('=').unwrap_or((nv, ""));
            if rest.contains("Max-Age=0") {
                self.jar.remove(n);
            } else {
                self.jar.insert(n.into(), v.into());
            }
        }
    }

    async fn send(
        &mut self,
        op: &Op,
        method: Method,
        uri: &str,
        origin: Option<&str>,
        body: Option<String>,
    ) -> Resp {
        let mut headers: Vec<(&str, String)> = Vec::new();
        if !self.jar.is_empty() {
            let cookie = self
                .jar
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            headers.push(("cookie", cookie));
        }
        if let Some(o) = origin {
            headers.push(("origin", o.to_string()));
        }
        if body.is_some() {
            headers.push((FORM.0, FORM.1.to_string()));
        }
        let r = raw(&op.app, method, uri, &headers, body).await;
        self.absorb(
            r.headers
                .get_all(header::SET_COOKIE)
                .iter()
                .map(|v| v.to_str().unwrap().to_string()),
        );
        r
    }

    async fn get(&mut self, op: &Op, uri: &str) -> Resp {
        self.send(op, Method::GET, uri, None, None).await
    }

    async fn authorize(&mut self, op: &Op, q: &str) -> Resp {
        self.get(op, &format!("/authorize?{q}")).await
    }

    async fn resume_post(&mut self, op: &Op, action: &str) -> Resp {
        let id = self.jar.get(AUTHZ_COOKIE).cloned().unwrap_or_default();
        self.send(
            op,
            Method::POST,
            "/authorize/resume",
            Some(ORIGIN),
            Some(form(&[("authz_id", &id), ("action", action)])),
        )
        .await
    }

    /// The wallet half: sign the person `who` in for the authorization request
    /// this browser holds, ending at `not_after`. The browser ends up holding
    /// the session cookie.
    async fn wallet(&mut self, op: &Op, who: &Party, not_after: u64) {
        static SEED: AtomicU8 = AtomicU8::new(100);
        let k_b = party(SEED.fetch_add(1, Ordering::SeqCst));
        let authz = self.jar[AUTHZ_COOKIE].clone();
        let mut conn = Conn::browser(IP, Some(&authz));
        if let Some(s) = self.jar.get(SESSION_COOKIE) {
            conn = conn.with_cookie(SESSION_COOKIE, s);
        }
        let (reply, id) = request(&op.h, &k_b, &conn).await;
        let id = id.unwrap_or_else(|| panic!("no request id: {}", reply.body));
        let approved = wallet_approves(&op.h, &conn, &k_b, &id, who, not_after).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        let done = redeem(&op.h, &conn, &k_b, &id).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        self.absorb(done.set_cookies.into_iter());
    }

    /// `/authorize` through the wallet to the confirmation page.
    async fn sign_in_as(&mut self, op: &Op, q: &str, who: &Party, not_after: u64) -> Resp {
        let page = self.authorize(op, q).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        self.wallet(op, who, not_after).await;
        self.get(op, "/authorize/resume").await
    }

    /// Everything, ending with the redirect that carries the code.
    async fn full(&mut self, op: &Op, q: &str) -> Resp {
        let alice = op.h.alice.clone();
        let page = self.sign_in_as(op, q, &alice, now_epoch() + 3600).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        self.resume_post(op, "continue").await
    }
}

/// An authorization query: the defaults, overridden by `over`; an empty value
/// removes the key.
fn q(over: &[(&str, &str)]) -> String {
    let mut m: BTreeMap<&str, String> = BTreeMap::from([
        ("client_id", APP.to_string()),
        ("redirect_uri", APP_CB.to_string()),
        ("response_type", "code".to_string()),
        ("scope", "openid email".to_string()),
        ("state", "st-1".to_string()),
        ("nonce", "n-1".to_string()),
        ("code_challenge", challenge()),
        ("code_challenge_method", "S256".to_string()),
    ]);
    for (k, v) in over {
        if v.is_empty() {
            m.remove(k);
        } else {
            m.insert(k, v.to_string());
        }
    }
    form(&m.iter().map(|(k, v)| (*k, v.as_str())).collect::<Vec<_>>())
}

fn basic(id: &str, secret: &str) -> (&'static str, String) {
    let enc = |s: &str| form(&[("v", s)])[2..].to_string();
    (
        "authorization",
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", enc(id), enc(secret)))
        ),
    )
}

async fn token(op: &Op, auth: Option<(&'static str, String)>, fields: &[(&str, &str)]) -> Resp {
    token_on(&op.app, auth, fields).await
}

async fn token_on(
    app: &Router,
    auth: Option<(&'static str, String)>,
    fields: &[(&str, &str)],
) -> Resp {
    let mut headers = vec![(FORM.0, FORM.1.to_string())];
    headers.extend(auth);
    raw(app, Method::POST, "/token", &headers, Some(form(fields))).await
}

async fn exchange(op: &Op, code: &str) -> Resp {
    token(
        op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", APP_CB),
            ("code_verifier", VERIFIER),
        ],
    )
    .await
}

/// A full sign-in and code exchange for the default client.
async fn tokens(op: &Op, br: &mut Browser) -> Value {
    let done = br.full(op, &q(&[])).await;
    let code = done
        .param("code")
        .unwrap_or_else(|| panic!("no code: {:?}", done.headers));
    let r = exchange(op, &code).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    r.json()
}

fn claims_of(jwt: &str) -> Value {
    serde_json::from_slice(&B64.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

async fn userinfo(op: &Op, access: &str) -> Resp {
    raw(
        &op.app,
        Method::GET,
        "/userinfo",
        &[("authorization", format!("Bearer {access}"))],
        None,
    )
    .await
}

fn in_secs(secs: u64) -> u64 {
    now_epoch() + secs
}

// ── discovery, the JWKS, framing ────────────────────────────────────────────

#[tokio::test]
async fn discovery_says_request_uri_parameter_supported_false() {
    let op = op();
    let r = raw(
        &op.app,
        Method::GET,
        "/.well-known/openid-configuration",
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.header("content-type").starts_with("application/json"));
    let d = r.json();
    assert_eq!(d["issuer"], ORIGIN);
    assert_eq!(d["request_uri_parameter_supported"], false);
    assert_eq!(d["request_parameter_supported"], false);
    assert_eq!(d["claims_parameter_supported"], false);
    assert_eq!(d["authorization_response_iss_parameter_supported"], true);
    assert_eq!(d["response_types_supported"], json!(["code"]));
    assert_eq!(d["response_modes_supported"], json!(["query"]));
    assert_eq!(d["subject_types_supported"], json!(["pairwise"]));
    assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        d["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        d["id_token_signing_alg_values_supported"],
        json!(["ES256", "EdDSA", "Ed25519"])
    );
    assert!(!d.to_string().contains("RS256") && !d.to_string().contains("implicit"));
    assert_eq!(d["token_endpoint"], format!("{ORIGIN}/token"));
    // Without a refresh client the grant is not advertised.
    let mut only = clients();
    only[0].refresh_tokens = false;
    let op = build(3600, unlimited, only, false);
    let d = raw(
        &op.app,
        Method::GET,
        "/.well-known/openid-configuration",
        &[],
        None,
    )
    .await
    .json();
    assert_eq!(d["grant_types_supported"], json!(["authorization_code"]));
}

#[tokio::test]
async fn the_jwks_verifies_the_id_token() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let jwks = raw(&op.app, Method::GET, "/jwks.json", &[], None)
        .await
        .json();
    let id_token = t["id_token"].as_str().unwrap();
    let kid =
        serde_json::from_slice::<Value>(&B64.decode(id_token.split('.').next().unwrap()).unwrap())
            .unwrap()["kid"]
            .clone();
    assert!(
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kid"] == kid)
    );
    assert!(op.st.keys().verify_own(id_token, now_epoch()).is_some());
}

#[tokio::test]
async fn every_page_refuses_framing() {
    let op = op();
    let mut br = Browser::default();
    let unknown = br.authorize(&op, &q(&[("client_id", "ghost")])).await;
    let page = br.authorize(&op, &q(&[])).await;
    br.wallet(&op, &op.h.alice.clone(), in_secs(600)).await;
    let confirm = br.get(&op, "/authorize/resume").await;
    for r in [&unknown, &page, &confirm] {
        assert!(
            r.header("content-security-policy")
                .contains("frame-ancestors 'none'")
        );
        assert_eq!(r.header("x-frame-options"), "DENY");
        assert!(
            r.headers.get("access-control-allow-origin").is_none(),
            "no CORS on /authorize"
        );
    }
    assert_eq!(
        (unknown.status, page.status, confirm.status),
        (StatusCode::BAD_REQUEST, StatusCode::OK, StatusCode::OK)
    );
}

/// Plan task 1b' acceptance, in-process: `/authorize` serves the real page; the
/// page's assets and the QR of the request it opens are served by the same
/// router; the wallet half ends in the confirmation, a code and tokens. What
/// stays outside this test is the script itself running (Node tests cover it)
/// and a real browser (not run).
#[tokio::test]
async fn task_1b_prime_authorize_serves_the_page_and_the_flow_reaches_a_code() {
    let op = op();
    let mut br = Browser::default();

    // 1. /authorize answers with the real page, its headers and the cookie.
    let page = br.authorize(&op, &q(&[])).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let html = page.text();
    assert!(html.contains(&format!("data-service-did=\"{SERVICE_DID}\"")));
    assert!(html.contains(&format!("data-link-host=\"{LINK_HOST}\"")));
    assert!(html.contains("data-oob-request-id"));
    assert!(html.contains("data-oob-match-number"));
    assert!(html.contains("Example sign-in"));
    assert!(
        !html.contains("Sign in with your wallet"),
        "the placeholder is gone"
    );
    assert!(
        !html.contains("src=\"/signin.js\""),
        "the old script path is gone"
    );
    assert_eq!(page.header("content-security-policy"), PAGE_CSP);
    assert_eq!(page.header("x-frame-options"), "DENY");
    assert!(page.header("cache-control").contains("no-store"));
    assert!(page.headers.get("access-control-allow-origin").is_none());
    assert!(br.jar.contains_key(AUTHZ_COOKIE));

    // 2. The page's script and stylesheet come from the same router.
    let script = br.get(&op, "/signin/signin.js").await;
    assert_eq!(script.status, StatusCode::OK);
    assert!(html.contains("src=\"/signin/signin.js\""));
    assert_eq!(script.header("content-security-policy"), PAGE_CSP);
    assert_eq!(
        br.get(&op, "/signin.js").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        br.get(&op, "/signin/signin.css").await.status,
        StatusCode::OK
    );

    // 3. What the script does: open a request with the authorization cookie.
    let k_b = party(150);
    let authz = br.jar[AUTHZ_COOKIE].clone();
    let conn = Conn::browser(IP, Some(&authz));
    let (reply, id) = request(&op.h, &k_b, &conn).await;
    let id = id.unwrap_or_else(|| panic!("no request id: {}", reply.body));

    // 4. The QR route draws the trigger link of that request, and only until
    //    a wallet claims it.
    let path = format!("/signin/qr/{id}");
    let qr_page = br.get(&op, &path).await;
    assert_eq!(qr_page.status, StatusCode::OK, "{}", qr_page.text());
    let row: OobRequest<OnlyAudience> =
        op.h.host
            .records()
            .get(record_key(&id))
            .await
            .unwrap()
            .expect("the request is stored");
    let link = qr::link_for(LINK_HOST, SERVICE_DID, &row, now_epoch()).unwrap();
    assert_eq!(qr_page.text(), qr::qr_svg(&link).unwrap());

    // 5. The wallet approves; the QR is gone; the browser redeems and holds
    //    the provider session.
    let approved =
        wallet_approves(&op.h, &conn, &k_b, &id, &op.h.alice.clone(), in_secs(600)).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(br.get(&op, &path).await.status, StatusCode::NOT_FOUND);
    let done = redeem(&op.h, &conn, &k_b, &id).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    br.absorb(done.set_cookies.into_iter());

    // 6. The page goes to /authorize/resume: the confirmation, then the code.
    let confirm = br.get(&op, "/authorize/resume").await;
    assert_eq!(confirm.status, StatusCode::OK, "{}", confirm.text());
    assert_eq!(confirm.header("x-frame-options"), "DENY");
    let done = br.resume_post(&op, "continue").await;
    let code = done
        .param("code")
        .unwrap_or_else(|| panic!("no code: {:?}", done.headers));
    assert_eq!(done.param("state").as_deref(), Some("st-1"));
    let r = exchange(&op, &code).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn authorize_is_rate_limited_per_address() {
    let op = build(3600, authorize_limited, clients(), false);
    for _ in 0..2 {
        let r = Browser::default().authorize(&op, &q(&[])).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS);
    }
    let r = Browser::default().authorize(&op, &q(&[])).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

// ── /authorize: parameters and errors ───────────────────────────────────────

#[tokio::test]
async fn an_unregistered_redirect_uri_is_shown_not_redirected() {
    let op = op();
    let mut br = Browser::default();
    for bad in [
        "https://evil.example.org/cb",
        "https://app.example.org/oidc/callback/",
        "http://app.example.org/oidc/callback",
    ] {
        let r = br.authorize(&op, &q(&[("redirect_uri", bad)])).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(r.headers.get(header::LOCATION).is_none());
    }
    let r = br.authorize(&op, &q(&[("client_id", "ghost")])).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get(header::LOCATION).is_none());
}

#[tokio::test]
async fn oidc_core_3_1_2_1_authorize_accepts_post() {
    let op = op();
    let mut br = Browser::default();
    let r = br
        .send(&op, Method::POST, "/authorize", None, Some(q(&[])))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(br.jar.contains_key(AUTHZ_COOKIE));
}

#[tokio::test]
async fn rfc6749_3_1_a_repeated_parameter_is_invalid_request() {
    let op = op();
    let r = Browser::default()
        .authorize(&op, &format!("{}&scope=openid", q(&[])))
        .await;
    assert_eq!(r.param("error").as_deref(), Some("invalid_request"));
    assert_eq!(r.param("state").as_deref(), Some("st-1"));
    // A repeated client_id cannot be trusted: shown, not redirected.
    let r = Browser::default()
        .authorize(&op, &format!("{}&client_id=app-post", q(&[])))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rfc9207_iss_is_on_success_and_error_redirects() {
    let op = op();
    let bad = Browser::default()
        .authorize(&op, &q(&[("response_type", "token")]))
        .await;
    assert_eq!(
        bad.param("error").as_deref(),
        Some("unsupported_response_type")
    );
    assert_eq!(bad.param("iss").as_deref(), Some(ORIGIN));
    assert_eq!(bad.status, StatusCode::FOUND);
    let ok = Browser::default().full(&op, &q(&[])).await;
    assert_eq!(ok.status, StatusCode::FOUND);
    assert_eq!(ok.param("iss").as_deref(), Some(ORIGIN));
    assert_eq!(ok.param("state").as_deref(), Some("st-1"));
    assert!(ok.param("code").is_some());
    let scope = Browser::default()
        .authorize(&op, &q(&[("scope", "email")]))
        .await;
    assert_eq!(scope.param("error").as_deref(), Some("invalid_scope"));
}

#[tokio::test]
async fn rfc6749_4_1_2_1_a_declined_sign_in_redirects_access_denied_with_state() {
    let op = op();
    let mut br = Browser::default();
    br.authorize(&op, &q(&[])).await;
    // The page goes to resume when the sign-in ended without approval.
    let r = br.get(&op, "/authorize/resume").await;
    assert_eq!(r.param("error").as_deref(), Some("access_denied"));
    assert_eq!(r.param("state").as_deref(), Some("st-1"));
    assert_eq!(r.param("iss").as_deref(), Some(ORIGIN));
    // Once it is gone there is no trusted redirect left: a page.
    let gone = br.get(&op, "/authorize/resume").await;
    assert_eq!(gone.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_core_3_1_2_6_request_and_request_uri_get_their_not_supported_errors() {
    let op = op();
    for (param, error) in [
        ("request", "request_not_supported"),
        ("request_uri", "request_uri_not_supported"),
        ("registration", "registration_not_supported"),
    ] {
        let r = Browser::default().authorize(&op, &q(&[(param, "x")])).await;
        assert_eq!(r.param("error").as_deref(), Some(error));
        assert_eq!(r.param("state").as_deref(), Some("st-1"));
    }
}

#[tokio::test]
async fn oidc_core_3_1_2_6_an_unsupported_response_mode_is_400_without_redirect() {
    let op = op();
    let r = Browser::default()
        .authorize(&op, &q(&[("response_mode", "fragment")]))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get(header::LOCATION).is_none());
}

#[tokio::test]
async fn oidc_core_15_1_display_locales_acr_values_and_unknown_parameters_cause_no_error() {
    let op = op();
    let r = Browser::default()
        .authorize(
            &op,
            &q(&[
                ("display", "popup"),
                ("ui_locales", "fr"),
                ("claims_locales", "fr"),
                ("acr_values", "x"),
                ("login_hint", "a"),
                ("claims", "{}"),
                ("surprise", "1"),
                ("prompt", "consent select_account"),
            ]),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
}

#[tokio::test]
async fn pkce_s256_is_checked() {
    let op = op();
    let mut br = Browser::default();
    let done = br.full(&op, &q(&[])).await;
    let code = done.param("code").unwrap();
    let wrong = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", &"x".repeat(50)),
        ],
    )
    .await;
    assert_eq!(wrong.json()["error"], "invalid_grant");
    // A wrong attempt does not spend the code.
    assert_eq!(exchange(&op, &code).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_plain_pkce_method_is_refused() {
    let op = op();
    for method in ["plain", ""] {
        let r = Browser::default()
            .authorize(&op, &q(&[("code_challenge_method", method)]))
            .await;
        assert_eq!(
            r.param("error").as_deref(),
            Some("invalid_request"),
            "{method}"
        );
    }
}

#[tokio::test]
async fn rfc7636_4_4_1_a_missing_challenge_for_a_public_client_is_invalid_request() {
    let op = op();
    let r = Browser::default()
        .authorize(
            &op,
            &q(&[
                ("client_id", PUB),
                ("redirect_uri", PUB_CB),
                ("code_challenge", ""),
                ("code_challenge_method", ""),
            ]),
        )
        .await;
    assert_eq!(r.param("error").as_deref(), Some("invalid_request"));
    // A confidential client that does not require PKCE may go without.
    let r = Browser::default()
        .authorize(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("code_challenge", ""),
                ("code_challenge_method", ""),
            ]),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

// ── the code, the token endpoint ────────────────────────────────────────────

#[tokio::test]
async fn a_code_works_once() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    assert_eq!(t["token_type"], "Bearer");
    assert!(t["expires_in"].as_u64().unwrap() > 0);
    let c = claims_of(t["id_token"].as_str().unwrap());
    assert_eq!(
        (c["iss"].as_str(), c["aud"].as_str(), c["nonce"].as_str()),
        (Some(ORIGIN), Some(APP), Some("n-1"))
    );
    assert_eq!(c["exp"].as_u64().unwrap() - c["iat"].as_u64().unwrap(), 300);
    assert!(
        c.get("acr").is_none()
            && c.get("amr").is_none()
            && c.get("azp").is_none()
            && c.get("at_hash").is_none()
    );
}

#[tokio::test]
async fn the_first_exchange_succeeds_and_the_second_does_not() {
    let op = op();
    let done = Browser::default().full(&op, &q(&[])).await;
    let code = done.param("code").unwrap();
    assert_eq!(exchange(&op, &code).await.status, StatusCode::OK);
    let second = exchange(&op, &code).await;
    assert_eq!(
        (second.status, second.json()["error"].clone()),
        (StatusCode::BAD_REQUEST, json!("invalid_grant"))
    );
}

#[tokio::test]
async fn a_reused_code_revokes_its_tokens() {
    let op = op();
    let done = Browser::default().full(&op, &q(&[])).await;
    let code = done.param("code").unwrap();
    let first = exchange(&op, &code).await.json();
    let access = first["access_token"].as_str().unwrap().to_string();
    let refresh = first["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(userinfo(&op, &access).await.status, StatusCode::OK);
    assert_eq!(exchange(&op, &code).await.json()["error"], "invalid_grant");
    assert_eq!(
        userinfo(&op, &access).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = token(
        &op,
        Some(basic(APP, SECRET)),
        &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn an_expired_code_is_refused() {
    let op = op();
    let done = Browser::default().full(&op, &q(&[])).await;
    let code = done.param("code").unwrap();
    let mut rec = op.h.store.code(&code).await.unwrap().unwrap();
    rec.issued_at = now_epoch() - 120;
    op.h.store.put_code(&code, &rec).await.unwrap();
    assert_eq!(exchange(&op, &code).await.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn client_secret_basic_and_post_both_work_as_registered() {
    let op = op();
    let mut br = Browser::default();
    let done = br
        .full(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("code_challenge", ""),
                ("code_challenge_method", ""),
            ]),
        )
        .await;
    let code = done.param("code").unwrap();
    let r = token(
        &op,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", POST_CB),
            ("client_id", POST_APP),
            ("client_secret", POST_SECRET),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // The Ed25519 name was asked for and is what the header says.
    let header = serde_json::from_slice::<Value>(
        &B64.decode(
            r.json()["id_token"]
                .as_str()
                .unwrap()
                .split('.')
                .next()
                .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(header["alg"], "Ed25519");
    // Basic works for the Basic client (every other test), and not for the post one.
    let done = Browser::default()
        .full(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("code_challenge", ""),
                ("code_challenge_method", ""),
            ]),
        )
        .await;
    let code = done.param("code").unwrap();
    let r = token(
        &op,
        Some(basic(POST_APP, POST_SECRET)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", POST_CB),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_client");
}

#[tokio::test]
async fn a_wrong_secret_is_refused() {
    let op = op();
    let r = token(
        &op,
        Some(basic(APP, "not-the-secret")),
        &[("grant_type", "authorization_code"), ("code", "x")],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_client");
    let r = token(
        &op,
        Some(basic("ghost", SECRET)),
        &[("grant_type", "authorization_code"), ("code", "x")],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_client");
    // Credentials in the query are refused.
    let r = raw(
        &op.app,
        Method::POST,
        "/token?client_secret=x",
        &[(FORM.0, FORM.1.to_string())],
        Some(form(&[("grant_type", "authorization_code")])),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_request");
}

#[tokio::test]
async fn rfc6749_2_3_1_basic_credentials_are_form_decoded() {
    let op = op();
    // Right credentials, a code that does not exist: past authentication.
    let r = token(
        &op,
        Some(basic(SP, SP_SECRET)),
        &[("grant_type", "authorization_code"), ("code", "nope")],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // The raw text (not form-encoded) is not the secret: `&` ends the value.
    let undecoded = (
        "authorization",
        format!("Basic {}", STANDARD.encode(format!("{SP}:{SP_SECRET}"))),
    );
    let r = token(
        &op,
        Some(undecoded),
        &[("grant_type", "authorization_code"), ("code", "nope")],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_client");
}

#[tokio::test]
async fn rfc6749_5_2_invalid_client_over_basic_is_401_with_www_authenticate() {
    let op = op();
    let r = token(
        &op,
        Some(basic(APP, "wrong")),
        &[("grant_type", "authorization_code")],
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.header("www-authenticate").starts_with("Basic"));
    let r = token(
        &op,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", POST_APP),
            ("client_secret", "wrong"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get("www-authenticate").is_none());
}

#[tokio::test]
async fn oidc_core_3_1_3_2_a_code_issued_to_another_client_is_refused() {
    let op = op();
    let done = Browser::default().full(&op, &q(&[])).await;
    let code = done.param("code").unwrap();
    let r = token(
        &op,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("client_id", POST_APP),
            ("client_secret", POST_SECRET),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // The rightful client can still use it.
    assert_eq!(exchange(&op, &code).await.status, StatusCode::OK);
}

#[tokio::test]
async fn rfc9700_2_1_1_a_code_verifier_without_a_challenge_is_refused() {
    let op = op();
    let done = Browser::default()
        .full(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("code_challenge", ""),
                ("code_challenge_method", ""),
            ]),
        )
        .await;
    let code = done.param("code").unwrap();
    let r = token(
        &op,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", POST_CB),
            ("client_id", POST_APP),
            ("client_secret", POST_SECRET),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn rfc6749_5_1_token_and_userinfo_responses_are_no_store() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let ok = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    let err = token(
        &op,
        Some(basic(APP, "x")),
        &[("grant_type", "authorization_code")],
    )
    .await;
    let info = userinfo(&op, t["access_token"].as_str().unwrap()).await;
    let bad = userinfo(&op, "nope").await;
    let none = raw(&op.app, Method::GET, "/userinfo", &[], None).await;
    for r in [&ok, &err, &info, &bad, &none] {
        assert!(r.is_no_store(), "{:?}", r.headers);
    }
}

// ── claims, userinfo ────────────────────────────────────────────────────────

#[tokio::test]
async fn userinfo_matches_the_id_token() {
    let op = build(3600, unlimited, clients(), true);
    let t = tokens(&op, &mut Browser::default()).await;
    let c = claims_of(t["id_token"].as_str().unwrap());
    let info = userinfo(&op, t["access_token"].as_str().unwrap()).await;
    assert_eq!(info.status, StatusCode::OK);
    assert!(info.header("content-type").starts_with("application/json"));
    let u = info.json();
    for k in ["sub", "email", "groups"] {
        assert_eq!(u[k], c[k], "{k}");
    }
    assert_eq!(c["sub"].as_str().unwrap().len(), 43);
    assert_ne!(c["sub"], json!(op.h.alice.did));
    assert_eq!(
        c["email"],
        json!(synthetic_email(c["sub"].as_str().unwrap(), EMAIL_DOMAIN))
    );
    // A POST with a form body works too.
    let t2 = t["access_token"].as_str().unwrap();
    let post = raw(
        &op.app,
        Method::POST,
        "/userinfo",
        &[(FORM.0, FORM.1.to_string())],
        Some(form(&[("access_token", t2)])),
    )
    .await;
    assert_eq!(post.json()["sub"], u["sub"]);
}

#[tokio::test]
async fn email_verified_is_never_sent() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    assert!(
        claims_of(t["id_token"].as_str().unwrap())
            .get("email_verified")
            .is_none()
    );
    let u = userinfo(&op, t["access_token"].as_str().unwrap())
        .await
        .json();
    assert!(u.get("email_verified").is_none());
    for k in ["name", "preferred_username"] {
        assert!(u.get(k).is_none());
    }
}

#[tokio::test]
async fn groups_come_only_from_the_allow_list() {
    let op = build(3600, unlimited, clients(), true);
    let t = tokens(&op, &mut Browser::default()).await;
    assert_eq!(
        claims_of(t["id_token"].as_str().unwrap())["groups"],
        json!(["staff"])
    );
    // A client not configured for groups gets none, whatever the list says.
    let done = Browser::default()
        .full(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("code_challenge", ""),
                ("code_challenge_method", ""),
            ]),
        )
        .await;
    let r = token(
        &op,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &done.param("code").unwrap()),
            ("redirect_uri", POST_CB),
            ("client_id", POST_APP),
            ("client_secret", POST_SECRET),
        ],
    )
    .await;
    assert!(
        claims_of(r.json()["id_token"].as_str().unwrap())
            .get("groups")
            .is_none()
    );
    // Without the list, none.
    let plain = op_tokens_no_groups().await;
    assert!(plain.get("groups").is_none());
}

async fn op_tokens_no_groups() -> Value {
    let op = op();
    claims_of(
        tokens(&op, &mut Browser::default()).await["id_token"]
            .as_str()
            .unwrap(),
    )
}

#[tokio::test]
async fn oidc_core_2_auth_time_is_always_present() {
    let op = op();
    let before = now_epoch();
    let t = tokens(&op, &mut Browser::default()).await;
    let at = claims_of(t["id_token"].as_str().unwrap())["auth_time"]
        .as_u64()
        .unwrap();
    assert!(at >= before && at <= now_epoch());
}

#[tokio::test]
async fn rfc6750_3_userinfo_401s_carry_www_authenticate() {
    let op = op();
    let none = raw(&op.app, Method::GET, "/userinfo", &[], None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(none.header("www-authenticate"), "Bearer");
    let bad = userinfo(&op, "not-a-token").await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert!(
        bad.header("www-authenticate")
            .contains("error=\"invalid_token\"")
    );
}

#[tokio::test]
async fn rfc6750_2_3_a_query_access_token_is_refused() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let r = raw(
        &op.app,
        Method::GET,
        &format!(
            "/userinfo?access_token={}",
            t["access_token"].as_str().unwrap()
        ),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.header("www-authenticate").contains("invalid_request"));
}

// ── admission at every step ─────────────────────────────────────────────────

#[tokio::test]
async fn vti_ses_021_a_did_removed_from_the_allow_list_gets_no_code() {
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    br.sign_in_as(&op, &q(&[]), &alice, in_secs(3600)).await;
    op.h.admission.remove(&alice.did);
    let r = br.resume_post(&op, "continue").await;
    assert_eq!(r.param("error").as_deref(), Some("access_denied"));
    assert!(r.param("code").is_none());
    // And one removed between the code and the exchange gets no token.
    op.h.admission.admit(&alice.did);
    let done = Browser::default().full(&op, &q(&[])).await;
    op.h.admission.remove(&alice.did);
    assert_eq!(
        exchange(&op, &done.param("code").unwrap()).await.json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn vti_ses_022_a_did_removed_from_the_allow_list_gets_no_refresh() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    op.h.admission.remove(&op.h.alice.did);
    let r = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // Re-listing does not revive the refresh token.
    op.h.admission.admit(&op.h.alice.did);
    let r = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn vti_ses_021_userinfo_refuses_a_removed_did() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let access = t["access_token"].as_str().unwrap();
    assert_eq!(userinfo(&op, access).await.status, StatusCode::OK);
    op.h.admission.remove(&op.h.alice.did);
    assert_eq!(userinfo(&op, access).await.status, StatusCode::UNAUTHORIZED);
    op.h.admission.set_down(true);
    op.h.admission.admit(&op.h.alice.did);
    assert_eq!(
        userinfo(&op, access).await.status,
        StatusCode::UNAUTHORIZED,
        "unavailable is a refusal"
    );
}

// ── refresh ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn oidc_core_12_2_a_refreshed_id_token_keeps_sub_and_auth_time_and_has_no_nonce() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let first = claims_of(t["id_token"].as_str().unwrap());
    assert!(first.get("nonce").is_some());
    let r = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let next = r.json();
    let c = claims_of(next["id_token"].as_str().unwrap());
    for k in ["iss", "sub", "aud", "auth_time", "email"] {
        assert_eq!(c[k], first[k], "{k}");
    }
    assert!(c.get("nonce").is_none());
    assert_ne!(next["refresh_token"], t["refresh_token"]);
    // Within the race window a spent token is only refused.
    let spent = t["refresh_token"].as_str().unwrap();
    let quick = token(
        &op,
        Some(basic(APP, SECRET)),
        &[("grant_type", "refresh_token"), ("refresh_token", spent)],
    )
    .await;
    assert_eq!(quick.json()["error"], "invalid_grant");
    // Later it is reuse: refused, and the family goes with it.
    let marker = vti_oidc_provider::op::rows::Marker {
        until: in_secs(600),
        at: now_epoch() - 60,
    };
    op.h.store
        .refresh_tokens()
        .insert(format!("{}:spent", digest_hex(spent)), &marker)
        .await
        .unwrap();
    let again = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(again.json()["error"], "invalid_grant");
    let successor = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", next["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(successor.json()["error"], "invalid_grant");
    assert_eq!(
        userinfo(&op, next["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vti_ses_030_concurrent_refreshes_succeed_once() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let refresh = t["refresh_token"].as_str().unwrap().to_string();
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let (app, refresh) = (op.app.clone(), refresh.clone());
        set.spawn(async move {
            token_on(
                &app,
                Some(basic(APP, SECRET)),
                &[("grant_type", "refresh_token"), ("refresh_token", &refresh)],
            )
            .await
            .status
        });
    }
    let mut ok = 0;
    while let Some(status) = set.join_next().await {
        if status.unwrap() == StatusCode::OK {
            ok += 1;
        }
    }
    assert_eq!(ok, 1);
}

#[tokio::test]
async fn refresh_never_goes_past_not_after() {
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    br.sign_in_as(&op, &q(&[]), &alice, in_secs(100)).await;
    let done = br.resume_post(&op, "continue").await;
    let t = exchange(&op, &done.param("code").unwrap()).await.json();
    assert!(t["expires_in"].as_u64().unwrap() <= 100);
    let rec =
        op.h.store
            .refresh(t["refresh_token"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
    assert!(rec.expires_at <= rec.not_after && rec.not_after <= in_secs(100));
    let acc =
        op.h.store
            .access(t["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
    assert!(acc.expires_at <= acc.not_after);
}

// ── the provider session, prompt, max_age, id_token_hint ────────────────────

#[tokio::test]
async fn oidc_core_3_1_2_1_prompt_none_with_another_value_is_invalid_request() {
    let op = op();
    let r = Browser::default()
        .authorize(&op, &q(&[("prompt", "none login")]))
        .await;
    assert_eq!(r.param("error").as_deref(), Some("invalid_request"));
}

#[tokio::test]
async fn oidc_core_3_1_2_1_prompt_none_without_a_session_is_login_required() {
    let op = op();
    let r = Browser::default()
        .authorize(&op, &q(&[("prompt", "none")]))
        .await;
    assert_eq!(r.param("error").as_deref(), Some("login_required"));
    assert_eq!(r.param("state").as_deref(), Some("st-1"));
    assert!(
        r.headers.get(header::SET_COOKIE).is_none(),
        "no page, no cookie"
    );
}

#[tokio::test]
async fn oidc_core_3_1_2_1_prompt_none_with_a_session_issues_a_code_with_the_original_auth_time() {
    let op = op();
    let mut br = Browser::default();
    br.full(&op, &q(&[])).await;
    // Age the session so the original auth_time is told apart from "now".
    let cookie = br.jar[SESSION_COOKIE].clone();
    let mut s =
        op.h.store
            .live_session(&cookie, now_epoch())
            .await
            .unwrap()
            .unwrap();
    s.auth_time = now_epoch() - 500;
    let original = s.auth_time;
    op.h.store.put_session(&cookie, &s).await.unwrap();
    let r = br.authorize(&op, &q(&[("prompt", "none")])).await;
    assert_eq!(r.status, StatusCode::FOUND);
    let code = r.param("code").expect("a code");
    assert_eq!(r.param("iss").as_deref(), Some(ORIGIN));
    let t = exchange(&op, &code).await.json();
    assert_eq!(
        claims_of(t["id_token"].as_str().unwrap())["auth_time"],
        json!(original)
    );
    assert_eq!(claims_of(t["id_token"].as_str().unwrap())["nonce"], "n-1");
}

#[tokio::test]
async fn oidc_core_3_1_2_6_prompt_none_for_a_client_not_confirmed_in_the_session_is_consent_required()
 {
    let op = op();
    let mut br = Browser::default();
    br.full(&op, &q(&[])).await;
    let r = br
        .authorize(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("prompt", "none"),
            ]),
        )
        .await;
    assert_eq!(r.param("error").as_deref(), Some("consent_required"));
    // Its own confirmation, without the wallet, and then prompt=none works.
    let r = br
        .authorize(
            &op,
            &q(&[("client_id", POST_APP), ("redirect_uri", POST_CB)]),
        )
        .await;
    assert_eq!(r.header("location"), "/authorize/resume");
    assert_eq!(
        br.get(&op, "/authorize/resume").await.status,
        StatusCode::OK
    );
    let done = br.resume_post(&op, "continue").await;
    assert!(done.param("code").is_some());
    let r = br
        .authorize(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("prompt", "none"),
            ]),
        )
        .await;
    assert!(r.param("code").is_some(), "{:?}", r.headers);
}

#[tokio::test]
async fn a_session_approval_uses_the_first_and_only_compare_and_set() {
    let op = op();
    let mut br = Browser::default();
    br.full(&op, &q(&[])).await;
    br.authorize(&op, &q(&[])).await;
    let id = br.jar[AUTHZ_COOKIE].clone();
    let first =
        op.h.store
            .authz_approval(&id)
            .await
            .unwrap()
            .expect("approved from the session");
    assert_eq!(first.did, op.h.alice.did);
    let other = AuthzApproval {
        did: "did:key:z6MkOther".into(),
        not_after: in_secs(60),
        auth_time: 1,
        sid: String::new(),
    };
    assert!(!op.h.store.approve_authz(&id, &other).await.unwrap());
    assert_eq!(
        op.h.store.authz_approval(&id).await.unwrap().unwrap(),
        first
    );
    // The door refuses a wallet sign-in for an authorization already approved.
    let (reply, rid) = request(&op.h, &party(77), &Conn::browser(IP, Some(&id))).await;
    assert!(rid.is_none(), "{}", reply.body);
}

#[tokio::test]
async fn resume_post_without_origin_or_with_another_authorization_id_is_refused() {
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    br.sign_in_as(&op, &q(&[]), &alice, in_secs(600)).await;
    let id = br.jar[AUTHZ_COOKIE].clone();
    let body = |authz: &str| form(&[("authz_id", authz), ("action", "continue")]);
    let no_origin = br
        .send(
            &op,
            Method::POST,
            "/authorize/resume",
            None,
            Some(body(&id)),
        )
        .await;
    let wrong_origin = br
        .send(
            &op,
            Method::POST,
            "/authorize/resume",
            Some("https://evil.example.org"),
            Some(body(&id)),
        )
        .await;
    let other_id = br
        .send(
            &op,
            Method::POST,
            "/authorize/resume",
            Some(ORIGIN),
            Some(body(&vti_oidc_provider::cookie::new_authz_id())),
        )
        .await;
    for r in [&no_origin, &wrong_origin, &other_id] {
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert!(r.param("code").is_none());
    }
    // None of those spent it.
    assert!(
        br.resume_post(&op, "continue")
            .await
            .param("code")
            .is_some()
    );
    // Nor can it be used twice.
    assert_ne!(
        br.resume_post(&op, "continue").await.status,
        StatusCode::FOUND
    );
}

/// The `Origin` a browser sends on a same-origin form POST from a page served
/// with `Referrer-Policy: policy` (Fetch, "append a request `Origin` header":
/// under `no-referrer` the serialized origin is `null`, also for a same-origin
/// request; every other policy keeps the origin). This is what Chrome did
/// when the confirmation page said `no-referrer`.
fn browser_origin_for(policy: &str) -> &'static str {
    if policy == "no-referrer" {
        "null"
    } else {
        ORIGIN
    }
}

#[tokio::test]
async fn continue_works_with_the_origin_a_browser_sends_for_the_pages_referrer_policy() {
    // Review of #3449 (must fix): Chrome sent `Origin: null` from the
    // confirmation page, and `resume_post` refused it (403). Every other test
    // sets `Origin` by hand. A real-Chrome test is a separate piece of work;
    // see `vti-oidc-provider/CLAUDE.md` (real-browser test).
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    let page = br.sign_in_as(&op, &q(&[]), &alice, in_secs(600)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("<form"));
    // `same-origin` still sends no referrer to the app (and none cross-origin).
    assert_eq!(page.header("referrer-policy"), "same-origin");
    let origin = browser_origin_for(page.header("referrer-policy"));
    assert_eq!(origin, ORIGIN, "the browser sends the real origin");
    let id = br.jar[AUTHZ_COOKIE].clone();
    let body = form(&[("authz_id", &id), ("action", "continue")]);

    // A literal `null` is refused, and does not spend the sign-in.
    let null = br
        .send(
            &op,
            Method::POST,
            "/authorize/resume",
            Some("null"),
            Some(body.clone()),
        )
        .await;
    assert_eq!(null.status, StatusCode::FORBIDDEN);
    assert!(null.param("code").is_none());

    // What the browser sends for the page's own policy goes through.
    let done = br
        .send(
            &op,
            Method::POST,
            "/authorize/resume",
            Some(origin),
            Some(body),
        )
        .await;
    assert_eq!(done.status, StatusCode::FOUND, "{}", done.text());
    assert!(done.param("code").is_some());
}

#[tokio::test]
async fn every_page_with_a_form_sends_referrer_policy_same_origin() {
    // Review of #3449: any page that posts a form needs the same policy. The
    // provider's pages and their policies: the confirmation page is the only
    // one with a `<form>` (the sign-in page and the link page post nothing:
    // the script uses `fetch`, whose mode is `cors`, so `Origin` is real).
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    let confirm = br.sign_in_as(&op, &q(&[]), &alice, in_secs(600)).await;
    let pages = [
        ("/authorize/resume", confirm),
        ("/link", br.get(&op, "/link").await),
        (
            "/authorize/resume (gone)",
            Browser::default().get(&op, "/authorize/resume").await,
        ),
    ];
    for (name, r) in &pages {
        let has_form = r.text().contains("<form");
        let policy = r.header("referrer-policy");
        if has_form {
            assert_eq!(policy, "same-origin", "{name} posts a form");
        } else {
            assert!(
                policy == "no-referrer" || policy == "same-origin",
                "{name}: {policy}"
            );
        }
    }
    // The sign-in page itself (served by /authorize) posts nothing and keeps no-referrer.
    let mut fresh = Browser::default();
    let signin = fresh.authorize(&op, &q(&[])).await;
    assert_eq!(signin.status, StatusCode::OK);
    assert!(!signin.text().contains("<form"));
    assert_eq!(signin.header("referrer-policy"), "no-referrer");
}

#[tokio::test]
async fn oidc_core_3_1_2_1_prompt_login_and_max_age_0_need_the_wallet_again() {
    let op = op();
    let mut br = Browser::default();
    br.full(&op, &q(&[])).await;
    for over in [("prompt", "login"), ("max_age", "0")] {
        let r = br.authorize(&op, &q(&[over])).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{over:?}: the sign-in page, not the confirmation"
        );
    }
    let r = br
        .authorize(&op, &q(&[("prompt", "none"), ("max_age", "0")]))
        .await;
    assert_eq!(r.param("error").as_deref(), Some("login_required"));
    // max_age against the session's auth_time.
    let cookie = br.jar[SESSION_COOKIE].clone();
    let mut s =
        op.h.store
            .live_session(&cookie, now_epoch())
            .await
            .unwrap()
            .unwrap();
    s.auth_time = now_epoch() - 100;
    op.h.store.put_session(&cookie, &s).await.unwrap();
    assert_eq!(
        br.authorize(&op, &q(&[("max_age", "10")])).await.status,
        StatusCode::OK
    );
    assert_eq!(
        br.authorize(&op, &q(&[("max_age", "10"), ("prompt", "none")]))
            .await
            .param("error")
            .as_deref(),
        Some("login_required")
    );
    assert!(
        br.authorize(&op, &q(&[("max_age", "10000"), ("prompt", "none")]))
            .await
            .param("code")
            .is_some()
    );
}

/// An ID token for `who` for the default client.
async fn token_for(op: &Op, who: &Party) -> String {
    let mut br = Browser::default();
    let page = br.sign_in_as(op, &q(&[]), who, in_secs(600)).await;
    assert_eq!(page.status, StatusCode::OK);
    let done = br.resume_post(op, "continue").await;
    exchange(op, &done.param("code").unwrap()).await.json()["id_token"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn oidc_core_3_1_2_2_an_id_token_hint_is_compared_in_its_own_aud_sector() {
    let op = op();
    let mut br = Browser::default();
    let hint = {
        let done = br.full(&op, &q(&[])).await;
        exchange(&op, &done.param("code").unwrap()).await.json()["id_token"]
            .as_str()
            .unwrap()
            .to_string()
    };
    // For another client (another sector), the hint's `sub` is the one for
    // app-1's sector: it matches the same person all the same.
    let r = br
        .authorize(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("id_token_hint", &hint),
                ("prompt", "none"),
            ]),
        )
        .await;
    assert_eq!(
        r.param("error").as_deref(),
        Some("consent_required"),
        "{:?}",
        r.headers
    );
    let r = br
        .authorize(
            &op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("id_token_hint", &hint),
            ]),
        )
        .await;
    assert_eq!(
        r.header("location"),
        "/authorize/resume",
        "the session answered it"
    );
}

#[tokio::test]
async fn oidc_core_3_1_2_2_an_id_token_hint_for_another_subject_is_login_required() {
    let op = op();
    let bob = party(22);
    op.h.admission.admit(&bob.did);
    let bobs = token_for(&op, &bob).await;
    // Alice holds a session; the hint names Bob.
    let mut br = Browser::default();
    br.full(&op, &q(&[])).await;
    let r = br
        .authorize(&op, &q(&[("id_token_hint", &bobs), ("prompt", "none")]))
        .await;
    assert_eq!(r.param("error").as_deref(), Some("login_required"));
    // And if Alice signs in with the wallet for Bob's hint, resume says so.
    let alice = op.h.alice.clone();
    let mut fresh = Browser::default();
    let page = fresh.authorize(&op, &q(&[("id_token_hint", &bobs)])).await;
    assert_eq!(page.status, StatusCode::OK);
    fresh.wallet(&op, &alice, in_secs(600)).await;
    let r = fresh.get(&op, "/authorize/resume").await;
    assert_eq!(r.param("error").as_deref(), Some("login_required"));
}

#[tokio::test]
async fn oidc_core_3_1_2_2_an_id_token_hint_not_signed_here_is_refused() {
    let op = op();
    // Signed by another provider's keys, same claims shape.
    let other = {
        let mut b = bundle();
        for (i, s) in b.secrets.iter_mut().enumerate() {
            let mut bytes = s.key_type.multicodec_private().to_vec();
            bytes.extend_from_slice(&[9 + i as u8; 32]);
            s.private_key_multibase = multibase::encode(multibase::Base::Base58Btc, bytes);
        }
        TokenKeys::from_keyring(&ProviderKeyring::new(b).unwrap()).unwrap()
    };
    let claims = json!({"iss": ORIGIN, "sub": "x", "aud": APP, "exp": 1, "iat": 1});
    let forged = other.signer("ES256").unwrap().sign(&claims).await.unwrap();
    for hint in [forged.as_str(), "not.a.jwt", "x"] {
        let r = Browser::default()
            .authorize(&op, &q(&[("id_token_hint", hint)]))
            .await;
        assert_eq!(
            r.param("error").as_deref(),
            Some("invalid_request"),
            "{hint}"
        );
    }
}

#[tokio::test]
async fn an_id_token_hint_whose_aud_is_no_registered_client_is_invalid_request() {
    let op = op();
    let claims = json!({"iss": ORIGIN, "sub": "x", "aud": "ghost", "exp": 1, "iat": 1});
    let signed = op
        .st
        .keys()
        .signer("ES256")
        .unwrap()
        .sign(&claims)
        .await
        .unwrap();
    let r = Browser::default()
        .authorize(&op, &q(&[("id_token_hint", &signed)]))
        .await;
    assert_eq!(r.param("error").as_deref(), Some("invalid_request"));
}

#[tokio::test]
async fn the_session_never_outlives_not_after() {
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    br.sign_in_as(&op, &q(&[]), &alice, in_secs(120)).await;
    let s =
        op.h.store
            .live_session(&br.jar[SESSION_COOKIE], now_epoch())
            .await
            .unwrap()
            .unwrap();
    assert!(s.ends_at <= in_secs(120));
    // Past its end the row is not a session.
    assert!(
        op.h.store
            .live_session(&br.jar[SESSION_COOKIE], s.ends_at)
            .await
            .unwrap()
            .is_none()
    );
    // And an approval past not_after is not honoured at resume.
    br.authorize(&op, &q(&[])).await;
    let id = br.jar[AUTHZ_COOKIE].clone();
    op.h.store
        .authz_requests()
        .remove(format!("{id}:approval"))
        .await
        .unwrap();
    let old = AuthzApproval {
        did: alice.did.clone(),
        not_after: now_epoch() - 1,
        auth_time: now_epoch() - 10,
        sid: String::new(),
    };
    op.h.store.approve_authz(&id, &old).await.unwrap();
    assert_eq!(
        br.get(&op, "/authorize/resume")
            .await
            .param("error")
            .as_deref(),
        Some("access_denied")
    );
}

#[tokio::test]
async fn not_me_ends_the_session_and_redirects_access_denied() {
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    br.sign_in_as(&op, &q(&[]), &alice, in_secs(600)).await;
    let session = br.jar[SESSION_COOKIE].clone();
    let r = br.resume_post(&op, "not_me").await;
    assert_eq!(r.param("error").as_deref(), Some("access_denied"));
    assert_eq!(r.param("state").as_deref(), Some("st-1"));
    assert_eq!(r.param("iss").as_deref(), Some(ORIGIN));
    assert!(r.param("code").is_none());
    assert!(
        op.h.store
            .live_session(&session, now_epoch())
            .await
            .unwrap()
            .is_none()
    );
    assert!(!br.jar.contains_key(SESSION_COOKIE));
    let r = br.authorize(&op, &q(&[("prompt", "none")])).await;
    assert_eq!(r.param("error").as_deref(), Some("login_required"));
}

#[tokio::test]
async fn session_max_secs_0_means_no_session() {
    let op = build(0, unlimited, clients(), false);
    let mut br = Browser::default();
    let done = br.full(&op, &q(&[])).await;
    assert!(done.param("code").is_some());
    assert!(!br.jar.contains_key(SESSION_COOKIE));
    let r = br.authorize(&op, &q(&[("prompt", "none")])).await;
    assert_eq!(r.param("error").as_deref(), Some("login_required"));
    assert_eq!(
        br.authorize(&op, &q(&[])).await.status,
        StatusCode::OK,
        "the wallet again"
    );
}

// ── the flow, end to end, and the sweeper ───────────────────────────────────

#[tokio::test]
async fn a_full_flow_with_a_test_client_completes() {
    let op = op();
    let mut br = Browser::default();
    let t = tokens(&op, &mut br).await;
    let c = claims_of(t["id_token"].as_str().unwrap());
    assert_eq!(c["aud"], APP);
    let info = userinfo(&op, t["access_token"].as_str().unwrap())
        .await
        .json();
    assert_eq!(info["sub"], c["sub"]);
    // One sector, one subject: a second sign-in gives the same one.
    let again = tokens(&op, &mut Browser::default()).await;
    assert_eq!(
        claims_of(again["id_token"].as_str().unwrap())["sub"],
        c["sub"]
    );
}

#[tokio::test]
async fn the_sweeper_removes_what_has_expired() {
    let op = op();
    let done = Browser::default().full(&op, &q(&[])).await;
    let code = done.param("code").unwrap();
    assert_eq!(op.st.sweep().await.unwrap(), 0, "nothing is expired yet");
    let mut rec = op.h.store.code(&code).await.unwrap().unwrap();
    rec.issued_at = now_epoch() - 10_000;
    op.h.store.put_code(&code, &rec).await.unwrap();
    assert!(op.st.sweep().await.unwrap() >= 1);
    assert!(op.h.store.code(&code).await.unwrap().is_none());
    let _ = CodeRecord {
        authz_request_id: String::new(),
        issued_at: 0,
        used: false,
    };
}

#[tokio::test]
async fn step_4a_a_full_sign_in_is_counted_from_start_to_tokens() {
    let op = op();
    let before = op.st.metrics().render();
    assert!(
        before.contains("vti_oidc_sign_ins_started_total 0"),
        "{before}"
    );
    let _ = tokens(&op, &mut Browser::default()).await;
    let text = op.st.metrics().render();
    for line in [
        "vti_oidc_sign_ins_started_total 1",
        "vti_oidc_sign_ins_approved_total 1",
        "vti_oidc_tokens_issued_total{token=\"id\"} 1",
        "vti_oidc_tokens_issued_total{token=\"access\"} 1",
        "vti_oidc_tokens_issued_total{token=\"refresh\"} 1",
    ] {
        assert!(text.contains(line), "missing {line:?} in\n{text}");
    }
    // Nothing a person or an app holds is in the output.
    for secret in [op.h.alice.did.as_str(), APP, SECRET, ORIGIN] {
        assert!(!text.contains(secret), "{secret} leaked into the metrics");
    }
}

// ── key rotation (task 3d; note §3.8, assumptions A9, C4, K1 to K4) ─────────

/// The bundle a VTA rotation exports: every slot has a new key, the ids stay.
fn rotated_bundle() -> DidSecretsBundle {
    let mut b = bundle();
    for (i, s) in b.secrets.iter_mut().enumerate() {
        let mut bytes = s.key_type.multicodec_private().to_vec();
        bytes.extend_from_slice(&[0x40 + i as u8; 32]);
        s.private_key_multibase = multibase::encode(multibase::Base::Base58Btc, bytes);
    }
    b
}

/// The provider after `keys import` and a restart: the same store, allow list
/// and subject secret, the keys rebuilt from the imported keyring (`TokenKeys`
/// is built at start, as its documentation says).
fn restart_with(op: &mut Op, ring: &ProviderKeyring) {
    let st = Arc::new(
        OpState::new(
            OpSettings {
                issuer: ORIGIN.into(),
                tokens: TokensConfig::default(),
                clients: clients(),
                service_did: SERVICE_DID.into(),
                service_name: "Example sign-in".into(),
                link_host: LINK_HOST.into(),
            },
            op.h.store.clone(),
            op.h.admission.clone(),
            TokenKeys::from_keyring(ring).unwrap(),
            ring.subject_secret().clone(),
            op.h.door.clone(),
        )
        .with_metrics(op.h.host.metrics().clone()),
    );
    let signin = Arc::new(SigninState::new(op.h.door.clone(), LINK_HOST.into()));
    op.app = router(op.h.door.clone())
        .merge(signin_routes(signin))
        .merge(op::router(st.clone()));
    op.st = st;
}

fn kid_of(jwt: &str) -> String {
    let header: Value =
        serde_json::from_slice(&B64.decode(jwt.split('.').next().unwrap()).unwrap()).unwrap();
    header["kid"].as_str().unwrap().to_string()
}

fn kids(jwks: &Value) -> Vec<String> {
    jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_string())
        .collect()
}

async fn served_jwks(op: &Op) -> Value {
    raw(&op.app, Method::GET, "/jwks.json", &[], None)
        .await
        .json()
}

#[tokio::test]
async fn key_rotation_keeps_old_tokens_verifying_until_they_expire_and_new_tokens_use_the_new_kid()
{
    let mut op = op();
    let ttl = TokensConfig::default().id_token_ttl_secs;
    // The provider starts from a keyring this test holds, so the subject secret
    // survives the import, as it does in the store.
    let mut ring = ProviderKeyring::new(bundle()).unwrap();
    restart_with(&mut op, &ring);

    // Tokens signed before the rotation: one from a real sign-in (ES256), and
    // one per EdDSA name signed with the same key.
    let before = tokens(&op, &mut Browser::default()).await;
    let old_es = before["id_token"].as_str().unwrap().to_string();
    let old_claims = claims_of(&old_es);
    let claims = json!({"iss": ORIGIN, "sub": "x", "aud": APP, "exp": now_epoch() + ttl, "iat": now_epoch()});
    let mut old_ed = Vec::new();
    for alg in ["EdDSA", "Ed25519"] {
        old_ed.push(
            op.st
                .keys()
                .signer(alg)
                .unwrap()
                .sign(&claims)
                .await
                .unwrap(),
        );
    }
    let old_kids = kids(&served_jwks(&op).await);
    assert_eq!(old_kids.len(), 2, "one P-256 and one Ed25519 key");
    assert!(old_kids.contains(&kid_of(&old_es)));
    assert!(old_kids.contains(&kid_of(&old_ed[0])));

    // The operator imports the rotated bundle.
    let t0 = now_epoch();
    ring.import(
        rotated_bundle(),
        t0,
        vti_oidc_provider::keys::RetirePolicy::KeepFor(ttl),
    )
    .unwrap();
    restart_with(&mut op, &ring);

    // The JWKS lists the new keys and, while they are retained, the old ones.
    let listed = kids(&served_jwks(&op).await);
    assert_eq!(listed.len(), 4, "{listed:?}");
    for old in &old_kids {
        assert!(listed.contains(old), "old kid {old} still published");
    }
    let new_kids: Vec<_> = listed.iter().filter(|k| !old_kids.contains(k)).collect();
    assert_eq!(new_kids.len(), 2, "two new thumbprints");

    // Old tokens still verify: against the JWKS by `kid`, and by the provider.
    // Their `exp` is no later than the time the old keys stay published.
    let exp = old_claims["exp"].as_u64().unwrap();
    assert!(
        exp <= t0 + ttl,
        "a token signed before the import expires by drop_after"
    );
    for t in std::iter::once(&old_es).chain(old_ed.iter()) {
        assert!(op.st.keys().verify_own(t, now_epoch()).is_some(), "{t}");
        assert!(op.st.keys().verify_own(t, t0 + ttl - 1).is_some());
        // Not one second past `drop_after`: the retired key leaves the JWKS.
        assert!(op.st.keys().verify_own(t, t0 + ttl).is_none());
    }
    assert_eq!(kids(&op.st.keys().jwks(t0 + ttl - 1)).len(), 4);
    let after_drop = kids(&op.st.keys().jwks(t0 + ttl));
    assert_eq!(after_drop.len(), 2);
    assert!(after_drop.iter().all(|k| new_kids.contains(&k)));

    // New tokens: the new `kid`, verifying, and the same `sub` (the subject
    // secret does not change in a rotation).
    let new_es = tokens(&op, &mut Browser::default()).await["id_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!old_kids.contains(&kid_of(&new_es)));
    assert!(new_kids.contains(&&kid_of(&new_es)));
    assert!(op.st.keys().verify_own(&new_es, now_epoch()).is_some());
    assert_eq!(claims_of(&new_es)["sub"], old_claims["sub"]);
    for alg in ["EdDSA", "Ed25519"] {
        let t = op
            .st
            .keys()
            .signer(alg)
            .unwrap()
            .sign(&claims)
            .await
            .unwrap();
        assert!(new_kids.contains(&&kid_of(&t)));
        assert!(!old_kids.contains(&kid_of(&t)));
        assert!(op.st.keys().verify_own(&t, now_epoch()).is_some());
    }
}

#[tokio::test]
async fn key_rotation_with_drop_old_keys_unpublishes_the_old_keys_at_once() {
    let mut op = op();
    let old = tokens(&op, &mut Browser::default()).await["id_token"]
        .as_str()
        .unwrap()
        .to_string();
    let mut ring = ProviderKeyring::new(bundle()).unwrap();
    ring.import(
        rotated_bundle(),
        now_epoch(),
        vti_oidc_provider::keys::RetirePolicy::DropNow,
    )
    .unwrap();
    restart_with(&mut op, &ring);

    let listed = kids(&served_jwks(&op).await);
    assert_eq!(listed.len(), 2, "only the new keys: {listed:?}");
    assert!(!listed.contains(&kid_of(&old)));
    assert!(op.st.keys().verify_own(&old, now_epoch()).is_none());
    // And the old token is no longer an acceptable `id_token_hint`.
    let r = Browser::default()
        .authorize(&op, &q(&[("id_token_hint", &old)]))
        .await;
    assert_eq!(r.param("error").as_deref(), Some("invalid_request"));
}

#[tokio::test]
async fn a_second_rotation_keeps_the_first_retired_keys_until_their_own_time() {
    let ttl = TokensConfig::default().id_token_ttl_secs;
    let t0 = now_epoch();
    let mut ring = ProviderKeyring::new(bundle()).unwrap();
    let first = TokenKeys::from_keyring(&ring).unwrap();
    ring.import(
        rotated_bundle(),
        t0,
        vti_oidc_provider::keys::RetirePolicy::KeepFor(ttl),
    )
    .unwrap();
    let mut third = rotated_bundle();
    for (i, s) in third.secrets.iter_mut().enumerate() {
        let mut bytes = s.key_type.multicodec_private().to_vec();
        bytes.extend_from_slice(&[0x77 + i as u8; 32]);
        s.private_key_multibase = multibase::encode(multibase::Base::Base58Btc, bytes);
    }
    // A second rotation half way through the retention window.
    ring.import(
        third,
        t0 + ttl / 2,
        vti_oidc_provider::keys::RetirePolicy::KeepFor(ttl),
    )
    .unwrap();
    let keys = TokenKeys::from_keyring(&ring).unwrap();
    assert_eq!(kids(&keys.jwks(t0 + ttl / 2)).len(), 6);
    // The first set leaves at its own drop_after; the second set stays.
    assert_eq!(kids(&keys.jwks(t0 + ttl)).len(), 4);
    assert_eq!(kids(&keys.jwks(t0 + ttl / 2 + ttl)).len(), 2);
    let old = first.signer("ES256").unwrap();
    let claims = json!({"iss": ORIGIN, "sub": "x", "aud": APP, "exp": t0 + ttl, "iat": t0});
    let t = old.sign(&claims).await.unwrap();
    assert!(keys.verify_own(&t, t0 + ttl - 1).is_some());
    assert!(keys.verify_own(&t, t0 + ttl).is_none());
}

// ── coverage-review additions ───────────────────────────────────────────────
// Each test below closes a rule that had no failing-if-broken test (see
// docs/05-design-notes/oidc-provider-test-review.md, section 3).

/// A code for `over`'s client, with no exchange yet.
async fn code_for(op: &Op, over: &[(&str, &str)]) -> String {
    let done = Browser::default().full(op, &q(over)).await;
    done.param("code")
        .unwrap_or_else(|| panic!("no code for {over:?}: {:?}", done.headers))
}

fn error_of(r: &Resp) -> String {
    r.json()["error"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn token_client_authentication_failures_are_all_invalid_client() {
    let op = op();
    let grant: &[(&str, &str)] = &[("grant_type", "authorization_code"), ("code", "x")];
    let enc = |s: &str| STANDARD.encode(s);
    // Basic header values that cannot be credentials: 401 + the Basic challenge.
    for bad in [
        "Basic !!!not-base64!!!".to_string(),
        format!("Basic {}", enc("no-colon-here")),
        format!("Basic {}", enc(":")),
        "Bearer abc".to_string(),
        "Basic".to_string(),
        format!("Basic {}", STANDARD.encode([0xff, 0xfe, b':', 0xff])),
    ] {
        let r = token(&op, Some(("authorization", bad.clone())), grant).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{bad}: {}", r.text());
        assert_eq!(error_of(&r), "invalid_client", "{bad}");
        assert!(r.header("www-authenticate").starts_with("Basic"), "{bad}");
        assert!(r.is_no_store());
    }
    // An empty secret and a one-character-off secret are refused the same way.
    for secret in ["", &SECRET[..SECRET.len() - 1], "wrong"] {
        let r = token(&op, Some(basic(APP, secret)), grant).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{secret:?}");
    }
    // An unknown client is indistinguishable from a wrong secret.
    let r = token(&op, Some(basic("ghost", SECRET)), grant).await;
    assert_eq!(
        (r.status, error_of(&r)),
        (StatusCode::UNAUTHORIZED, "invalid_client".into())
    );
    // Two methods at once (Basic and a body secret) is a bad request, not a pass.
    let mut both = grant.to_vec();
    both.push(("client_secret", SECRET));
    let r = token(&op, Some(basic(APP, SECRET)), &both).await;
    assert_eq!(
        (r.status, error_of(&r)),
        (StatusCode::BAD_REQUEST, "invalid_request".into())
    );
    // Basic naming one client and a body naming another.
    let mut other = grant.to_vec();
    other.push(("client_id", POST_APP));
    let r = token(&op, Some(basic(APP, SECRET)), &other).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // No credentials at all.
    let r = token(&op, None, grant).await;
    assert_eq!(
        (r.status, error_of(&r)),
        (StatusCode::BAD_REQUEST, "invalid_client".into())
    );
    // A confidential client that registered Basic may not send its secret in the body.
    let mut post = grant.to_vec();
    post.extend([("client_id", APP), ("client_secret", SECRET)]);
    assert_eq!(error_of(&token(&op, None, &post).await), "invalid_client");
    // A public client presents no secret: one sent is refused (never "none" with a secret).
    let mut public = grant.to_vec();
    public.extend([("client_id", PUB), ("client_secret", SECRET)]);
    assert_eq!(error_of(&token(&op, None, &public).await), "invalid_client");
    // ... and a public client cannot use Basic either.
    let r = token(&op, Some(basic(PUB, "")), grant).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_request_shape_is_enforced_and_every_refusal_is_uncached() {
    let op = op();
    let auth = || Some(basic(APP, SECRET));
    // Not a form.
    let r = raw(
        &op.app,
        Method::POST,
        "/token",
        &[
            ("content-type", "application/json".into()),
            basic(APP, SECRET),
        ],
        Some("{\"grant_type\":\"authorization_code\"}".into()),
    )
    .await;
    assert_eq!(error_of(&r), "invalid_request");
    // A body over 64 KiB.
    let big = format!("grant_type=authorization_code&code={}", "a".repeat(70_000));
    let r = raw(
        &op.app,
        Method::POST,
        "/token",
        &[FORM_HEADER(), basic(APP, SECRET)],
        Some(big),
    )
    .await;
    assert_eq!(
        (r.status, error_of(&r)),
        (StatusCode::BAD_REQUEST, "invalid_request".into())
    );
    // A repeated parameter (RFC 6749 §3.2).
    let r = raw(
        &op.app,
        Method::POST,
        "/token",
        &[FORM_HEADER(), basic(APP, SECRET)],
        Some("grant_type=authorization_code&grant_type=refresh_token&code=x".into()),
    )
    .await;
    assert_eq!(error_of(&r), "invalid_request");
    assert!(
        r.json()["error_description"]
            .as_str()
            .unwrap()
            .contains("repeated")
    );
    // GET is not allowed.
    let r = raw(&op.app, Method::GET, "/token", &[], None).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    // Grants this provider does not offer.
    for g in ["password", "client_credentials", "implicit", ""] {
        let r = token(&op, auth(), &[("grant_type", g)]).await;
        assert_eq!(error_of(&r), "unsupported_grant_type", "{g:?}");
    }
    let r = token(&op, auth(), &[]).await;
    assert_eq!(error_of(&r), "unsupported_grant_type");
    // The code grant without a code, with an unknown one, with an empty one.
    let r = token(&op, auth(), &[("grant_type", "authorization_code")]).await;
    assert_eq!(error_of(&r), "invalid_request");
    for (code, expect) in [("", "invalid_request"), ("no-such-code", "invalid_grant")] {
        let r = token(
            &op,
            auth(),
            &[("grant_type", "authorization_code"), ("code", code)],
        )
        .await;
        assert_eq!(error_of(&r), expect, "{code:?}");
        assert!(r.is_no_store());
    }
    // Credentials in the query are refused whichever name they use.
    for query in ["client_secret=x", "client_id=app-1"] {
        let r = raw(
            &op.app,
            Method::POST,
            &format!("/token?{query}"),
            &[FORM_HEADER(), basic(APP, SECRET)],
            Some(form(&[("grant_type", "authorization_code"), ("code", "x")])),
        )
        .await;
        assert_eq!(error_of(&r), "invalid_request", "{query}");
    }
}

#[allow(non_snake_case)]
fn FORM_HEADER() -> (&'static str, String) {
    (FORM.0, FORM.1.to_string())
}

#[tokio::test]
async fn a_redirect_uri_that_differs_at_the_token_endpoint_is_invalid_grant() {
    let op = op();
    for presented in [
        None,
        Some(format!("{APP_CB}/")),
        Some(APP_CB.to_uppercase()),
        Some(format!("{APP_CB}?x=1")),
        Some("https://app.example.org/other".to_string()),
        Some(String::new()),
    ] {
        let code = code_for(&op, &[]).await;
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", VERIFIER),
        ];
        if let Some(p) = presented.as_deref() {
            fields.push(("redirect_uri", p));
        }
        let r = token(&op, Some(basic(APP, SECRET)), &fields).await;
        assert_eq!(error_of(&r), "invalid_grant", "{presented:?}: {}", r.text());
        assert!(r.json().get("id_token").is_none());
    }
}

#[tokio::test]
async fn the_code_verifier_must_be_present_well_formed_and_match() {
    let op = op();
    let s256 = |v: &str| B64.encode(Sha256::digest(v.as_bytes()));
    let long = |n: usize| "a".repeat(n);
    // (verifier, accepted): the challenge is always the hash of that very verifier,
    // so only the verifier's own form (RFC 7636 §4.1) can refuse it.
    let cases = [
        (long(42), false),
        (long(43), true),
        (long(128), true),
        (long(129), false),
        (format!("{}!", long(60)), false),
        (format!("{} {}", long(30), long(30)), false),
        (format!("{}-._~", long(43)), true),
        (format!("{}é", long(60)), false),
    ];
    for (verifier, accepted) in cases {
        let code = code_for(&op, &[("code_challenge", &s256(&verifier))]).await;
        let r = token(
            &op,
            Some(basic(APP, SECRET)),
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", APP_CB),
                ("code_verifier", &verifier),
            ],
        )
        .await;
        let expect = if accepted {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(
            r.status,
            expect,
            "len {} {:?}: {}",
            verifier.len(),
            &verifier[..3],
            r.text()
        );
    }
    // A challenge was recorded and no verifier is sent.
    let code = code_for(&op, &[]).await;
    let r = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
        ],
    )
    .await;
    assert_eq!(error_of(&r), "invalid_grant");
    assert!(
        r.json()["error_description"]
            .as_str()
            .unwrap()
            .contains("missing")
    );
    // A verifier of the right form for another challenge.
    let r = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", &long(60)),
        ],
    )
    .await;
    assert_eq!(error_of(&r), "invalid_grant");
}

#[tokio::test]
async fn a_pkce_failure_does_not_spend_the_code_and_a_later_use_still_needs_the_verifier() {
    // The wrong verifier is refused before the code is claimed, so the owner of
    // the real verifier can still finish; the thief with the wrong one never can.
    let op = op();
    let code = code_for(&op, &[]).await;
    let bad = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", &"b".repeat(60)),
        ],
    )
    .await;
    assert_eq!(error_of(&bad), "invalid_grant");
    assert_eq!(exchange(&op, &code).await.status, StatusCode::OK);
}

#[tokio::test]
async fn refresh_grant_refusals() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let refresh = t["refresh_token"].as_str().unwrap().to_string();
    let rg = |r: &str| {
        vec![("grant_type", "refresh_token"), ("refresh_token", r)]
            .into_iter()
            .map(|(a, b)| (a, b.to_string()))
            .collect::<Vec<_>>()
    };
    let call = |auth, r: String| {
        let op = &op;
        async move {
            let fields = rg(&r);
            let borrowed: Vec<(&str, &str)> =
                fields.iter().map(|(a, b)| (*a, b.as_str())).collect();
            token(op, Some(auth), &borrowed).await
        }
    };
    // A client that was not configured for refresh tokens.
    let r = call(basic(SP, SP_SECRET), refresh.clone()).await;
    assert_eq!(error_of(&r), "unauthorized_client");
    // Missing and unknown tokens.
    let r = token(
        &op,
        Some(basic(APP, SECRET)),
        &[("grant_type", "refresh_token")],
    )
    .await;
    assert_eq!(error_of(&r), "invalid_request");
    assert_eq!(
        error_of(&call(basic(APP, SECRET), "nope".into()).await),
        "invalid_grant"
    );
    // Presented by a different client that is also allowed refresh tokens.
    let mut other = client(
        "app-other",
        "client_secret_basic",
        Some("other-secret-0123456789"),
        "https://other2.example.org/cb",
    );
    other.refresh_tokens = true;
    let mut list = clients();
    list.push(other);
    let op2 = build(3600, unlimited, list, false);
    let t2 = tokens(&op2, &mut Browser::default()).await;
    let r = call_on(
        &op2,
        basic("app-other", "other-secret-0123456789"),
        t2["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(error_of(&r), "invalid_grant", "{}", r.text());
    assert!(
        r.json()["error_description"]
            .as_str()
            .unwrap()
            .contains("another client")
    );
    // An expired refresh token, and one past the grant's end.
    for (expires, not_after) in [
        (now_epoch() - 1, now_epoch() + 600),
        (now_epoch() + 600, now_epoch() - 1),
    ] {
        let t = tokens(&op, &mut Browser::default()).await;
        let token_str = t["refresh_token"].as_str().unwrap();
        let mut rec = op.h.store.refresh(token_str).await.unwrap().unwrap();
        rec.expires_at = expires;
        rec.not_after = not_after;
        op.h.store.put_refresh(token_str, &rec).await.unwrap();
        let r = call(basic(APP, SECRET), token_str.to_string()).await;
        assert_eq!(error_of(&r), "invalid_grant", "{expires} {not_after}");
    }
    // A revoked family refuses its refresh token even if the row survives.
    let t = tokens(&op, &mut Browser::default()).await;
    let token_str = t["refresh_token"].as_str().unwrap();
    let rec = op.h.store.refresh(token_str).await.unwrap().unwrap();
    op.h.store
        .revoke_family(&rec.family_id, now_epoch())
        .await
        .unwrap();
    op.h.store.put_refresh(token_str, &rec).await.unwrap();
    assert_eq!(
        error_of(&call(basic(APP, SECRET), token_str.to_string()).await),
        "invalid_grant"
    );
    // The untouched one still works exactly once.
    assert_eq!(
        call(basic(APP, SECRET), refresh.clone()).await.status,
        StatusCode::OK
    );
    assert_eq!(
        call(basic(APP, SECRET), refresh).await.status,
        StatusCode::BAD_REQUEST
    );
}

async fn call_on(op: &Op, auth: (&'static str, String), refresh: &str) -> Resp {
    token(
        op,
        Some(auth),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await
}

#[tokio::test]
async fn a_refresh_after_the_grace_window_revokes_the_whole_family() {
    // RFC 9700 §2.2.2: a spent token presented later is theft; the newest
    // token of the family dies with it.
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let first = t["refresh_token"].as_str().unwrap().to_string();
    let second = call_on(&op, basic(APP, SECRET), &first).await.json();
    let newest = second["refresh_token"].as_str().unwrap().to_string();
    let access = second["access_token"].as_str().unwrap().to_string();
    // Age the spend marker so the replay is past the race grace.
    let spent_key = format!("{}:spent", digest_hex(&first));
    let marker = serde_json::json!({"until": now_epoch() + 3600, "at": now_epoch() - 600});
    op.h.store
        .refresh_tokens()
        .insert(spent_key, &marker)
        .await
        .unwrap();
    assert_eq!(
        error_of(&call_on(&op, basic(APP, SECRET), &first).await),
        "invalid_grant"
    );
    assert_eq!(
        error_of(&call_on(&op, basic(APP, SECRET), &newest).await),
        "invalid_grant"
    );
    assert_eq!(
        userinfo(&op, &access).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn userinfo_refuses_expired_tokens_and_unusual_credentials() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let access = t["access_token"].as_str().unwrap().to_string();
    assert_eq!(userinfo(&op, &access).await.status, StatusCode::OK);
    // POST with the token in the form body.
    let r = raw(
        &op.app,
        Method::POST,
        "/userinfo",
        &[FORM_HEADER()],
        Some(form(&[("access_token", &access)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert!(r.is_no_store());
    // Header and body both: RFC 6750 §2 allows one method per request.
    let r = raw(
        &op.app,
        Method::POST,
        "/userinfo",
        &[FORM_HEADER(), ("authorization", format!("Bearer {access}"))],
        Some(form(&[("access_token", &access)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.header("www-authenticate").contains("invalid_request"));
    // A GET never reads the body, and a non-Bearer scheme or empty token is no token.
    for header_value in ["Basic abc", "Bearer", "Bearer  ", "Token abc"] {
        let r = raw(
            &op.app,
            Method::GET,
            "/userinfo",
            &[("authorization", header_value.into())],
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{header_value}");
    }
    assert!(
        !raw(&op.app, Method::GET, "/userinfo", &[], None)
            .await
            .header("www-authenticate")
            .contains("error=")
    );
    // Unknown token.
    let r = userinfo(&op, "no-such-token").await;
    assert!(r.header("www-authenticate").contains("invalid_token"));
    // Expired at the access token's own end, and past the grant's end.
    for (expires, not_after) in [
        (now_epoch() - 1, now_epoch() + 600),
        (now_epoch() + 600, now_epoch() - 1),
    ] {
        let mut rec = op.h.store.access(&access).await.unwrap().unwrap();
        let saved = (rec.expires_at, rec.not_after);
        rec.expires_at = expires;
        rec.not_after = not_after;
        op.h.store.put_access(&access, &rec).await.unwrap();
        let r = userinfo(&op, &access).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{expires} {not_after}");
        assert!(r.header("www-authenticate").contains("invalid_token"));
        rec.expires_at = saved.0;
        rec.not_after = saved.1;
        op.h.store.put_access(&access, &rec).await.unwrap();
    }
    // A revoked family with its row still in place.
    let rec = op.h.store.access(&access).await.unwrap().unwrap();
    op.h.store
        .revoke_family(&rec.family_id, now_epoch())
        .await
        .unwrap();
    op.h.store.put_access(&access, &rec).await.unwrap();
    assert_eq!(
        userinfo(&op, &access).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_access_token_for_a_client_removed_from_the_configuration_is_refused() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let access = t["access_token"].as_str().unwrap().to_string();
    let mut rec = op.h.store.access(&access).await.unwrap().unwrap();
    rec.client_id = "ghost".into();
    op.h.store.put_access(&access, &rec).await.unwrap();
    assert_eq!(
        userinfo(&op, &access).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn authorize_request_shape_errors() {
    let op = op();
    // POST /authorize that is not a form is shown, never redirected.
    let r = raw(
        &op.app,
        Method::POST,
        "/authorize",
        &[("content-type", "application/json".into())],
        Some("{}".into()),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.location().is_none());
    // A body over 64 KiB.
    let r = raw(
        &op.app,
        Method::POST,
        "/authorize",
        &[FORM_HEADER()],
        Some(format!("client_id={APP}&state={}", "s".repeat(70_000))),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    // Errors after the redirect URI is trusted are redirected, with state and iss.
    for (over, error) in [
        (("max_age", "abc"), "invalid_request"),
        (("max_age", "-5"), "invalid_request"),
        (("code_challenge", "short"), "invalid_request"),
        (
            (
                "code_challenge",
                "has spaces and is exactly forty-three chars!!",
            ),
            "invalid_request",
        ),
        (("code_challenge_method", "plain"), "invalid_request"),
        (("scope", "email profile"), "invalid_scope"),
        (("scope", "openidx"), "invalid_scope"),
        (("response_type", "id_token"), "unsupported_response_type"),
        (("response_type", "code token"), "unsupported_response_type"),
    ] {
        let r = Browser::default().authorize(&op, &q(&[over])).await;
        assert_eq!(r.status, StatusCode::FOUND, "{over:?}");
        assert_eq!(r.param("error").as_deref(), Some(error), "{over:?}");
        assert_eq!(r.param("state").as_deref(), Some("st-1"));
        assert_eq!(r.param("iss").as_deref(), Some(ORIGIN));
        assert!(r.param("code").is_none());
    }
}

#[tokio::test]
async fn the_resume_form_is_checked_before_a_code_is_minted() {
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    br.sign_in_as(&op, &q(&[]), &alice, now_epoch() + 3600)
        .await;
    let id = br.jar[AUTHZ_COOKIE].clone();
    // Not a form.
    let r = br
        .send(&op, Method::POST, "/authorize/resume", Some(ORIGIN), None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // A foreign Origin, even with the right id.
    let r = raw(
        &op.app,
        Method::POST,
        "/authorize/resume",
        &[
            FORM_HEADER(),
            ("origin", "https://evil.example.org".into()),
            ("cookie", format!("{AUTHZ_COOKIE}={id}")),
        ],
        Some(form(&[("authz_id", &id), ("action", "continue")])),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.location().is_none());
    // An action that is neither choice.
    for action in ["", "approve", "CONTINUE", "continue "] {
        let r = br.resume_post(&op, action).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{action:?}");
        assert!(r.param("code").is_none());
    }
    // None of those spent the sign-in.
    assert!(
        br.resume_post(&op, "continue")
            .await
            .param("code")
            .is_some()
    );
    // A second submit has no cookie left and gets no second code.
    let again = br.resume_post(&op, "continue").await;
    assert!(again.param("code").is_none());
}

#[tokio::test]
async fn redirect_uri_matching_is_exact_for_randomised_near_misses() {
    // A small seeded generator: every mutation of the registered URI that is
    // not byte-identical must be shown on the provider's page, never redirected.
    let op = op();
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let suffixes = [
        "/", "?", "#", "?a=b", "#f", "%2F", ".", "/..", "//", ";x", "\\", "%00", " ",
    ];
    let mut tried = std::collections::BTreeSet::new();
    for _ in 0..40 {
        let mut uri = APP_CB.to_string();
        match next() % 4 {
            0 => uri.push_str(suffixes[(next() as usize) % suffixes.len()]),
            1 => {
                let at = (next() as usize) % uri.len();
                let c = (b'a' + (next() % 26) as u8) as char;
                uri.replace_range(at..at + 1, &c.to_string());
            }
            2 => {
                uri = uri.replacen(
                    "https://",
                    ["http://", "HTTPS://", "https://user@", "//"][(next() % 4) as usize],
                    1,
                )
            }
            _ => {
                uri = uri.replacen(
                    "app.example.org",
                    [
                        "app.example.org:443",
                        "app.example.org.",
                        "APP.example.org",
                        "evil.example.org",
                    ][(next() % 4) as usize],
                    1,
                )
            }
        }
        if uri == APP_CB || !tried.insert(uri.clone()) {
            continue;
        }
        let r = Browser::default()
            .authorize(&op, &q(&[("redirect_uri", &uri)]))
            .await;
        assert!(
            r.location().is_none() && r.status.is_client_error(),
            "{uri:?} was accepted: {} {:?}",
            r.status,
            r.headers.get(header::LOCATION)
        );
    }
    assert!(
        tried.len() > 15,
        "the generator produced too few cases: {}",
        tried.len()
    );
    // Sanity: the unmodified URI is accepted by the same path.
    let r = Browser::default().authorize(&op, &q(&[])).await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn id_tokens_verify_with_an_independent_implementation_of_the_published_keys() {
    // The provider's own `verify_own` shares its code with the signer. This test
    // checks the signature with `p256` and `ed25519-dalek` directly, from the
    // JWKS a relying party would fetch, and checks the header and claims by hand.
    use ed25519_dalek::{Signature as EdSig, Verifier as _, VerifyingKey as EdKey};
    use p256::ecdsa::{Signature as PSig, VerifyingKey as PKey};
    let op = op();
    let jwks = raw(&op.app, Method::GET, "/jwks.json", &[], None)
        .await
        .json();
    let keys = jwks["keys"].as_array().unwrap();
    for (client_id, alg, redirect, secret, method, verifier_less) in [
        (APP, "ES256", APP_CB, SECRET, "basic", false),
        (POST_APP, "Ed25519", POST_CB, POST_SECRET, "post", true),
    ] {
        let mut over = vec![
            ("client_id", client_id),
            ("redirect_uri", redirect),
            ("nonce", "n-xyz"),
        ];
        if verifier_less {
            over.extend([("code_challenge", ""), ("code_challenge_method", "")]);
        }
        let code = code_for(&op, &over).await;
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect),
        ];
        if !verifier_less {
            fields.push(("code_verifier", VERIFIER));
        }
        let r = if method == "basic" {
            token(&op, Some(basic(client_id, secret)), &fields).await
        } else {
            fields.extend([("client_id", client_id), ("client_secret", secret)]);
            token(&op, None, &fields).await
        };
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        let jwt = r.json()["id_token"].as_str().unwrap().to_string();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(&B64.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], alg);
        let jwk = keys
            .iter()
            .find(|k| k["kid"] == header["kid"])
            .expect("kid in the JWKS");
        let signed = format!("{}.{}", parts[0], parts[1]);
        let sig = B64.decode(parts[2]).unwrap();
        assert_eq!(sig.len(), 64, "raw r||s / R||S, not DER");
        let dec = |n: &str| B64.decode(jwk[n].as_str().unwrap()).unwrap();
        match alg {
            "ES256" => {
                assert_eq!(
                    (jwk["kty"].as_str(), jwk["crv"].as_str()),
                    (Some("EC"), Some("P-256"))
                );
                let mut sec1 = vec![4u8];
                sec1.extend(dec("x"));
                sec1.extend(dec("y"));
                let key = PKey::from_sec1_bytes(&sec1).unwrap();
                key.verify(signed.as_bytes(), &PSig::from_slice(&sig).unwrap())
                    .unwrap();
                // A flipped byte of the payload must not verify.
                let forged = format!("{}.{}", parts[0], B64.encode(b"{\"sub\":\"x\"}"));
                assert!(
                    key.verify(forged.as_bytes(), &PSig::from_slice(&sig).unwrap())
                        .is_err()
                );
            }
            _ => {
                assert_eq!(
                    (jwk["kty"].as_str(), jwk["crv"].as_str()),
                    (Some("OKP"), Some("Ed25519"))
                );
                let key = EdKey::from_bytes(&dec("x").try_into().unwrap()).unwrap();
                key.verify(signed.as_bytes(), &EdSig::from_slice(&sig).unwrap())
                    .unwrap();
                let forged = format!("{}.{}", parts[0], B64.encode(b"{\"sub\":\"x\"}"));
                assert!(
                    key.verify(forged.as_bytes(), &EdSig::from_slice(&sig).unwrap())
                        .is_err()
                );
            }
        }
        let c = claims_of(&jwt);
        assert_eq!(c["iss"], ORIGIN);
        assert_eq!(c["aud"], client_id);
        assert_eq!(c["nonce"], "n-xyz");
        let (iat, exp) = (c["iat"].as_u64().unwrap(), c["exp"].as_u64().unwrap());
        assert!(exp > iat && iat <= now_epoch() + 1 && iat + 60 >= now_epoch());
        assert!(
            c["sub"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && !s.starts_with("did:"))
        );
        assert!(c["auth_time"].as_u64().is_some());
        let sid = c["sid"].as_str().expect("every ID token carries a sid");
        assert!(sid.len() >= 22 && !sid.starts_with("did:"));
    }
}

#[tokio::test]
async fn a_code_is_refused_to_another_authenticated_client_that_has_every_other_detail_right() {
    // Another registered, correctly authenticated client presents the first
    // client's code with its redirect URI and verifier. Only the binding of the
    // code to the client it was issued to can refuse it (RFC 6749 §4.1.3).
    let op = op();
    let code = code_for(&op, &[]).await;
    let r = token(
        &op,
        Some(basic(SP, SP_SECRET)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_CB),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(error_of(&r), "invalid_grant", "{}", r.text());
    assert!(
        r.json()["error_description"]
            .as_str()
            .unwrap()
            .contains("another client")
    );
    assert!(r.json().get("id_token").is_none());
    // The rightful client can still use its code.
    assert_eq!(exchange(&op, &code).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_code_whose_grant_has_ended_gets_no_tokens() {
    // The wallet's grant (`not_after`) ended between the redirect and the
    // exchange: no token, even though the person is still on the allow list.
    let op = op();
    let code = code_for(&op, &[]).await;
    let authz =
        op.h.store
            .code(&code)
            .await
            .unwrap()
            .unwrap()
            .authz_request_id;
    let mut approval = op.h.store.authz_approval(&authz).await.unwrap().unwrap();
    approval.not_after = now_epoch() - 1;
    op.h.store
        .authz_requests()
        .remove(format!("{authz}:approval"))
        .await
        .unwrap();
    op.h.store.approve_authz(&authz, &approval).await.unwrap();
    let r = exchange(&op, &code).await;
    assert_eq!(error_of(&r), "invalid_grant", "{}", r.text());
    assert!(r.json().get("access_token").is_none());
}

#[tokio::test]
async fn userinfo_accepts_only_the_bearer_scheme_and_reads_a_form_only_from_a_post() {
    // Found by cargo-mutants: the scheme check, the POST-only form rule and the
    // 64 KiB cap each survived the first review's userinfo tests.
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let access = t["access_token"].as_str().unwrap().to_string();
    // A VALID token under another scheme is no token (RFC 6750 §2.1).
    for scheme in ["Basic", "Token", "Digest", "Bearertoken"] {
        let r = raw(
            &op.app,
            Method::GET,
            "/userinfo",
            &[("authorization", format!("{scheme} {access}"))],
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{scheme}");
    }
    // The scheme name is case-insensitive.
    let r = raw(
        &op.app,
        Method::GET,
        "/userinfo",
        &[("authorization", format!("bEaReR {access}"))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // An empty token after the scheme is "no token" in the challenge's shape
    // (no `error`), not an invalid one.
    let r = raw(
        &op.app,
        Method::GET,
        "/userinfo",
        &[("authorization", "Bearer  ".into())],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // A GET never reads a form body, even one that names a valid token.
    let r = raw(
        &op.app,
        Method::GET,
        "/userinfo",
        &[FORM_HEADER()],
        Some(form(&[("access_token", &access)])),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(!r.header("www-authenticate").contains("error="));
    // A POST form larger than a few KiB but under 64 KiB is read; over 64 KiB it is not.
    let padded = |n: usize| form(&[("access_token", &access), ("pad", &"x".repeat(n))]);
    let r = raw(
        &op.app,
        Method::POST,
        "/userinfo",
        &[FORM_HEADER()],
        Some(padded(5_000)),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let r = raw(
        &op.app,
        Method::POST,
        "/userinfo",
        &[FORM_HEADER()],
        Some(padded(70_000)),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

// ── polish: a refused Origin is logged ──────────────────────────────────────

/// A `tracing` writer that keeps what it is given.
#[derive(Clone, Default)]
struct LogBuf(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[tokio::test]
async fn a_form_post_refused_on_its_origin_logs_a_warning_without_secrets() {
    let logs = LogBuf::default();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );
    // With one subscriber alive, `tracing` takes a callsite's interest from the thread that
    // reaches it first: a parallel test without one would switch the warning off for this
    // one too. A second keeps `tracing` asking every live subscriber instead.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    br.sign_in_as(&op, &q(&[]), &alice, in_secs(600)).await;
    let id = br.jar[AUTHZ_COOKIE].clone();
    let body = form(&[("authz_id", &id), ("action", "continue")]);
    for origin in [Some("null"), Some("https://evil.example.org"), None] {
        let r = br
            .send(
                &op,
                Method::POST,
                "/authorize/resume",
                origin,
                Some(body.clone()),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    let text = logs.text();
    assert_eq!(text.matches("WARN").count(), 3, "{text}");
    assert!(text.contains("/authorize/resume"), "{text}");
    assert!(text.contains("null"), "{text}");
    assert!(text.contains("https://evil.example.org"), "{text}");
    assert!(text.contains("missing"), "{text}");
    // No cookie value, no authorization id, no form body.
    assert!(!text.contains(&id), "{text}");
    assert!(!text.contains("continue"), "{text}");
}

// ── polish: error pages ─────────────────────────────────────────────────────

/// A page a person reads: a viewport, the provider's own stylesheet and nothing else loaded.
fn assert_readable_page(r: &Resp) {
    let text = r.text();
    assert!(text.contains("name=\"viewport\""), "{text}");
    assert!(text.contains("href=\"/signin/signin.css\""), "{text}");
    assert!(!text.contains("<script"), "{text}");
    assert!(!text.contains("http://"), "{text}");
    let csp = r.header("content-security-policy");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(csp.contains("style-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(r.header("x-frame-options"), "DENY");
}

#[tokio::test]
async fn error_pages_are_styled_have_a_viewport_and_no_open_redirect() {
    let op = op();
    // No cookie at all.
    let gone = Browser::default().get(&op, "/authorize/resume").await;
    assert_eq!(gone.status, StatusCode::BAD_REQUEST);
    assert_readable_page(&gone);
    assert!(
        !gone.text().contains("href=\"https:"),
        "no application is known"
    );
    // An unregistered client, an unregistered redirect address.
    for query in [
        q(&[("client_id", "nobody")]),
        q(&[("redirect_uri", "https://evil.example.org/cb")]),
    ] {
        let r = Browser::default().authorize(&op, &query).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_readable_page(&r);
        assert!(!r.text().contains("evil.example.org"));
        assert!(
            !r.text().contains("href=\"https:"),
            "never a link to what the request named"
        );
    }
}

#[tokio::test]
async fn back_from_a_signed_in_page_links_only_to_the_registered_application() {
    let op = op();
    let mut br = Browser::default();
    let done = br.full(&op, &q(&[])).await;
    assert!(done.param("code").is_some());
    // The sign-in is spent and its cookie is gone; Back lands on resume again.
    let back = br.get(&op, "/authorize/resume").await;
    assert_eq!(back.status, StatusCode::BAD_REQUEST);
    assert_readable_page(&back);
    let text = back.text();
    // The provider session confirmed `app-1`: the link is the origin of its
    // registered redirect address, nothing taken from the request.
    assert!(text.contains("href=\"https://app.example.org/\""), "{text}");
    assert_eq!(text.matches("href=\"https:").count(), 1, "{text}");
    assert!(
        !text.contains("Start again from the application"),
        "plain wording: {text}"
    );
}

// ── polish: an expired sign-in ──────────────────────────────────────────────

#[tokio::test]
async fn an_expired_sign_in_says_so_and_differs_from_one_not_started_here() {
    let op = op();
    let mut never = Browser::default();
    let none = never.get(&op, "/authorize/resume").await;
    assert!(
        none.text().contains("not started in this browser"),
        "{}",
        none.text()
    );
    // A cookie that names a request the provider no longer holds.
    let mut late = Browser::default();
    late.jar.insert(
        AUTHZ_COOKIE.into(),
        vti_oidc_provider::cookie::new_authz_id(),
    );
    let expired = late.get(&op, "/authorize/resume").await;
    assert_eq!(expired.status, StatusCode::BAD_REQUEST);
    let text = expired.text();
    assert!(text.contains("expired"), "{text}");
    assert!(!text.contains("not started in this browser"), "{text}");
}

// ── polish: the confirmation page ───────────────────────────────────────────

fn named(mut c: ClientConfig, name: &str) -> ClientConfig {
    let mut v = serde_json::to_value(&c).unwrap();
    v["app_name"] = json!(name);
    c = serde_json::from_value(v).unwrap();
    c
}

fn op_with_app_name(name: &str) -> Op {
    let mut cs = clients();
    cs[0] = named(cs[0].clone(), name);
    build(3600, unlimited, cs, false)
}

#[tokio::test]
async fn the_confirmation_page_names_the_application_and_is_readable() {
    let op = op_with_app_name("Lakeside School");
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    let page = br.sign_in_as(&op, &q(&[]), &alice, in_secs(600)).await;
    assert_eq!(page.status, StatusCode::OK);
    let text = page.text();
    assert!(text.contains("Lakeside School"), "{text}");
    assert!(text.contains("name=\"viewport\""), "{text}");
    assert!(text.contains("href=\"/signin/signin.css\""), "{text}");
    // Hardening is unchanged.
    assert_eq!(page.header("referrer-policy"), "same-origin");
    let csp = page.header("content-security-policy");
    assert!(
        csp.contains("default-src 'none'") && csp.contains("style-src 'self'"),
        "{csp}"
    );
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    assert!(!text.contains("<script"));
    assert!(text.contains("action=\"/authorize/resume\""));
    // Not me ends the provider sign-in, and the page says so; so is the limit
    // of the application's own "Log out".
    assert!(text.contains("Not me"), "{text}");
    assert!(
        text.contains("also signs you out of this provider"),
        "{text}"
    );
    assert!(
        text.contains("does not sign you out of this provider"),
        "{text}"
    );
}

#[tokio::test]
async fn the_confirmation_page_falls_back_to_the_client_id_and_shortens_the_did() {
    let op = op();
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    let page = br.sign_in_as(&op, &q(&[]), &alice, in_secs(600)).await;
    let text = page.text();
    assert!(text.contains(APP), "{text}");
    // The full DID is still on the page, but the shortened form leads.
    let did = &alice.did;
    assert!(text.contains(did.as_str()), "{text}");
    let short = text.find("&hellip;").expect("a shortened DID");
    let full = text.find(did.as_str()).unwrap();
    assert!(short < full, "the short form comes first: {text}");
    assert!(text.contains("VTA"), "{text}");
}

#[tokio::test]
async fn an_app_name_is_escaped_on_the_confirmation_page() {
    let op = op_with_app_name("<b>x</b> & \"y\"");
    let mut br = Browser::default();
    let alice = op.h.alice.clone();
    let text = br
        .sign_in_as(&op, &q(&[]), &alice, in_secs(600))
        .await
        .text();
    assert!(!text.contains("<b>x</b>"), "{text}");
    assert!(
        text.contains("&lt;b&gt;x&lt;/b&gt; &amp; &quot;y&quot;"),
        "{text}"
    );
}

// ── polish: the sign-in page ────────────────────────────────────────────────

#[tokio::test]
async fn the_sign_in_page_names_the_application_and_has_a_visible_open_link() {
    let op = op_with_app_name("Lakeside School");
    let page = Browser::default().authorize(&op, &q(&[])).await;
    assert_eq!(page.status, StatusCode::OK);
    let text = page.text();
    assert!(text.contains("Lakeside School"), "{text}");
    assert!(text.contains("data-oob-open"), "{text}");
    assert!(text.contains("Open on this device"), "{text}");
    assert!(
        text.contains("The number will appear here after you scan"),
        "{text}"
    );
    assert!(
        text.contains("not a secret"),
        "the request id is explained: {text}"
    );
    assert!(!text.contains("&ndash;"), "no bare dash: {text}");
    assert!(text.contains("data-oob-renew"), "{text}");
    // Without a name the client id is shown.
    let plain = Browser::default()
        .authorize(&op_plain(), &q(&[]))
        .await
        .text();
    assert!(plain.contains(APP), "{plain}");
}

fn op_plain() -> Op {
    op()
}

// ── polish: one term ────────────────────────────────────────────────────────

#[tokio::test]
async fn the_pages_say_your_vta_and_explain_the_wallet_app_once() {
    let op = op();
    let alice = op.h.alice.clone();
    let signin = Browser::default().authorize(&op, &q(&[])).await.text();
    let confirm = Browser::default()
        .sign_in_as(&op, &q(&[]), &alice, in_secs(600))
        .await
        .text();
    let phrase = "approve on your phone in your wallet app (it holds your VTA sign-in)";
    assert_eq!(signin.matches(phrase).count(), 1, "{signin}");
    for (name, text) in [("sign-in", &signin), ("confirmation", &confirm)] {
        let bare = text
            .to_lowercase()
            .replace(&phrase.to_lowercase(), "")
            .matches("wallet")
            .count();
        assert_eq!(bare, 0, "{name} has an unexplained 'wallet': {text}");
        assert!(text.contains("your VTA"), "{name}: {text}");
    }
    // The script's own words too.
    let js = Browser::default()
        .get(&op, "/signin/signin.js")
        .await
        .text();
    assert!(!js.contains("your wallet"), "signin.js says 'wallet'");
}

/// A refresh by the confidential app.
async fn refresh(op: &Op, token_value: &str) -> Resp {
    call_on(op, basic(APP, SECRET), token_value).await
}

#[tokio::test]
async fn a_refresh_while_admission_cannot_answer_revokes_nothing() {
    let op = op();
    let t = tokens(&op, &mut Browser::default()).await;
    let held = t["refresh_token"].as_str().unwrap();

    op.h.admission.set_down(true);
    let r = refresh(&op, held).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.json()["error"], "temporarily_unavailable");
    assert!(r.json().get("access_token").is_none());

    // The same token works once admission answers again.
    op.h.admission.set_down(false);
    let r = refresh(&op, held).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.json()["refresh_token"].is_string());
}

#[tokio::test]
async fn a_code_exchange_while_admission_cannot_answer_keeps_the_code() {
    let op = op();
    let code = code_for(&op, &[]).await;
    op.h.admission.set_down(true);
    let r = exchange(&op, &code).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.json()["error"], "temporarily_unavailable");
    op.h.admission.set_down(false);
    assert_eq!(exchange(&op, &code).await.status, StatusCode::OK);
}

#[tokio::test]
async fn vti_ses_021_an_outage_gives_no_session_but_does_not_delete_it() {
    let op = op();
    let mut br = Browser::default();
    let _ = tokens(&op, &mut br).await;
    let cookie = br.jar[SESSION_COOKIE].clone();

    op.h.admission.set_down(true);
    let r = br.authorize(&op, &q(&[("prompt", "none")])).await;
    assert_eq!(r.param("error").as_deref(), Some("login_required"));
    assert!(
        op.h.store
            .live_session(&cookie, now_epoch())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn the_id_token_never_outlives_the_grant() {
    let op = op();
    let alice = op.h.alice.clone();
    let not_after = in_secs(100);
    let mut br = Browser::default();
    br.sign_in_as(&op, &q(&[]), &alice, not_after).await;
    let code = br.resume_post(&op, "continue").await.param("code").unwrap();
    let t = exchange(&op, &code).await.json();
    let exp = claims_of(t["id_token"].as_str().unwrap())["exp"]
        .as_u64()
        .unwrap();
    assert!(exp <= not_after, "exp {exp} is past {not_after}");

    // Nor does a refreshed one.
    let t = refresh(&op, t["refresh_token"].as_str().unwrap())
        .await
        .json();
    let exp = claims_of(t["id_token"].as_str().unwrap())["exp"]
        .as_u64()
        .unwrap();
    assert!(exp <= not_after, "exp {exp} is past {not_after}");
}
