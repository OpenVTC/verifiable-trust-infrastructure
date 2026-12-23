//! Step 5: back-channel logout (plan tasks 5a and 5b; OpenID Connect
//! Back-Channel Logout 1.0, note section 1 and `docs/05-design-notes/oidc-provider-vtc-admission.md` section 6.1).
//!
//! The app is a fake: a [`LogoutTransport`] that records every `POST` and can be
//! scripted to fail. Everything else is the real provider, driven through its
//! HTTP surface with a cookie-jar client (a trimmed copy of `oidc.rs`'s harness,
//! so the files stay independent).
#![allow(dead_code)]

mod relying_party;
mod support;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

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
use vti_oidc_provider::admission::{Admission, Decision, Standing, Unavailable};
use vti_oidc_provider::config::{ClientConfig, TokensConfig};
use vti_oidc_provider::cookie::{AUTHZ_COOKIE, SESSION_COOKIE};
use vti_oidc_provider::http::{Door, router};
use vti_oidc_provider::keys::ProviderKeyring;
use vti_oidc_provider::logout::{Delivery, LogoutSweeper, LogoutTransport};
use vti_oidc_provider::op::rows::digest_hex;
use vti_oidc_provider::op::{self, OpSettings, OpState};
use vti_oidc_provider::signer::TokenKeys;
use vti_oidc_provider::signin::{SigninState, routes as signin_routes};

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

const APP_LOGOUT: &str = "https://app.example.org/backchannel-logout";
const POST_LOGOUT: &str = "https://other.example.org/logout";

fn clients() -> Vec<ClientConfig> {
    let mut app = client(APP, "client_secret_basic", Some(SECRET), APP_CB);
    app.backchannel_logout_uri = Some(APP_LOGOUT.into());
    app.backchannel_logout_session_secs = Some(3600);
    let mut post = client(POST_APP, "client_secret_post", Some(POST_SECRET), POST_CB);
    post.require_pkce = false;
    post.id_token_signed_response_alg = "Ed25519".into();
    post.backchannel_logout_uri = Some(POST_LOGOUT.into());
    post.backchannel_logout_session_secs = Some(600);
    // No logout URI: never sent anything.
    let public = client(PUB, "none", None, PUB_CB);
    vec![app, post, public]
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

/// The test's admission source, with a `standing`: removed is `Withdrawn`; while
/// `unknown` is set it cannot say (`Unknown`), as a VTC out of reach.
struct Standings {
    inner: Arc<Switch>,
    unknown: AtomicBool,
    /// When set, a real allow list answers `decide` and `standing` instead.
    real: Mutex<Option<Arc<vti_oidc_provider::admission::AllowList>>>,
}

impl Standings {
    fn real(&self) -> Option<Arc<vti_oidc_provider::admission::AllowList>> {
        self.real.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl Admission for Standings {
    fn known(&self, did: &str) -> bool {
        self.inner.known(did)
    }
    async fn decide(&self, did: &str) -> Result<Decision, Unavailable> {
        if let Some(list) = self.real() {
            return list.decide(did).await;
        }
        self.inner.decide(did).await
    }
    fn standing(&self, did: &str) -> Standing {
        if let Some(list) = self.real() {
            return list.standing(did);
        }
        if self.unknown.load(Ordering::SeqCst) {
            Standing::Unknown
        } else if self.inner.known(did) {
            Standing::Admitted
        } else {
            Standing::Withdrawn
        }
    }
}

/// The app: records what it is sent, and answers from a script.
#[derive(Default)]
struct FakeApps {
    sent: Mutex<Vec<(String, String)>>,
    script: Mutex<HashMap<String, VecDeque<Delivery>>>,
}

impl FakeApps {
    fn fail_next(&self, uri: &str, outcomes: Vec<Delivery>) {
        self.script
            .lock()
            .unwrap()
            .insert(uri.to_string(), outcomes.into());
    }
    fn sent_to(&self, uri: &str) -> Vec<String> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(u, _)| u == uri)
            .map(|(_, t)| t.clone())
            .collect()
    }
    fn total(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

#[async_trait::async_trait]
impl LogoutTransport for FakeApps {
    async fn deliver(&self, uri: &str, token: &str) -> Delivery {
        self.sent
            .lock()
            .unwrap()
            .push((uri.to_string(), token.to_string()));
        self.script
            .lock()
            .unwrap()
            .get_mut(uri)
            .and_then(VecDeque::pop_front)
            .unwrap_or(Delivery::Delivered)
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

struct Op {
    h: Harness,
    app: Router,
    st: Arc<OpState>,
    admission: Arc<Standings>,
    apps: Arc<FakeApps>,
    sweeper: LogoutSweeper,
}

fn op() -> Op {
    build(3600, clients())
}

fn build(session_max_secs: u64, clients: Vec<ClientConfig>) -> Op {
    let h = harness_with(session_max_secs, Some(unlimited));
    let ring = ProviderKeyring::new(bundle()).unwrap();
    let admission = Arc::new(Standings {
        inner: h.admission.clone(),
        unknown: AtomicBool::new(false),
        real: Mutex::new(None),
    });
    let st = Arc::new(OpState::new(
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
        admission.clone(),
        TokenKeys::from_keyring(&ring).unwrap(),
        ring.subject_secret().clone(),
        h.door.clone(),
    ));
    let signin = Arc::new(SigninState::new(h.door.clone(), LINK_HOST.into()));
    let app = router(h.door.clone())
        .merge(signin_routes(signin))
        .merge(op::router(st.clone()));
    let apps = Arc::new(FakeApps::default());
    let sweeper = LogoutSweeper::new(st.clone(), apps.clone());
    Op {
        h,
        app,
        st,
        admission,
        apps,
        sweeper,
    }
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

// ── helpers ─────────────────────────────────────────────────────────────────

fn header_of(jwt: &str) -> Value {
    serde_json::from_slice(&B64.decode(jwt.split('.').next().unwrap()).unwrap()).unwrap()
}

fn is_unpadded_base64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `client_secret_post` exchange for the second client.
async fn exchange_post(op: &Op, code: &str) -> Resp {
    token(
        op,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", POST_CB),
            ("client_id", POST_APP),
            ("client_secret", POST_SECRET),
        ],
    )
    .await
}

/// Sign Alice in to `APP`, then (in the same provider session, no wallet) to
/// `POST_APP`. Returns the two token responses.
async fn both_clients(op: &Op, br: &mut Browser) -> (Value, Value) {
    let app = tokens(op, br).await;
    let r = br
        .authorize(
            op,
            &q(&[
                ("client_id", POST_APP),
                ("redirect_uri", POST_CB),
                ("code_challenge", ""),
                ("code_challenge_method", ""),
            ]),
        )
        .await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text());
    let page = br.get(op, "/authorize/resume").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let done = br.resume_post(op, "continue").await;
    let code = done.param("code").expect("a code for the second client");
    let r = exchange_post(op, &code).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    (app, r.json())
}

fn did(op: &Op) -> String {
    op.h.alice.did.clone()
}

// ── task 5a: sid, discovery, records ────────────────────────────────────────

#[tokio::test]
async fn discovery_advertises_back_channel_logout_with_sid() {
    let op = op();
    let r = raw(
        &op.app,
        Method::GET,
        "/.well-known/openid-configuration",
        &[],
        None,
    )
    .await;
    let doc = r.json();
    assert_eq!(doc["backchannel_logout_supported"], json!(true));
    assert_eq!(doc["backchannel_logout_session_supported"], json!(true));
}

#[tokio::test]
async fn id_tokens_carry_one_sid_per_provider_session_and_one_per_clients_sub() {
    let op = op();
    let mut br = Browser::default();
    let (app, post) = both_clients(&op, &mut br).await;
    let (a, p) = (
        claims_of(app["id_token"].as_str().unwrap()),
        claims_of(post["id_token"].as_str().unwrap()),
    );
    let sid = a["sid"].as_str().expect("a sid");
    assert!(is_unpadded_base64url(sid) && sid.len() == 22, "{sid}");
    // One provider session, so one sid; the subjects are pairwise.
    assert_eq!(p["sid"], a["sid"]);
    assert_ne!(p["sub"], a["sub"]);
    // The sid is not the session cookie's value, nor a digest of it.
    let cookie = &br.jar[SESSION_COOKIE];
    assert_ne!(sid, cookie);
    assert_ne!(sid, digest_hex(cookie));
    // A second wallet sign-in is a new session and a new sid.
    let mut other = Browser::default();
    let again = tokens(&op, &mut other).await;
    assert_ne!(
        claims_of(again["id_token"].as_str().unwrap())["sid"],
        a["sid"]
    );
}

#[tokio::test]
async fn a_record_is_kept_for_the_apps_longest_session_which_outlasts_the_provider_session() {
    // A provider session of 5 minutes; the app keeps its session for an hour.
    let op = build(300, clients());
    let mut br = Browser::default();
    let _ = tokens(&op, &mut br).await;
    let now = now_epoch();
    let session =
        op.h.store
            .live_session(&br.jar[SESSION_COOKIE], now)
            .await
            .unwrap()
            .unwrap();
    let records = op.h.store.logout_records().await.unwrap();
    assert_eq!(records.len(), 1, "only the client with a URI is recorded");
    let (_, r) = &records[0];
    assert_eq!(
        (r.client_id.as_str(), r.sid.as_str()),
        (APP, session.sid.as_str())
    );
    assert!(r.expires_at >= now + 3590 && r.expires_at <= now + 3600);
    assert!(r.expires_at > session.ends_at + 3000);

    // Removed after the provider session ended, still within the app's: told.
    op.h.admission.remove(&did(&op));
    let report = op.sweeper.tick(now + 400).await.unwrap();
    assert_eq!((report.ended, report.delivered), (1, 1));
    assert_eq!(op.apps.sent_to(APP_LOGOUT).len(), 1);
}

#[tokio::test]
async fn a_record_is_dropped_when_the_apps_session_must_be_over() {
    let op = op();
    let mut br = Browser::default();
    let _ = tokens(&op, &mut br).await;
    op.h.admission.remove(&did(&op));
    // The app keeps sessions for an hour at most: nothing is running to end.
    let report = op.sweeper.tick(now_epoch() + 3601).await.unwrap();
    assert_eq!(report, Default::default());
    assert_eq!(op.apps.total(), 0);
    assert!(op.h.store.logout_records().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_client_with_no_logout_uri_is_recorded_for_nothing_and_sent_nothing() {
    let op = op();
    let mut br = Browser::default();
    let done = br
        .full(&op, &q(&[("client_id", PUB), ("redirect_uri", PUB_CB)]))
        .await;
    let code = done.param("code").expect("a code");
    let r = token(
        &op,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", PUB_CB),
            ("client_id", PUB),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    // The ID token still has a sid (the claim is the provider's, not the app's).
    assert!(claims_of(r.json()["id_token"].as_str().unwrap())["sid"].is_string());
    assert!(op.h.store.logout_records().await.unwrap().is_empty());
    op.h.admission.remove(&did(&op));
    let report = op.sweeper.tick(now_epoch()).await.unwrap();
    assert_eq!(report, Default::default());
    assert_eq!(op.apps.total(), 0);
}

#[tokio::test]
async fn a_refresh_keeps_the_sid_and_extends_the_record() {
    let mut cs = clients();
    cs[0].refresh_tokens = true;
    let op = build(3600, cs);
    let mut br = Browser::default();
    let first = tokens(&op, &mut br).await;
    let sid = claims_of(first["id_token"].as_str().unwrap())["sid"].clone();
    let refreshed = token(
        &op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", first["refresh_token"].as_str().unwrap()),
        ],
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text());
    let claims = claims_of(refreshed.json()["id_token"].as_str().unwrap());
    assert_eq!(claims["sid"], sid);
    assert!(claims.get("nonce").is_none());
    // Still one record.
    assert_eq!(op.h.store.logout_records().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_sign_in_without_a_provider_session_still_has_a_sid_and_is_logged_out() {
    let op = build(0, clients());
    let mut br = Browser::default();
    let t = tokens(&op, &mut br).await;
    assert!(claims_of(t["id_token"].as_str().unwrap())["sid"].is_string());
    op.h.admission.remove(&did(&op));
    let report = op.sweeper.tick(now_epoch()).await.unwrap();
    assert_eq!(report.delivered, 1);
}

// ── task 5b: sending ────────────────────────────────────────────────────────

#[tokio::test]
async fn a_removed_did_sends_one_valid_logout_token_per_recorded_client() {
    let op = op();
    let mut br = Browser::default();
    let (app, post) = both_clients(&op, &mut br).await;
    let now = now_epoch();

    // Still admitted: nothing is sent.
    assert_eq!(op.sweeper.tick(now).await.unwrap(), Default::default());
    assert_eq!(op.apps.total(), 0);

    op.h.admission.remove(&did(&op));
    let report = op.sweeper.tick(now).await.unwrap();
    assert_eq!((report.ended, report.delivered, report.retried), (2, 2, 0));

    for (uri, client, alg, id_token) in [
        (APP_LOGOUT, APP, "ES256", app["id_token"].as_str().unwrap()),
        (
            POST_LOGOUT,
            POST_APP,
            "Ed25519",
            post["id_token"].as_str().unwrap(),
        ),
    ] {
        let sent = op.apps.sent_to(uri);
        assert_eq!(sent.len(), 1, "{uri}");
        let token = &sent[0];
        // Signed by the provider's own key: the one JWT it can verify.
        let claims = op
            .st
            .keys()
            .verify_own(token, now)
            .unwrap_or_else(|| panic!("not signed by the provider: {token}"));
        let header = header_of(token);
        assert_eq!(header["typ"], "logout+jwt");
        assert_eq!(header["alg"], alg);
        let id = claims_of(id_token);
        assert_eq!(claims["iss"], ORIGIN);
        assert_eq!(claims["aud"], client);
        assert_eq!(claims["sub"], id["sub"], "the sub the app was given");
        assert_eq!(claims["sid"], id["sid"], "the sid the app was given");
        assert_eq!(
            claims["events"],
            json!({"http://schemas.openid.net/event/backchannel-logout": {}})
        );
        let (iat, exp) = (
            claims["iat"].as_u64().unwrap(),
            claims["exp"].as_u64().unwrap(),
        );
        assert!(iat.abs_diff(now) <= 2 && exp > iat && exp - iat <= 120);
        assert!(is_unpadded_base64url(claims["jti"].as_str().unwrap()));
        // The exact set of claims: no nonce, and nothing that names the person.
        let mut names: Vec<_> = claims.keys().cloned().collect();
        names.sort();
        assert_eq!(
            names,
            ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]
        );
        assert!(!token.contains(&did(&op)));
    }
    // The two tokens are different tokens (a jti each).
    let jtis: Vec<_> = [APP_LOGOUT, POST_LOGOUT]
        .iter()
        .map(|u| {
            let t = op.apps.sent_to(u).remove(0);
            op.st.keys().verify_own(&t, now).unwrap()["jti"].clone()
        })
        .collect();
    assert_ne!(jtis[0], jtis[1]);

    // Once delivered, never again.
    assert_eq!(op.sweeper.tick(now + 60).await.unwrap(), Default::default());
    assert_eq!(op.apps.total(), 2);
    assert!(op.h.store.logout_records().await.unwrap().is_empty());
}

#[tokio::test]
async fn an_unknown_standing_never_sends_a_logout_token() {
    let op = op();
    let mut br = Browser::default();
    let _ = both_clients(&op, &mut br).await;
    // The source cannot say: a VTC out of reach, an allow file that does not
    // parse. Admission refuses (fail closed), but nobody is logged out.
    op.admission.unknown.store(true, Ordering::SeqCst);
    op.h.admission.set_down(true);
    op.h.admission.remove(&did(&op));
    for step in 0..5 {
        let report = op.sweeper.tick(now_epoch() + step * 20).await.unwrap();
        assert_eq!(report, Default::default());
    }
    assert_eq!(op.apps.total(), 0);
    assert_eq!(op.h.store.logout_records().await.unwrap().len(), 2);
    // Sign-in is refused meanwhile.
    assert!(op.st.admit(&did(&op)).await.is_none());
    // The source answers again, and the person is gone: now they are told.
    op.admission.unknown.store(false, Ordering::SeqCst);
    op.h.admission.set_down(false);
    let report = op.sweeper.tick(now_epoch()).await.unwrap();
    assert_eq!(report.delivered, 2);
}

#[tokio::test]
async fn a_missing_or_unreadable_allow_file_never_logs_anyone_out() {
    // Review of #3449: a file briefly absent while replaced, or a stat that
    // fails, read as an empty list, `Withdrawn` for everyone, and the sweeper
    // sent a logout token to every app.
    let op = op();
    let mut br = Browser::default();
    let _ = both_clients(&op, &mut br).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("allow.toml");
    let listed = format!("[[allow]]\ndid = \"{}\"\n", did(&op));
    std::fs::write(&path, &listed).unwrap();
    *op.admission.real.lock().unwrap() = Some(Arc::new(
        vti_oidc_provider::admission::AllowList::new(Some(path.clone())),
    ));
    let now = now_epoch();
    assert_eq!(op.sweeper.tick(now).await.unwrap(), Default::default());

    // The file is gone for a while (a replacement in progress).
    std::fs::remove_file(&path).unwrap();
    for step in 0..5 {
        let report = op.sweeper.tick(now + step * 20).await.unwrap();
        assert_eq!(report, Default::default());
    }
    assert_eq!(op.apps.total(), 0, "no logout token for a missing file");
    assert_eq!(op.h.store.logout_records().await.unwrap().len(), 2);
    // Sign-in is refused meanwhile.
    assert!(op.st.admit(&did(&op)).await.is_none());

    // A path that cannot be checked at all (a mount error: ENOTDIR).
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, "x").unwrap();
    *op.admission.real.lock().unwrap() = Some(Arc::new(
        vti_oidc_provider::admission::AllowList::new(Some(blocker.join("allow.toml"))),
    ));
    let report = op.sweeper.tick(now + 100).await.unwrap();
    assert_eq!(report, Default::default());
    assert_eq!(op.apps.total(), 0);
    assert!(op.st.admit(&did(&op)).await.is_none());

    // The file comes back with the person on it: still nothing sent, and in.
    let list = Arc::new(vti_oidc_provider::admission::AllowList::new(Some(
        path.clone(),
    )));
    std::fs::write(&path, &listed).unwrap();
    *op.admission.real.lock().unwrap() = Some(list);
    assert_eq!(
        op.sweeper.tick(now + 120).await.unwrap(),
        Default::default()
    );
    assert_eq!(op.apps.total(), 0);
    assert!(op.st.admit(&did(&op)).await.is_some());

    // A file that really removes the person is a withdrawal: now they are told.
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
    std::fs::write(&path, "# nobody\n").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(later)
        .unwrap();
    let report = op.sweeper.tick(now + 140).await.unwrap();
    assert_eq!(report.delivered, 2);
}

#[tokio::test]
async fn an_unreachable_client_blocks_neither_the_others_nor_the_removal() {
    let op = op();
    let mut br = Browser::default();
    let _ = both_clients(&op, &mut br).await;
    op.apps.fail_next(
        APP_LOGOUT,
        vec![Delivery::Retry("connection refused".into())],
    );
    op.h.admission.remove(&did(&op));
    let now = now_epoch();
    let report = op.sweeper.tick(now).await.unwrap();
    assert_eq!((report.ended, report.delivered, report.retried), (2, 1, 1));
    assert_eq!(
        op.apps.sent_to(POST_LOGOUT).len(),
        1,
        "the other app was told"
    );
    // The removal itself stands: no further step is admitted.
    assert!(op.st.admit(&did(&op)).await.is_none());

    // Not before the back-off (30 s) has passed.
    op.sweeper.tick(now + 10).await.unwrap();
    assert_eq!(op.apps.sent_to(APP_LOGOUT).len(), 1);
    let report = op.sweeper.tick(now + 31).await.unwrap();
    assert_eq!(report.delivered, 1);
    let sent = op.apps.sent_to(APP_LOGOUT);
    assert_eq!(sent.len(), 2);
    // A retry is a new token.
    let jti = |t: &String| op.st.keys().verify_own(t, now + 31).unwrap()["jti"].clone();
    assert_ne!(jti(&sent[0]), jti(&sent[1]));
    assert!(op.h.store.logout_records().await.unwrap().is_empty());
}

#[tokio::test]
async fn retry_is_bounded_and_backs_off() {
    // An app that keeps its sessions for a day, so the record outlasts the retries.
    let mut cs = clients();
    cs[0].backchannel_logout_session_secs = Some(86_400);
    let op = build(3600, cs);
    let mut br = Browser::default();
    let _ = tokens(&op, &mut br).await;
    op.apps.fail_next(
        APP_LOGOUT,
        (0..20).map(|_| Delivery::Retry("503".into())).collect(),
    );
    op.h.admission.remove(&did(&op));
    let t0 = now_epoch();
    let sent = || op.apps.sent_to(APP_LOGOUT).len();
    // (when the pass runs, attempts made after it): the waits are 30 s, 2 min,
    // 10 min and 1 h, and a pass before the wait is over sends nothing.
    for (at, attempts) in [
        (0, 1),
        (29, 1),
        (30, 2),
        (149, 2),
        (150, 3),
        (749, 3),
        (750, 4),
        (4_349, 4),
        (4_350, 5),
    ] {
        op.sweeper.tick(t0 + at).await.unwrap();
        assert_eq!(sent(), attempts, "after the pass at +{at}s");
    }
    // The fifth failure ends it: the record is gone and nothing more is sent.
    assert!(op.h.store.logout_records().await.unwrap().is_empty());
    op.sweeper.tick(t0 + 100_000).await.unwrap();
    assert_eq!(sent(), 5);
}

#[tokio::test]
async fn a_refusal_that_will_not_change_is_not_retried() {
    let op = op();
    let mut br = Browser::default();
    let _ = tokens(&op, &mut br).await;
    op.apps.fail_next(
        APP_LOGOUT,
        vec![Delivery::Refused("the app answered 400".into())],
    );
    op.h.admission.remove(&did(&op));
    let now = now_epoch();
    let report = op.sweeper.tick(now).await.unwrap();
    assert_eq!(
        (report.delivered, report.retried, report.dropped),
        (0, 0, 1)
    );
    for later in [60, 600, 3000] {
        op.sweeper.tick(now + later).await.unwrap();
    }
    assert_eq!(op.apps.sent_to(APP_LOGOUT).len(), 1);
}

#[tokio::test]
async fn not_me_sends_a_logout_token_for_that_session_only() {
    let op = op();
    let mut one = Browser::default();
    let _ = tokens(&op, &mut one).await;
    let mut two = Browser::default();
    let second = tokens(&op, &mut two).await;
    let sid_two = claims_of(second["id_token"].as_str().unwrap())["sid"].clone();

    // In the first browser, a new request for the second client reaches the
    // confirmation page (the session is live); "Not me" ends that session.
    let r = one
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
    assert_eq!(r.status, StatusCode::FOUND);
    let gone = one.resume_post(&op, "not_me").await;
    assert_eq!(gone.param("error").as_deref(), Some("access_denied"));

    // The person is still admitted, so the sweeper decides nothing; the early
    // end was decided at "Not me" and is delivered on the next pass.
    let report = op.sweeper.tick(now_epoch()).await.unwrap();
    assert_eq!((report.ended, report.delivered), (0, 1));
    let sent = op.apps.sent_to(APP_LOGOUT);
    assert_eq!(sent.len(), 1);
    let claims = op.st.keys().verify_own(&sent[0], now_epoch()).unwrap();
    assert_ne!(claims["sid"], sid_two, "the other session is untouched");
    assert_eq!(op.apps.sent_to(POST_LOGOUT).len(), 0);
    // The other session's record is still live.
    let live: Vec<_> =
        op.h.store
            .logout_records()
            .await
            .unwrap()
            .into_iter()
            .filter(|(_, r)| r.ended_at.is_none())
            .collect();
    assert_eq!(live.len(), 1);
    assert_eq!(json!(live[0].1.sid), sid_two);
}

async fn refresh_with(op: &Op, refresh_token: &str) -> Resp {
    token(
        op,
        Some(basic(APP, SECRET)),
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ],
    )
    .await
}

#[tokio::test]
async fn not_me_revokes_the_refresh_tokens_issued_under_that_session_and_no_other() {
    // Review of #3449 (BCL 1.0 section 2.7: refresh tokens issued without
    // `offline_access` SHOULD be revoked at logout; this provider ignores
    // `offline_access`). An app just told to log out must not refresh, and the
    // refresh must not write a new logout record once the old one is gone.
    let mut cs = clients();
    cs[0].refresh_tokens = true;
    let op = build(3600, cs);
    let mut one = Browser::default();
    let first = tokens(&op, &mut one).await;
    let mut two = Browser::default();
    let second = tokens(&op, &mut two).await;
    let (refresh_one, refresh_two) = (
        first["refresh_token"].as_str().unwrap().to_string(),
        second["refresh_token"].as_str().unwrap().to_string(),
    );
    // A refresh before "Not me" works (and rotates).
    let rotated = refresh_with(&op, &refresh_one).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.text());
    let newest_one = rotated.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();

    let r = one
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
    assert_eq!(r.status, StatusCode::FOUND);
    let gone = one.resume_post(&op, "not_me").await;
    assert_eq!(gone.param("error").as_deref(), Some("access_denied"));

    // The family is revoked: the newest token and the access token are dead.
    let after = refresh_with(&op, &newest_one).await;
    assert_eq!(after.status, StatusCode::BAD_REQUEST);
    assert_eq!(after.json()["error"], "invalid_grant");
    assert_eq!(
        userinfo(&op, rotated.json()["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    // Delivered, and removed.
    let report = op.sweeper.tick(now_epoch()).await.unwrap();
    assert_eq!((report.ended, report.delivered), (0, 1));
    let again = refresh_with(&op, &newest_one).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    let spent = refresh_with(&op, &refresh_one).await;
    assert_eq!(spent.status, StatusCode::BAD_REQUEST);
    // No new logout record for the ended session: only the other one is left.
    let records = op.h.store.logout_records().await.unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        json!(records[0].1.sid),
        claims_of(second["id_token"].as_str().unwrap())["sid"]
    );
    // The other session's refresh token still works.
    assert_eq!(refresh_with(&op, &refresh_two).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_person_still_admitted_is_never_sent_a_logout_token() {
    let op = op();
    let mut br = Browser::default();
    let _ = tokens(&op, &mut br).await;
    op.apps
        .fail_next(APP_LOGOUT, vec![Delivery::Retry("x".into())]);
    assert_eq!(
        op.sweeper.tick(now_epoch()).await.unwrap(),
        Default::default()
    );
    assert_eq!(op.apps.total(), 0);
}
