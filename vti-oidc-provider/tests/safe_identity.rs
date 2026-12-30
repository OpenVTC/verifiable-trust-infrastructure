//! Step 2: safe identity (plan tasks 2a and 2b; note §3.5, §3.6).
//!
//! 2a: the linking page. 2b: the claim builder over every client
//! configuration, and a relying party that links by verified email, which must
//! not enter an existing account.
#![allow(dead_code)]

mod relying_party;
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
        admission,
        TokenKeys::from_keyring(&ring).unwrap(),
        ring.subject_secret().clone(),
        h.door.clone(),
    ));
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

// ── task 2a: the linking page ───────────────────────────────────────────────

/// A browser signed in as `who` (the session cookie set, no code taken).
async fn signed_in(op: &Op, who: &Party) -> Browser {
    let mut br = Browser::default();
    let page = br.sign_in_as(op, &q(&[]), who, in_secs(3600)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert!(br.jar.contains_key(SESSION_COOKIE));
    br
}

/// The text of every `<code data-link-sub>` on a link page.
fn subs_on(page: &str) -> Vec<String> {
    page.split("<code data-link-sub>")
        .skip(1)
        .map(|rest| rest.split("</code>").next().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn link_page_needs_a_fresh_session() {
    let op = op();

    // No session at all: no page, and no sub in it.
    let none = Browser::default().get(&op, "/link").await;
    assert_eq!(none.status, StatusCode::FORBIDDEN);
    assert!(subs_on(&none.text()).is_empty());

    // A fresh session: the page.
    let alice = op.h.alice.clone();
    let mut br = signed_in(&op, &alice).await;
    let fresh = br.get(&op, "/link").await;
    assert_eq!(fresh.status, StatusCode::OK, "{}", fresh.text());
    assert_eq!(subs_on(&fresh.text()).len(), op.st.clients().len());
    for h in ["x-frame-options", "content-security-policy"] {
        assert!(!fresh.header(h).is_empty(), "{h}");
    }
    assert!(fresh.header("cache-control").contains("no-store"));

    // The same session ten minutes and a second after the sign-in: refused.
    let cookie = br.jar[SESSION_COOKIE].clone();
    let mut row =
        op.h.store
            .live_session(&cookie, now_epoch())
            .await
            .unwrap()
            .unwrap();
    row.auth_time = now_epoch() - 601;
    op.h.store.put_session(&cookie, &row).await.unwrap();
    let old = br.get(&op, "/link").await;
    assert_eq!(old.status, StatusCode::FORBIDDEN);
    assert!(subs_on(&old.text()).is_empty());
    // Exactly ten minutes is still inside.
    row.auth_time = now_epoch() - 600;
    op.h.store.put_session(&cookie, &row).await.unwrap();
    assert_eq!(br.get(&op, "/link").await.status, StatusCode::OK);

    // A session that has ended is not one.
    row.ends_at = now_epoch() - 1;
    op.h.store.put_session(&cookie, &row).await.unwrap();
    assert_eq!(br.get(&op, "/link").await.status, StatusCode::FORBIDDEN);

    // A person admission no longer admits gets nothing, and the session goes.
    let mut br = signed_in(&op, &alice).await;
    op.h.admission.remove(&alice.did);
    assert_eq!(br.get(&op, "/link").await.status, StatusCode::FORBIDDEN);
    op.h.admission.admit(&alice.did);
    assert_eq!(br.get(&op, "/link").await.status, StatusCode::FORBIDDEN);

    // Not me ends the session: the page is gone with it.
    let mut br = signed_in(&op, &alice).await;
    let hop = br.authorize(&op, &q(&[])).await;
    assert_eq!(
        hop.status,
        StatusCode::FOUND,
        "the session answers /authorize"
    );
    br.get(&op, "/authorize/resume").await;
    br.resume_post(&op, "not_me").await;
    assert_eq!(br.get(&op, "/link").await.status, StatusCode::FORBIDDEN);

    // With sessions off there is no page.
    let off = build(0, unlimited, clients(), false);
    assert_eq!(
        Browser::default().get(&off, "/link").await.status,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn link_page_shows_only_the_signed_in_subject() {
    let op = op();
    let alice = op.h.alice.clone();
    let bob = party(77);
    op.h.admission.admit(&bob.did);

    let mut a = signed_in(&op, &alice).await;
    let mut b = signed_in(&op, &bob).await;
    let (pa, pb) = (a.get(&op, "/link").await, b.get(&op, "/link").await);
    let (sa, sb) = (subs_on(&pa.text()), subs_on(&pb.text()));
    assert_eq!(sa.len(), 4);
    assert_eq!(sb.len(), 4);
    // One sub per client in the order configured, 43 characters each, and
    // nothing in common between the two people.
    for s in sa.iter().chain(&sb) {
        assert_eq!(s.len(), 43, "{s}");
    }
    assert!(sa.iter().all(|s| !sb.contains(s)));
    // Alice's sub for the default client is the `sub` of her ID token there.
    let t = tokens(&op, &mut Browser::default()).await;
    let sub = claims_of(t["id_token"].as_str().unwrap())["sub"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sa[0], sub);
    assert!(pa.text().contains(&format!("data-link-copy=\"{sub}\"")));
    // The page names each app and carries the one-line instruction.
    for c in ["app-1", "app-post", "pub-1", "app-sp"] {
        assert!(pa.text().contains(&format!("<h2>{c}</h2>")), "{c}");
    }
    assert!(pa.text().contains(
        "Give this code to the administrator of app-1 to connect your existing account."
    ));

    // Nothing in the request chooses whose sub is shown.
    for query in [
        format!("?sub={}", sb[0]),
        format!("?did={}", bob.did),
        format!("?client_id=app-1&subject_key={}", bob.did),
    ] {
        let r = a.get(&op, &format!("/link{query}")).await;
        assert_eq!(subs_on(&r.text()), sa, "{query}");
    }
    // No DID, anywhere on either page.
    for page in [&pa, &pb] {
        let text = page.text();
        assert!(!text.contains("did:"), "a DID is on the page");
        assert!(!text.contains(&alice.did[8..]) && !text.contains(&bob.did[8..]));
    }
    // The page's script is served, to the same rules.
    let js = a.get(&op, "/link/link.js").await;
    assert_eq!(js.status, StatusCode::OK);
    assert_eq!(js.header("x-frame-options"), "DENY");
    assert!(js.header("content-type").starts_with("text/javascript"));
    assert!(pa.text().contains("src=\"/link/link.js\""));
    assert!(!pa.text().contains("<script>"), "no inline script");
}

// ── task 2b: claim rules ────────────────────────────────────────────────────

fn host_of(uri: &str) -> String {
    url::Url::parse(uri)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string()
}

/// Every client configuration the provider accepts that changes a claim:
/// `email` (none, synthetic) by `groups` by algorithm by authentication method
/// by PKCE and refresh settings.
fn every_client_configuration() -> Vec<ClientConfig> {
    let mut all = Vec::new();
    for email in ["none", "synthetic"] {
        for groups in [false, true] {
            for alg in ["ES256", "EdDSA", "Ed25519"] {
                for (method, secret) in [
                    ("client_secret_basic", Some(SECRET)),
                    ("client_secret_post", Some(SECRET)),
                    ("none", None),
                ] {
                    for refresh in [false, true] {
                        let n = all.len();
                        let mut c = client(
                            &format!("client-{n}"),
                            method,
                            secret,
                            &format!("https://rp{n}.example.org/cb"),
                        );
                        c.email = email.into();
                        c.groups = groups;
                        c.id_token_signed_response_alg = alg.into();
                        c.refresh_tokens = refresh;
                        if email == "synthetic" {
                            c.synthetic_email_domain = Some(EMAIL_DOMAIN.into());
                        }
                        all.push(c);
                    }
                }
            }
        }
    }
    all
}

/// Whether `domain` is `host` or a parent of it.
fn covers(domain: &str, host: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

#[tokio::test]
async fn claims_follow_the_rules_for_every_client_configuration() {
    let configs = every_client_configuration();
    assert_eq!(configs.len(), 72);
    let op = build(3600, unlimited, configs.clone(), true);
    let did = op.h.alice.did.clone();
    // What admission says about Alice: groups, and her subject key (her DID).
    let (groups, subject_key) = op.st.admit(&did).await.unwrap();
    assert_eq!(groups, vec!["staff".to_string()]);
    let mut subs = std::collections::BTreeSet::new();
    for c in &configs {
        let person = op.st.person(c, &groups, &subject_key);
        let claims =
            op.st
                .id_token_claims(c, &person, now_epoch(), Some("n"), now_epoch(), u64::MAX);
        let mut info = json!({ "sub": person.sub });
        op::add_profile_claims(&mut info, &person);
        let who = &c.client_id;
        for (what, v) in [("id token", &claims), ("userinfo", &info)] {
            let o = v.as_object().unwrap();
            // Never: a verified-email claim of any value, a name, or any of
            // the claims the note leaves out.
            for k in [
                "email_verified",
                "name",
                "preferred_username",
                "given_name",
                "family_name",
                "acr",
                "amr",
                "azp",
                "at_hash",
                "did",
                "vp",
            ] {
                assert!(!o.contains_key(k), "{who} {what}: {k}");
            }
            // No DID, in any form, in any value.
            let text = v.to_string();
            assert!(!text.contains("did:"), "{who} {what}");
            assert!(!text.contains(&did[8..]), "{who} {what}");
            // `sub` is the pairwise one; `email` only when synthetic.
            assert_eq!(o["sub"].as_str().unwrap().len(), 43, "{who} {what}");
            assert_ne!(o["sub"], json!(did));
            assert_eq!(
                o.contains_key("email"),
                c.email == "synthetic",
                "{who} {what}"
            );
            assert_eq!(o.contains_key("groups"), c.groups, "{who} {what}");
            if let Some(email) = o.get("email") {
                let email = email.as_str().unwrap();
                let (local, domain) = email.split_once('@').unwrap();
                assert_eq!(Some(domain), c.synthetic_email_domain.as_deref());
                assert_eq!(local.len(), 34, "u- and 32 hex: {local}");
                assert!(local.starts_with("u-"));
                assert!(
                    local[2..]
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                );
                // Never in a real domain: the app's own host or a parent of it.
                for uri in &c.redirect_uris {
                    assert!(!covers(domain, &host_of(uri)), "{who}: {domain}");
                }
                assert!(!covers(domain, "app.example.org"));
            }
        }
        assert_eq!(claims["iss"], json!(ORIGIN));
        assert_eq!(claims["aud"], json!(c.client_id));
        assert_eq!(claims["nonce"], json!("n"));
        // One sub per sector, so per client here (each is on its own host).
        assert!(subs.insert(person.sub.clone()), "{who}: sub repeated");
        assert_eq!(info["sub"], claims["sub"]);
    }
    assert_eq!(subs.len(), configs.len());
}

#[tokio::test]
async fn the_synthetic_address_is_per_subject_and_never_the_same_for_two_people() {
    let op = build(3600, unlimited, every_client_configuration(), false);
    let bob = party(78);
    op.h.admission.admit(&bob.did);
    let alice = op.h.alice.did.clone();
    let mut seen = std::collections::BTreeSet::new();
    for c in op.st.clients().iter().filter(|c| c.email == "synthetic") {
        for did in [&alice, &bob.did] {
            let p = op.st.person(c, &[], did);
            assert!(seen.insert(p.email.unwrap()), "an address repeated");
        }
    }
}

#[tokio::test]
async fn end_to_end_no_token_or_answer_carries_a_verified_email_or_a_did() {
    let op = build(3600, unlimited, clients(), true);
    let alice = op.h.alice.did.clone();
    // The default client (synthetic email) and the public one (none).
    let t = tokens(&op, &mut Browser::default()).await;
    let mut all = vec![
        t.to_string(),
        claims_of(t["id_token"].as_str().unwrap()).to_string(),
        userinfo(&op, t["access_token"].as_str().unwrap())
            .await
            .text(),
    ];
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
    let id = claims_of(r.json()["id_token"].as_str().unwrap());
    assert!(id.get("email").is_none(), "email = none sends no email");
    all.push(id.to_string());
    all.push(
        userinfo(&op, r.json()["access_token"].as_str().unwrap())
            .await
            .text(),
    );
    for text in &all {
        assert!(!text.contains("email_verified"), "{text}");
        assert!(!text.contains(&alice[8..]), "{text}");
    }
}

// ── task 2b: the relying party that links by email ──────────────────────────

use relying_party::{Entered, RelyingParty};

/// Run a whole sign-in for `client_id`'s `redirect` and return the ID token's
/// claims and the userinfo answer, merged as a careless app would read them.
async fn app_claims(op: &Op, br: &mut Browser, client_id: &str) -> Value {
    let (cb, auth, pkce) = match client_id {
        APP => (APP_CB, Some(basic(APP, SECRET)), true),
        _ => (PUB_CB, None, true),
    };
    let done = br
        .full(op, &q(&[("client_id", client_id), ("redirect_uri", cb)]))
        .await;
    let code = done
        .param("code")
        .unwrap_or_else(|| panic!("{:?}", done.headers));
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", cb),
        ("code_verifier", VERIFIER),
    ];
    if auth.is_none() {
        fields.push(("client_id", client_id));
    }
    assert!(pkce);
    let r = token(op, auth, &fields).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let t = r.json();
    let mut claims = claims_of(t["id_token"].as_str().unwrap());
    let info = userinfo(op, t["access_token"].as_str().unwrap())
        .await
        .json();
    for (k, v) in info.as_object().unwrap() {
        claims[k] = v.clone();
    }
    claims
}

#[tokio::test]
async fn a_relying_party_that_links_by_email_does_not_enter_an_existing_account() {
    let op = op();
    let alice_did = op.h.alice.did.clone();
    // Both shapes of app: one that matches any email claim, one that insists on
    // `email_verified`. Each already holds accounts for every address a person
    // could be assumed to have there, including the synthetic domain's guess.
    for require_verified in [false, true] {
        for client_id in [APP, PUB] {
            let mut rp = RelyingParty::new(require_verified);
            let existing = rp.add_account("alice@app.example.org");
            let other = rp.add_account("alice@example.org");
            let before = rp.accounts();

            let claims = app_claims(&op, &mut Browser::default(), client_id).await;
            assert!(claims.get("email_verified").is_none());
            let entered = rp.sign_in(&claims);
            assert!(
                matches!(entered, Entered::Created(_)),
                "{client_id} verified={require_verified}: {entered:?}"
            );
            assert_eq!(rp.accounts(), before + 1, "a new account, not an old one");
            for id in [existing, other] {
                assert!(
                    !matches!(entered, Entered::ByEmail(i) | Entered::ByLink(i) if i == id),
                    "entered account {id}"
                );
            }
            // The same person again: the app's own link by (iss, sub) now
            // recognises them, and still not an old account.
            let again = rp.sign_in(&claims);
            assert!(matches!(again, Entered::ByLink(_)), "{again:?}");
            assert_ne!(again, Entered::ByLink(existing));
        }
    }
    let _ = alice_did;
}

#[tokio::test]
async fn an_administrator_links_an_existing_account_by_the_sub_the_link_page_shows() {
    let op = op();
    let alice = op.h.alice.clone();
    let mut rp = RelyingParty::new(false);
    let existing = rp.add_account("alice@app.example.org");

    // The person signs in once and opens /link: the sub for app-1 is the first.
    let mut br = signed_in(&op, &alice).await;
    let sub = subs_on(&br.get(&op, "/link").await.text()).remove(0);
    // The administrator adds the link in the app.
    rp.link(ORIGIN, &sub, existing);

    // The next sign-in enters the existing account, by the link.
    let claims = app_claims(&op, &mut Browser::default(), APP).await;
    assert_eq!(claims["sub"], json!(sub));
    assert_eq!(rp.sign_in(&claims), Entered::ByLink(existing));
    assert_eq!(rp.accounts(), 1, "no second account");

    // A different person, with a matching address in their own mind, is not
    // let into it.
    let bob = party(79);
    op.h.admission.admit(&bob.did);
    let mut br2 = Browser::default();
    let page = br2.sign_in_as(&op, &q(&[]), &bob, in_secs(600)).await;
    assert_eq!(page.status, StatusCode::OK);
    let done = br2.resume_post(&op, "continue").await;
    let r = exchange(&op, &done.param("code").unwrap()).await;
    let bob_claims = claims_of(r.json()["id_token"].as_str().unwrap());
    assert_ne!(bob_claims["sub"], json!(sub));
    assert!(matches!(rp.sign_in(&bob_claims), Entered::Created(_)));
}
