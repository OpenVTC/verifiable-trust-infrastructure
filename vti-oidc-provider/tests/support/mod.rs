//! Test support for the door: a provider in-process, a controllable admission
//! source and a fake wallet that signs real documents.
//!
//! The wallet and the browser sign with `did:key` identities, which resolve
//! offline, so every proof the door verifies here is a real one.

#![allow(dead_code)]

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use trust_tasks_rs::TrustTask;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::{HolderKey, build_unsigned, sign_in_place_with};
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::admission::{Admission, Decision, Unavailable};
use vti_oidc_provider::cookie::{AUTHZ_COOKIE, SESSION_COOKIE};
use vti_oidc_provider::http::{Door, TRUST_TASKS_PATH, router};
use vti_oidc_provider::oob_host::{HostSettings, ProviderOobHost};
use vti_oidc_provider::store::{AuthzRequest, ProviderStore};

pub const ORIGIN: &str = "https://signin.example.org";
pub const HOST: &str = "signin.example.org";
pub const SERVICE_DID: &str = "did:webvh:QmSCID:signin.example.org";
pub const BASE: &str = "https://trusttasks.org/spec/auth/oob";
pub const ALICE_SEED: u8 = 21;

/// An admission source the test controls.
#[derive(Default)]
pub struct Switch {
    admitted: RwLock<HashSet<String>>,
    down: AtomicBool,
}

impl Switch {
    pub fn admit(&self, did: &str) {
        self.admitted.write().unwrap().insert(did.to_string());
    }
    pub fn remove(&self, did: &str) {
        self.admitted.write().unwrap().remove(did);
    }
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl Admission for Switch {
    fn known(&self, did: &str) -> bool {
        self.admitted.read().unwrap().contains(did)
    }
    async fn decide(&self, did: &str) -> Result<Decision, Unavailable> {
        if self.down.load(Ordering::SeqCst) {
            return Err(Unavailable("the allow file does not parse".into()));
        }
        Ok(if self.known(did) {
            Decision::Admit {
                groups: Vec::new(),
                subject_key: did.to_string(),
            }
        } else {
            Decision::Refuse
        })
    }
}

/// A `did:key` identity.
#[derive(Clone)]
pub struct Party {
    pub did: String,
    key: HolderKey,
}

pub fn party(seed: u8) -> Party {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let did = format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
    );
    let mut bytes = vec![0x80, 0x26];
    bytes.extend_from_slice(&[seed; 32]);
    let private = multibase::encode(multibase::Base::Base58Btc, bytes);
    let key = HolderKey::from_did_key(&did, private).unwrap();
    Party { did, key }
}

pub struct Harness {
    pub app: Router,
    pub door: Arc<Door>,
    pub host: ProviderOobHost,
    pub store: ProviderStore,
    pub admission: Arc<Switch>,
    pub alice: Party,
    _dir: tempfile::TempDir,
}

pub fn service_key() -> HolderKey {
    let mut bytes = vec![0x80, 0x26];
    bytes.extend_from_slice(&[7u8; 32]);
    HolderKey::new(
        format!("{SERVICE_DID}#key-0"),
        multibase::encode(multibase::Base::Base58Btc, bytes),
    )
    .unwrap()
}

pub fn harness() -> Harness {
    harness_with(3600, None)
}

pub fn harness_with(session_max_secs: u64, door: Option<fn(ProviderOobHost) -> Door>) -> Harness {
    vti_oob_server::set_redeem_hold_for_tests(std::time::Duration::from_millis(100));
    let dir = tempfile::tempdir().unwrap();
    let raw = vti_common::store::test_fixture::open_with_keyspaces(
        dir.path(),
        vti_oidc_provider::store::ALL,
    )
    .unwrap();
    let store = ProviderStore::from_store(&raw).unwrap();
    let admission = Arc::new(Switch::default());
    let alice = party(ALICE_SEED);
    admission.admit(&alice.did);
    let host = ProviderOobHost::new(
        HostSettings {
            service_did: SERVICE_DID.into(),
            service_name: "Example sign-in".into(),
            public_url: ORIGIN.into(),
            session_max_secs,
        },
        store.clone(),
        admission.clone(),
        service_key(),
        TrustTaskVmResolver::default(),
    );
    let door = Arc::new(match door {
        Some(build) => build(host.clone()),
        None => Door::new(host.clone(), Vec::new()).unwrap(),
    });
    Harness {
        app: router(door.clone()),
        door,
        host,
        store,
        admission,
        alice,
        _dir: dir,
    }
}

impl Harness {
    /// A live authorization request, as `/authorize` (task 1d) will store it.
    pub async fn new_authz(&self) -> String {
        self.new_authz_ending(now_epoch() + 300).await
    }

    pub async fn new_authz_ending(&self, expires_at: u64) -> String {
        let id = vti_oidc_provider::cookie::new_authz_id();
        self.store
            .put_authz(
                &id,
                &AuthzRequest {
                    client_id: "app-1".into(),
                    redirect_uri: "https://app.example.org/oidc/callback".into(),
                    state: Some("s".into()),
                    nonce: None,
                    code_challenge: None,
                    max_age: None,
                    expires_at,
                },
            )
            .await
            .unwrap();
        id
    }
}

pub fn url(task: &str) -> String {
    let version = match task {
        "request" | "claim" | "redeem" => "0.2",
        "prove" | "respond" | "grant" => "0.3",
        _ => "0.1",
    };
    format!("{BASE}/{task}/{version}")
}

/// A signed document of `task` from `who`.
pub async fn doc(
    who: &Party,
    task: &str,
    payload: Value,
    parent: Option<&str>,
) -> TrustTask<Value> {
    let mut d = build_unsigned(&url(task), payload, &who.did, SERVICE_DID).unwrap();
    d.parent_thread_id = parent.map(str::to_string);
    sign_in_place_with(&mut d, &who.key).await.unwrap();
    d
}

pub struct Reply {
    pub status: StatusCode,
    pub body: Value,
    pub set_cookies: Vec<String>,
    pub no_store: bool,
}

impl Reply {
    pub fn code(&self) -> &str {
        self.body["payload"]["code"].as_str().unwrap_or_default()
    }
}

pub struct Conn<'a> {
    pub ip: &'a str,
    pub origin: Option<&'a str>,
    pub cookies: Vec<String>,
}

impl<'a> Conn<'a> {
    pub fn browser(ip: &'a str, authz: Option<&str>) -> Self {
        Self {
            ip,
            origin: Some(ORIGIN),
            cookies: authz
                .map(|id| vec![format!("{AUTHZ_COOKIE}={id}")])
                .unwrap_or_default(),
        }
    }
    pub fn phone(ip: &'a str) -> Self {
        Self {
            ip,
            origin: None,
            cookies: Vec::new(),
        }
    }
    pub fn with_cookie(mut self, name: &str, value: &str) -> Self {
        self.cookies.push(format!("{name}={value}"));
        self
    }
}

/// Every `post` of the test process, at most as many at once as one address may
/// have polls open. That cap is process-wide, `cargo test` runs a binary's tests
/// in one process (nextest does not), and most of them poll from one address: a
/// ninth poll would be refused as `rateLimited`.
static POSTS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(vti_oob_server::MAX_POLLS_PER_ADDRESS);

pub async fn post(app: &Router, conn: &Conn<'_>, body: Vec<u8>) -> Reply {
    let _permit = POSTS.acquire().await.unwrap();
    let mut builder = Request::builder()
        .method("POST")
        .uri(TRUST_TASKS_PATH)
        .header(header::HOST, HOST)
        .header(header::USER_AGENT, "Mozilla/5.0 (Macintosh) Firefox/140.0")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(origin) = conn.origin {
        builder = builder.header(header::ORIGIN, origin);
    }
    for cookie in &conn.cookies {
        builder = builder.header(header::COOKIE, cookie);
    }
    let mut request = builder.body(Body::from(body)).unwrap();
    let addr = SocketAddr::new(conn.ip.parse::<IpAddr>().unwrap(), 50_000);
    request.extensions_mut().insert(ConnectInfo(addr));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let no_store = response
        .headers()
        .get(header::CACHE_CONTROL)
        .is_some_and(|v| v == "no-store");
    let set_cookies = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        set_cookies,
        no_store,
    }
}

pub async fn send(app: &Router, conn: &Conn<'_>, d: &TrustTask<Value>) -> Reply {
    post(app, conn, serde_json::to_vec(d).unwrap()).await
}

/// What a sign-in leaves behind once the wallet has approved and before the
/// browser redeems.
pub struct Approved {
    pub request_id: String,
    pub not_after: u64,
    pub k_b: Party,
}

pub fn request_payload() -> Value {
    json!({ "purpose": "login", "mode": "scan" })
}

/// `request` from the browser. Returns the reply and the request id, if any.
pub async fn request(h: &Harness, k_b: &Party, conn: &Conn<'_>) -> (Reply, Option<String>) {
    let d = doc(k_b, "request", request_payload(), None).await;
    let reply = send(&h.app, conn, &d).await;
    let id = reply.body["payload"]["requestId"]
        .as_str()
        .map(str::to_string);
    (reply, id)
}

/// The wallet's side, from `claim` to the approving `respond`, for the
/// request `id` the browser `k_b` opened. `approver` is the DID that signs the
/// grant; `not_after` is the grant's `sessionEndsAt`.
pub async fn wallet_approves(
    h: &Harness,
    browser: &Conn<'_>,
    k_b: &Party,
    id: &str,
    approver: &Party,
    not_after: u64,
) -> Reply {
    let k_a = party(40);
    wallet_claims(h, &k_a, id).await;
    // The browser learns the number.
    let pending = send(
        &h.app,
        browser,
        &doc(k_b, "redeem", json!({ "requestId": id }), None).await,
    )
    .await;
    assert_eq!(
        pending.code(),
        "auth/oob/redeem:pending",
        "{}",
        pending.body
    );
    let number = pending.body["payload"]["details"]["matchNumber"]
        .as_str()
        .unwrap()
        .to_string();
    wallet_responds(h, &k_a, id, &k_b.did, &number, approver, not_after).await
}

/// `claim`: the wallet, holding `k_a`, takes the request `id`.
pub async fn wallet_claims(h: &Harness, k_a: &Party, id: &str) {
    let s1 = send(
        &h.app,
        &Conn::phone("192.0.2.77"),
        &doc(k_a, "claim", json!({ "requestId": id }), Some(id)).await,
    )
    .await;
    assert_eq!(s1.status, StatusCode::OK, "{}", s1.body);
}

/// `prove` and the approving `respond`, once the wallet has claimed `id` and
/// the person has entered the `number` the page shows. `session_key` is the
/// DID the browser signed its `request` with.
pub async fn wallet_responds(
    h: &Harness,
    k_a: &Party,
    id: &str,
    session_key: &str,
    number: &str,
    approver: &Party,
    not_after: u64,
) -> Reply {
    let phone = Conn::phone("192.0.2.77");
    let identify = doc(
        approver,
        "identify",
        json!({ "requestId": id, "approverKey": k_a.did, "enteredNumber": number }),
        None,
    )
    .await;
    let s2 = send(
        &h.app,
        &phone,
        &doc(k_a, "prove", json!({ "identify": identify }), None).await,
    )
    .await;
    if s2.status != StatusCode::OK {
        return s2;
    }
    let grant = doc(
        approver,
        "grant",
        json!({
            "requestId": id,
            "decision": "approve",
            "sessionKey": session_key,
            "approverKey": k_a.did,
            "origin": ORIGIN,
            "contextDigest": vti_oob_server::context_digest(&s2.body).unwrap(),
            "sessionEndsAt": vti_oob_server::rfc3339(not_after),
        }),
        None,
    )
    .await;
    send(
        &h.app,
        &phone,
        &doc(k_a, "respond", json!({ "grant": grant }), None).await,
    )
    .await
}

pub async fn redeem(h: &Harness, conn: &Conn<'_>, k_b: &Party, id: &str) -> Reply {
    send(
        &h.app,
        conn,
        &doc(k_b, "redeem", json!({ "requestId": id }), None).await,
    )
    .await
}

pub fn cookie_value(set_cookie: &str) -> &str {
    set_cookie
        .split_once('=')
        .and_then(|(_, rest)| rest.split(';').next())
        .unwrap_or_default()
}

pub fn session_cookie(reply: &Reply) -> Option<&String> {
    reply
        .set_cookies
        .iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE}=")))
}
