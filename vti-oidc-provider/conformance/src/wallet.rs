//! The layer on `/authorize` that plays the sign-in page and the wallet.
//!
//! Everything it forwards, and every step it plays, goes through the production
//! router in-process: the real `auth/oob` door, binding, gates and `complete`,
//! and the real `/authorize/resume`. The layer only supplies what a person and a
//! phone would: the page's `request` and `redeem` with `K_b`, and the wallet's
//! `claim`, `prove` (carrying `identify`) and `respond` (carrying the approving
//! `grant`), signed by the generated fixture DID, as `vti-oob-server/tests/flow.rs`
//! does.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tower::ServiceExt;
use trust_tasks_rs::TrustTask;
use vta_sdk::trust_task_sign::{build_unsigned, sign_in_place_with};
use vti_common::auth::session::now_epoch;
use vti_oidc_provider::cookie::AUTHZ_COOKIE;
use vti_oidc_provider::http::TRUST_TASKS_PATH;

use crate::fixtures::Party;

const BASE: &str = "https://trusttasks.org/spec/auth/oob";
/// A documentation-range address for the wallet's connection (RFC 5737).
const PHONE_IP: &str = "192.0.2.77";
const SIGNIN_MARK: &str = "data-oob-request-id";
const FORM: &str = "application/x-www-form-urlencoded";

/// What the layer needs to play the page and the wallet.
pub struct Wallet {
    /// The production router.
    pub inner: Router,
    /// The person who signs in.
    pub person: Party,
    /// `https://<host>`: the provider's own origin.
    pub origin: String,
    pub host: String,
    pub service_did: String,
    /// How long a sign-in the wallet approves lasts.
    pub session_secs: u64,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Resp {
    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect()
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn into_response(self) -> Response {
        let mut r = Response::new(Body::from(self.body));
        *r.status_mut() = self.status;
        *r.headers_mut() = self.headers;
        r
    }
}

/// The browser's cookies, and every `Set-Cookie` the provider sent, in order.
#[derive(Default)]
struct Jar {
    cookies: BTreeMap<String, String>,
    sent: Vec<String>,
}

impl Jar {
    fn from_request(headers: &HeaderMap) -> Self {
        let mut jar = Self::default();
        for v in headers.get_all(header::COOKIE) {
            for pair in v.to_str().unwrap_or_default().split("; ") {
                if let Some((n, v)) = pair.split_once('=') {
                    jar.cookies.insert(n.to_string(), v.to_string());
                }
            }
        }
        jar
    }
    fn absorb(&mut self, set_cookies: Vec<String>) {
        for c in set_cookies {
            let (nv, rest) = c.split_once(';').unwrap_or((c.as_str(), ""));
            let (n, v) = nv.split_once('=').unwrap_or((nv, ""));
            if rest.contains("Max-Age=0") {
                self.cookies.remove(n);
            } else {
                self.cookies.insert(n.to_string(), v.to_string());
            }
            self.sent.push(c);
        }
    }
    fn header(&self) -> String {
        self.cookies
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

type Failure = String;

impl Wallet {
    async fn call(
        &self,
        method: Method,
        uri: &str,
        extra: &[(&str, String)],
        cookies: &str,
        body: Bytes,
        addr: SocketAddr,
    ) -> Resp {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, &self.host)
            .header(
                header::USER_AGENT,
                "Mozilla/5.0 (X11; Linux) conformance-harness",
            );
        if !cookies.is_empty() {
            b = b.header(header::COOKIE, cookies);
        }
        for (n, v) in extra {
            b = b.header(*n, v);
        }
        let mut request = b.body(Body::from(body)).expect("a well-formed request");
        request.extensions_mut().insert(ConnectInfo(addr));
        let response = self
            .inner
            .clone()
            .oneshot(request)
            .await
            .expect("the router is infallible");
        let (parts, body) = response.into_parts();
        let body = axum::body::to_bytes(body, 4 * 1024 * 1024)
            .await
            .unwrap_or_default();
        Resp {
            status: parts.status,
            headers: parts.headers,
            body,
        }
    }

    async fn doc(
        &self,
        who: &Party,
        task: &str,
        payload: Value,
        parent: Option<&str>,
    ) -> Result<TrustTask<Value>, Failure> {
        let version = match task {
            "request" | "claim" | "redeem" => "0.2",
            "prove" | "respond" | "grant" => "0.3",
            _ => "0.1",
        };
        let mut d = build_unsigned(
            &format!("{BASE}/{task}/{version}"),
            payload,
            &who.did,
            &self.service_did,
        )
        .map_err(|e| format!("build {task}: {e}"))?;
        d.parent_thread_id = parent.map(str::to_string);
        sign_in_place_with(&mut d, &who.key)
            .await
            .map_err(|e| format!("sign {task}: {e}"))?;
        Ok(d)
    }

    /// Post a signed document to the door as the browser (`Origin`, cookies)
    /// or as the phone (neither).
    async fn post(&self, d: &TrustTask<Value>, browser: Option<(&Jar, SocketAddr)>) -> Resp {
        let body = Bytes::from(serde_json::to_vec(d).expect("a document serializes"));
        let mut extra = vec![("content-type", "application/json".to_string())];
        let (cookies, addr) = match browser {
            Some((jar, addr)) => {
                extra.push(("origin", self.origin.clone()));
                (jar.header(), addr)
            }
            None => (
                String::new(),
                SocketAddr::new(PHONE_IP.parse().unwrap(), 50_000),
            ),
        };
        self.call(Method::POST, TRUST_TASKS_PATH, &extra, &cookies, body, addr)
            .await
    }

    /// Play the page and the wallet for the authorization request `jar` holds,
    /// then post "Continue" to the real `/authorize/resume`.
    async fn sign_in(
        &self,
        jar: &mut Jar,
        addr: SocketAddr,
        needs_wallet: bool,
    ) -> Result<Resp, Failure> {
        let authz_id = jar
            .cookies
            .get(AUTHZ_COOKIE)
            .cloned()
            .ok_or("the provider set no authorization cookie")?;
        if needs_wallet {
            self.wallet_flow(jar, addr).await?;
        }
        let form = format!("authz_id={authz_id}&action=continue");
        Ok(self
            .call(
                Method::POST,
                "/authorize/resume",
                &[
                    ("content-type", FORM.to_string()),
                    ("origin", self.origin.clone()),
                ],
                &jar.header(),
                Bytes::from(form),
                addr,
            )
            .await)
    }

    async fn wallet_flow(&self, jar: &mut Jar, addr: SocketAddr) -> Result<(), Failure> {
        let k_b = Party::random();
        let k_a = Party::random();
        // The page: `request`, with the authorization cookie.
        let reply = self
            .post(
                &self
                    .doc(
                        &k_b,
                        "request",
                        json!({"purpose": "login", "mode": "scan"}),
                        None,
                    )
                    .await?,
                Some((jar, addr)),
            )
            .await;
        let id = reply.json()["payload"]["requestId"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("request refused: {} {:?}", reply.status, reply.json()))?;
        // The wallet: `claim`.
        let claimed = self
            .post(
                &self
                    .doc(&k_a, "claim", json!({"requestId": id}), Some(&id))
                    .await?,
                None,
            )
            .await;
        expect_ok(&claimed, "claim")?;
        // The page learns the match number from `redeem:pending`.
        let pending = self
            .post(
                &self
                    .doc(&k_b, "redeem", json!({"requestId": id}), None)
                    .await?,
                Some((jar, addr)),
            )
            .await;
        let number = pending.json()["payload"]["details"]["matchNumber"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("redeem gave no match number: {:?}", pending.json()))?;
        // The wallet: `identify` inside `prove`, then the approving `grant` inside `respond`.
        let identify = self
            .doc(
                &self.person,
                "identify",
                json!({"requestId": id, "approverKey": k_a.did, "enteredNumber": number}),
                None,
            )
            .await?;
        let proved = self
            .post(
                &self
                    .doc(&k_a, "prove", json!({"identify": identify}), None)
                    .await?,
                None,
            )
            .await;
        expect_ok(&proved, "prove")?;
        let digest = vti_oob_server::context_digest(&proved.json())
            .map_err(|e| format!("context digest: {e}"))?;
        let grant = self
            .doc(
                &self.person,
                "grant",
                json!({
                    "requestId": id,
                    "decision": "approve",
                    "sessionKey": k_b.did,
                    "approverKey": k_a.did,
                    "origin": self.origin,
                    "contextDigest": digest,
                    "sessionEndsAt": vti_oob_server::rfc3339(now_epoch() + self.session_secs),
                }),
                None,
            )
            .await?;
        let responded = self
            .post(
                &self
                    .doc(&k_a, "respond", json!({"grant": grant}), None)
                    .await?,
                None,
            )
            .await;
        expect_ok(&responded, "respond")?;
        // The page: `redeem` again, now approved; the browser gets the session cookie.
        let done = self
            .post(
                &self
                    .doc(&k_b, "redeem", json!({"requestId": id}), None)
                    .await?,
                Some((jar, addr)),
            )
            .await;
        expect_ok(&done, "redeem")?;
        jar.absorb(done.set_cookies());
        Ok(())
    }
}

fn expect_ok(r: &Resp, step: &str) -> Result<(), Failure> {
    if r.status == StatusCode::OK {
        Ok(())
    } else {
        Err(format!("{step} was refused: {} {:?}", r.status, r.json()))
    }
}

fn failure(why: &str) -> Response {
    tracing::error!(%why, "the harness could not play the wallet");
    (
        StatusCode::BAD_GATEWAY,
        format!("conformance harness could not complete the sign-in: {why}"),
    )
        .into_response()
}

/// `GET`/`POST /authorize`: forward to the production handler; answer for the
/// page and the wallet when it asks for a sign-in or hands over to a live session.
pub async fn authorize(State(w): State<Arc<Wallet>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let addr = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0)
        .unwrap_or_else(|| SocketAddr::new("127.0.0.1".parse().unwrap(), 50_000));
    let Ok(body) = axum::body::to_bytes(body, 64 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    // Forward the browser's request unchanged (its headers and cookies).
    let mut inner = Request::builder()
        .method(parts.method)
        .uri(parts.uri.clone());
    *inner.headers_mut().expect("a builder") = parts.headers.clone();
    let mut inner = inner.body(Body::from(body)).expect("a well-formed request");
    inner.extensions_mut().insert(ConnectInfo(addr));
    let response = w.inner.clone().oneshot(inner).await.expect("infallible");
    let (rparts, rbody) = response.into_parts();
    let first = Resp {
        status: rparts.status,
        headers: rparts.headers,
        body: axum::body::to_bytes(rbody, 4 * 1024 * 1024)
            .await
            .unwrap_or_default(),
    };

    let sets_authz = first
        .set_cookies()
        .iter()
        .any(|c| c.starts_with(&format!("{AUTHZ_COOKIE}=")));
    let page = first.status == StatusCode::OK
        && sets_authz
        && String::from_utf8_lossy(&first.body).contains(SIGNIN_MARK);
    let live_session = first.status == StatusCode::FOUND
        && sets_authz
        && first
            .headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            == Some("/authorize/resume");
    if !page && !live_session {
        return first.into_response();
    }

    let mut jar = Jar::from_request(&parts.headers);
    jar.absorb(first.set_cookies());
    match w.sign_in(&mut jar, addr, page).await {
        Ok(mut last) => {
            // Every cookie the production code set, in order, on the final redirect.
            jar.absorb(last.set_cookies());
            last.headers.remove(header::SET_COOKIE);
            for c in &jar.sent {
                if let Ok(v) = HeaderValue::from_str(c) {
                    last.headers.append(header::SET_COOKIE, v);
                }
            }
            last.into_response()
        }
        Err(why) => failure(&why),
    }
}
