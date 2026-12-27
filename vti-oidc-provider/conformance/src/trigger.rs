//! The harness-only logout trigger (plan step 5, back-channel logout run).
//!
//! The provider has no `end_session_endpoint`: its logout starts when the DID
//! is withdrawn from the allow list ("Not me" is the other trigger). The
//! conformance suite's Back-Channel OP module sends the browser to the
//! discovery document's `end_session_endpoint`, so with `[logout_trigger]` set
//! the harness (never the provider)
//!
//! - adds `end_session_endpoint` to the discovery document it serves, and
//! - serves `GET /harness/end-session`, which removes the generated DID from
//!   the allow file the provider reads, waits for the PRODUCTION sweeper to
//!   deliver every logout token for that DID, and redirects to the requested
//!   `post_logout_redirect_uri` (one the configuration names) with `state`.
//!
//! The route is one-shot per process: the DID stays withdrawn.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::Value;
use tower::ServiceExt;
use vti_oidc_provider::op::OpState;

/// The path of the trigger.
pub const END_SESSION_PATH: &str = "/harness/end-session";
const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
const POLL: Duration = Duration::from_millis(250);

/// What the trigger needs.
pub struct Trigger {
    /// The production router (for the discovery document).
    pub inner: Router,
    pub state: Arc<OpState>,
    pub issuer: String,
    pub person_did: String,
    pub allow_path: PathBuf,
    pub post_logout_redirect_uris: Vec<String>,
    pub wait: Duration,
}

#[derive(Deserialize)]
pub struct EndSession {
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
}

fn text(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

impl Trigger {
    async fn records_for_person(&self) -> anyhow::Result<usize> {
        Ok(self
            .state
            .store()
            .logout_records()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .iter()
            .filter(|(_, r)| r.did == self.person_did)
            .count())
    }
}

/// `GET /harness/end-session`.
pub async fn end_session(State(t): State<Arc<Trigger>>, Query(q): Query<EndSession>) -> Response {
    let target = match q.post_logout_redirect_uri.as_deref() {
        Some(uri) if t.post_logout_redirect_uris.iter().any(|u| u == uri) => Some(uri),
        Some(_) => {
            return text(
                StatusCode::BAD_REQUEST,
                "post_logout_redirect_uri is not registered",
            );
        }
        None => None,
    };
    match t.records_for_person().await {
        Ok(0) => {
            return text(
                StatusCode::BAD_GATEWAY,
                "no logout record: no client with a backchannel_logout_uri was given an ID token",
            );
        }
        Ok(_) => {}
        Err(e) => return text(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
    }
    // Withdraw the DID: an allow file with no entry. The provider's own
    // allow list reloads it, and the sweeper decides the logouts from it.
    if let Err(e) = std::fs::write(&t.allow_path, "") {
        return text(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("allow file: {e}"),
        );
    }
    tracing::info!("harness trigger: the generated DID is withdrawn; waiting for the sweeper");
    let deadline = Instant::now() + t.wait;
    loop {
        match t.records_for_person().await {
            Ok(0) => break,
            Ok(_) if Instant::now() < deadline => tokio::time::sleep(POLL).await,
            Ok(n) => {
                return text(
                    StatusCode::GATEWAY_TIMEOUT,
                    &format!("{n} logout record(s) were not delivered in time"),
                );
            }
            Err(e) => return text(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e}")),
        }
    }
    let Some(target) = target else {
        return text(StatusCode::OK, "logged out");
    };
    let mut url = match url::Url::parse(target) {
        Ok(u) => u,
        Err(_) => return text(StatusCode::BAD_REQUEST, "bad post_logout_redirect_uri"),
    };
    if let Some(state) = &q.state {
        url.query_pairs_mut().append_pair("state", state);
    }
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, url.as_str())
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .expect("a redirect")
}

/// The discovery document with `end_session_endpoint` added.
pub async fn discovery(State(t): State<Arc<Trigger>>) -> Response {
    let req = Request::builder()
        .uri(DISCOVERY_PATH)
        .body(Body::empty())
        .expect("a request");
    let Ok(resp) = t.inner.clone().oneshot(req).await;
    let (parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, 1 << 20).await else {
        return text(StatusCode::BAD_GATEWAY, "discovery body");
    };
    let Ok(mut doc) = serde_json::from_slice::<Value>(&bytes) else {
        return text(StatusCode::BAD_GATEWAY, "discovery is not JSON");
    };
    doc["end_session_endpoint"] = Value::String(format!("{}{END_SESSION_PATH}", t.issuer));
    let mut out = Response::new(Body::from(doc.to_string()));
    *out.status_mut() = parts.status;
    for (k, v) in &parts.headers {
        if k != header::CONTENT_LENGTH {
            out.headers_mut().append(k.clone(), v.clone());
        }
    }
    out
}
