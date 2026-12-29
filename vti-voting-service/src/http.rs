//! The HTTPS Trust Task binding: one `POST /trust-tasks` door for every `voting/*` task.
//!
//! The binding a cast is always accepted on (VTI-VOT-004): a sender holding nothing but a key
//! made for that one cast can post here and read its receipt in the synchronous response. A
//! community's own requests, and any party that holds an identifier, are better carried over TSP
//! or DIDComm ([`crate::messaging`]); this door proves no sender, so every request on it that
//! needs authority carries its own proof.
//!
//! Beside it, two unauthenticated health reads for a proxy or a monitor. They carry nothing the
//! service's DID document does not already publish:
//!
//! - `GET /health`: the process is serving. Always `200`, with the mediator session's state in
//!   the body. This is the check for a load balancer in front of the cast door: casts arrive over
//!   HTTPS and keep working while the mediator is away.
//! - `GET /health/ready`: communities can reach the box as well. `200` only while the mediator
//!   session is connected, `503` otherwise — and always `503` without a provisioned identity,
//!   which no community can reach. Alert on this one.
//!
//! The session state is the supervisor's live report, never latched at the first connect (R6.2).
//!
//! # Rate limits
//!
//! The cast door is held to two limits (`[rate_limits]`, [`RateLimitsConfig`]), refused before
//! the body is read and in this order:
//!
//! 1. **per client address**: a burst of 120, then one every 250 ms by default. Refused `429`
//!    with `Retry-After`, in the workspace's rate-limit shape (`x-rate-limit-source:
//!    vti-voting-service`, a JSON body naming the `address` limiter). Charged first, so one
//!    client spending its own budget does not spend the door's.
//! 2. **the whole door**: [`vti_trust_task_server::http::RequestLimiter`], 200 a second, bursts
//!    of 400 by default — the backstop `vti_trust_task_server::http::routes` puts in front of
//!    every service that mounts it. Refused as the framework's retryable `unavailable`, with
//!    `Retry-After`.
//!
//! The client address is the TCP peer's, an IPv6 client charged as its `/64` — unless the peer
//! is a reverse proxy named in `trust_xff_cidrs`, when it is the client that proxy's
//! `X-Forwarded-For` names (`vti_common::rate_limit::TrustedProxyKeyExtractor`, the rule the
//! VTA and VTC key by). `X-Forwarded-For` from any other peer is ignored, and an unreadable
//! chain from a named proxy is refused `400`. [`serving_router`] must be served with
//! `into_make_service_with_connect_info`, and refuses `403` a request without a peer address.
//! The health reads are not limited: a load balancer's probe must not be refused because a
//! client is flooding the door.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use affinidi_rate_limit::KeyedRateLimiterState;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
    routing::{get, post},
};
use serde_json::{Value, json};
use vti_common::rate_limit::{LimiterSweep, TrustedProxyKeyExtractor};
use vti_trust_task_server::http::{RequestLimit, RequestLimiter};

use crate::config::RateLimitsConfig;
use crate::dispatch::{self, AppState};

/// `x-rate-limit-source` on this service's own `429`s.
pub const RATE_LIMIT_SOURCE: &str = "vti-voting-service";

/// The name of the per-address limiter, in a `429`'s body.
pub const ADDRESS_LIMITER: &str = "address";

/// The router with no rate limit: for tests and in-process drivers that have no socket. The
/// served binary uses [`serving_router`], which holds the cast door to its limits.
pub fn router(state: Arc<AppState>) -> Router {
    routes(state, None)
}

/// The router the service serves: its cast door held to `limits`, per client address as
/// `clients` resolves it (built from `trust_xff_cidrs`). Serve it with
/// `into_make_service_with_connect_info::<SocketAddr>()`.
pub fn serving_router(
    state: Arc<AppState>,
    limits: &RateLimitsConfig,
    clients: TrustedProxyKeyExtractor,
) -> Router {
    routes(state, Some(DoorLimiters::new(limits, clients)))
}

/// `POST /trust-tasks` behind `limiters` when given, and the health reads, never limited.
fn routes(state: Arc<AppState>, limiters: Option<DoorLimiters>) -> Router {
    let door = match limiters {
        Some(limiters) => {
            post(trust_task).layer(axum::middleware::from_fn_with_state(limiters, limit))
        }
        None => post(trust_task),
    };
    Router::new()
        .route("/trust-tasks", door)
        .route("/health", get(health))
        .route("/health/ready", get(ready))
        .with_state(state)
}

/// The cast door's limiters, shared by every request.
#[derive(Clone)]
struct DoorLimiters {
    address: KeyedRateLimiterState<IpAddr>,
    total: Arc<RequestLimiter>,
    clients: TrustedProxyKeyExtractor,
    /// Sweeps idle buckets out of `address` while the router lives.
    _sweep: LimiterSweep,
}

impl DoorLimiters {
    fn new(limits: &RateLimitsConfig, clients: TrustedProxyKeyExtractor) -> Self {
        let sweep = LimiterSweep::new();
        let address = KeyedRateLimiterState::per_period(
            Duration::from_millis(limits.address_interval_ms.get()),
            limits.address_burst.get(),
        )
        .with_source(RATE_LIMIT_SOURCE)
        .with_limiter_name(ADDRESS_LIMITER);
        Self {
            address: sweep.swept(address),
            total: Arc::new(RequestLimiter::new(RequestLimit {
                per_sec: limits.total_per_sec,
                burst: limits.total_burst,
            })),
            clients,
            _sweep: sweep,
        }
    }
}

async fn limit(State(limits): State<DoorLimiters>, request: Request, next: Next) -> Response {
    let client = match limits.clients.client_of(&request) {
        Ok(client) => client,
        Err(refusal) => return limits.address.refuse(&refusal),
    };
    if let Err(refusal) = limits.address.check(client.key) {
        if limits.address.first_refusal_in_window(&client.key) {
            tracing::warn!(
                client = %client.key,
                "address over the cast door's rate limit; refusing it until its bucket refills"
            );
        }
        return limits.address.refuse(&refusal);
    }
    if let Err(retry_after) = limits.total.check() {
        tracing::debug!("cast door over its total rate limit");
        return RequestLimiter::refusal(retry_after);
    }
    next.run(request).await
}

async fn trust_task(State(state): State<Arc<AppState>>, body: Bytes) -> (StatusCode, Json<Value>) {
    let answer = dispatch::answer(&state, &body, None).await;
    (answer.status, Json(answer.doc.unwrap_or(Value::Null)))
}

/// The mediator session as a health read names it.
fn messaging(state: &AppState) -> &'static str {
    match &state.messaging {
        None => "disabled",
        Some(connected) if *connected.borrow() => "connected",
        Some(_) => "notConnected",
    }
}

async fn health(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "did": state.identity.did,
            "messaging": messaging(&state),
        })),
    )
}

async fn ready(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    let messaging = messaging(&state);
    let (code, status) = if messaging == "connected" {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "notReady")
    };
    (
        code,
        Json(json!({
            "status": status,
            "did": state.identity.did,
            "messaging": messaging,
        })),
    )
}
