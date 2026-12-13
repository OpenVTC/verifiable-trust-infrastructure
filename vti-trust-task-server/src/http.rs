//! `POST /v1/trust-tasks` — the HTTPS binding's single document endpoint.
//!
//! The request body is a Trust Task document and the response is a framework
//! `#response` or `trust-task-error` document. The endpoint reads no bearer
//! token: a signed document carries its own authentication (VTI-OPS-020), and
//! the spine refuses one whose specification requires a proof it lacks.
//!
//! A service implements [`TrustTaskService`] — how to build its [`Spine`] for
//! one request — and mounts [`routes`]. A service with transport concerns of
//! its own (per-address admission, cookies, streamed answers) writes its own
//! handler around [`Spine::receive`] instead.
//!
//! # Rate limiting
//!
//! [`routes`] holds the endpoint to a request rate across every caller
//! ([`TrustTaskService::request_limit`], [`RequestLimit::DEFAULT`] unless the
//! service says otherwise), refused before the body is read. It is a backstop
//! against a flood, not a fairness policy: it cannot tell callers apart. The
//! per-caller controls are the spine's — [`Spine::with_admission`] for each
//! verified signer, [`Spine::with_budget`] for the operation budgets
//! (VTI-TRN-029), including unsigned documents — and a per-address limit in
//! front of the route. A service with its own handler can put a
//! [`RequestLimiter`] in front of [`Spine::receive`] the same way.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use governor::{DefaultDirectRateLimiter, Quota};
use trust_tasks_rs::RejectReason;

use crate::context::ArrivalCtx;
use crate::spine::Spine;

/// The path the HTTPS binding serves documents on.
pub const TRUST_TASKS_PATH: &str = "/v1/trust-tasks";

/// A service that answers Trust Task documents over HTTPS.
pub trait TrustTaskService: Send + Sync + 'static {
    /// The pipeline for one request.
    fn spine(&self) -> Spine<'_>;

    /// The largest request body buffered, in bytes: the largest document any
    /// served type accepts. The spine's own size gate still holds each type to
    /// its limit.
    fn max_body_bytes(&self) -> usize {
        crate::size::DEFAULT_MAX_DOCUMENT_BYTES
    }

    /// How many requests [`routes`] passes to the spine, across every caller;
    /// `None` passes all of them (a service that limits in front of the
    /// route). Defaults to [`RequestLimit::DEFAULT`].
    fn request_limit(&self) -> Option<RequestLimit> {
        Some(RequestLimit::DEFAULT)
    }
}

/// A request rate: `per_sec` sustained, up to `burst` at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLimit {
    /// Requests per second, sustained.
    pub per_sec: NonZeroU32,
    /// Requests admitted at once after a quiet spell.
    pub burst: NonZeroU32,
}

impl RequestLimit {
    /// 200 a second, bursts of 400: far above what one VTI node's honest
    /// traffic reaches, low enough that a single client cannot keep the spine,
    /// its proof verification and its store busy without pause.
    pub const DEFAULT: Self = Self {
        per_sec: NonZeroU32::new(200).expect("non-zero"),
        burst: NonZeroU32::new(400).expect("non-zero"),
    };
}

/// A [`RequestLimit`] in force: one token bucket shared by every request.
pub struct RequestLimiter(DefaultDirectRateLimiter);

impl RequestLimiter {
    /// A limiter holding requests to `limit`.
    pub fn new(limit: RequestLimit) -> Self {
        Self(DefaultDirectRateLimiter::direct(
            Quota::per_second(limit.per_sec).allow_burst(limit.burst),
        ))
    }

    /// Admit one request, or say how long until there is room for it.
    pub fn check(&self) -> Result<(), Duration> {
        use governor::clock::{Clock, DefaultClock};
        self.0
            .check()
            .map_err(|not_until| not_until.wait_time_from(DefaultClock::default().now()))
    }

    /// The answer to a refused request: the framework's retryable
    /// `unavailable`, naming when to come back, with a `Retry-After` header.
    pub fn refusal(retry_after: Duration) -> Response {
        let secs = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
        let secs = secs.max(1);
        let at = chrono::Duration::try_seconds(i64::try_from(secs).unwrap_or(i64::MAX))
            .and_then(|d| chrono::Utc::now().checked_add_signed(d))
            .and_then(|t| vta_sdk::tt_time::to_timestamp(t).ok());
        let mut response = crate::reject::unrouted_error_response(
            RejectReason::Unavailable { retry_after: at }.into(),
        )
        .into_response();
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from(secs),
        );
        response
    }
}

async fn limit_requests(limiter: Arc<RequestLimiter>, request: Request, next: Next) -> Response {
    match limiter.check() {
        Ok(()) => next.run(request).await,
        Err(retry_after) => {
            metrics::counter!("vti_trust_task_http_requests_limited_total").increment(1);
            RequestLimiter::refusal(retry_after)
        }
    }
}

/// `POST /v1/trust-tasks`: run the body through the service's spine.
pub async fn handle<S: TrustTaskService>(State(service): State<Arc<S>>, body: Bytes) -> Response {
    service
        .spine()
        .receive(&ArrivalCtx::rest(), &body)
        .await
        .into_response()
}

/// A router serving [`TRUST_TASKS_PATH`] for `service`, with its body limit
/// and its request limit ([`TrustTaskService::request_limit`]).
pub fn routes<S: TrustTaskService>(service: Arc<S>) -> Router {
    let limit = service.max_body_bytes();
    let mut router = Router::new().route(TRUST_TASKS_PATH, post(handle::<S>));
    if let Some(rate) = service.request_limit() {
        let limiter = Arc::new(RequestLimiter::new(rate));
        router = router.layer(axum::middleware::from_fn(move |request, next| {
            limit_requests(limiter.clone(), request, next)
        }));
    }
    router
        .layer(DefaultBodyLimit::max(limit))
        .with_state(service)
}
