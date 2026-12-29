//! Rate limits on the HTTP door, `POST /trust-tasks`.
//!
//! Two limits, refused before the body is read and in this order:
//!
//! 1. **per client address**: by default a burst of 400, then one every 10 ms — the VTC's
//!    per-address ceiling on `rooms/*` documents before anything in them is verified
//!    (`[rooms.rate_limits] address_*`), since this door serves the same documents. Refused
//!    `429` with `Retry-After`, in the workspace's rate-limit shape (`x-rate-limit-source:
//!    room-host`, a JSON body naming the `address` limiter). Charged first, so one client
//!    spending its own budget does not spend the door's.
//! 2. **the whole door**: [`vti_trust_task_server::http::RequestLimiter`], 200 a second, bursts
//!    of 400 by default — the backstop `vti_trust_task_server::http::routes` puts in front of
//!    every service that mounts it. Refused as the framework's retryable `unavailable`, with
//!    `Retry-After`.
//!
//! The client address is the TCP peer's, an IPv6 client charged as its `/64` — unless the peer
//! is a reverse proxy named with `--trust-xff-cidrs` ([`HttpLimits::trust_xff_cidrs`]), when
//! it is the client that proxy's `X-Forwarded-For` names
//! (`vti_common::rate_limit::TrustedProxyKeyExtractor`, the rule the VTA and VTC key by).
//! `X-Forwarded-For` from any other peer is ignored, and an unreadable chain from a named proxy
//! is refused `400`. Behind a reverse proxy that is not named, every client is charged to the
//! proxy's address.
//!
//! A request with no peer address cannot be charged to anyone and is refused `403`, so the
//! limited router ([`crate::serving_router`]) must be served with
//! `into_make_service_with_connect_info`. `/health` is not limited: a load balancer's probe
//! must not be refused because a client is flooding the door.

use std::net::IpAddr;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;

use affinidi_rate_limit::KeyedRateLimiterState;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use vti_common::rate_limit::{LimiterSweep, TrustedProxyKeyExtractor};
use vti_trust_task_server::http::{RequestLimit, RequestLimiter};

/// `x-rate-limit-source` on this host's own `429`s.
pub const RATE_LIMIT_SOURCE: &str = "room-host";

/// The name of the per-address limiter, in a `429`'s body.
pub const ADDRESS_LIMITER: &str = "address";

/// The per-address burst unless configured.
pub const DEFAULT_ADDRESS_BURST: NonZeroU32 = NonZeroU32::new(400).expect("non-zero");

/// The per-address interval unless configured, in milliseconds.
pub const DEFAULT_ADDRESS_INTERVAL_MS: NonZeroU64 = NonZeroU64::new(10).expect("non-zero");

/// How many requests the HTTP door takes. Every value is at least 1, so neither limit can be
/// turned off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpLimits {
    /// Requests one address may send back to back.
    pub address_burst: NonZeroU32,
    /// Then one request per this many milliseconds.
    pub address_interval_ms: NonZeroU64,
    /// Every client together: the flood backstop.
    pub total: RequestLimit,
    /// The reverse proxies whose `X-Forwarded-For` the per-address limit reads, as the VTA's
    /// and VTC's `trust_xff_cidrs`. Empty by default: every request is charged to its TCP peer.
    /// A range covering every address is refused ([`DoorLimiters::new`]). Name only proxies
    /// that overwrite or append to the header, never a layer-4 forwarder.
    pub trust_xff_cidrs: Vec<ipnetwork::IpNetwork>,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            address_burst: DEFAULT_ADDRESS_BURST,
            address_interval_ms: DEFAULT_ADDRESS_INTERVAL_MS,
            total: RequestLimit::DEFAULT,
            trust_xff_cidrs: Vec::new(),
        }
    }
}

/// The door's limiters, shared by every request.
#[derive(Clone)]
pub(crate) struct DoorLimiters {
    address: KeyedRateLimiterState<IpAddr>,
    total: Arc<RequestLimiter>,
    clients: TrustedProxyKeyExtractor,
    /// Sweeps idle buckets out of `address` while the router lives.
    _sweep: LimiterSweep,
}

impl DoorLimiters {
    /// # Errors
    ///
    /// For a `trust_xff_cidrs` range covering every address (`0.0.0.0/0`, `::/0`).
    pub(crate) fn new(
        limits: &HttpLimits,
    ) -> Result<Self, affinidi_rate_limit::InvalidTrustedProxy> {
        let clients = TrustedProxyKeyExtractor::new(limits.trust_xff_cidrs.clone())?;
        let sweep = LimiterSweep::new();
        let address = KeyedRateLimiterState::per_period(
            Duration::from_millis(limits.address_interval_ms.get()),
            limits.address_burst.get(),
        )
        .with_source(RATE_LIMIT_SOURCE)
        .with_limiter_name(ADDRESS_LIMITER);
        Ok(Self {
            address: sweep.swept(address),
            total: Arc::new(RequestLimiter::new(limits.total)),
            clients,
            _sweep: sweep,
        })
    }
}

/// The middleware in front of `POST /trust-tasks`.
pub(crate) async fn limit(
    State(limits): State<DoorLimiters>,
    request: Request,
    next: Next,
) -> Response {
    let client = match limits.clients.client_of(&request) {
        Ok(client) => client,
        Err(refusal) => return limits.address.refuse(&refusal),
    };
    if let Err(refusal) = limits.address.check(client.key) {
        if limits.address.first_refusal_in_window(&client.key) {
            tracing::warn!(
                client = %client.key,
                "address over the room host's rate limit; refusing it until its bucket refills"
            );
        }
        return limits.address.refuse(&refusal);
    }
    if let Err(retry_after) = limits.total.check() {
        tracing::debug!("room host over its total rate limit");
        return RequestLimiter::refusal(retry_after);
    }
    next.run(request).await
}
