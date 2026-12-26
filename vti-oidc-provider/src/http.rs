//! The `/v1/trust-tasks` door and the router (plan §1.1, note §3.3).
//!
//! The provider builds the door itself on the receive pipeline of
//! `vti-trust-task-server` ([`vti_trust_task_server::Spine`]), as
//! `vtc-service/src/routes/trust_tasks.rs` does, because it must read the
//! authorization cookie there and put it on the [`HttpContext`] (note §3.2
//! rule 3). What the door adds to the pipeline:
//!
//! - the client address, from `trusted_proxies` only (`vti-common`'s
//!   [`TrustedProxyKeyExtractor`]), and a per-address limit before the body is
//!   read;
//! - an [`HttpContext`] with the client address, `User-Agent`, `Origin`,
//!   `Host` and the request's cookies (two cookies of one name are refused);
//! - for a `request` document, a refusal **before dispatch** unless the
//!   authorization cookie names a live, unapproved authorization request with
//!   no binding yet, and a cap on pending `auth/oob` requests;
//! - the library call inside [`HttpContext::scope`], so `audit` and `complete`
//!   see the connection;
//! - every response signed (the pipeline's signer: `authentication`, with the
//!   service identity key), `Cache-Control: no-store`, and the `Set-Cookie`
//!   values `complete` asked for;
//! - the 1 MB body cap.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use affinidi_rate_limit::{KeyedRateLimiterState, Refusal};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ipnetwork::IpNetwork;
use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask};
use vta_sdk::trust_task_sign::sign_in_place_with;
use vti_common::error::AppError;
use vti_common::rate_limit::{LimiterSweep, TrustedProxyKeyExtractor};
use vti_common::trust_task::envelope::{EnvelopeRole, seal_envelope};
use vti_oob_server::{HttpContext, OobState, URIS};
use vti_trust_task_server::reject::{reject_with, unsupported_type_or_version};
use vti_trust_task_server::spine::{BoxFuture, Dispatcher, SpineHooks};
use vti_trust_task_server::{ArrivalCtx, ProofVerifier, ResponseSigner, Spine, TrustTaskOutcome};

use crate::binding::{self, Refusal as BindingRefusal};
use crate::oob_host::{OnlyAudience, ProviderOobHost};

/// The path wallets and the sign-in page post documents to.
pub use vti_trust_task_server::http::TRUST_TASKS_PATH;

/// The type URI of `auth/oob/request`, the one document the door checks the
/// authorization cookie for.
const REQUEST_TYPE: &str = "https://trusttasks.org/spec/auth/oob/request/0.2";

/// The body cap: the workspace's request cap (`MAX_BODY_SIZE`), 1 MB.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// The most `auth/oob` requests that may be pending at once. Beyond it a
/// `request` is answered with the retryable `unavailable`.
pub const MAX_PENDING_REQUESTS: usize = 1_000;

/// Documents per address: a burst of 30, then one every second. A sign-in is
/// about ten documents (`request`, `redeem` polls, the wallet's steps).
const DOOR_BURST: u32 = 30;
const DOOR_PERIOD: Duration = Duration::from_secs(1);
/// `/authorize` per address (used by the OIDC endpoints): a burst of 10, then
/// one every 3 seconds.
const AUTHORIZE_BURST: u32 = 10;
const AUTHORIZE_PERIOD: Duration = Duration::from_secs(3);

/// What the door and the routes of the OIDC endpoints share.
pub struct Door {
    host: ProviderOobHost,
    extractor: TrustedProxyKeyExtractor,
    door_limit: KeyedRateLimiterState<IpAddr>,
    authorize_limit: KeyedRateLimiterState<IpAddr>,
    max_pending: usize,
    _sweep: LimiterSweep,
}

impl Door {
    /// A door in front of `host`, attributing clients through `trusted_proxies`.
    ///
    /// # Errors
    ///
    /// A trusted-proxy list covering every address.
    pub fn new(
        host: ProviderOobHost,
        trusted_proxies: Vec<IpNetwork>,
    ) -> Result<Self, affinidi_rate_limit::InvalidTrustedProxy> {
        Self::with_limits(
            host,
            trusted_proxies,
            KeyedRateLimiterState::per_period(DOOR_PERIOD, DOOR_BURST),
            KeyedRateLimiterState::per_period(AUTHORIZE_PERIOD, AUTHORIZE_BURST),
            MAX_PENDING_REQUESTS,
        )
    }

    /// As [`Self::new`], with the limits chosen by the caller (tests).
    pub fn with_limits(
        host: ProviderOobHost,
        trusted_proxies: Vec<IpNetwork>,
        door_limit: KeyedRateLimiterState<IpAddr>,
        authorize_limit: KeyedRateLimiterState<IpAddr>,
        max_pending: usize,
    ) -> Result<Self, affinidi_rate_limit::InvalidTrustedProxy> {
        let sweep = LimiterSweep::new();
        Ok(Self {
            host,
            extractor: TrustedProxyKeyExtractor::new(trusted_proxies)?,
            door_limit: sweep.swept(door_limit),
            authorize_limit: sweep.swept(authorize_limit),
            max_pending,
            _sweep: sweep,
        })
    }

    /// The `auth/oob` host.
    pub fn host(&self) -> &ProviderOobHost {
        &self.host
    }

    /// The per-address limit `/authorize` is charged to.
    pub fn authorize_limit(&self) -> &KeyedRateLimiterState<IpAddr> {
        &self.authorize_limit
    }

    /// The client address rule, for the routes of the OIDC endpoints.
    pub fn extractor(&self) -> &TrustedProxyKeyExtractor {
        &self.extractor
    }
}

/// The router: the door and `GET /health`.
pub fn router(door: Arc<Door>) -> Router {
    Router::new()
        .route(TRUST_TASKS_PATH, post(trust_tasks))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(door)
}

async fn health() -> &'static str {
    "ok"
}

fn header_value(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// `POST /v1/trust-tasks`.
async fn trust_tasks(State(door): State<Arc<Door>>, request: Request) -> Response {
    // 1. Who is asking, and are they over their limit: before the body is read.
    let client = match door.extractor.client_of(&request) {
        Ok(client) => client,
        Err(refusal) => return door.door_limit.refuse(&refusal),
    };
    if let Err(limited) = door.door_limit.charge(client.key) {
        return door.door_limit.refuse(&Refusal::RateLimited {
            retry_after_secs: limited.retry_after_secs,
        });
    }
    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    // 2. What the `auth/oob` handlers read from the connection.
    let headers = &parts.headers;
    let cookie_headers: Vec<&str> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let http = match HttpContext::with_cookies(
        client.ip,
        header_value(headers, header::USER_AGENT),
        header_value(headers, header::ORIGIN),
        header_value(headers, header::HOST),
        cookie_headers,
    ) {
        Ok(http) => http,
        Err(duplicate) => {
            // Which cookie counts is a guess: refuse without a context.
            tracing::warn!(cookie = %duplicate.name, "request refused: duplicate cookie");
            return vti_trust_task_server::reject::unrouted_error_response(
                RejectReason::MalformedRequest {
                    reason: "the request carries two cookies of one name".into(),
                }
                .into(),
            )
            .into_response();
        }
    };

    let host = &door.host;
    let pipeline = Pipeline { host };
    let spine = Spine::new(
        &pipeline,
        &pipeline,
        &pipeline,
        host.accepted_ids_store(),
        &pipeline,
    )
    .with_freshness(vti_oob_server::OobHost::freshness_policy(host))
    .with_signer(Some(&pipeline));

    // 3. A `request` is refused before dispatch unless the authorization
    //    cookie names a live, unapproved authorization request with no binding
    //    yet (note §3.2 rule 3); the pending cap holds too.
    let outcome = match request_precheck(&door, &http, &body).await {
        Some(refused) => spine.sign(refused).await,
        None => HttpContext::scope(http.clone(), spine.receive(&ArrivalCtx::rest(), &body)).await,
    };
    finish(outcome, http.take_cookies())
}

/// The refusal for a `request` document that may not start a sign-in, or
/// `None` for every other document and for a `request` that may.
async fn request_precheck(
    door: &Door,
    http: &HttpContext,
    body: &[u8],
) -> Option<TrustTaskOutcome> {
    let doc: TrustTask<Value> = serde_json::from_slice(body).ok()?;
    if doc.type_uri.for_routing().to_string() != REQUEST_TYPE {
        return None;
    }
    let store = door.host.store();
    let now = vti_common::auth::session::now_epoch();
    let internal = |e: AppError| {
        reject_with(
            &doc,
            RejectReason::InternalError {
                reason: e.to_string(),
            },
        )
    };
    match binding::may_start_request(store, http, now).await {
        Err(e) => return Some(internal(e)),
        Ok(Err(BindingRefusal::NoLiveAuthorization)) => {
            return Some(reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: "this sign-in was not started from a live authorization request".into(),
                },
            ));
        }
        Ok(Err(BindingRefusal::AlreadyStarted)) => {
            return Some(reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: "this authorization request already has a sign-in".into(),
                },
            ));
        }
        Ok(Ok(_)) => {}
    }
    match pending_requests(&door.host).await {
        Err(e) => Some(internal(e)),
        Ok(n) if n >= door.max_pending => Some(reject_with(
            &doc,
            RejectReason::Unavailable { retry_after: None },
        )),
        Ok(_) => None,
    }
}

/// How many `auth/oob` requests are pending now: a scan of the records, which
/// are few and short-lived.
async fn pending_requests(host: &ProviderOobHost) -> Result<usize, AppError> {
    use vti_oob_server::OobHost;
    let now = vti_common::auth::session::now_epoch();
    let rows = host
        .records()
        .prefix_iter_raw(vti_oob_server::record_key(""))
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(_, v)| {
            serde_json::from_slice::<vti_oob_server::OobRequest<OnlyAudience>>(&v).ok()
        })
        .filter(|r| r.effective_state(now) == OobState::Pending)
        .count())
}

/// The HTTP response for an outcome, with the cookies a handler asked for.
fn finish(outcome: TrustTaskOutcome, set_cookies: Vec<String>) -> Response {
    let mut response = outcome.into_response();
    // `auth/oob/*` responses carry a sign-in's state and a session: never
    // cached (base design §10).
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for cookie in set_cookies {
        match HeaderValue::from_str(&cookie) {
            Ok(value) => {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            Err(_) => {
                tracing::error!("a Set-Cookie value was not a valid header; sign-in fails closed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    response
}

/// The provider's pieces of the receive pipeline.
struct Pipeline<'a> {
    host: &'a ProviderOobHost,
}

impl vti_trust_task_server::SpecPolicySource for Pipeline<'_> {
    fn spec_policy_for(&self, type_uri: &str) -> Option<trust_tasks_rs::SpecPolicy> {
        // Only the six served tasks: anything else is `unsupportedType`.
        URIS.contains(&type_uri)
            .then(|| vti_specs_core::schema_index::spec_policy_for(type_uri))
            .flatten()
    }
}

#[async_trait::async_trait]
impl SpineHooks for Pipeline<'_> {
    async fn recipient(&self) -> Option<String> {
        Some(self.host.settings().service_did.clone())
    }

    async fn before_proof(
        &self,
        doc: &TrustTask<Value>,
        type_uri: &str,
    ) -> Option<TrustTaskOutcome> {
        if !URIS.contains(&type_uri) {
            return Some(unsupported_type_or_version(
                doc,
                type_uri,
                URIS.iter().copied(),
                "this sign-in service",
            ));
        }
        // The signer must be an Ed25519 `did:key` (T21).
        vti_oob_server::precheck(doc, type_uri)
    }
}

#[async_trait::async_trait]
impl ProofVerifier for Pipeline<'_> {
    async fn verify(&self, received: &Value, _type_uri: &str) -> Result<String, AppError> {
        use vti_oob_server::OobHost;
        self.host.verify_authentication(received).await
    }
}

impl Dispatcher for Pipeline<'_> {
    fn dispatch<'a>(
        &'a self,
        ctx: &'a ArrivalCtx,
        doc: TrustTask<Value>,
        type_uri: &'a str,
        _received: Arc<Value>,
    ) -> BoxFuture<'a, TrustTaskOutcome> {
        Box::pin(async move {
            // The spine verified the proof against `issuer`; `precheck` required one.
            let signer = ctx.verified_signer.clone().unwrap_or_default();
            match vti_oob_server::dispatch(self.host, doc.clone(), type_uri, signer).await {
                Some(outcome) => outcome,
                None => unsupported_type_or_version(
                    &doc,
                    type_uri,
                    URIS.iter().copied(),
                    "this sign-in service",
                ),
            }
        })
    }
}

#[async_trait::async_trait]
impl ResponseSigner for Pipeline<'_> {
    async fn sign_response_document(&self, doc: &mut Value) -> Result<(), AppError> {
        let internal = |e: String| AppError::Internal(format!("could not sign a response: {e}"));
        seal_envelope(
            doc,
            &self.host.settings().service_did,
            EnvelopeRole::Response,
        )
        .map_err(|e| internal(e.to_string()))?;
        let mut typed: TrustTask<Value> =
            serde_json::from_value(doc.clone()).map_err(|e| internal(e.to_string()))?;
        sign_in_place_with(&mut typed, self.host.signing_key())
            .await
            .map_err(|e| internal(e.to_string()))?;
        *doc = serde_json::to_value(typed).map_err(|e| internal(e.to_string()))?;
        Ok(())
    }
}
