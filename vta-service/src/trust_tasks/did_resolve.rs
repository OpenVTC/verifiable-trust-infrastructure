//! `vta/dids/resolve/0.2` and `0.1` — resolve **any** DID for an
//! authenticated holder, under this VTA's egress policy, and answer the W3C
//! DID Resolution result.
//!
//! | URI                      | Auth              |
//! |--------------------------|-------------------|
//! | `vta/dids/resolve/0.2`   | any authenticated |
//! | `vta/dids/resolve/0.1`   | any authenticated |
//!
//! The two differ only in their bounds (trust-tasks-tf #1552): 0.2's `did`
//! admits 4,096 characters, so an ML-DSA-65 or -87 `did:key` (up to 3,552)
//! resolves, and its request 32,768 bytes, so a request signed by such a key
//! fits. 0.1 keeps 2,048 and 8,192: the request is read with the version asked
//! for, and the DID is held to that version's bound again before resolving.
//!
//! The task exists for one reason: a browser extension cannot vet the address
//! a DID's host name resolves to before it connects, so a `did:webvh` /
//! `did:web` / `did:webs` whose name rebinds to `127.0.0.1` or
//! `169.254.169.254` turns the wallet into a request forger against the user's
//! own machine (CWE-918 through CWE-350). The fetch moves here, where every
//! address is vetted. `docs/02-vta/did-resolve.md` is the operator's view.
//!
//! # Egress (spec rules 7 – 12)
//!
//! Every network fetch goes through a client whose DNS resolver refuses a name
//! with any non-public answer and hands the connector only the addresses it
//! vetted, so the name is never resolved again at connect time (rule 8). It
//! refuses redirects, ignores `HTTP(S)_PROXY` and speaks HTTPS with
//! certificate verification (rules 9, 10):
//!
//! - `did:webvh` is resolved here with `didwebvh-rs` directly — the cache SDK
//!   neither reports document metadata nor selects a version, and refuses a
//!   deactivated DID where the specification wants `deactivated: true`
//!   (rules 2, 3). Its built-in client is the guarded one; nothing passes it
//!   another. Each body is read in chunks and abandoned past
//!   [`MAX_FETCH_BYTES`] (rule 11).
//! - `did:web` and `did:webs` go through the VTA's DID resolver
//!   (`DIDCacheClient`), which applies the same host policy through
//!   `affinidi-net-guard`. Never a resolver in network mode: a sidecar's
//!   egress is not this VTA's to vouch for, so with `resolver_url` set the
//!   process's local-mode resolver is used instead.
//! - `did:key`, `did:peer` and `did:jwk` make no request.
//!
//! The host policy is `vta_sdk::resolver::webvh_host_policy()` — public hosts
//! only unless the operator set `VTA_ALLOW_PRIVATE_ENDPOINTS` /
//! `--allow-private-endpoints` (rule 12: off by default, never caller
//! selectable; nothing in the request reaches it).
//!
//! # Failures (rule 13)
//!
//! Every network, policy, size, time and verification failure of a method
//! that fetches is the one `resolutionFailed` with one fixed message. The cause
//! goes to the operator's log, without the caller (Correlation).
//! `notFound` only for an HTTP 404 from a vetted public host or a `did:webvh`
//! log with no entry for the version asked for (rule 14).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use trust_tasks_rs::{DeclaredErrorCode, TrustTask, TrustTaskCode};
use vti_specs::vta::dids::resolve::v0_3 as t;

use crate::auth::AuthClaims;
use crate::server::AppState;

use super::helpers::{TrustTaskOutcome, error_response, parse_payload, success_response};

/// The window [`ResolveRateLimiter`] counts in.
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Resolutions one caller may ask for per [`RATE_WINDOW`] (rule 15). A
/// resolution fans out into outbound requests the caller does not pay for; a
/// wallet resolving the DIDs on a screen stays well inside this.
pub(crate) const RESOLVES_PER_WINDOW: u32 = 60;

/// The schema's own bound on `did` (`maxLength`) at the newest version served,
/// 0.3, held again here so a transport that skipped the schema still cannot
/// hand the resolver more. 8,192 is the bound the registry sets for every DID
/// member (trust-tasks-tf #1648): a post-quantum `did:peer:2` fits.
const MAX_DID_LEN: usize = vta_sdk::identifier::MAX_DID_LEN;

/// 0.2's bound on `did`: every `did:key` fits, ML-DSA-87's included, but a
/// post-quantum `did:peer:2` may not, and is refused at 0.2.
const MAX_DID_LEN_0_2: usize = 4096;

/// 0.1's bound on `did`: an ML-DSA-65 or -87 `did:key` exceeds it, and is
/// refused at 0.1 whatever the transport ([`max_did_len`]).
const MAX_DID_LEN_0_1: usize = 2048;

/// Whether `doc` asks for 0.1, the superseded version.
fn asks_0_1(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1
}

/// Whether `doc` asks for 0.2, superseded by 0.3.
fn asks_0_2(doc: &TrustTask<Value>) -> bool {
    doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2
}

/// The `did` bound of the version `doc` asks for.
fn max_did_len(doc: &TrustTask<Value>) -> usize {
    if asks_0_1(doc) {
        MAX_DID_LEN_0_1
    } else if asks_0_2(doc) {
        MAX_DID_LEN_0_2
    } else {
        MAX_DID_LEN
    }
}

/// Each fetch: connect, send and read the body.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// The whole resolution, every fetch it needs included (rule 11).
const RESOLUTION_DEADLINE: Duration = Duration::from_secs(20);

/// The most a single fetched body may hold before reading stops — the
/// specification's `maxDocumentBytes.response`, which its rationale names as
/// the bound the VTA applies to what it fetches.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
const MAX_FETCH_BYTES: u64 = 262_144;

/// The most the response payload may serialise to: `maxDocumentBytes.response`
/// less room for the envelope and the VTA's proof around it.
const MAX_RESPONSE_PAYLOAD_BYTES: usize = 262_144 - 8_192;

/// `maxProperties` of the response's three objects.
const MAX_DOCUMENT_PROPERTIES: usize = 64;
const MAX_METADATA_PROPERTIES: usize = 32;

/// The one message every `resolutionFailed` carries, whatever the cause.
const RESOLUTION_FAILED_MESSAGE: &str = "The DID could not be resolved.";

const CONTENT_TYPE: &str = "application/did+json";

/// Per-caller resolution counter: a fixed window per authenticated DID, in
/// memory. A restart resets it, which errs toward a burst after a restart —
/// acceptable for a bound whose job is to stop one holder using the VTA to load
/// a third-party host, not to meter anything.
#[derive(Default)]
pub struct ResolveRateLimiter {
    windows: Mutex<HashMap<String, (Instant, u32)>>,
}

impl ResolveRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Count one resolution for `caller`; `Err(wait)` when its window is spent,
    /// with how long until the window closes. Never held across an await.
    pub(crate) fn try_acquire(&self, caller: &str) -> Result<(), Duration> {
        self.try_acquire_at(caller, RESOLVES_PER_WINDOW, Instant::now())
    }

    fn try_acquire_at(&self, caller: &str, limit: u32, now: Instant) -> Result<(), Duration> {
        let mut windows = self.windows.lock().unwrap_or_else(|p| p.into_inner());
        // Closed windows go, so the map holds only callers active this minute.
        windows.retain(|_, (start, _)| now.duration_since(*start) < RATE_WINDOW);
        let entry = windows.entry(caller.to_string()).or_insert((now, 0));
        if entry.1 >= limit {
            return Err(RATE_WINDOW.saturating_sub(now.duration_since(entry.0)));
        }
        entry.1 += 1;
        Ok(())
    }
}

/// Which version the caller asked for.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
enum Selector {
    Current,
    Time(std::time::SystemTime),
    Id(String),
}

/// A refusal, by the specification's code. Carries no cause: the cause is
/// logged where it happens and never reaches the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    InvalidDid,
    UnsupportedMethod,
    NotFound,
    ResolutionFailed,
}

/// A DID Resolution result, its three parts as JSON objects.
#[derive(Debug)]
struct Resolved {
    document: Map<String, Value>,
    document_metadata: Map<String, Value>,
    resolution_metadata: Map<String, Value>,
}

/// What a resolution may reach: the host policy and the resolver for the
/// methods `didwebvh-rs` does not resolve. Built from [`AppState`] in
/// production; a test builds one that allows loopback.
struct Egress {
    #[cfg_attr(not(feature = "webvh"), allow(dead_code))]
    allow_private: bool,
    resolver: affinidi_did_resolver_cache_sdk::DIDCacheClient,
}

impl Egress {
    async fn from_state(state: &AppState) -> Result<Self, Failure> {
        // The same switch, read once, that every resolver in the process is
        // built under (`vta_sdk::resolver::webvh_host_policy`).
        let allow_private = vta_sdk::resolver::allow_private_did_hosts();
        let network_mode = state.config.read().await.resolver_url.is_some();
        let resolver = match (&state.did_resolver, network_mode) {
            (Some(r), false) => r.clone(),
            _ => vta_sdk::resolver::shared_did_resolver(None)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "vta/dids/resolve: no local DID resolver");
                    Failure::ResolutionFailed
                })?,
        };
        Ok(Self {
            allow_private,
            resolver,
        })
    }
}

/// `vta/dids/resolve/0.3`, `0.2` and `0.1`.
pub(super) async fn handle_resolve(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // Read with the version asked for, so an earlier version refuses what only
    // a later one admits; then as 0.3, which admits everything they do.
    if asks_0_1(&doc) {
        #[allow(deprecated)] // 0.1, superseded by 0.3, still served
        if let Err(r) = parse_payload::<vti_specs::vta::dids::resolve::v0_1::Payload>(&doc) {
            return r;
        }
    }
    if asks_0_2(&doc) {
        #[allow(deprecated)] // 0.2, superseded by 0.3, still served
        if let Err(r) = parse_payload::<vti_specs::vta::dids::resolve::v0_2::Payload>(&doc) {
            return r;
        }
    }
    let payload = match parse_payload::<t::Payload>(&doc) {
        Ok(p) => p,
        Err(r) => return r,
    };
    if payload.did.as_str().len() > max_did_len(&doc) {
        return reject(&doc, Failure::InvalidDid);
    }
    // Counted before anything is fetched, so a refused caller costs nothing
    // further. The key is the authenticated DID, never anything in the body.
    if let Err(wait) = state.did_resolve_rate.try_acquire(&auth.did) {
        return reject_rate_limited(&doc, wait);
    }
    let selector = match selector_of(&payload) {
        Ok(s) => s,
        Err(f) => return reject(&doc, f),
    };
    let egress = match Egress::from_state(state).await {
        Ok(e) => e,
        Err(f) => return reject(&doc, f),
    };
    answer(
        &doc,
        resolve_bounded(&egress, payload.did.as_str(), &selector).await,
    )
}

fn selector_of(payload: &t::Payload) -> Result<Selector, Failure> {
    match (&payload.version_time, &payload.version_id) {
        // Rule 4: the schema cannot say "at most one".
        (Some(_), Some(_)) => Err(Failure::InvalidDid),
        (Some(at), None) => Ok(Selector::Time(at.system_time())),
        (None, Some(id)) => Ok(Selector::Id(id.as_str().to_string())),
        (None, None) => Ok(Selector::Current),
    }
}

/// [`resolve`] inside the whole-resolution deadline.
async fn resolve_bounded(
    egress: &Egress,
    did: &str,
    selector: &Selector,
) -> Result<Resolved, Failure> {
    match tokio::time::timeout(RESOLUTION_DEADLINE, resolve(egress, did, selector)).await {
        Ok(r) => r,
        Err(_) => {
            tracing::warn!(
                method = method_of(did).unwrap_or("?"),
                "vta/dids/resolve: resolution exceeded its deadline"
            );
            Err(Failure::ResolutionFailed)
        }
    }
}

/// The DID's method, when `did` is at least `did:<method>:<something>`.
fn method_of(did: &str) -> Option<&str> {
    let rest = did.strip_prefix("did:")?;
    let (method, id) = rest.split_once(':')?;
    (!method.is_empty() && !id.is_empty()).then_some(method)
}

async fn resolve(egress: &Egress, did: &str, selector: &Selector) -> Result<Resolved, Failure> {
    if did.len() > MAX_DID_LEN || did.contains(['?', '#', '/']) {
        return Err(Failure::InvalidDid);
    }
    let Some(method) = method_of(did) else {
        return Err(Failure::InvalidDid);
    };
    match method {
        "webvh" => resolve_webvh(egress, did, selector).await,
        // Fetched, under the same policy, by the VTA's resolver. No versions:
        // `did:web` has none, and the resolver selects none for `did:webs`.
        "web" | "webs" => {
            if !matches!(selector, Selector::Current) {
                return Err(Failure::UnsupportedMethod);
            }
            resolve_cached(egress, did, true).await
        }
        // Derived from the identifier itself; nothing is fetched.
        "key" | "peer" | "jwk" => {
            if !matches!(selector, Selector::Current) {
                return Err(Failure::UnsupportedMethod);
            }
            resolve_cached(egress, did, false).await
        }
        // Anything else — including methods the resolver could reach through
        // an endpoint of its own choosing — is not served (rule 5).
        _ => Err(Failure::UnsupportedMethod),
    }
}

/// A method the VTA's `DIDCacheClient` resolves. `fetches` says whether it
/// goes to the network: a method that does turns every failure into
/// `resolutionFailed` (rule 13), since telling "refused" from "malformed" from
/// "unreachable" is the oracle the rule forbids; one that does not can only
/// fail because the identifier is not a valid one of its method.
async fn resolve_cached(egress: &Egress, did: &str, fetches: bool) -> Result<Resolved, Failure> {
    use affinidi_did_resolver_cache_sdk::errors::DIDCacheError;
    match egress.resolver.resolve(did).await {
        Ok(r) => {
            let document = match serde_json::to_value(&r.doc) {
                Ok(Value::Object(m)) => m,
                _ => {
                    tracing::warn!("vta/dids/resolve: resolved document is not a JSON object");
                    return Err(Failure::ResolutionFailed);
                }
            };
            Ok(Resolved {
                document,
                document_metadata: Map::new(),
                resolution_metadata: resolution_metadata(),
            })
        }
        Err(DIDCacheError::UnsupportedMethod(_)) => Err(Failure::UnsupportedMethod),
        Err(DIDCacheError::NetworkFetch(e)) if fetches && e.status == Some(404) => {
            // Only a vetted public host is ever connected to, so a 404 is the
            // method's own answer (rule 14).
            Err(Failure::NotFound)
        }
        Err(e) if fetches => {
            tracing::warn!(cause = %e, "vta/dids/resolve: resolution failed");
            Err(Failure::ResolutionFailed)
        }
        Err(_) => Err(Failure::InvalidDid),
    }
}

#[cfg(feature = "webvh")]
async fn resolve_webvh(
    egress: &Egress,
    did: &str,
    selector: &Selector,
) -> Result<Resolved, Failure> {
    use didwebvh_rs::DIDWebVHError;
    use didwebvh_rs::log_entry::LogEntryMethods;
    use didwebvh_rs::resolve::{HostPolicy, ResolveOptions};

    // Syntax first, before any request: a DID that does not parse as did:webvh
    // is `invalidDid` without the network having been asked anything.
    if didwebvh_rs::url::WebVHURL::parse_did_url(did).is_err() {
        return Err(Failure::InvalidDid);
    }
    let target = match selector {
        Selector::Current => did.to_string(),
        Selector::Time(at) => format!("{did}?versionTime={}", crate::clock::rfc3339(*at)),
        Selector::Id(id) => {
            // A did:webvh versionId is `<number>-<entry hash>`. Anything else
            // names no entry of any valid log, and would otherwise be spliced
            // into the query the resolver parses.
            if !is_webvh_version_id(id) {
                return Err(Failure::NotFound);
            }
            format!("{did}?versionId={id}")
        }
    };
    let options = ResolveOptions {
        timeout: Some(FETCH_TIMEOUT),
        max_response_bytes: MAX_FETCH_BYTES,
        host_policy: if egress.allow_private {
            HostPolicy::AllowPrivate
        } else {
            HostPolicy::PublicOnly
        },
        // `None` is the point: the crate's own client vets every DNS answer,
        // refuses redirects and ignores proxies. A client passed here would
        // leave the connect-time half of the policy to it.
        http_client: None,
        ..ResolveOptions::default()
    };
    let mut log = didwebvh_rs::DIDWebVHState::default();
    match log.resolve(&target, options).await {
        Ok((entry, meta)) => {
            let document = match entry.get_did_document() {
                Ok(Value::Object(m)) => m,
                Ok(_) | Err(_) => {
                    tracing::warn!("vta/dids/resolve: did:webvh entry has no document object");
                    return Err(Failure::ResolutionFailed);
                }
            };
            let mut document_metadata = Map::new();
            document_metadata.insert("created".into(), json!(meta.created));
            // DID Resolution: when the version that was resolved was made.
            document_metadata.insert("updated".into(), json!(meta.version_time));
            document_metadata.insert("versionId".into(), json!(meta.version_id));
            document_metadata.insert("deactivated".into(), json!(meta.deactivated));
            document_metadata.insert("scid".into(), json!(meta.scid));
            document_metadata.insert("portable".into(), json!(meta.portable));
            Ok(Resolved {
                document,
                document_metadata,
                resolution_metadata: resolution_metadata(),
            })
        }
        // The log was fetched and verified, and has no such version.
        Err(DIDWebVHError::NotFound(_)) => Err(Failure::NotFound),
        Err(DIDWebVHError::NetworkError {
            status_code: Some(404),
            ..
        }) => Err(Failure::NotFound),
        Err(e) => {
            tracing::warn!(cause = %e, "vta/dids/resolve: did:webvh resolution failed");
            Err(Failure::ResolutionFailed)
        }
    }
}

/// Without `didwebvh-rs` there is no verified log to read versions or
/// deactivation from, and the cache SDK's resolver refuses a deactivated DID
/// that rule 2 requires answering: not served.
#[cfg(not(feature = "webvh"))]
async fn resolve_webvh(
    _egress: &Egress,
    _did: &str,
    _selector: &Selector,
) -> Result<Resolved, Failure> {
    Err(Failure::UnsupportedMethod)
}

#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
fn is_webvh_version_id(id: &str) -> bool {
    let Some((n, hash)) = id.split_once('-') else {
        return false;
    };
    !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
        && !hash.is_empty()
        && hash.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn resolution_metadata() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("contentType".into(), json!(CONTENT_TYPE));
    m
}

/// Hold a result to the response's bounds and answer it. A document over
/// them is a size failure like any other (rule 11): `resolutionFailed`.
fn answer(doc: &TrustTask<Value>, result: Result<Resolved, Failure>) -> TrustTaskOutcome {
    let resolved = match result {
        Ok(r) => r,
        Err(f) => return reject(doc, f),
    };
    if resolved.document.len() > MAX_DOCUMENT_PROPERTIES
        || resolved.document_metadata.len() > MAX_METADATA_PROPERTIES
        || resolved.resolution_metadata.len() > MAX_METADATA_PROPERTIES
    {
        tracing::warn!(
            "vta/dids/resolve: resolved document exceeds the response's property bounds"
        );
        return reject(doc, Failure::ResolutionFailed);
    }
    let body = json!({
        "didDocument": resolved.document,
        "didDocumentMetadata": resolved.document_metadata,
        "didResolutionMetadata": resolved.resolution_metadata,
    });
    match serde_json::to_vec(&body) {
        Ok(bytes) if bytes.len() <= MAX_RESPONSE_PAYLOAD_BYTES => {}
        _ => {
            tracing::warn!("vta/dids/resolve: resolved document exceeds the response size bound");
            return reject(doc, Failure::ResolutionFailed);
        }
    }
    // Each version answers its own response type; the three are the same shape.
    let conformed = if asks_0_1(doc) {
        #[allow(deprecated)] // 0.1, superseded by 0.3, still served
        let r = serde_json::from_value::<vti_specs::vta::dids::resolve::v0_1::Response>(body)
            .and_then(serde_json::to_value);
        r
    } else if asks_0_2(doc) {
        #[allow(deprecated)] // 0.2, superseded by 0.3, still served
        let r = serde_json::from_value::<vti_specs::vta::dids::resolve::v0_2::Response>(body)
            .and_then(serde_json::to_value);
        r
    } else {
        serde_json::from_value::<t::Response>(body).and_then(serde_json::to_value)
    };
    match conformed {
        Ok(r) => success_response(doc, r),
        Err(e) => {
            tracing::warn!(error = %e, "vta/dids/resolve: result does not fit the response schema");
            reject(doc, Failure::ResolutionFailed)
        }
    }
}

fn code_of(f: Failure) -> (DeclaredErrorCode, &'static str) {
    use t::error_codes as c;
    match f {
        Failure::InvalidDid => (
            c::INVALID_DID,
            "The DID is not a valid identifier of its method, or the request names both versionTime and versionId.",
        ),
        Failure::UnsupportedMethod => (
            c::UNSUPPORTED_METHOD,
            "This VTA does not resolve that DID method or version selection.",
        ),
        Failure::NotFound => (
            c::NOT_FOUND,
            "The DID or the version asked for does not exist.",
        ),
        Failure::ResolutionFailed => (c::RESOLUTION_FAILED, RESOLUTION_FAILED_MESSAGE),
    }
}

fn error_payload(code: DeclaredErrorCode, message: &str) -> trust_tasks_rs::ErrorPayload {
    trust_tasks_rs::ErrorPayload::new(TrustTaskCode::Extended {
        slug: code.namespace().to_string(),
        local: code.local().to_string(),
    })
    .with_message(message)
    .with_retryable(code.retryable)
}

fn reject(doc: &TrustTask<Value>, f: Failure) -> TrustTaskOutcome {
    let (code, message) = code_of(f);
    let routed = doc.reject_with(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        error_payload(code, message),
    );
    error_response(routed)
}

fn reject_rate_limited(doc: &TrustTask<Value>, wait: Duration) -> TrustTaskOutcome {
    // Whole seconds, rounded up, never zero: a retry at `retryAfter` lands in
    // the next window.
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    let when = crate::clock::add(crate::clock::now(), Duration::from_secs(secs.max(1)));
    let payload = error_payload(
        t::error_codes::RATE_LIMITED,
        "Too many resolution requests; try again after retryAfter.",
    )
    .with_retry_after(vta_sdk::tt_time::stamp(when));
    let routed = doc.reject_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
    error_response(routed)
}

// The fixtures mint and serve did:webvh logs with `didwebvh-rs`.
#[cfg(all(test, feature = "webvh"))]
#[path = "did_resolve_tests.rs"]
mod tests;
