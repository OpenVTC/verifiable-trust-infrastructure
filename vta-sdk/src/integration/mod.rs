//! Unified VTA integration for service startup.
//!
//! Provides a single startup pattern for any service that manages its DID and
//! secrets through a VTA:
//!
//! 1. Authenticate to the VTA over the transports [`TransportPreference`]
//!    allows, in the order TSP, DIDComm, REST, each used when the VTA offers it
//!    and given up for the next when the VTA does not answer on it.
//! 2. Fetch the latest [`DidSecretsBundle`] from the VTA context.
//! 3. Cache the bundle locally for offline resilience.
//! 4. If the VTA is unreachable, load the last cached bundle.
//!
//! # Usage
//!
//! ```ignore
//! use vta_sdk::integration::{startup, VtaServiceConfig, SecretCache};
//!
//! // Implement SecretCache for your storage backend (keyring, AWS, etc.)
//! struct MyCache { /* ... */ }
//! impl SecretCache for MyCache { /* ... */ }
//!
//! // Quick path — defaults everywhere:
//! let config = VtaServiceConfig::new(loaded_credential_bundle, "my-service");
//!
//! // Or build explicitly when you need to tweak specific fields:
//! // let config = VtaServiceConfig {
//! //     auth: VtaAuthConfig { credential, url_override: None, timeout: None },
//! //     context: VtaContextConfig {
//! //         id: "my-service".into(),
//! //         mediator_did: None,        // auto-resolve from VTA DID doc
//! //         transport_preference: Default::default(), // Auto
//! //         did_resolver: None,        // SDK makes a one-shot on demand
//! //     },
//! // };
//!
//! let cache = MyCache::new();
//!
//! let result = startup(&config, &cache).await?;
//! // result.did — the service's DID
//! // result.bundle.secrets — Vec<SecretEntry> for DIDComm/signing
//! // result.source — whether secrets came from VTA or cache
//! ```

pub mod auth;
pub mod cache;

pub use auth::authenticate;
pub use cache::SecretCache;

#[cfg(feature = "session")]
use crate::client::VtaClient;
use crate::did_secrets::DidSecretsBundle;
use crate::error::VtaError;
#[cfg(feature = "session")]
use crate::protocol::matching::Protocol;
use std::time::Duration;

/// Default timeout for the entire VTA startup flow (auth + secret fetch).
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// How long [`startup`] waits, once it has the keys, for its session to close.
#[cfg(feature = "session")]
const CLOSE_BOUND: Duration = Duration::from_secs(5);

/// "Who am I talking to" — credential + REST endpoint + overall
/// timeout. Shape every integration needs regardless of whether it
/// operates in a single context or many.
#[derive(Clone, Debug)]
pub struct VtaAuthConfig {
    /// VTA credential bundle (identity + signing key + VTA DID/URL).
    pub credential: crate::credentials::CredentialBundle,
    /// Optional REST URL override. When set, bypasses the URL embedded
    /// in the credential (useful for VTARest service discovery or
    /// dev/testing).
    pub url_override: Option<String>,
    /// Timeout for the VTA startup flow (auth + secret fetch), over every
    /// transport together. Each transport tried gets an equal share of what is
    /// left, so one that does not answer leaves time for the next; with three
    /// to try, the first has about a quarter of it (finding the VTA's mediators
    /// takes a share too). Defaults to 30 seconds if `None`.
    pub timeout: Option<Duration>,
}

impl VtaAuthConfig {
    /// Minimal constructor — just a credential, everything else left
    /// as defaults.
    pub fn new(credential: crate::credentials::CredentialBundle) -> Self {
        Self {
            credential,
            url_override: None,
            timeout: None,
        }
    }
}

/// "Where in that VTA am I operating" — context id + transport
/// preferences + DID-lookup resolver. Mediator-flavoured defaults are
/// fine for the common single-tenant integration; operators who host
/// multiple tenants carry multiple `VtaContextConfig` values and
/// share a `VtaAuthConfig`.
#[derive(Clone)]
pub struct VtaContextConfig {
    /// VTA context ID that holds this service's DID and keys. The
    /// field is named `id` (not `context`) so the combined
    /// [`VtaServiceConfig`] doesn't force callers to read
    /// `config.context.context`.
    pub id: String,
    /// Mediator DID to route DIDComm traffic through, when the DIDComm
    /// transport tier is selected.
    ///
    /// When set, explicit config wins over auto-resolution. When unset,
    /// the integration layer attempts to auto-resolve the mediator DID
    /// from the VTA's DID document (walking `service[].type ==
    /// "DIDCommMessaging"`) using [`Self::did_resolver`] if supplied,
    /// or a one-shot default resolver otherwise. When no mediator DID
    /// is ultimately available (unset + auto-resolve returned `None`
    /// or failed), the DIDComm step is left out.
    ///
    /// The TSP mediator is always read from the VTA's DID document
    /// (`TSPTransport`), whether or not this is set. **So setting this no
    /// longer means that DIDComm comes first**: a VTA that advertises TSP is
    /// tried over TSP before it. For DIDComm alone, set
    /// [`Self::transport_preference`].
    #[cfg(feature = "session")]
    pub mediator_did: Option<String>,
    /// Which transports the integration layer may use. Default is
    /// [`TransportPreference::Auto`].
    #[cfg(feature = "session")]
    pub transport_preference: TransportPreference,
    /// Optional shared DID resolver for mediator auto-resolution and
    /// other DID-lookup paths. When `None`, the integration layer
    /// creates a one-shot [`DIDCacheClient`] on demand — fine for
    /// first-run use but wasteful if the host already has a resolver.
    ///
    /// [`DIDCacheClient`]: affinidi_did_resolver_cache_sdk::DIDCacheClient
    #[cfg(feature = "session")]
    pub did_resolver: Option<std::sync::Arc<affinidi_did_resolver_cache_sdk::DIDCacheClient>>,
}

impl VtaContextConfig {
    /// Minimal constructor — just a context id, everything else left
    /// as defaults (auto transport, no pinned mediator, no shared
    /// resolver).
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            #[cfg(feature = "session")]
            mediator_did: None,
            #[cfg(feature = "session")]
            transport_preference: TransportPreference::Auto,
            #[cfg(feature = "session")]
            did_resolver: None,
        }
    }
}

impl std::fmt::Debug for VtaContextConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_struct("VtaContextConfig");
        dbg.field("id", &self.id);
        #[cfg(feature = "session")]
        {
            dbg.field("mediator_did", &self.mediator_did)
                .field("transport_preference", &self.transport_preference)
                .field(
                    "did_resolver",
                    &self.did_resolver.as_ref().map(|_| "Arc<DIDCacheClient>"),
                );
        }
        dbg.finish()
    }
}

/// Full configuration for [`startup`] — composition of an
/// [`VtaAuthConfig`] (who to talk to) and a [`VtaContextConfig`]
/// (where to operate). Kept as a combined struct so the common
/// single-tenant case stays a one-struct-literal affair; multi-tenant
/// integrations hold `VtaAuthConfig` once and rebuild `VtaContextConfig`
/// per tenant.
///
/// The `credential` field holds the already-decoded [`CredentialBundle`].
/// How the credential is obtained (opened from a sealed bundle, read
/// from a keyring, loaded from AWS Secrets Manager, etc.) is left to
/// the calling service.
#[derive(Clone, Debug)]
pub struct VtaServiceConfig {
    pub auth: VtaAuthConfig,
    pub context: VtaContextConfig,
}

impl VtaServiceConfig {
    /// Convenience constructor for the single-tenant happy path:
    /// credential + context id, everything else defaults.
    pub fn new(
        credential: crate::credentials::CredentialBundle,
        context: impl Into<String>,
    ) -> Self {
        Self {
            auth: VtaAuthConfig::new(credential),
            context: VtaContextConfig::new(context),
        }
    }
}

/// Which transports [`authenticate`] and [`startup`] may use.
///
/// The order is always the workspace's, TSP, then DIDComm, then REST; a
/// preference only narrows it. TSP takes part when this build has the `tsp`
/// feature and the VTA's DID document advertises it.
#[cfg(feature = "session")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportPreference {
    /// Every transport: the same as `Allow(AllowedTransports::ALL)`.
    ///
    /// Whoever can silence the VTA's mediators can bring a service down to
    /// REST. Use [`Allow`](Self::Allow) without REST where that must not
    /// happen.
    #[default]
    Auto,
    /// REST only: no mediator is used. For integrations whose workload is
    /// occasional or boot-time, or that are themselves the mediator the VTA is
    /// reached through.
    PreferRest,
    /// DIDComm only. An error when no mediator is known or DIDComm fails.
    ///
    /// The client keeps the credential's URL for its REST-only calls
    /// ([`health`](crate::client::VtaClient::health)). To rule REST out
    /// altogether, use [`Allow`](Self::Allow).
    DidCommOnly,
    /// Only these transports. Without REST among them the VTA's REST API is
    /// never called, not by the returned client either, and no VTA URL is
    /// needed. Resolving the VTA's DID is a separate matter: that still
    /// contacts the host its DID document is published on, which is the VTA's
    /// own when it hosts its DID itself.
    Allow(AllowedTransports),
}

#[cfg(feature = "session")]
impl TransportPreference {
    fn allowed(self) -> AllowedTransports {
        match self {
            Self::Auto => AllowedTransports::ALL,
            Self::PreferRest => AllowedTransports::only(Protocol::Rest),
            Self::DidCommOnly => AllowedTransports::only(Protocol::Didcomm),
            Self::Allow(allowed) => allowed,
        }
    }
}

/// A non-empty set of transports, for [`TransportPreference::Allow`].
///
/// It has no order of its own: the transports are always tried as TSP,
/// DIDComm, REST. Parses from and prints as a comma-separated list
/// (`tsp,didcomm`), for a service's own setting:
///
/// ```
/// use vta_sdk::integration::{AllowedTransports, TransportPreference};
/// use vta_sdk::protocol::matching::Protocol;
///
/// let never_rest: AllowedTransports = "tsp,didcomm".parse()?;
/// assert!(!never_rest.contains(Protocol::Rest));
/// let preference = TransportPreference::Allow(never_rest);
/// # Ok::<(), vta_sdk::error::VtaError>(())
/// ```
#[cfg(feature = "session")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedTransports {
    tsp: bool,
    didcomm: bool,
    rest: bool,
}

#[cfg(feature = "session")]
impl AllowedTransports {
    /// TSP, DIDComm and REST.
    pub const ALL: Self = Self {
        tsp: true,
        didcomm: true,
        rest: true,
    };

    /// `protocol` alone.
    #[must_use]
    pub const fn only(protocol: Protocol) -> Self {
        Self {
            tsp: matches!(protocol, Protocol::Tsp),
            didcomm: matches!(protocol, Protocol::Didcomm),
            rest: matches!(protocol, Protocol::Rest),
        }
    }

    /// These transports and `protocol`.
    #[must_use]
    pub const fn and(self, protocol: Protocol) -> Self {
        let other = Self::only(protocol);
        Self {
            tsp: self.tsp || other.tsp,
            didcomm: self.didcomm || other.didcomm,
            rest: self.rest || other.rest,
        }
    }

    /// Whether `protocol` may be used.
    #[must_use]
    pub const fn contains(self, protocol: Protocol) -> bool {
        match protocol {
            Protocol::Tsp => self.tsp,
            Protocol::Didcomm => self.didcomm,
            Protocol::Rest => self.rest,
        }
    }

    /// The transports, in the order they are tried.
    pub fn iter(self) -> impl Iterator<Item = Protocol> {
        Protocol::PREFERENCE_ORDER
            .into_iter()
            .filter(move |p| self.contains(*p))
    }
}

#[cfg(feature = "session")]
impl std::fmt::Display for AllowedTransports {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, protocol) in self.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            f.write_str(protocol.as_str())?;
        }
        Ok(())
    }
}

#[cfg(feature = "session")]
impl std::str::FromStr for AllowedTransports {
    type Err = VtaError;

    /// A comma-separated list of `tsp`, `didcomm` and `rest`, in any order.
    /// Anything else, and an empty list, is refused: a misspelt name skipped
    /// over would leave a set the operator did not write.
    fn from_str(list: &str) -> Result<Self, VtaError> {
        let mut allowed: Option<Self> = None;
        for name in list.split(',').map(str::trim) {
            let protocol = Protocol::PREFERENCE_ORDER
                .into_iter()
                .find(|p| p.as_str() == name)
                .ok_or_else(|| {
                    VtaError::Validation(format!(
                        "\"{name}\" is not a transport: list one or more of tsp, didcomm and \
                         rest, separated by commas"
                    ))
                })?;
            allowed = Some(match allowed {
                Some(set) => set.and(protocol),
                None => Self::only(protocol),
            });
        }
        // `split` yields at least one item, so the loop set it or returned.
        allowed.ok_or_else(|| VtaError::Validation("no transport is listed".into()))
    }
}

/// Whether secrets were loaded live from the VTA or from the local cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSource {
    /// Fresh secrets fetched from the VTA.
    Vta,
    /// Stale secrets loaded from the local cache (VTA was unreachable).
    Cache,
}

/// Why [`startup_with_reason`] fell back to the local cache instead of
/// loading fresh secrets from the VTA. Returned alongside a
/// [`SecretSource::Cache`] result.
///
/// Callers use this to log the right severity and take the right action:
/// [`AuthDenied`](Self::AuthDenied) is an authorization problem the
/// operator must fix (the VTA rejected an otherwise-reachable request),
/// whereas [`Unreachable`](Self::Unreachable)/[`Timeout`](Self::Timeout)
/// are transient connectivity that a later refresh clears on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackReason {
    /// The VTA answered but **rejected** the request — HTTP 401/403 or the
    /// DIDComm `unauthorized`/`forbidden` problem-report. The credential or
    /// its authorization (e.g. an expired ACL entry) needs attention;
    /// re-fetching won't self-heal until that's resolved.
    AuthDenied,
    /// The VTA could not be reached (network/transport error, DIDComm
    /// session failure, non-auth VTA error). Typically transient. Also when a
    /// later transport refused after an earlier one went unanswered
    /// ([`VtaError::NotReached`]): over REST a VTA refuses to release keys that
    /// it releases over TSP or DIDComm.
    Unreachable,
    /// The startup round-trip exceeded the configured timeout.
    Timeout,
}

impl FallbackReason {
    /// Classify a [`VtaError`] surfaced by a failed VTA round-trip into the
    /// reason `startup` fell back to cache. `Auth` (401 / `unauthorized`)
    /// and `Forbidden` (403 / `forbidden`) are authorization denials;
    /// everything else is treated as unreachable.
    fn from_vta_error(err: &VtaIntegrationError) -> Self {
        match err {
            VtaIntegrationError::Vta(e) if e.is_auth() => FallbackReason::AuthDenied,
            _ => FallbackReason::Unreachable,
        }
    }
}

/// Successful result from [`startup`].
pub struct StartupResult {
    /// The service's DID, as recorded in the VTA context.
    pub did: String,
    /// The full secrets bundle (DID + all private keys).
    pub bundle: DidSecretsBundle,
    /// Where the secrets came from.
    pub source: SecretSource,
    /// The authenticated VTA client, if secrets were fetched live.
    /// `None` when secrets came from the local cache.
    ///
    /// Its live mediator session (if any) has **already been shut
    /// down** by [`startup`] (or, when its mediator stopped answering, is
    /// closing in the background) — the client is retained only for
    /// REST-backed follow-up calls such as [`health`](crate::client::VtaClient::health),
    /// which never touch the live session. Do **not** rely on it for
    /// further TSP or DIDComm round-trips; open a fresh client
    /// ([`authenticate`]) for those.
    pub client: Option<crate::client::VtaClient>,
}

/// Errors from the VTA integration startup flow.
#[derive(Debug)]
#[non_exhaustive]
pub enum VtaIntegrationError {
    /// VTA is unreachable and no locally cached secrets exist.
    ///
    /// [`startup`] no longer returns this: with nothing cached it returns
    /// [`Self::Vta`] with the reason the VTA gave no keys, which may be a wrong
    /// setting or a refusal rather than an unreachable VTA. Kept for code that
    /// matches on it.
    NoCachedSecrets,
    /// The VTA context returned zero secrets. This is a configuration error —
    /// the context must have at least one key (signing or key agreement) provisioned.
    EmptySecretsBundle(String),
    /// The local secret cache could not be read or written.
    CacheError(String),
    /// An error from the VTA SDK (authentication or secret fetch), with no
    /// cached secrets to fall back on.
    Vta(VtaError),
}

impl std::fmt::Display for VtaIntegrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoCachedSecrets => write!(
                f,
                "VTA is unreachable and no cached secrets exist. \
                 Run the setup wizard or ensure the VTA is accessible for the first startup."
            ),
            Self::EmptySecretsBundle(ctx) => write!(
                f,
                "VTA context '{ctx}' returned zero secrets. \
                 Provision keys via the setup wizard or VTA admin tools."
            ),
            Self::CacheError(e) => write!(f, "secret cache error: {e}"),
            Self::Vta(e) => write!(f, "VTA error: {e}"),
        }
    }
}

impl std::error::Error for VtaIntegrationError {}

impl From<VtaError> for VtaIntegrationError {
    fn from(e: VtaError) -> Self {
        Self::Vta(e)
    }
}

/// Main entry point for VTA-integrated service startup.
///
/// Attempts to fetch fresh secrets from the VTA and cache them locally.
/// If the VTA is unreachable, falls back to the last cached bundle.
///
/// Returns a [`StartupResult`] containing the service DID, secrets bundle,
/// and whether the secrets are fresh or cached. Callers that need to know
/// *why* a cache fallback happened (to log/alert differently for an
/// authorization denial vs. transient unreachability) should use
/// [`startup_with_reason`].
///
/// The bundle is fetched over the first transport the VTA answers on (see
/// [`TransportPreference`]). The VTA refusing the request is an answer, so it
/// is not repeated on another transport.
///
/// With nothing cached, the error is the VTA call's own
/// ([`VtaIntegrationError::Vta`]).
///
/// The mediator session used to fetch the bundle is **transient**: it is
/// shut down before this function returns, so no auto-reconnecting
/// mediator socket outlives the call. See [`StartupResult::client`].
pub async fn startup(
    config: &VtaServiceConfig,
    cache: &(impl SecretCache + ?Sized),
) -> Result<StartupResult, VtaIntegrationError> {
    startup_with_reason(config, cache)
        .await
        .map(|(result, _reason)| result)
}

/// The secrets bundle of a context.
struct ContextSecrets<'a>(&'a str);

impl auth::Ask for ContextSecrets<'_> {
    type Answer = DidSecretsBundle;

    async fn ask(&self, client: &VtaClient, _last: bool) -> Result<DidSecretsBundle, VtaError> {
        client.fetch_did_secrets_bundle(self.0).await
    }
}

/// Like [`startup`], but also reports **why** it fell back to the cache.
///
/// On success the second tuple element is `None`. When the VTA round-trip
/// fails and a cached bundle is served, it is `Some(reason)` —
/// [`FallbackReason::AuthDenied`] for a 401/403, [`FallbackReason::Timeout`]
/// when the round-trip timed out, or [`FallbackReason::Unreachable`] for any
/// other transport/VTA error. Lets a caller (e.g. the mediator's periodic
/// refresh) warn loudly on a standing authorization problem while keeping
/// transient unreachability quiet.
///
/// Split out from [`startup`] rather than added to [`StartupResult`] so the
/// struct's public shape is unchanged — adding a required field would break
/// every downstream crate that constructs a `StartupResult`.
pub async fn startup_with_reason(
    config: &VtaServiceConfig,
    cache: &(impl SecretCache + ?Sized),
) -> Result<(StartupResult, Option<FallbackReason>), VtaIntegrationError> {
    let context_id = &config.context.id;

    let started = tokio::time::Instant::now();
    // Bounded by the configured timeout inside, step by step, and not by a
    // timeout around it: dropped part way it would leave the mediator session
    // it holds reconnecting.
    let vta_result = auth::first_to_answer(config, &ContextSecrets(context_id)).await;

    match vta_result {
        Ok((live, bundle)) => {
            // The bundle fetch is the only thing that needs the live mediator
            // session. Close it here, at the source and before anything slow
            // of the caller's (`cache.store`), so an auto-reconnecting socket
            // never outlives this call, whether or not the caller remembers
            // to `shutdown()`: two live sessions for one DID displace each
            // other forever at the mediator's one-socket-per-DID gate. A
            // mediator that has just stopped answering must not hold up a
            // start that has its keys: past the bound it closes in the
            // background. The client stays usable for REST-backed follow-ups
            // (`health()`), which never use the session.
            let client = live.close(tokio::time::Instant::now() + CLOSE_BOUND).await;
            if bundle.secrets.is_empty() {
                return Err(VtaIntegrationError::EmptySecretsBundle(context_id.clone()));
            }
            if let Err(e) = cache.store(&bundle).await {
                tracing::warn!("Failed to cache VTA secrets locally: {e}");
            }
            tracing::info!(
                context = context_id,
                secrets = bundle.secrets.len(),
                "Loaded fresh secrets from VTA",
            );
            Ok((
                StartupResult {
                    did: bundle.did.clone(),
                    bundle,
                    source: SecretSource::Vta,
                    client: Some(client),
                },
                None,
            ))
        }
        Err(e) => {
            let e = VtaIntegrationError::from(e);
            let reason = match FallbackReason::from_vta_error(&e) {
                FallbackReason::Unreachable
                    if started.elapsed()
                        >= config.auth.timeout.unwrap_or(DEFAULT_STARTUP_TIMEOUT) =>
                {
                    FallbackReason::Timeout
                }
                reason => reason,
            };
            tracing::warn!(
                context = context_id,
                error = %e,
                reason = ?reason,
                "VTA call failed; attempting fallback to last-known cached bundle",
            );
            match load_from_cache(cache, context_id).await {
                Ok(result) => Ok((result, Some(reason))),
                // The cause says what to fix; "no cache" alone would not.
                Err(VtaIntegrationError::NoCachedSecrets) => Err(e),
                Err(cache_error) => Err(cache_error),
            }
        }
    }
}

async fn load_from_cache(
    cache: &(impl SecretCache + ?Sized),
    context: &str,
) -> Result<StartupResult, VtaIntegrationError> {
    match cache.load().await {
        Ok(Some(bundle)) => {
            if bundle.secrets.is_empty() {
                return Err(VtaIntegrationError::EmptySecretsBundle(context.to_string()));
            }
            tracing::warn!(
                context = context,
                secrets = bundle.secrets.len(),
                "Booted from last-known cached bundle; keys may be stale. \
                 Will refresh on next successful VTA contact",
            );
            Ok(StartupResult {
                did: bundle.did.clone(),
                bundle,
                source: SecretSource::Cache,
                client: None,
            })
        }
        Ok(None) => {
            tracing::warn!(context = context, "No cached bundle found in local cache",);
            Err(VtaIntegrationError::NoCachedSecrets)
        }
        Err(e) => {
            tracing::error!(
                context = context,
                error = %e,
                "Failed to read cached bundle from local cache",
            );
            Err(VtaIntegrationError::CacheError(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::did_secrets::{DidSecretsBundle, SecretEntry};
    use crate::keys::KeyType;
    use std::sync::Mutex;

    /// In-memory `SecretCache` for tests. Records the last-stored bundle
    /// and lets the test script arbitrary `load()` / `store()`
    /// behaviours via pre-seeded slots. Intentionally unassuming — no
    /// tracking of store-count, no clear() semantics — each test
    /// constructs a fresh instance.
    struct MockSecretCache {
        load_result: Mutex<Option<LoadOutcome>>,
        last_stored: Mutex<Option<DidSecretsBundle>>,
    }

    enum LoadOutcome {
        Some(DidSecretsBundle),
        None,
        Err(String),
    }

    impl MockSecretCache {
        fn with_cached(bundle: DidSecretsBundle) -> Self {
            Self {
                load_result: Mutex::new(Some(LoadOutcome::Some(bundle))),
                last_stored: Mutex::new(None),
            }
        }
        fn empty() -> Self {
            Self {
                load_result: Mutex::new(Some(LoadOutcome::None)),
                last_stored: Mutex::new(None),
            }
        }
        fn failing(msg: &str) -> Self {
            Self {
                load_result: Mutex::new(Some(LoadOutcome::Err(msg.into()))),
                last_stored: Mutex::new(None),
            }
        }
    }

    impl SecretCache for MockSecretCache {
        fn store(
            &self,
            bundle: &DidSecretsBundle,
        ) -> impl std::future::Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>> + Send
        {
            let mut slot = self.last_stored.lock().unwrap();
            *slot = Some(bundle.clone());
            async { Ok(()) }
        }
        fn load(
            &self,
        ) -> impl std::future::Future<
            Output = Result<Option<DidSecretsBundle>, Box<dyn std::error::Error + Send + Sync>>,
        > + Send {
            let taken = self.load_result.lock().unwrap().take();
            async move {
                match taken {
                    Some(LoadOutcome::Some(b)) => Ok(Some(b)),
                    Some(LoadOutcome::None) => Ok(None),
                    Some(LoadOutcome::Err(m)) => Err(m.into()),
                    None => Ok(None),
                }
            }
        }
    }

    fn sample_bundle() -> DidSecretsBundle {
        DidSecretsBundle {
            did: "did:key:z6MkSampleIntegration".into(),
            secrets: vec![SecretEntry {
                key_id: "did:key:z6MkSampleIntegration#z6MkSampleIntegration".into(),
                key_type: KeyType::Ed25519,
                private_key_multibase: "z3weSampleSecret".into(),
            }],
        }
    }

    #[test]
    fn allowed_transports_parse_in_any_order_and_print_in_one() {
        for (written, printed) in [
            ("tsp,didcomm", "tsp,didcomm"),
            ("didcomm, tsp", "tsp,didcomm"),
            ("rest,didcomm,tsp,tsp", "tsp,didcomm,rest"),
            ("rest", "rest"),
        ] {
            let allowed: AllowedTransports = written.parse().expect(written);
            assert_eq!(allowed.to_string(), printed);
        }
        assert_eq!(TransportPreference::Auto.allowed(), AllowedTransports::ALL);
    }

    #[test]
    fn a_list_that_is_not_all_transports_is_refused() {
        for written in ["", "tsp,", "DIDComm", "tsp,https", "auto"] {
            written
                .parse::<AllowedTransports>()
                .expect_err("not a list of transports");
        }
    }

    #[tokio::test]
    async fn load_from_cache_returns_fresh_bundle_when_present() {
        let cache = MockSecretCache::with_cached(sample_bundle());
        let result = load_from_cache(&cache, "prod-mediator")
            .await
            .expect("cache hit returns StartupResult");
        assert_eq!(result.source, SecretSource::Cache);
        assert_eq!(result.did, "did:key:z6MkSampleIntegration");
        assert_eq!(result.bundle.secrets.len(), 1);
        assert!(
            result.client.is_none(),
            "Cache-source startup never carries a live VtaClient",
        );
    }

    #[test]
    fn fallback_reason_classifies_auth_errors() {
        use crate::error::VtaError;
        // 401 / 403 → the VTA rejected the request: an authorization problem.
        assert_eq!(
            FallbackReason::from_vta_error(&VtaIntegrationError::Vta(VtaError::Forbidden(
                "acl expired".into()
            ))),
            FallbackReason::AuthDenied,
        );
        assert_eq!(
            FallbackReason::from_vta_error(&VtaIntegrationError::Vta(VtaError::Auth(
                "token rejected".into()
            ))),
            FallbackReason::AuthDenied,
        );
        // Anything else is treated as (transient) unreachability.
        assert_eq!(
            FallbackReason::from_vta_error(&VtaIntegrationError::Vta(VtaError::NotFound(
                "no context".into()
            ))),
            FallbackReason::Unreachable,
        );
        // A refusal over REST after silence on DIDComm is not the VTA's verdict
        // on the credential.
        let e = VtaError::NotReached {
            attempts: vec![
                (Protocol::Didcomm, VtaError::DidcommTransport("lost".into())),
                (Protocol::Rest, VtaError::Forbidden("not over REST".into())),
            ],
        };
        for text in ["didcomm", "lost", "rest", "not over REST"] {
            assert!(e.to_string().contains(text), "{e}");
        }
        assert_eq!(
            FallbackReason::from_vta_error(&VtaIntegrationError::Vta(e)),
            FallbackReason::Unreachable,
        );
        assert_eq!(
            FallbackReason::from_vta_error(&VtaIntegrationError::NoCachedSecrets),
            FallbackReason::Unreachable,
        );
    }

    #[tokio::test]
    async fn load_from_cache_empty_returns_no_cached_secrets() {
        let cache = MockSecretCache::empty();
        let result = load_from_cache(&cache, "prod-mediator").await;
        match result {
            Err(VtaIntegrationError::NoCachedSecrets) => {}
            Err(other) => panic!("expected NoCachedSecrets, got {other:?}"),
            Ok(_) => panic!("empty cache must be an error"),
        }
    }

    #[tokio::test]
    async fn load_from_cache_io_error_becomes_cache_error() {
        let cache = MockSecretCache::failing("keyring unavailable");
        let result = load_from_cache(&cache, "prod-mediator").await;
        match result {
            Err(VtaIntegrationError::CacheError(msg)) => {
                assert!(msg.contains("keyring unavailable"), "got: {msg}")
            }
            Err(other) => panic!("expected CacheError, got {other:?}"),
            Ok(_) => panic!("cache read error must propagate"),
        }
    }

    #[tokio::test]
    async fn load_from_cache_rejects_empty_bundle() {
        // A cached bundle with no secrets is structurally-valid on the
        // wire but useless at boot — reject loudly rather than silently
        // return an unusable StartupResult.
        let cache = MockSecretCache::with_cached(DidSecretsBundle {
            did: "did:key:zEmpty".into(),
            secrets: vec![],
        });
        let result = load_from_cache(&cache, "prod-mediator").await;
        match result {
            Err(VtaIntegrationError::EmptySecretsBundle(ctx)) => {
                assert_eq!(ctx, "prod-mediator")
            }
            Err(other) => panic!("expected EmptySecretsBundle, got {other:?}"),
            Ok(_) => panic!("empty-secrets bundle must be rejected"),
        }
    }
}
