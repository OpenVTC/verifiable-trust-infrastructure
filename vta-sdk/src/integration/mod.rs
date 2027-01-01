//! Unified VTA integration for service startup.
//!
//! Provides a single startup pattern for any service that manages its DID and
//! secrets through a VTA:
//!
//! 1. Authenticate to the VTA over the transports [`TransportPreference`]
//!    allows, in the order TSP, DIDComm, REST, each used when the VTA offers it
//!    and given up for the next when the VTA does not answer on it.
//! 2. Fetch the keys of the VTA context's DID, by the task [`KeyRelease`] names.
//! 3. Cache them locally for offline resilience.
//! 4. If the VTA is unreachable, load the last cached ones.
//!
//! # Usage
//!
//! ```ignore
//! use vta_sdk::integration::{startup, KeyRelease, VtaServiceConfig, SecretCache};
//!
//! // Implement SecretCache for your storage backend (keyring, AWS, etc.)
//! struct MyCache { /* ... */ }
//! impl SecretCache for MyCache { /* ... */ }
//!
//! let config = VtaServiceConfig::new(
//!     loaded_credential_bundle,
//!     "my-service",
//!     KeyRelease::Sealed,
//! );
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
mod sealed;

pub use auth::authenticate;
pub use cache::{GivenUp, KeptSecrets, ReleasedBy, SecretCache, SetAside, SetAsideKey, WhyGivenUp};

#[cfg(feature = "session")]
use crate::client::VtaClient;
use crate::did_scid::same_reference;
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
    /// By which task [`startup`] asks for the keys. [`authenticate`] does not
    /// read it.
    pub key_release: KeyRelease,
    /// The service's DID. [`startup`] takes the keys of no other one: when
    /// [`id`](Self::id) names a context that has another DID, it fails with
    /// [`VtaIntegrationError::OtherDid`].
    ///
    /// Unset, that is the DID of the cached keys, so a service without a cache
    /// becomes whichever DID its context has. **Set it from the service's own
    /// settings where they have it.** To give a service another DID on purpose,
    /// set this to the new one: the cached keys of the old DID are then not
    /// used, and are replaced once the VTA gives those of the new one.
    pub expected_did: Option<String>,
}

/// By which task [`startup`] asks the VTA for the context's keys.
///
/// The choice is the service's, never the VTA's: after
/// `vta/contexts/secrets/2.0` is refused, `1.0` is not asked for (2.0 producer
/// item 2), or whoever can cause a refusal could have the keys sent unsealed.
///
/// There is no default: one would leave a service on unsealed keys, or stop it
/// from starting, without anyone having chosen that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRelease {
    /// `vta/contexts/secrets/2.0`: the keys come sealed to a key made for the
    /// one request, each with its state. **The choice for every service whose
    /// DID document can be resolved while the service is not running.**
    ///
    /// - Before anything is installed, the keys are checked against the DID's
    ///   document, resolved afresh.
    /// - A release that lacks a key the document still lists is incomplete:
    ///   the key is kept, and named in [`StartupResult::missing`].
    /// - A resolver that asks a cache server cannot show that a document is the
    ///   current one, so with one a release that lacks any held key is
    ///   incomplete.
    /// - A key that the document marks `revoked` is not used, also when the VTA
    ///   gives no answer. Where the DID's log proves the mark (did:webvh,
    ///   did:scid) the key is destroyed and never taken again.
    /// - [`VtaIntegrationError::KeysWithdrawn`] ends the service's use of the
    ///   DID.
    ///
    /// The VTA must serve 2.0. `context-secrets-release` for the one context is
    /// enough to ask; a caller that is not the DID's holder of record gets the
    /// active keys only.
    Sealed,
    /// `vta/contexts/secrets/1.0`, **only for a service that serves its own DID
    /// document**, such as a mediator or a hosting service that publishes the
    /// log of its own DID. It cannot resolve that document before it runs, so
    /// with [`Self::Sealed`] it would start on its cached keys, and not at all
    /// without them.
    ///
    /// The keys are not sealed: the transport alone protects them. They are not
    /// checked against the document, their states are not known, and what comes
    /// back replaces what is cached. The credential needs `key-export`, which
    /// lets it do more than read these keys. Where the document is also served
    /// elsewhere, choose [`Self::Sealed`].
    UnsealedForSelfServedDid,
}

impl VtaContextConfig {
    /// Minimal constructor — a context id and how its keys are asked for,
    /// everything else left as defaults (auto transport, no pinned
    /// mediator, no shared resolver).
    pub fn new(id: impl Into<String>, key_release: KeyRelease) -> Self {
        Self {
            id: id.into(),
            #[cfg(feature = "session")]
            mediator_did: None,
            #[cfg(feature = "session")]
            transport_preference: TransportPreference::Auto,
            #[cfg(feature = "session")]
            did_resolver: None,
            key_release,
            expected_did: None,
        }
    }
}

impl std::fmt::Debug for VtaContextConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_struct("VtaContextConfig");
        dbg.field("id", &self.id)
            .field("key_release", &self.key_release)
            .field("expected_did", &self.expected_did);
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
    /// credential + context id + how the context's keys are asked for
    /// ([`KeyRelease::Sealed`] unless the service serves its own DID
    /// document), everything else defaults.
    pub fn new(
        credential: crate::credentials::CredentialBundle,
        context: impl Into<String>,
        key_release: KeyRelease,
    ) -> Self {
        Self {
            auth: VtaAuthConfig::new(credential),
            context: VtaContextConfig::new(context, key_release),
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
    /// The VTA released keys that were not installed: they did not match the
    /// DID's document, it could not be read, or the release is older than the
    /// one loaded ([`KeyRelease::Sealed`] only). The log says which. The last
    /// needs an operator.
    NotInstalled,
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
    /// The DID and the private keys in use. Where two have the same type and
    /// purpose, the one from the latest release comes first.
    pub bundle: DidSecretsBundle,
    /// Keys to hold beside those in use: never sign with one or name it as a
    /// sender key, and decrypt with one only while
    /// [`SetAsideKey::may_decrypt`] says so. Empty with [`KeyRelease::UnsealedForSelfServedDid`].
    pub set_aside: Vec<SetAsideKey>,
    /// The ids of the keys the VTA's release lacked although the DID's document
    /// still lists them. They are kept. Tell the operator, and ask again after
    /// a delay; an operator who knows that they are meant to be gone removes
    /// them from the cache with [`KeptSecrets::forget`].
    pub missing: Vec<String>,
    /// The release that was loaded whole, for a service that answers
    /// `vta/contexts/secrets/adopted`. `None` with [`KeyRelease::UnsealedForSelfServedDid`], from
    /// the cache, and when anything is [`Self::missing`].
    pub loaded: Option<LoadedRelease>,
    /// Why the cache could not be read or written, if so. What it holds may then
    /// be older than these keys, and `loaded` is `None`.
    pub cache_error: Option<String>,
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

impl StartupResult {
    /// A start on what the cache holds, without the VTA. Retiring keys whose
    /// hold has passed are left out.
    pub fn from_cache(mut kept: KeptSecrets) -> Self {
        sealed::drop_ended(&mut kept.set_aside, std::time::SystemTime::now());
        Self {
            did: kept.bundle.did.clone(),
            bundle: kept.bundle,
            set_aside: kept.set_aside,
            missing: Vec::new(),
            loaded: None,
            cache_error: None,
            source: SecretSource::Cache,
            client: None,
        }
    }
}

/// A release of `vta/contexts/secrets/2.0` that was loaded whole.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadedRelease {
    /// Its `bundleVersion`.
    pub bundle_version: u64,
    /// Its `bundleDigest`, by which `vta/contexts/secrets/adopted` names it.
    pub bundle_digest: String,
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
    /// The VTA's proven answer is that no key of the context's DID may be used:
    /// every key is withdrawn, or the DID is deactivated or no longer the
    /// context's ([`KeyRelease::Sealed`] only). The service must stop operating
    /// as the DID.
    KeysWithdrawn {
        /// The context asked for. Check that it is the service's.
        context: String,
        /// What became of the cached keys.
        cached: CachedKeys,
    },
    /// The context has another DID than the service's: `context` is not the
    /// service's. Nothing was stored, and the cached keys are as they were. A
    /// service that starts must stop here. One that already runs and only
    /// refreshes its keys keeps those it has, and warns.
    OtherDid {
        /// The context asked for.
        context: String,
        /// The DID it has.
        context_did: String,
        /// The service's: [`VtaContextConfig::expected_did`], or that of the
        /// cached keys.
        expected_did: String,
    },
    /// The local secret cache could not be read or written.
    CacheError(String),
    /// An error from the VTA SDK (authentication or secret fetch), with no
    /// cached secrets to fall back on.
    Vta(VtaError),
}

/// What became of the cached keys when the VTA withdrew a context's keys
/// ([`VtaIntegrationError::KeysWithdrawn`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CachedKeys {
    /// There were none.
    None,
    /// This VTA had released them for this context. Destroy any other copy.
    Destroyed,
    /// They may be of another context or VTA. They stay in the cache, and are
    /// not used until a release brings them again.
    KeptUnused,
    /// The cache could not be read or changed, for this reason: **the keys may
    /// still be in it, and a later start without the VTA would use them.**
    /// Remove them by hand.
    Unchanged(String),
}

impl std::fmt::Display for CachedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "No keys were cached"),
            Self::Destroyed => write!(f, "The cached keys were destroyed"),
            Self::KeptUnused => write!(
                f,
                "The cached keys may be another context's: they are kept and not used"
            ),
            Self::Unchanged(why) => write!(
                f,
                "The cache could NOT be changed ({why}): keys may still be in it, remove them \
                 by hand"
            ),
        }
    }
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
            Self::KeysWithdrawn { context, cached } => write!(
                f,
                "the VTA says that no key of context '{context}' may be used any more: \
                 the service must stop operating as its DID. {cached}. If this is not the \
                 service's context, correct the setting; the VTA can then release its keys again"
            ),
            Self::OtherDid {
                context,
                context_did,
                expected_did,
            } => write!(
                f,
                "VTA context '{context}' has the DID {context_did}, and this service is \
                 {expected_did}: the keys of that context were not taken. Correct the setting that \
                 names the service's VTA context; or, if the service is to have that DID from now \
                 on, set its expected DID to it"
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
/// When the context has another DID than the service's, this fails with
/// [`VtaIntegrationError::OtherDid`] and does not fall back to the cache.
///
/// With [`KeyRelease::Sealed`] it is [`FallbackReason::NotInstalled`] when the
/// VTA did answer and its keys were not taken.
pub async fn startup_with_reason(
    config: &VtaServiceConfig,
    cache: &(impl SecretCache + ?Sized),
) -> Result<(StartupResult, Option<FallbackReason>), VtaIntegrationError> {
    if config.context.key_release == KeyRelease::Sealed {
        return sealed::startup(config, cache).await;
    }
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
            // Before anything is stored.
            let cached = match (&config.context.expected_did, cache.load().await) {
                (Some(_), _) | (None, Ok(None)) => None,
                (None, Ok(Some(kept))) => Some(kept.bundle.did),
                (None, Err(e)) => {
                    tracing::warn!(
                        context = context_id,
                        error = %e,
                        "The cached keys cannot be read, so it is not known whether the \
                         context has the DID the service had before",
                    );
                    None
                }
            };
            its_own_did(&config.context, cached.as_deref(), &bundle.did)?;
            if bundle.secrets.is_empty() {
                return Err(VtaIntegrationError::EmptySecretsBundle(context_id.clone()));
            }
            let kept = KeptSecrets::from(bundle);
            let cache_error = cache.store(&kept).await.err().map(|e| {
                tracing::warn!("Failed to cache VTA secrets locally: {e}");
                e.to_string()
            });
            let bundle = kept.bundle;
            tracing::info!(
                context = context_id,
                secrets = bundle.secrets.len(),
                "Loaded fresh secrets from VTA",
            );
            Ok((
                StartupResult {
                    did: bundle.did.clone(),
                    bundle,
                    set_aside: Vec::new(),
                    missing: Vec::new(),
                    loaded: None,
                    cache_error,
                    source: SecretSource::Vta,
                    client: Some(client),
                },
                None,
            ))
        }
        Err(e) => {
            let e = VtaIntegrationError::from(e);
            let reason = fallback_reason(&e, started, config);
            tracing::warn!(
                context = context_id,
                error = %e,
                reason = ?reason,
                "VTA call failed; attempting fallback to last-known cached bundle",
            );
            match load_from_cache(cache, &config.context).await {
                Ok(result) => Ok((result, Some(reason))),
                // The cause says what to fix; "no cache" alone would not.
                Err(VtaIntegrationError::NoCachedSecrets) => Err(e),
                Err(cache_error) => Err(cache_error),
            }
        }
    }
}

/// Why a VTA call begun at `started` gave no keys.
fn fallback_reason(
    e: &VtaIntegrationError,
    started: tokio::time::Instant,
    config: &VtaServiceConfig,
) -> FallbackReason {
    match FallbackReason::from_vta_error(e) {
        FallbackReason::Unreachable
            if started.elapsed() >= config.auth.timeout.unwrap_or(DEFAULT_STARTUP_TIMEOUT) =>
        {
            FallbackReason::Timeout
        }
        reason => reason,
    }
}

/// That `context_did`, which the context has, is the service's DID: the expected
/// one or, without that, the `cached` one.
fn its_own_did(
    context: &VtaContextConfig,
    cached: Option<&str>,
    context_did: &str,
) -> Result<(), VtaIntegrationError> {
    match context.expected_did.as_deref().or(cached) {
        Some(own) if !same_reference(own, context_did) => {
            let e = VtaIntegrationError::OtherDid {
                context: context.id.clone(),
                context_did: context_did.to_string(),
                expected_did: own.to_string(),
            };
            tracing::error!(event = "vta_context_has_another_did", "{e}");
            Err(e)
        }
        _ => Ok(()),
    }
}

/// Whether keys cached for `did` are the service's. Logs when they are not.
fn may_use_cached(context: &VtaContextConfig, did: &str) -> bool {
    let expected = context.expected_did.as_deref();
    let theirs = expected.filter(|expected| !same_reference(expected, did));
    if let Some(expected) = theirs {
        tracing::warn!(
            context = context.id,
            cached_did = did,
            expected_did = expected,
            "The cached keys are of another DID than the expected one, and are not used",
        );
    }
    theirs.is_none()
}

async fn load_from_cache(
    cache: &(impl SecretCache + ?Sized),
    config: &VtaContextConfig,
) -> Result<StartupResult, VtaIntegrationError> {
    let context = config.id.as_str();
    match cache.load().await {
        Ok(Some(kept)) if !may_use_cached(config, &kept.bundle.did) => {
            Err(VtaIntegrationError::NoCachedSecrets)
        }
        Ok(Some(kept)) => {
            if kept.bundle.secrets.is_empty() {
                return Err(VtaIntegrationError::EmptySecretsBundle(context.to_string()));
            }
            tracing::warn!(
                context = context,
                secrets = kept.bundle.secrets.len(),
                "Booted from last-known cached bundle; keys may be stale. \
                 Will refresh on next successful VTA contact",
            );
            Ok(StartupResult::from_cache(kept))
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

    fn prod_mediator() -> VtaContextConfig {
        VtaContextConfig::new("prod-mediator", KeyRelease::Sealed)
    }

    /// In-memory `SecretCache` for tests. Records the last-stored bundle
    /// and lets the test script arbitrary `load()` / `store()`
    /// behaviours via pre-seeded slots. Intentionally unassuming — no
    /// tracking of store-count, no clear() semantics — each test
    /// constructs a fresh instance.
    struct MockSecretCache {
        load_result: Mutex<Option<LoadOutcome>>,
        last_stored: Mutex<Option<KeptSecrets>>,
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
            secrets: &KeptSecrets,
        ) -> impl std::future::Future<Output = Result<(), Box<dyn std::error::Error + Send + Sync>>> + Send
        {
            let mut slot = self.last_stored.lock().unwrap();
            *slot = Some(secrets.clone());
            async { Ok(()) }
        }
        fn load(
            &self,
        ) -> impl std::future::Future<
            Output = Result<Option<KeptSecrets>, Box<dyn std::error::Error + Send + Sync>>,
        > + Send {
            let taken = self.load_result.lock().unwrap().take();
            async move {
                match taken {
                    Some(LoadOutcome::Some(b)) => Ok(Some(b.into())),
                    Some(LoadOutcome::None) => Ok(None),
                    Some(LoadOutcome::Err(m)) => Err(m.into()),
                    None => Ok(None),
                }
            }
        }
        async fn clear(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            *self.last_stored.lock().unwrap() = None;
            Ok(())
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
        let result = load_from_cache(&cache, &prod_mediator())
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
        let result = load_from_cache(&cache, &prod_mediator()).await;
        match result {
            Err(VtaIntegrationError::NoCachedSecrets) => {}
            Err(other) => panic!("expected NoCachedSecrets, got {other:?}"),
            Ok(_) => panic!("empty cache must be an error"),
        }
    }

    #[tokio::test]
    async fn load_from_cache_io_error_becomes_cache_error() {
        let cache = MockSecretCache::failing("keyring unavailable");
        let result = load_from_cache(&cache, &prod_mediator()).await;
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
        let result = load_from_cache(&cache, &prod_mediator()).await;
        match result {
            Err(VtaIntegrationError::EmptySecretsBundle(ctx)) => {
                assert_eq!(ctx, "prod-mediator")
            }
            Err(other) => panic!("expected EmptySecretsBundle, got {other:?}"),
            Ok(_) => panic!("empty-secrets bundle must be rejected"),
        }
    }
    #[test]
    fn the_context_must_have_the_services_did() {
        let of = |expected: Option<&str>| VtaContextConfig {
            expected_did: expected.map(str::to_string),
            ..prod_mediator()
        };
        let (own, other) = ("did:web:own.example", "did:web:other.example");
        for (expected, cached, taken) in [
            (None, None, true),
            (None, Some(other), true),
            (None, Some(own), false),
            (Some(other), Some(own), true),
            (Some(own), Some(other), false),
            (Some(own), None, false),
        ] {
            let told = its_own_did(&of(expected), cached, other);
            assert_eq!(told.is_ok(), taken, "{expected:?} {cached:?}");
            if let Err(e) = told {
                let e = e.to_string();
                for named in ["prod-mediator", own, other] {
                    assert!(e.contains(named), "{named}: {e}");
                }
            }
        }
    }

    #[tokio::test]
    async fn cached_keys_of_another_did_than_the_expected_are_not_used() {
        let cache = MockSecretCache::with_cached(sample_bundle());
        let config = VtaContextConfig {
            expected_did: Some("did:web:own.example".to_string()),
            ..prod_mediator()
        };
        let result = load_from_cache(&cache, &config).await;
        assert!(matches!(result, Err(VtaIntegrationError::NoCachedSecrets)));
    }
}
