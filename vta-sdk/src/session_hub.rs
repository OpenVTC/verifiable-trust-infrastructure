//! One TDK + one ATM per **process**, with a session per **identity** on it.
//!
//! # Why this exists
//!
//! Every session constructor in this SDK used to build its own
//! [`TDKSharedState`] *and* its own [`ATM`], then attach exactly one identity to
//! it. A process authenticating as N DIDs therefore held N ATMs, N secrets
//! resolvers, N deletion handlers, and N sets of background tasks — none of
//! which the transport requires (#830).
//!
//! `ATM` already models many identities: `Profiles` is a map keyed by alias with
//! `find_by_did`, and `profile_add` attaches each one with **its own**
//! websocket. The mediator's real ceiling is *one websocket per DID*, which N
//! profiles on one ATM satisfies exactly as well as N ATMs do — each DID still
//! gets one socket. What N ATMs buy is duplicated per-process machinery.
//!
//! ```ignore
//! let hub = SessionHub::new().await?;                       // one TDK + one ATM
//! let finance = DIDCommSession::connect_on(&hub, fin_did, fin_key, vta, med).await?;
//! let legal   = DIDCommSession::connect_on(&hub, leg_did, leg_key, vta, med).await?;
//! // ... one profile and one socket each, everything else shared ...
//! finance.shutdown().await;   // detaches just this identity
//! legal.shutdown().await;
//! hub.shutdown().await;       // tears the shared ATM down
//! ```
//!
//! # What is shared, and what is not
//!
//! | Shared across identities | Per identity |
//! |---|---|
//! | `TDKSharedState` (DID resolver cache, secrets resolver) | `ATMProfile` |
//! | `ATM` + its deletion handler | mediator websocket |
//! | `ATMConfig` | delivery-layer `MessagingService` + subscribers |
//!
//! Sharing the secrets resolver is what makes one ATM able to act as several
//! DIDs: every `Secret`'s id is a verification-method id of its own DID
//! (`{did}#key-0`), so lookups stay unambiguous. It also means a torn-down
//! identity's keys must not linger — `SessionHub::detach` evicts them.
//!
//! # This is not a licence to be multi-tenant
//!
//! The architectural rule is still **one principal per process**
//! (`docs/05-design-notes/multi-tenant-signing.md`, R4). A hub makes holding N
//! identities *cheap*; it does not make it *safe*. It exists for the front door
//! that legitimately terminates requests for N tenants and has not yet split
//! into a process per tenant (R1b) — the cost of that intermediate step should
//! not be N of everything.
//!
//! # Every session still owns its teardown
//!
//! A session built on a hub detaches **itself** on `shutdown()`
//! (`detach` → `profile_remove` → the websocket task is
//! actually told to stop), and leaves the hub running for its siblings. A
//! session built by a legacy constructor owns a private hub and shuts the whole
//! thing down. Neither path may skip the detach: an abandoned websocket
//! transport keeps reconnecting and keeps fighting for the mediator's
//! one-socket-per-DID slot for the life of the process.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::messaging::profiles::ATMProfile;
use affinidi_tdk::secrets_resolver::SecretsResolver;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::connect_teardown::Route;

/// A shared TDK + ATM that any number of identities attach to.
///
/// Construct one per process with [`new`](Self::new), hand it to the `*_on`
/// constructors ([`DIDCommSession::connect_on`], `TspSession::connect_on`, …),
/// and [`shutdown`](Self::shutdown) it once every session on it is done. See the
/// module docs for what is and is not shared.
///
/// [`DIDCommSession::connect_on`]: crate::didcomm_session::DIDCommSession::connect_on
pub struct SessionHub {
    /// Shared DID-resolution cache + secrets resolver. Held so
    /// [`attach`](Self::attach) can insert an identity's secrets and
    /// [`detach`](Self::detach) can evict them.
    tdk: Arc<TDKSharedState>,
    /// The one ATM every identity on this hub rides.
    atm: Arc<ATM>,
    /// DIDs currently attached. The ATM's own profile map is the real registry;
    /// this exists so "is this DID already attached?" and "attach it" are one
    /// atomic step. Without that, two concurrent `attach` calls for the same DID
    /// both pass the check and the second silently *replaces* the first in the
    /// ATM's map — leaving the first session's socket orphaned and its
    /// `profile_remove` a no-op.
    ///
    /// Each claim carries the generation of the attach that made it, so a
    /// detach releases only its own attach: a late teardown for an attach that
    /// has already been released cannot reach a newer one for the same DID.
    /// Shared with the detach and shutdown tasks, which outlive their callers.
    attached: Arc<Mutex<HashMap<String, Claim>>>,
    /// The hub's shutdown, once started: every caller awaits the one task.
    shutting_down: Mutex<Option<tokio::sync::watch::Receiver<()>>>,
    /// Set when [`shutdown`](Self::shutdown) starts. A shut-down hub refuses
    /// [`attach`](Self::attach): its ATM is stopped for good.
    shut: std::sync::atomic::AtomicBool,
}

/// One attach's claim on a DID.
struct Claim {
    /// Which attach made it.
    generation: u64,
    /// The mediator the attach goes through.
    mediator_did: String,
    /// Its detach, once started: every detach of this attach awaits the one
    /// task (see [`SessionHub::detach`]).
    detaching: Option<tokio::sync::watch::Receiver<()>>,
    /// The secrets the attach inserted, so a detach can be started again for
    /// it if the first one died without releasing the claim.
    secret_ids: Vec<String>,
    /// The attach that made it has not returned yet. A hub shutdown leaves
    /// such a claim to its attach, which checks for the shutdown once it has
    /// registered the profile and gives the identity back itself.
    registering: bool,
}

impl Claim {
    /// A detach was started for this claim and ended without releasing it
    /// (its task panicked, or its runtime went away): a detach that completes
    /// releases the claim before its task ends.
    fn detach_died(&self) -> bool {
        self.detaching
            .as_ref()
            .is_some_and(|running| running.has_changed().is_err())
    }
}

/// Generations for [`SessionHub`] claims; unique within the process.
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// How long a detach (or hub shutdown) waits for a DIDComm websocket transport
/// to exit once told to stop.
///
/// The transport reads its commands between steps, so a `Stop` queued while
/// it is dialling is seen only after the dial ends. In affinidi-messaging-sdk
/// 0.58 a dial is bounded by the authentication timeout (10s,
/// `DEFAULT_AUTH_TIMEOUT`), the upgrade (30s, `WEBSOCKET_CONNECT_TIMEOUT`)
/// and the live-delivery request it sends on connect (10s to pack, 5s to
/// write): 55s. Seeing `Stop`, it closes its socket within 5s
/// (`close_bounded`). That is 60s; this leaves 15s of margin over it. It does
/// not cover the transport's `select!` picking a ready reconnect tick over a
/// queued `Stop` and starting a second dial: that wait can exceed this, and is
/// logged when it does. A connected transport exits at once.
pub(crate) const TRANSPORT_EXIT_BOUND: Duration = Duration::from_secs(75);

/// Wait until the DIDComm websocket transport behind `state` has exited.
///
/// `state` is the profile's connection-state receiver
/// (`ATMProfile::connection_state`), taken before the transport was told to
/// stop. Its only sender is owned by the transport task
/// (`WebSocketTransport::conn_state_tx`, moved into the task by `start`), so
/// `changed()` errors exactly when the task has ended and dropped its socket.
async fn wait_for_transport_exit<T>(did: &str, state: Option<tokio::sync::watch::Receiver<T>>) {
    let Some(mut state) = state else {
        return;
    };
    let exited = async move { while state.changed().await.is_ok() {} };
    if tokio::time::timeout(TRANSPORT_EXIT_BOUND, exited)
        .await
        .is_err()
    {
        warn!(
            did,
            "the websocket transport did not exit within {}s of being stopped; \
             its socket may still open beside the next one for this DID",
            TRANSPORT_EXIT_BOUND.as_secs()
        );
    }
}

/// Why attaching an identity to a [`SessionHub`] could not proceed.
#[derive(Debug)]
#[non_exhaustive]
pub enum HubError {
    /// This DID already has a session on this hub. The mediator permits one
    /// websocket per DID, so a second session for the same DID is a duelling
    /// socket, not extra capacity — shut the first one down first (or, if the
    /// two need different mediators, use a second hub).
    AlreadyAttached(String),
    /// The ATM refused the profile (bad mediator DID, unresolvable mediator …).
    Attach(String),
    /// The hub has been shut down. Its ATM is stopped for good, so build a new
    /// hub for further sessions.
    ShutDown,
}

impl std::fmt::Display for HubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyAttached(did) => write!(
                f,
                "`{did}` already has a session on this hub — the mediator permits one \
                 websocket per DID, so shut that session down before opening another"
            ),
            Self::Attach(msg) => write!(f, "could not attach the identity: {msg}"),
            Self::ShutDown => write!(
                f,
                "this session hub has been shut down; build a new hub for further sessions"
            ),
        }
    }
}

impl std::error::Error for HubError {}

/// A `TDKConfig` on the crate's shared DID resolver.
///
/// The TDK's own default resolver is `HostPolicy::PublicOnly` with no opt-in,
/// so a VTA or mediator DID on a loopback or private host was refused with
/// `BlockedHost` even when the operator had set `VTA_ALLOW_PRIVATE_ENDPOINTS`
/// — the opt-in every other resolution in this crate honours through
/// [`crate::resolver::webvh_host_policy`]. Handing the TDK the shared resolver
/// gives it that policy, and one cache with the rest of the process.
///
/// Local mode (`None`), deliberately not `PNM_RESOLVER_URL`: the keys this
/// resolver finds are the ones messages are encrypted to, and both paths have
/// always verified the `did:webvh` log in-process rather than taking a
/// sidecar's word for it — the same call `didcomm_light` makes for the same
/// reason. Only the host policy and the cache change here.
///
/// Every default TDK in this crate comes from here: [`SessionHub::new`] and
/// the REST authenticate handshake. A caller that wants a different resolver,
/// a sidecar included, builds its own `TDKConfig` and uses
/// [`SessionHub::with_configs`].
pub(crate) async fn shared_tdk_config() -> Result<TDKConfig, String> {
    let resolver = crate::resolver::shared_did_resolver(None)
        .await
        .map_err(|e| format!("DID resolver init failed: {e}"))?;
    TDKConfig::builder()
        .with_did_resolver(resolver)
        .build()
        .map_err(|e| format!("TDK config build failed: {e}"))
}

impl SessionHub {
    /// Build a hub with the default TDK + ATM configuration.
    ///
    /// The TDK is [`shared_tdk_config`], so its host policy is the crate's
    /// rather than the TDK's `PublicOnly` default.
    /// [`with_configs`](Self::with_configs) callers choose their own.
    pub async fn new() -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        Self::with_configs(
            shared_tdk_config().await?,
            ATMConfig::builder()
                .with_unpack_policy(crate::didcomm_policy::unpack_policy())
                .build()?,
        )
        .await
    }

    /// Build a hub with explicit configuration — for consumers that need custom
    /// SSL roots (a self-signed mediator) or fetch-cache tuning.
    ///
    /// Both configs are process-wide once shared, which is the trade the hub
    /// makes: identities that need *different* ATM configuration need different
    /// hubs.
    pub async fn with_configs(
        tdk_config: TDKConfig,
        atm_config: ATMConfig,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let tdk = Arc::new(TDKSharedState::new(tdk_config).await?);
        let atm = Arc::new(ATM::new(atm_config, Arc::clone(&tdk)).await?);
        debug!("session hub initialised (one TDK + one ATM)");
        Ok(Arc::new(Self {
            tdk,
            atm,
            attached: Arc::new(Mutex::new(HashMap::new())),
            shutting_down: Mutex::new(None),
            shut: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// The shared ATM. Sessions pack/unpack and open their own transports
    /// through it.
    pub(crate) fn atm(&self) -> &Arc<ATM> {
        &self.atm
    }

    /// The shared TDK state — the DID-resolution cache and the secrets resolver
    /// every identity on this hub reads through.
    pub(crate) fn tdk(&self) -> &Arc<TDKSharedState> {
        &self.tdk
    }

    /// The DIDs currently holding a session on this hub.
    pub async fn identities(&self) -> Vec<String> {
        let mut dids: Vec<String> = self.attached.lock().await.keys().cloned().collect();
        dids.sort();
        dids
    }

    /// Attach `did` to the hub: insert its secrets into the shared resolver and
    /// register an [`ATMProfile`] with the ATM.
    ///
    /// Returns the profile. The caller then opens whichever transport it needs
    /// on it — `profile_enable_websocket` for DIDComm, `atm.tsp()
    /// .connect_websocket` for TSP — because that choice is the session's, not
    /// the hub's. `live_stream` is deliberately `false` here for the same
    /// reason.
    ///
    /// **The registration is the load-bearing part.** A profile that is never
    /// `profile_add`ed is invisible to `ATM::graceful_shutdown`, which stops
    /// websockets by iterating the profile map — so its socket survives every
    /// shutdown path and reconnects forever (the websocket task transitively
    /// owns the only `Sender` for its own command channel, so nothing else can
    /// ever close it). That was the state of every session in this SDK before
    /// #830.
    ///
    /// On any failure the secrets are evicted again, so a failed attach leaves
    /// no key material in the shared resolver.
    pub(crate) async fn attach(
        self: &Arc<Self>,
        did: &str,
        secrets: Vec<Secret>,
        mediator_did: &str,
    ) -> Result<AttachedIdentity, HubError> {
        let secret_ids: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();

        // Refused before anything waits: a shut-down hub never attaches.
        if self.is_shut() {
            return Err(HubError::ShutDown);
        }

        // A cancelled connect for this DID may still be tearing down on this
        // hub (or on a private one, holding the mediator's socket for the DID):
        // let it finish before claiming (see `connect_teardown`). A claim on
        // this hub is per DID, whatever its mediator; elsewhere only the
        // mediator's own limit matters.
        let claimed_here = self.attached.lock().await.contains_key(did);
        crate::connect_teardown::settle(did, (!claimed_here).then_some(mediator_did)).await;

        // Claim the DID *first*, in one locked step, then release the lock for
        // the slow part. `insert` returning false means someone else holds the
        // claim. Holding the lock across the mediator resolution below instead
        // would serialise every unrelated identity's attach behind one DID
        // document fetch (R1.3 — never hold a lock across an await).
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        // A claim whose detach died is not held by anyone: finish its detach
        // before deciding (once; a second death leaves the DID refused).
        let died = {
            let mut attached = self.attached.lock().await;
            match attached.get_mut(did) {
                Some(claim) if claim.detach_died() => {
                    let (generation, ids) = (claim.generation, claim.secret_ids.clone());
                    Some(self.start_detach(claim, did, &ids, generation))
                }
                _ => None,
            }
        };
        if let Some(running) = died {
            crate::connect_teardown::finished(running).await;
        }
        {
            let mut attached = self.attached.lock().await;
            if attached.contains_key(did) {
                return Err(HubError::AlreadyAttached(did.to_string()));
            }
            attached.insert(
                did.to_string(),
                Claim {
                    generation,
                    mediator_did: mediator_did.to_string(),
                    detaching: None,
                    secret_ids: secret_ids.clone(),
                    registering: true,
                },
            );
        }
        // From here the claim, the secrets and the profile are this attach's:
        // if the future is dropped before it returns, release them.
        let teardown = self.arm_detach(Route::new(did, mediator_did), &secret_ids, generation);

        for secret in secrets {
            self.tdk().secrets_resolver().insert(secret).await;
        }

        #[cfg(test)]
        tests::pause_point(tests::Pause::Registering, did).await;

        let profile = match self.register_profile(did, mediator_did).await {
            Ok(profile) => profile,
            Err(e) => {
                // Nothing is attached, so nothing of this identity may remain —
                // release the claim as well, or the DID is unusable until the
                // process restarts. The claim goes last, so no other attach
                // can start on this DID while this one is still cleaning up.
                evict_secrets(&self.tdk, &secret_ids).await;
                release_claim(&self.attached, did, generation).await;
                teardown.disarm();
                return Err(e);
            }
        };

        let identity = AttachedIdentity {
            hub: Arc::clone(self),
            profile,
            did: did.to_string(),
            mediator_did: mediator_did.to_string(),
            secret_ids,
            generation,
        };
        #[cfg(test)]
        tests::pause_point(tests::Pause::Registered, did).await;
        // The teardown stays armed to the end: every await below is a point
        // the caller may cancel at, and a cancelled attach must still give
        // the identity back (a teardown fired during a running detach joins
        // it).
        //
        // Registered. From here a shutdown that finds the claim detaches it.
        // One that looked while it was still registering left it alone and
        // set `shut` before looking, so the check below sees it: give the
        // identity back rather than hand out a session on a stopped ATM. The
        // claim is still this attach's, so the detach removes the profile and
        // the secrets and releases it.
        if let Some(claim) = self.attached.lock().await.get_mut(did)
            && claim.generation == generation
        {
            claim.registering = false;
        }
        if self.is_shut() {
            identity.detach().await;
            teardown.disarm();
            return Err(HubError::ShutDown);
        }
        #[cfg(test)]
        tests::pause_point(tests::Pause::Returning, did).await;
        teardown.disarm();
        Ok(identity)
    }

    /// Called by a session once it has started `identity`'s DIDComm websocket
    /// transport. If the hub has begun shutting down since the attach, the
    /// shutdown may have detached the identity before the transport existed,
    /// leaving a transport nothing would stop; so stop it here, wait for it to
    /// exit, detach, and refuse.
    ///
    /// The receiver is captured before the stop, and the stop, the wait and
    /// the detach run as one task recorded with `connect_teardown`: cancelling
    /// the caller neither cuts the wait short nor hides it from `settle`.
    pub(crate) async fn refuse_if_shut(&self, identity: &AttachedIdentity) -> Result<(), HubError> {
        if !self.is_shut() {
            return Ok(());
        }
        let (hub, profile) = (Arc::clone(&identity.hub), Arc::clone(&identity.profile));
        let (did, ids, generation) = (
            identity.did.clone(),
            identity.secret_ids.clone(),
            identity.generation,
        );
        let running = crate::connect_teardown::spawn_recorded(
            &tokio::runtime::Handle::current(),
            identity.route(),
            async move {
                let state = profile.connection_state().await;
                if let Err(e) = profile.stop_websocket().await {
                    warn!(did, "could not stop the websocket on a shut-down hub: {e}");
                }
                wait_for_transport_exit(&did, state).await;
                hub.detach(&did, &ids, generation).await;
            },
        );
        crate::connect_teardown::finished(running).await;
        Err(HubError::ShutDown)
    }

    /// Whether [`shutdown`](Self::shutdown) has started.
    pub(crate) fn is_shut(&self) -> bool {
        self.shut.load(Ordering::Acquire)
    }

    /// Build the profile and register it with the ATM. Split out so
    /// [`attach`](Self::attach) has one error path to clean up behind.
    async fn register_profile(
        &self,
        did: &str,
        mediator_did: &str,
    ) -> Result<Arc<ATMProfile>, HubError> {
        // Alias == DID. `profile_remove` takes an alias, and every lookup we do
        // is by DID, so keeping them identical means there is one key.
        let profile = ATMProfile::new(
            self.atm.as_ref(),
            None,
            did.to_string(),
            Some(mediator_did.to_string()),
        )
        .await
        .map_err(|e| HubError::Attach(format!("build profile for `{did}`: {e}")))?;

        // `live_stream: false` — the session opens the transport it needs.
        self.atm
            .profile_add(&profile, false)
            .await
            .map_err(|e| HubError::Attach(format!("register profile for `{did}`: {e}")))
    }

    /// Detach the attach of `did` made as `generation`: stop its websocket (via
    /// `profile_remove`), wait for the transport to exit, evict its secrets,
    /// then release the claim.
    ///
    /// Idempotent, and scoped to that attach: if the DID is not claimed, or is
    /// claimed by another attach, nothing is touched. The claim is released
    /// last, so no newer attach can register a profile or secrets for the DID
    /// while this one is still removing its own.
    ///
    /// Single owner: the first call spawns the work as a task (recorded with
    /// `connect_teardown`, so a settle waits for it) and every call for the
    /// same attach, the first included, awaits that task. Cancelling a caller
    /// never cancels the detach, and a second caller never starts a second
    /// detach that, finding the transport already stopped, would have nothing
    /// to wait on.
    ///
    /// While the hub is shutting down, a detach also waits for the shutdown,
    /// which may hold the only receiver for this identity's transport.
    pub(crate) async fn detach(&self, did: &str, secret_ids: &[String], generation: u64) {
        let running = {
            let mut attached = self.attached.lock().await;
            match attached.get_mut(did) {
                Some(claim) if claim.generation == generation => match &claim.detaching {
                    Some(running) if !claim.detach_died() => Some(running.clone()),
                    _ => Some(self.start_detach(claim, did, secret_ids, generation)),
                },
                _ => None,
            }
        };
        if let Some(running) = running {
            crate::connect_teardown::finished(running).await;
        }
        let shutting_down = self.shutting_down.lock().await.clone();
        if let Some(shutting_down) = shutting_down {
            crate::connect_teardown::finished(shutting_down).await;
        }
    }

    /// Spawn the detach of `claim` and record it there. Called with the claim
    /// locked; also restarts a detach that died (logged).
    fn start_detach(
        &self,
        claim: &mut Claim,
        did: &str,
        secret_ids: &[String],
        generation: u64,
    ) -> tokio::sync::watch::Receiver<()> {
        start_detach(
            &self.atm,
            &self.tdk,
            &self.attached,
            claim,
            did,
            secret_ids,
            generation,
        )
    }

    /// A [`Teardown`](crate::connect_teardown::Teardown) that detaches the
    /// attach on `route` made as `generation` if a connect holding it is
    /// cancelled.
    pub(crate) fn arm_detach(
        self: &Arc<Self>,
        route: Route,
        secret_ids: &[String],
        generation: u64,
    ) -> crate::connect_teardown::Teardown {
        let hub = Arc::clone(self);
        let owned_did = route.did.clone();
        let ids = secret_ids.to_vec();
        crate::connect_teardown::Teardown::arm(route, "identity", async move {
            hub.detach(&owned_did, &ids, generation).await;
        })
    }

    /// A [`Teardown`](crate::connect_teardown::Teardown) that shuts this hub
    /// down if the connect that built it for `did` is cancelled — a private
    /// hub's ATM tasks and every socket on it.
    pub(crate) fn arm_shutdown(
        self: &Arc<Self>,
        did: &str,
        mediator_did: &str,
    ) -> crate::connect_teardown::Teardown {
        let hub = Arc::clone(self);
        crate::connect_teardown::Teardown::arm(
            Route::new(did, mediator_did),
            "private hub",
            async move {
                hub.shutdown().await;
            },
        )
    }

    /// Shut the hub down: stop every remaining identity's websocket and stop the
    /// ATM's background tasks.
    ///
    /// Sessions should be shut down first — they own their own teardown, and
    /// only they can drain in-flight waiters. This is the backstop for whatever
    /// is left, and it is bounded (see `ATM::graceful_shutdown`).
    ///
    /// Detaches every identity still attached, then stops the ATM. Returns
    /// once every transport it stopped has exited, not merely been told to
    /// stop. The identities are detached together, so the whole shutdown takes
    /// about 80s at most however many there are (75s for the transports, a
    /// few seconds for the ATM's own drain), inside the 90s a later connect
    /// waits for it. Runs once: the first call spawns it, and every call
    /// awaits that, so cancelling a caller does not cancel it and a second
    /// call does not return early.
    ///
    /// Terminal: once started, the hub refuses further attaches with
    /// [`HubError::ShutDown`]; a hub cannot be reused after it.
    pub async fn shutdown(&self) {
        let running = {
            let mut shutting_down = self.shutting_down.lock().await;
            match &*shutting_down {
                Some(running) => running.clone(),
                None => {
                    self.shut.store(true, Ordering::Release);
                    let routes: Vec<Route> = self
                        .attached
                        .lock()
                        .await
                        .iter()
                        .map(|(did, claim)| Route::new(did, &claim.mediator_did))
                        .collect();
                    let running = crate::connect_teardown::spawn_recorded_under(
                        &tokio::runtime::Handle::current(),
                        &routes,
                        shut_down_hub(
                            Arc::clone(&self.atm),
                            Arc::clone(&self.tdk),
                            Arc::clone(&self.attached),
                        ),
                    );
                    *shutting_down = Some(running.clone());
                    running
                }
            }
        };
        crate::connect_teardown::finished(running).await;
    }
}

/// Spawn the detach of `claim` (for `did`, made as `generation`) and record it
/// in the claim. Called with the claim locked; also restarts a detach that
/// died, which it logs.
fn start_detach(
    atm: &Arc<ATM>,
    tdk: &Arc<TDKSharedState>,
    attached: &Arc<Mutex<HashMap<String, Claim>>>,
    claim: &mut Claim,
    did: &str,
    secret_ids: &[String],
    generation: u64,
) -> tokio::sync::watch::Receiver<()> {
    if claim.detaching.is_some() {
        warn!(
            did,
            "a detach ended without releasing its claim (its task panicked or its runtime \
             went away); detaching again"
        );
    }
    let running = crate::connect_teardown::spawn_recorded(
        &tokio::runtime::Handle::current(),
        Route::new(did, &claim.mediator_did),
        detach_attach(
            Arc::clone(atm),
            Arc::clone(tdk),
            Arc::clone(attached),
            did.to_string(),
            secret_ids.to_vec(),
            generation,
        ),
    );
    claim.detaching = Some(running.clone());
    running
}

/// The body of [`SessionHub::detach`], run once per attach as its own task.
async fn detach_attach(
    atm: Arc<ATM>,
    tdk: Arc<TDKSharedState>,
    attached: Arc<Mutex<HashMap<String, Claim>>>,
    did: String,
    secret_ids: Vec<String>,
    generation: u64,
) {
    let did = did.as_str();
    // Taken before the stop: once stopped, the profile no longer hands the
    // receiver out.
    let profile = atm.find_profile(did).await;
    let state = match &profile {
        Some(profile) => profile.connection_state().await,
        None => None,
    };

    // `profile_remove` sends `Stop` to the websocket transport task and drops
    // it out of the ATM's map. This is the only thing that ends that task: it
    // owns a `Sender` for its own command channel, so the channel never closes
    // on its own.
    match atm.profile_remove(did).await {
        Ok(true) => debug!(did, "identity detached from the hub"),
        // Registered by `attach`, so absent here means someone removed it
        // behind our back — worth a word, since a socket may be orphaned.
        Ok(false) => warn!(did, "identity was not registered with the ATM at detach"),
        Err(e) => warn!(did, "could not detach identity cleanly: {e}"),
    }
    // A session enabling the websocket at the same time may have installed
    // its transport after the read above. If it did so after the stop too,
    // nothing has stopped it, and the profile still holds its receiver:
    // stop it now. (Installed between the read and the stop, it is stopped
    // but cannot be waited for — a window in the messaging SDK's store
    // order, see `connect_teardown`.)
    let state = match (state, &profile) {
        (Some(state), _) => Some(state),
        (None, Some(profile)) => match profile.connection_state().await {
            Some(late) => {
                let _ = profile.stop_websocket().await;
                Some(late)
            }
            None => None,
        },
        (None, None) => None,
    };
    // `Stop` is only queued; a transport part way through a dial sees it when
    // the dial ends, and may open its socket first.
    wait_for_transport_exit(did, state).await;

    evict_secrets(&tdk, &secret_ids).await;
    release_claim(&attached, did, generation).await;
}

/// The body of [`SessionHub::shutdown`], run once as its own task.
///
/// Detaches every identity attached when it starts, joining any detach
/// already running, all at once; then stops the ATM. A claim whose attach is
/// still registering belongs to that attach, which sees the hub shut and
/// gives its identity back itself; the shutdown leaves it alone rather than
/// detach a profile that is not registered yet.
async fn shut_down_hub(
    atm: Arc<ATM>,
    tdk: Arc<TDKSharedState>,
    attached: Arc<Mutex<HashMap<String, Claim>>>,
) {
    let detaching: Vec<tokio::sync::watch::Receiver<()>> = {
        let mut claims = attached.lock().await;
        if !claims.is_empty() {
            debug!(
                remaining = claims.len(),
                "hub shutdown with identities still attached — detaching them"
            );
        }
        claims
            .iter_mut()
            .filter(|(_, claim)| !claim.registering || claim.detaching.is_some())
            .map(|(did, claim)| match &claim.detaching {
                Some(running) if !claim.detach_died() => running.clone(),
                _ => {
                    let (ids, generation) = (claim.secret_ids.clone(), claim.generation);
                    start_detach(&atm, &tdk, &attached, claim, did, &ids, generation)
                }
            })
            .collect()
    };
    // Together: one bound (`TRANSPORT_EXIT_BOUND`) for the lot, not one per
    // identity.
    futures_util::future::join_all(detaching.into_iter().map(crate::connect_teardown::finished))
        .await;
    atm.graceful_shutdown().await;
}

/// Release the claim on `did` if `generation` still holds it.
async fn release_claim(attached: &Mutex<HashMap<String, Claim>>, did: &str, generation: u64) {
    let mut attached = attached.lock().await;
    if attached
        .get(did)
        .is_some_and(|c| c.generation == generation)
    {
        attached.remove(did);
    }
}

/// Remove `secret_ids` from the shared resolver. A hub outlives the identities
/// on it, so a detached identity's keys must not stay reachable to whatever is
/// still running on the hub.
async fn evict_secrets(tdk: &TDKSharedState, secret_ids: &[String]) {
    for id in secret_ids {
        tdk.secrets_resolver().remove_secret(id).await;
    }
}

/// One identity's attachment to a [`SessionHub`] — the profile plus everything
/// needed to detach it again.
///
/// Sessions hold this instead of a bare `Arc<ATMProfile>` so that "tear this
/// identity down" is a single call that cannot forget the secrets eviction or
/// the profile removal.
pub(crate) struct AttachedIdentity {
    pub(crate) hub: Arc<SessionHub>,
    pub(crate) profile: Arc<ATMProfile>,
    pub(crate) did: String,
    /// The mediator it is attached through.
    pub(crate) mediator_did: String,
    /// Ids of the secrets this identity inserted into the shared resolver.
    pub(crate) secret_ids: Vec<String>,
    /// The generation of the hub's claim this attach made.
    pub(crate) generation: u64,
}

impl std::fmt::Debug for AttachedIdentity {
    /// Manual: neither the hub nor the ATM behind it is `Debug`, and this is
    /// key-adjacent — print what identifies the attachment, never the material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachedIdentity")
            .field("did", &self.did)
            .field("secrets", &self.secret_ids.len())
            .finish()
    }
}

impl AttachedIdentity {
    /// What a teardown of this identity is recorded under.
    pub(crate) fn route(&self) -> Route {
        Route::new(&self.did, &self.mediator_did)
    }

    /// Detach this identity from its hub. Idempotent.
    pub(crate) async fn detach(&self) {
        self.hub
            .detach(&self.did, &self.secret_ids, self.generation)
            .await;
    }

    /// Detach this identity if the connect holding it is cancelled before it
    /// hands the session over.
    pub(crate) fn arm_teardown(&self) -> crate::connect_teardown::Teardown {
        self.hub
            .arm_detach(self.route(), &self.secret_ids, self.generation)
    }
}

/// How a session relates to the hub it runs on — the difference between "I was
/// handed this hub" and "I built it for myself".
///
/// A session that built its own hub is the legacy single-identity shape
/// (`DIDCommSession::connect`, `TspSession::connect`, …): its `shutdown()` must
/// tear the whole ATM down, because nothing else will. A session handed a hub
/// must **not** — its siblings are still using it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HubOwnership {
    /// The session created the hub and is its only user.
    Exclusive,
    /// The hub was supplied by the caller and outlives this session.
    Shared,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Where [`pause_point`] can hold an attach.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    pub(crate) enum Pause {
        /// Claimed and holding its secrets, before registering the profile.
        Registering,
        /// Registered, before it marks the claim registered.
        Registered,
        /// Registered and past its shutdown check, about to return.
        Returning,
        /// A DIDComm session's transport enabled, before its shutdown check.
        Enabled,
    }

    type Gate = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

    static PAUSES: std::sync::LazyLock<std::sync::Mutex<HashMap<(Pause, String), Gate>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

    /// Hold the next attach of `did` at `at`. Returns (reached, go).
    fn hold(at: Pause, did: &str) -> Gate {
        let gate = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        PAUSES
            .lock()
            .expect("pauses")
            .insert((at, did.to_string()), gate.clone());
        gate
    }

    /// An attach reaching `at` for `did` waits here if a test holds it.
    pub(crate) async fn pause_point(at: Pause, did: &str) {
        let gate = PAUSES
            .lock()
            .expect("pauses")
            .remove(&(at, did.to_string()));
        if let Some((reached, go)) = gate {
            reached.notify_one();
            go.notified().await;
        }
    }

    /// A deterministic `did:key` + its DIDComm secrets, for attaching identities
    /// without a network.
    fn identity(seed_byte: u8) -> (String, Vec<Secret>) {
        let seed = [seed_byte; 32];
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let did = format!(
            "did:key:{}",
            crate::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
        );
        let secrets = crate::did_key::secrets_from_did_key(&did, &seed).expect("build secrets");
        (did, vec![secrets.signing, secrets.key_agreement])
    }

    /// A `did:key` used where a mediator DID is wanted. It resolves (it is a
    /// `did:key`) but advertises no messaging service, so `ATMProfile::new`
    /// records `mediator: None` and no socket is ever opened — which is exactly
    /// what these tests want: hub bookkeeping, no I/O.
    fn mediator_placeholder() -> String {
        identity(0xEE).0
    }

    #[tokio::test]
    async fn attaching_registers_the_identity_and_its_secrets() {
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x01);
        let secret_ids: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();

        let attached = hub
            .attach(&did, secrets, &mediator_placeholder())
            .await
            .expect("attach");

        assert_eq!(hub.identities().await, vec![did.clone()]);
        // Registered with the ATM — this is what makes teardown reach the
        // websocket at all (#830).
        assert!(
            hub.atm().find_profile(&did).await.is_some(),
            "the ATM must know about the profile, not just the session"
        );
        for id in &secret_ids {
            assert!(
                hub.tdk().secrets_resolver().get_secret(id).await.is_some(),
                "secret {id} must be resolvable while the identity is attached"
            );
        }

        attached.detach().await;

        assert!(hub.identities().await.is_empty());
        assert!(
            hub.atm().find_profile(&did).await.is_none(),
            "detach must remove the profile from the ATM"
        );
        for id in &secret_ids {
            assert!(
                hub.tdk().secrets_resolver().get_secret(id).await.is_none(),
                "detach must evict {id} — a torn-down identity's keys must not \
                 stay reachable to whatever else runs on the hub"
            );
        }

        hub.shutdown().await;
    }

    #[tokio::test]
    async fn a_second_session_for_the_same_did_is_refused() {
        let hub = SessionHub::new().await.expect("build hub");
        let mediator = mediator_placeholder();
        let (did, secrets) = identity(0x02);
        let first = hub.attach(&did, secrets, &mediator).await.expect("attach");

        let (_, again) = identity(0x02);
        let err = hub
            .attach(&did, again, &mediator)
            .await
            .expect_err("the same DID must not attach twice");
        assert!(matches!(err, HubError::AlreadyAttached(ref d) if *d == did));

        // The refusal must not have disturbed the live identity.
        assert_eq!(hub.identities().await, vec![did.clone()]);
        assert!(hub.atm().find_profile(&did).await.is_some());

        first.detach().await;
        hub.shutdown().await;
    }

    #[tokio::test]
    async fn identities_are_independent_and_detach_is_idempotent() {
        let hub = SessionHub::new().await.expect("build hub");
        let mediator = mediator_placeholder();
        let (alice, alice_secrets) = identity(0x03);
        let (bob, bob_secrets) = identity(0x04);
        let bob_secret_ids: Vec<String> = bob_secrets.iter().map(|s| s.id.clone()).collect();

        let alice_id = hub
            .attach(&alice, alice_secrets, &mediator)
            .await
            .expect("attach alice");
        let bob_id = hub
            .attach(&bob, bob_secrets, &mediator)
            .await
            .expect("attach bob");
        assert_eq!(hub.identities().await.len(), 2);

        // Tearing one identity down must leave its sibling untouched — this is
        // the whole point of a shared hub.
        bob_id.detach().await;
        assert_eq!(hub.identities().await, vec![alice.clone()]);
        assert!(hub.atm().find_profile(&alice).await.is_some());

        // A session's `shutdown()` may be called on several clones.
        bob_id.detach().await;
        assert_eq!(hub.identities().await, vec![alice.clone()]);
        for id in &bob_secret_ids {
            assert!(hub.tdk().secrets_resolver().get_secret(id).await.is_none());
        }

        alice_id.detach().await;
        hub.shutdown().await;
    }

    #[tokio::test]
    async fn a_detached_did_can_attach_again() {
        // The claim is released on detach, so a consumer that reconnects an
        // identity (token refresh, socket rebuild) is not locked out.
        let hub = SessionHub::new().await.expect("build hub");
        let mediator = mediator_placeholder();
        let (did, secrets) = identity(0x05);

        hub.attach(&did, secrets, &mediator)
            .await
            .expect("first attach")
            .detach()
            .await;

        let (_, secrets) = identity(0x05);
        let second = hub
            .attach(&did, secrets, &mediator)
            .await
            .expect("re-attach after detach");
        assert_eq!(hub.identities().await, vec![did]);

        second.detach().await;
        hub.shutdown().await;
    }

    /// How the in-process [`TestMediator`] answers.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Answer {
        /// Never answer anything: a dial sits in `/authenticate`.
        Never,
        /// Answer `/authenticate` and accept the websocket upgrade, but only
        /// once [`TestMediator::release`] is called: a dial sits in the
        /// upgrade, past `/authenticate`, its socket open.
        UpgradeOnRelease,
    }

    /// A loopback "mediator" behind a `did:peer:2` that advertises a DIDComm
    /// websocket and an `#auth` service on the same listener. It counts the
    /// connections the client holds open, the websocket ones apart, and the
    /// most websocket connections ever open at once: two at once for one DID
    /// is what a real mediator evicts as `duplicate-channel`.
    struct TestMediator {
        did: String,
        answer: Arc<std::sync::Mutex<Answer>>,
        /// Whether websocket upgrades are held.
        hold: Arc<std::sync::atomic::AtomicBool>,
        /// Closes the websocket connections open now.
        kick: Arc<tokio::sync::Notify>,
        open: Arc<std::sync::atomic::AtomicUsize>,
        ws_dials: Arc<std::sync::atomic::AtomicUsize>,
        ws_open: Arc<std::sync::atomic::AtomicUsize>,
        ws_max_open: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl TestMediator {
        async fn start(answer: Answer) -> Self {
            use base64::Engine as _;
            use std::sync::atomic::{AtomicUsize, Ordering};

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let me = Self {
                did: String::new(),
                answer: Arc::new(std::sync::Mutex::new(answer)),
                hold: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                kick: Arc::new(tokio::sync::Notify::new()),
                open: Arc::new(AtomicUsize::new(0)),
                ws_dials: Arc::new(AtomicUsize::new(0)),
                ws_open: Arc::new(AtomicUsize::new(0)),
                ws_max_open: Arc::new(AtomicUsize::new(0)),
            };
            let (answer, hold, kick, open, ws_dials, ws_open, ws_max_open) = (
                Arc::clone(&me.answer),
                Arc::clone(&me.hold),
                Arc::clone(&me.kick),
                Arc::clone(&me.open),
                Arc::clone(&me.ws_dials),
                Arc::clone(&me.ws_open),
                Arc::clone(&me.ws_max_open),
            );
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let answer = *answer.lock().expect("answer");
                    let (hold, kick, open, ws_dials, ws_open, ws_max_open) = (
                        Arc::clone(&hold),
                        Arc::clone(&kick),
                        Arc::clone(&open),
                        Arc::clone(&ws_dials),
                        Arc::clone(&ws_open),
                        Arc::clone(&ws_max_open),
                    );
                    open.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut head = [0u8; 4];
                        let is_ws =
                            matches!(socket.peek(&mut head).await, Ok(4) if &head == b"GET ");
                        if is_ws {
                            ws_dials.fetch_add(1, Ordering::SeqCst);
                            let now = ws_open.fetch_add(1, Ordering::SeqCst) + 1;
                            ws_max_open.fetch_max(now, Ordering::SeqCst);
                        }
                        serve(socket, answer, is_ws, &hold, &kick).await;
                        if is_ws {
                            ws_open.fetch_sub(1, Ordering::SeqCst);
                        }
                        open.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            });

            // A did:peer:2: the DIDComm websocket and the `#auth` service are
            // both this listener.
            let seed = [0xEDu8; 32];
            let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
            let key_did = format!(
                "did:key:{}",
                crate::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
            );
            let keys = crate::did_key::secrets_from_did_key(&key_did, &seed).expect("keys");
            let encode = |v: serde_json::Value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(serde_json::to_vec(&v).expect("service"))
            };
            let service = encode(serde_json::json!({
                "t": "dm",
                "s": { "uri": format!("ws://127.0.0.1:{port}/ws"), "accept": ["didcomm/v2"] }
            }));
            let auth = encode(serde_json::json!({
                "id": "#auth",
                "t": "Authentication",
                "s": format!("http://127.0.0.1:{port}/authenticate"),
            }));
            Self {
                did: format!(
                    "did:peer:2.V{}.E{}.S{service}.S{auth}",
                    keys.signing.get_public_keymultibase().expect("V"),
                    keys.key_agreement.get_public_keymultibase().expect("E"),
                ),
                ..me
            }
        }

        /// Let a held upgrade (and every later one) through.
        fn release(&self) {
            self.hold.store(false, std::sync::atomic::Ordering::SeqCst);
        }

        /// Let held upgrades through after `delay`.
        fn release_after(&self, delay: std::time::Duration) {
            let hold = Arc::clone(&self.hold);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                hold.store(false, std::sync::atomic::Ordering::SeqCst);
            });
        }

        /// Hold every upgrade from now on, and close the websockets open now.
        fn hold_and_kick(&self) {
            self.hold.store(true, std::sync::atomic::Ordering::SeqCst);
            self.kick.notify_waiters();
        }

        fn count(c: &std::sync::atomic::AtomicUsize) -> usize {
            c.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn open(&self) -> usize {
            Self::count(&self.open)
        }

        fn ws_dials(&self) -> usize {
            Self::count(&self.ws_dials)
        }

        fn ws_open(&self) -> usize {
            Self::count(&self.ws_open)
        }

        fn ws_max_open(&self) -> usize {
            Self::count(&self.ws_max_open)
        }

        /// Wait until `check` holds, failing after `limit`.
        async fn until(
            &self,
            what: &str,
            limit: std::time::Duration,
            check: impl Fn(&Self) -> bool,
        ) {
            let deadline = tokio::time::Instant::now() + limit;
            while !check(self) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out after {limit:?} waiting for {what} (open {}, ws dials {}, ws open {})",
                    self.open(),
                    self.ws_dials(),
                    self.ws_open()
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    }

    /// One connection to the [`TestMediator`], until the client goes away.
    async fn serve(
        mut socket: tokio::net::TcpStream,
        answer: Answer,
        is_ws: bool,
        hold: &std::sync::atomic::AtomicBool,
        kick: &tokio::sync::Notify,
    ) {
        use futures_util::StreamExt as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        if answer == Answer::Never {
            let mut buf = [0u8; 1024];
            while matches!(socket.read(&mut buf).await, Ok(n) if n > 0) {}
            return;
        }
        if is_ws {
            // Hold the upgrade while held, unless the client leaves. The request
            // stays unread, so a read would not show that.
            while hold.load(std::sync::atomic::Ordering::SeqCst) {
                let gone = socket
                    .ready(tokio::io::Interest::READABLE)
                    .await
                    .is_ok_and(|ready| ready.is_read_closed());
                if gone {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            if let Ok(mut ws) = tokio_tungstenite::accept_async(socket).await {
                let kicked = kick.notified();
                tokio::pin!(kicked);
                loop {
                    tokio::select! {
                        () = &mut kicked => break,
                        frame = ws.next() => match frame {
                            Some(Ok(frame)) if !frame.is_close() => {}
                            _ => break,
                        },
                    }
                }
            }
            return;
        }
        // `/authenticate/challenge`, then `/authenticate`: read the request,
        // answer in the Affinidi Messaging shape, close.
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        let head = loop {
            let n = match socket.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            request.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&request).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    break head.to_owned();
                }
            }
        };
        let reply = if head.contains("/challenge") {
            r#"{"sessionId":"s-1","data":{"challenge":"c-1"}}"#
        } else {
            r#"{"sessionId":"s-1","data":{"access_token":"a","access_expires_at":4102444800,"refresh_token":"r","refresh_expires_at":4102444800}}"#
        };
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
            reply.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    }

    /// Drive `connect` until `reached` holds, then drop it there, mid-flight.
    async fn cancel_when<T, E: std::fmt::Display>(
        mediator: &TestMediator,
        what: &str,
        reached: impl Fn(&TestMediator) -> bool,
        connect: impl std::future::Future<Output = Result<T, E>>,
    ) {
        let connect = std::pin::pin!(connect);
        tokio::select! {
            done = connect => panic!(
                "the connect finished before {what}: {}",
                done.err().map(|e| e.to_string()).unwrap_or_else(|| "Ok".into())
            ),
            () = mediator.until(what, std::time::Duration::from_secs(20), reached) => {}
        }
    }

    /// How long the held upgrade stays held after the cancel: long enough that
    /// a settle returning without waiting for the transport is caught.
    const HELD: std::time::Duration = std::time::Duration::from_millis(1500);

    /// The client's close reaching the mediator, once its transport is gone.
    const CLOSE_SEEN: std::time::Duration = std::time::Duration::from_millis(500);

    /// The messaging SDK's login timeout (10 s), the time it leaves a request
    /// already sent to be answered (30 s, `affinidi-tdk-common` 0.11.2), and a
    /// margin.
    const LOGIN_GIVEN_UP: std::time::Duration = std::time::Duration::from_secs(45);

    fn didcomm_connect<'a>(
        hub: &'a Arc<SessionHub>,
        did: &'a str,
        secrets: Vec<Secret>,
        mediator: &'a TestMediator,
    ) -> impl std::future::Future<
        Output = Result<crate::didcomm_session::DIDCommSession, Box<dyn std::error::Error>>,
    > + 'a {
        crate::didcomm_session::DIDCommSession::connect_with_secrets_on_options(
            hub,
            did,
            secrets,
            "did:key:zVta",
            &mediator.did,
            crate::didcomm_session::ConnectOptions::keep_inbox(),
        )
    }

    /// A DIDComm connect cancelled with its websocket dial past
    /// `/authenticate` and in the upgrade (a slow mediator, which is when
    /// timeouts fire): `Stop` reaches the transport only once the upgrade
    /// completes, so the teardown, and with it `settle`, must wait for the
    /// transport to exit, not for `Stop` to be queued. Then the first socket
    /// is closed before the next connect for the DID dials, the mediator never
    /// holds two for the DID at once, and the next connect succeeds (no
    /// `AlreadyAttached`).
    #[tokio::test]
    async fn a_didcomm_connect_cancelled_in_its_upgrade_closes_the_socket_before_the_next() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x31);
        let secret_ids: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();

        cancel_when(
            &mediator,
            "the websocket dial",
            |m| m.ws_dials() == 1,
            didcomm_connect(&hub, &did, secrets, &mediator),
        )
        .await;
        // The slow mediator completes the upgrade a while after the cancel.
        mediator.release_after(HELD);
        crate::connect_teardown::settle(&did, None).await;

        mediator
            .until("the first socket to close", CLOSE_SEEN, |m| {
                m.ws_open() == 0
            })
            .await;
        assert!(hub.identities().await.is_empty(), "the claim is released");
        assert!(
            hub.atm().find_profile(&did).await.is_none(),
            "the profile is removed"
        );
        for id in &secret_ids {
            assert!(
                hub.tdk().secrets_resolver().get_secret(id).await.is_none(),
                "the secrets are evicted"
            );
        }

        // The next connect for the DID succeeds, on the only socket open.
        mediator.release();
        let (_, secrets) = identity(0x31);
        let session = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            didcomm_connect(&hub, &did, secrets, &mediator),
        )
        .await
        .expect("the next connect finishes")
        .expect("the next connect succeeds");
        assert_eq!(mediator.ws_open(), 1);
        session.shutdown().await;
        mediator
            .until("the second socket to close", CLOSE_SEEN, |m| {
                m.ws_open() == 0
            })
            .await;
        assert_eq!(
            mediator.ws_max_open(),
            1,
            "never two websockets open for one DID"
        );
        assert!(hub.identities().await.is_empty());
        hub.shutdown().await;
    }

    /// A DIDComm connect cancelled while its dial sits in `/authenticate`: the
    /// transport exits at once, so no websocket is opened. The login itself runs
    /// in a task of the messaging SDK, which ends it at its own timeout.
    #[tokio::test]
    async fn a_didcomm_connect_cancelled_in_authenticate_leaves_nothing_open() {
        let mediator = TestMediator::start(Answer::Never).await;
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x34);

        cancel_when(
            &mediator,
            "the authentication request",
            |m| m.open() >= 1,
            didcomm_connect(&hub, &did, secrets, &mediator),
        )
        .await;
        crate::connect_teardown::settle(&did, None).await;

        mediator
            .until(
                "the authentication connection to close",
                LOGIN_GIVEN_UP,
                |m| m.open() == 0,
            )
            .await;
        assert_eq!(mediator.ws_dials(), 0, "it never reached the upgrade");
        assert!(hub.identities().await.is_empty(), "the claim is released");
        assert!(hub.atm().find_profile(&did).await.is_none());
        hub.shutdown().await;
    }

    /// A connect that built its own hub (the legacy single-identity
    /// constructor), cancelled in its upgrade: the hub is shut down with it,
    /// and its socket is closed by the time `settle` returns.
    #[tokio::test]
    async fn a_private_hub_connect_cancelled_in_its_upgrade_closes_its_socket() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        let (did, secrets) = identity(0x32);
        cancel_when(
            &mediator,
            "the websocket dial",
            |m| m.ws_dials() == 1,
            crate::didcomm_session::DIDCommSession::connect_with_secrets_options(
                &did,
                secrets,
                "did:key:zVta",
                &mediator.did,
                crate::didcomm_session::ConnectOptions::keep_inbox(),
            ),
        )
        .await;
        mediator.release_after(HELD);
        crate::connect_teardown::settle(&did, None).await;
        mediator
            .until("the socket to close", CLOSE_SEEN, |m| m.ws_open() == 0)
            .await;
        // Nothing left to reconnect.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(mediator.ws_dials(), 1, "nothing dials again");
        assert_eq!(mediator.ws_open(), 0);
    }

    /// Start `did`'s DIDComm websocket transport on `hub` and leave it
    /// dialling into the mediator's held upgrade.
    async fn transport_dialling(
        hub: &Arc<SessionHub>,
        did: &str,
        secrets: Vec<Secret>,
        mediator: &TestMediator,
    ) -> (AttachedIdentity, tokio::task::JoinHandle<()>) {
        let identity = hub
            .attach(did, secrets, &mediator.did)
            .await
            .expect("attach");
        let (atm, profile) = (Arc::clone(hub.atm()), Arc::clone(&identity.profile));
        let enabling = tokio::spawn(async move {
            let _ = atm.profile_enable_websocket(&profile).await;
        });
        mediator
            .until(
                "the websocket dial",
                std::time::Duration::from_secs(20),
                |m| m.ws_dials() == 1,
            )
            .await;
        (identity, enabling)
    }

    /// The session's error path detaches; its caller's bound fires and drops
    /// it part way (the transport already stopped, still dialling), and the
    /// connect's armed teardown detaches again. The second detach joins the
    /// first rather than starting one with no connection-state receiver left
    /// to wait on, so `settle` still waits for the socket to close.
    #[tokio::test]
    async fn a_detach_cancelled_part_way_is_still_waited_for() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x36);
        let (identity, enabling) = transport_dialling(&hub, &did, secrets, &mediator).await;

        mediator.release_after(HELD);
        // The error-path detach, cut off by the outer bound.
        let _ =
            tokio::time::timeout(std::time::Duration::from_millis(200), identity.detach()).await;
        // The connect's teardown, still armed, fires.
        drop(identity.arm_teardown());
        crate::connect_teardown::settle(&did, None).await;

        mediator
            .until("the socket to close", CLOSE_SEEN, |m| m.ws_open() == 0)
            .await;
        assert!(hub.identities().await.is_empty(), "the claim is released");
        assert_eq!(mediator.ws_max_open(), 1);
        enabling.abort();
        hub.shutdown().await;
    }

    /// Two clones of a session shut down at once while its transport is
    /// dialling (the mediator dropped it and holds the reconnect), the second
    /// starting once the first has removed the profile: both return only once
    /// the socket is closed.
    #[tokio::test]
    async fn concurrent_shutdowns_of_clones_both_wait_for_the_socket() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        mediator.release();
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x37);
        let session = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            didcomm_connect(&hub, &did, secrets, &mediator),
        )
        .await
        .expect("the connect finishes")
        .expect("the connect succeeds");

        // The mediator drops the socket and holds the reconnect.
        mediator.hold_and_kick();
        mediator
            .until(
                "the reconnect dial",
                std::time::Duration::from_secs(30),
                |m| m.ws_dials() == 2,
            )
            .await;
        mediator.release_after(HELD);

        let clone = session.clone();
        let ws_open = Arc::clone(&mediator.ws_open);
        let open_after = |ws_open: Arc<std::sync::atomic::AtomicUsize>| async move {
            // The client has dropped its socket; give the close a moment to
            // reach the mediator, then read it.
            tokio::time::sleep(CLOSE_SEEN).await;
            ws_open.load(std::sync::atomic::Ordering::SeqCst)
        };
        let first = async {
            session.shutdown().await;
            open_after(Arc::clone(&ws_open)).await
        };
        // The second starts only once the first has removed the profile, so
        // it can find no transport of its own to wait for.
        let second = async {
            while hub.atm().find_profile(&did).await.is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            clone.shutdown().await;
            open_after(Arc::clone(&ws_open)).await
        };
        let (first, second) = tokio::join!(first, second);
        assert_eq!(
            (first, second),
            (0, 0),
            "the socket is closed after each shutdown"
        );
        assert!(hub.identities().await.is_empty());
        hub.shutdown().await;
    }

    /// A detach that starts after a hub shutdown has stopped every transport
    /// (so its profile no longer hands out a receiver) waits for the shutdown,
    /// which holds it.
    #[tokio::test]
    async fn a_detach_during_a_hub_shutdown_waits_for_it() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x38);
        let (identity, enabling) = transport_dialling(&hub, &did, secrets, &mediator).await;
        mediator.release_after(HELD);

        let shutting = {
            let hub = Arc::clone(&hub);
            tokio::spawn(async move { hub.shutdown().await })
        };
        while identity.profile.connection_state().await.is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        identity.detach().await;
        mediator
            .until("the socket to close", CLOSE_SEEN, |m| m.ws_open() == 0)
            .await;
        shutting.await.expect("shutdown");
        enabling.abort();
    }

    /// A hub shutdown whose caller is cut off still runs, and `settle` for a
    /// DID on the hub waits for it.
    #[tokio::test]
    async fn a_cancelled_hub_shutdown_is_settled_for() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x39);
        let (_identity, enabling) = transport_dialling(&hub, &did, secrets, &mediator).await;
        mediator.release_after(HELD);

        let _ = tokio::time::timeout(std::time::Duration::from_millis(100), hub.shutdown()).await;
        crate::connect_teardown::settle(&did, None).await;
        mediator
            .until("the socket to close", CLOSE_SEEN, |m| m.ws_open() == 0)
            .await;
        enabling.abort();
    }

    /// A claim whose detach died without releasing it (a panicked task, a
    /// runtime gone) does not leave the DID refused on the hub for good: the
    /// next attach finishes that detach and goes ahead.
    #[tokio::test]
    async fn a_claim_whose_detach_died_does_not_refuse_the_did_for_good() {
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x3A);
        let first = hub
            .attach(&did, secrets, &mediator_placeholder())
            .await
            .expect("first attach");

        // A detach that started and died: its task, and so its sender, is gone.
        {
            let (dead, running) = tokio::sync::watch::channel(());
            drop(dead);
            hub.attached
                .lock()
                .await
                .get_mut(&did)
                .expect("claimed")
                .detaching = Some(running);
        }

        let (_, secrets) = identity(0x3A);
        let second = hub
            .attach(&did, secrets, &mediator_placeholder())
            .await
            .expect("the DID attaches again");
        assert_eq!(hub.identities().await, vec![did.clone()]);
        // The first attach's own detach now touches nothing.
        first.detach().await;
        assert!(hub.atm().find_profile(&did).await.is_some());
        second.detach().await;
        hub.shutdown().await;
    }

    /// A shut-down hub refuses further attaches: its ATM is stopped.
    #[tokio::test]
    async fn a_shut_down_hub_refuses_attach() {
        let hub = SessionHub::new().await.expect("build hub");
        hub.shutdown().await;
        let (did, secrets) = identity(0x3B);
        let refused = hub.attach(&did, secrets, &mediator_placeholder()).await;
        assert!(
            matches!(refused, Err(HubError::ShutDown)),
            "{:?}",
            refused.err()
        );
        assert!(hub.identities().await.is_empty());
    }

    /// A hub shut down while an attach is registering its profile leaves the
    /// claim to that attach, which then gives the identity back: no profile,
    /// no secrets and no claim remain.
    #[tokio::test]
    async fn an_attach_registering_through_a_shutdown_leaves_nothing_behind() {
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x3C);
        let secret_ids: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();
        let (reached, go) = hold(Pause::Registering, &did);
        let attaching = {
            let (hub, did) = (Arc::clone(&hub), did.clone());
            tokio::spawn(async move {
                hub.attach(&did, secrets, &mediator_placeholder())
                    .await
                    .map(|_| ())
            })
        };
        reached.notified().await;
        hub.shutdown().await;
        go.notify_one();

        let refused = attaching.await.expect("attach task");
        assert!(matches!(refused, Err(HubError::ShutDown)), "{refused:?}");
        assert!(hub.identities().await.is_empty(), "no claim remains");
        assert!(
            hub.atm().find_profile(&did).await.is_none(),
            "no profile remains"
        );
        for id in &secret_ids {
            assert!(
                hub.tdk().secrets_resolver().get_secret(id).await.is_none(),
                "no secret remains"
            );
        }
    }

    /// A hub shut down after an attach returned but before the session
    /// started its transport: the connect is refused and nothing stays open
    /// or reconnects. In messaging-sdk 0.59 the shutdown's detach has already
    /// evicted the secrets, so the transport fails its first dial and the ATM
    /// stops it; `refuse_if_shut` is the guard for a dial that gets through.
    #[tokio::test]
    async fn a_transport_started_after_a_shutdown_is_stopped() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        mediator.release();
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x3D);
        let (reached, go) = hold(Pause::Returning, &did);
        let connecting = {
            let (hub, did, mediator_did) = (Arc::clone(&hub), did.clone(), mediator.did.clone());
            tokio::spawn(async move {
                crate::didcomm_session::DIDCommSession::connect_with_secrets_on_options(
                    &hub,
                    &did,
                    secrets,
                    "did:key:zVta",
                    &mediator_did,
                    crate::didcomm_session::ConnectOptions::keep_inbox(),
                )
                .await
                .map(drop)
                .map_err(|e| e.to_string())
            })
        };
        reached.notified().await;
        hub.shutdown().await;
        go.notify_one();

        let refused = connecting.await.expect("connect task");
        assert!(refused.is_err(), "the connect is refused");
        mediator
            .until("the socket to close", CLOSE_SEEN, |m| m.ws_open() == 0)
            .await;
        let dials = mediator.ws_dials();
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(mediator.ws_dials(), dials, "nothing reconnects");
        assert!(hub.identities().await.is_empty());
    }

    /// An attach cancelled once registered, while it waits for the claims
    /// lock to mark its claim registered, still gives the identity back: no
    /// claim, profile or secrets remain, and the DID attaches again.
    #[tokio::test]
    async fn an_attach_cancelled_after_registering_gives_the_identity_back() {
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x3F);
        let secret_ids: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();
        let (reached, go) = hold(Pause::Registered, &did);
        let attaching = {
            let (hub, did) = (Arc::clone(&hub), did.clone());
            tokio::spawn(async move {
                hub.attach(&did, secrets, &mediator_placeholder())
                    .await
                    .map(|_| ())
            })
        };
        reached.notified().await;
        // Hold the claims lock, let the attach go on to wait for it, then
        // cancel it there.
        let held = hub.attached.lock().await;
        go.notify_one();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        attaching.abort();
        assert!(attaching.await.is_err(), "the attach was cancelled");
        drop(held);
        crate::connect_teardown::settle(&did, None).await;

        assert!(hub.identities().await.is_empty(), "no claim remains");
        assert!(
            hub.atm().find_profile(&did).await.is_none(),
            "no profile remains"
        );
        for id in &secret_ids {
            assert!(
                hub.tdk().secrets_resolver().get_secret(id).await.is_none(),
                "no secret remains"
            );
        }
        let (_, secrets) = identity(0x3F);
        hub.attach(&did, secrets, &mediator_placeholder())
            .await
            .expect("the DID attaches again")
            .detach()
            .await;
        hub.shutdown().await;
    }

    /// A hub shut down after a DIDComm session enabled its transport but
    /// before it handed the session over: the connect is refused, not handed
    /// back on a detached identity, and nothing stays open or reconnects.
    #[tokio::test]
    async fn a_connect_overtaken_by_a_shutdown_is_refused() {
        let mediator = TestMediator::start(Answer::UpgradeOnRelease).await;
        mediator.release();
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x40);
        let (reached, go) = hold(Pause::Enabled, &did);
        let connecting = {
            let (hub, did, mediator_did) = (Arc::clone(&hub), did.clone(), mediator.did.clone());
            tokio::spawn(async move {
                crate::didcomm_session::DIDCommSession::connect_with_secrets_on_options(
                    &hub,
                    &did,
                    secrets,
                    "did:key:zVta",
                    &mediator_did,
                    crate::didcomm_session::ConnectOptions::keep_inbox(),
                )
                .await
                .map(drop)
                .map_err(|e| e.to_string())
            })
        };
        reached.notified().await;
        assert_eq!(mediator.ws_open(), 1, "the transport is up");
        hub.shutdown().await;
        go.notify_one();

        let refused = connecting.await.expect("connect task");
        let message = refused.expect_err("the connect is refused");
        assert!(message.contains("shut down"), "{message}");
        mediator
            .until("the socket to close", CLOSE_SEEN, |m| m.ws_open() == 0)
            .await;
        let dials = mediator.ws_dials();
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert_eq!(mediator.ws_dials(), dials, "nothing reconnects");
        assert!(hub.identities().await.is_empty());
    }

    /// A detach that died is run again by the next `detach()` of that attach,
    /// which then releases the claim.
    #[tokio::test]
    async fn detach_reruns_a_detach_that_died() {
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x3E);
        let secret_ids: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();
        let attached = hub
            .attach(&did, secrets, &mediator_placeholder())
            .await
            .expect("attach");
        {
            let (dead, running) = tokio::sync::watch::channel(());
            drop(dead);
            hub.attached
                .lock()
                .await
                .get_mut(&did)
                .expect("claimed")
                .detaching = Some(running);
        }
        attached.detach().await;
        assert!(hub.identities().await.is_empty(), "the claim is released");
        assert!(hub.atm().find_profile(&did).await.is_none());
        for id in &secret_ids {
            assert!(hub.tdk().secrets_resolver().get_secret(id).await.is_none());
        }
        hub.shutdown().await;
    }

    /// A TSP connect cancelled after it dialled the mediator releases the
    /// identity on the hub, and the DID attaches again.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_tsp_connect_cancelled_after_its_dial_leaves_nothing_behind() {
        let mediator = TestMediator::start(Answer::Never).await;
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x33);
        cancel_when(
            &mediator,
            "the dial",
            |m| m.open() >= 1,
            crate::session::TspSession::connect_with_secrets_on(&hub, &did, secrets, &mediator.did),
        )
        .await;
        crate::connect_teardown::settle(&did, None).await;
        assert!(hub.identities().await.is_empty(), "the claim is released");
        assert!(hub.atm().find_profile(&did).await.is_none());
        let (_, secrets) = identity(0x33);
        hub.attach(&did, secrets, &mediator.did)
            .await
            .expect("the DID attaches again")
            .detach()
            .await;
        hub.shutdown().await;
    }

    /// A detach of an attach already released (a late teardown, a second
    /// `shutdown()`) leaves a newer attach of the same DID alone: its claim,
    /// its profile and its secrets.
    #[tokio::test]
    async fn a_stale_detach_leaves_a_newer_attach_of_the_did_intact() {
        let hub = SessionHub::new().await.expect("build hub");
        let (did, secrets) = identity(0x35);
        let secret_ids: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();
        let first = hub
            .attach(&did, secrets, &mediator_placeholder())
            .await
            .expect("first attach");
        first.detach().await;

        let (_, secrets) = identity(0x35);
        let second = hub
            .attach(&did, secrets, &mediator_placeholder())
            .await
            .expect("second attach");

        // The first attach's teardown, arriving late.
        drop(first.arm_teardown());
        crate::connect_teardown::settle(&did, None).await;
        first.detach().await;

        assert_eq!(
            hub.identities().await,
            vec![did.clone()],
            "the newer claim stands"
        );
        assert!(
            hub.atm().find_profile(&did).await.is_some(),
            "the newer profile stands"
        );
        for id in &secret_ids {
            assert!(
                hub.tdk().secrets_resolver().get_secret(id).await.is_some(),
                "the newer secrets stand"
            );
        }
        second.detach().await;
        assert!(hub.identities().await.is_empty());
        hub.shutdown().await;
    }

    #[test]
    fn already_attached_names_the_did_and_the_fix() {
        let msg = HubError::AlreadyAttached("did:key:zAlice".into()).to_string();
        assert!(
            msg.contains("did:key:zAlice"),
            "names the offending DID: {msg}"
        );
        assert!(
            msg.contains("one websocket per DID"),
            "explains why a second session is not extra capacity: {msg}"
        );
    }

    #[test]
    fn ownership_distinguishes_a_borrowed_hub_from_an_owned_one() {
        // The whole point of the enum: a shared hub must survive its sessions.
        assert_ne!(HubOwnership::Exclusive, HubOwnership::Shared);
    }

    /// Every default TDK in this crate carries the shared resolver, never one
    /// the TDK builds for itself. The TDK default is `PublicOnly` with no way
    /// in for `VTA_ALLOW_PRIVATE_ENDPOINTS`, which is how a local VTA at
    /// `localhost:8100` came to fail every login with `BlockedHost` while the
    /// opt-in was set. A config that carries a resolver never takes that
    /// default.
    #[tokio::test]
    async fn shared_tdk_config_carries_the_shared_resolver() {
        let config = shared_tdk_config().await.expect("TDK config");
        assert!(
            config.did_resolver().is_some(),
            "the TDK would build its own PublicOnly resolver"
        );
    }

    /// The fix, end to end: with `VTA_ALLOW_PRIVATE_ENDPOINTS=1` in the
    /// environment, the TDK built from [`shared_tdk_config`] dials a loopback
    /// `did:webvh` host instead of refusing it with `BlockedHost`.
    ///
    /// The opt-in is read from the process environment when the resolver is
    /// built, and the shared resolver is cached per policy, so setting the
    /// variable in this process would leak into every other test on this
    /// binary — `resolver::tests` pins the strict default. The assertion
    /// therefore runs in a child: this test binary re-invoked with the
    /// variable set and the `#[ignore]`d half below selected.
    #[tokio::test]
    async fn opt_in_lets_the_tdk_dial_a_loopback_webvh_host() {
        let exe = std::env::current_exe().expect("path of this test binary");
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "session_hub::tests::child_tdk_dials_loopback_with_opt_in",
                "--ignored",
                "--nocapture",
            ])
            .env("VTA_ALLOW_PRIVATE_ENDPOINTS", "1")
            .env_remove("PNM_RESOLVER_URL")
            .output()
            .expect("re-run this test binary");
        assert!(
            output.status.success(),
            "child failed ({}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// The child half of [`opt_in_lets_the_tdk_dial_a_loopback_webvh_host`];
    /// meaningful only with `VTA_ALLOW_PRIVATE_ENDPOINTS=1` in the environment.
    ///
    /// Zero accepted connections is what `PublicOnly` produces (see
    /// `resolver::tests::default_config_refuses_loopback_webvh_did_without_connecting`),
    /// so a dial is the observable difference the opt-in makes. Resolution
    /// itself still fails — the listener answers nothing — but not with
    /// `BlockedHost`.
    #[tokio::test]
    #[ignore = "driven by opt_in_lets_the_tdk_dial_a_loopback_webvh_host, which sets the env"]
    async fn child_tdk_dials_loopback_with_opt_in() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(
            std::env::var("VTA_ALLOW_PRIVATE_ENDPOINTS").ok().as_deref(),
            Some("1"),
            "run through opt_in_lets_the_tdk_dial_a_loopback_webvh_host"
        );

        // `did:webvh` takes a domain name, never an IP literal, so the DID says
        // `localhost`. Which family that resolves to first is the OS's call,
        // so listen on both loopbacks (the second is best-effort).
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = v4.local_addr().expect("listener address").port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await.ok();
        let accepted = Arc::new(AtomicUsize::new(0));
        for listener in std::iter::once(v4).chain(v6) {
            let counter = Arc::clone(&accepted);
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    counter.fetch_add(1, Ordering::SeqCst);
                    drop(socket);
                }
            });
        }

        let tdk = TDKSharedState::new(shared_tdk_config().await.expect("TDK config"))
            .await
            .expect("TDK on the shared resolver");
        let did = format!("did:webvh:QmScidNotResolvable:localhost%3A{port}");
        let outcome = tdk
            .did_resolver()
            .resolve(&did)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string());

        if let Err(message) = &outcome {
            assert!(
                !message.contains("BlockedHost"),
                "opt-in set, yet the TDK's resolver refused {did}: {message}"
            );
        }
        // Give the connection time to land on the listener.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            accepted.load(Ordering::SeqCst) > 0,
            "opt-in set, yet {did} was never dialled (outcome: {outcome:?})"
        );
    }
}
