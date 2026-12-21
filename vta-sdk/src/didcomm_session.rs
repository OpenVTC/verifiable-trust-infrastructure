use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use affinidi_messaging_core::{Inbound, MessageTransport};
use affinidi_messaging_delivery::{Delivery, InMemoryOutboxStore, MessagingService, OutboxStore};
use affinidi_tdk::didcomm::Message;
#[cfg(feature = "tsp")]
use affinidi_tdk::messaging::profiles::ATMProfile;
use affinidi_tdk::messaging::{ATM, DidCommTransport};
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use tracing::{debug, info, warn};

use crate::error::VtaError;
use crate::protocols::PROBLEM_REPORT_TYPE;
use crate::session_hub::{AttachedIdentity, HubOwnership, SessionHub};

// Per-step ceiling for mediator round-trips during session setup. The
// upstream calls below are otherwise unbounded — when the mediator is
// unreachable a CLI invocation can hang for the full TCP/TLS retry
// window (30–60s on macOS) before failing. 15s is generous for healthy
// mediators and keeps Ctrl-C responsive.
const MEDIATOR_OP_TIMEOUT: Duration = Duration::from_secs(15);

/// Client-side DIDComm session for request-response messaging via ATM.
///
/// Uses WebSocket streaming to receive responses from the mediator.
/// Designed for CLI tools that send a request and wait for a reply.
///
/// # You MUST call [`shutdown`](Self::shutdown)
///
/// This session owns a live, **auto-reconnecting** mediator connection.
/// [`shutdown`](Self::shutdown) is `async`, so [`Drop`] **cannot** close it —
/// dropping the last clone of a session without having called `shutdown()`
/// leaks a reconnecting session. Two live sessions for the same DID fight on
/// the mediator (`Duplicate WebSocket connection: closing old session …`) and
/// request/response round-trips time out. Dropping a leaked session logs a
/// `WARN` (and trips a `debug_assert!` in debug builds).
#[derive(Clone)]
pub struct DIDCommSession {
    /// The reliable-messaging delivery layer over the mediator socket. Its
    /// single inbound dispatcher demuxes replies by `thid` to [`request`]
    /// waiters and hands unsolicited messages to [`subscribe`], deleting each
    /// message from the mediator exactly once — this is what fixes the F5
    /// steal-and-destroy bug the old raw `live_stream_next(auto_delete=true)`
    /// path had when concurrent `send_and_wait`s shared one session.
    ///
    /// [`request`]: affinidi_messaging_delivery::MessagingService::request
    /// [`subscribe`]: affinidi_messaging_delivery::MessagingService::subscribe
    service: Arc<MessagingService>,
    /// Kept solely to `pack_encrypted` outbound messages (the delivery layer
    /// takes already-packed bytes) and to seal/open vault JWEs. Shared with
    /// every other identity on the same [`SessionHub`] — this is the ATM the
    /// hub owns, not one per session.
    atm: Arc<ATM>,
    /// This session's identity on its hub: the profile, plus what
    /// [`shutdown`](Self::shutdown) needs to detach it again (`profile_remove`
    /// + secrets eviction). Shared across clones so the detach happens once.
    identity: Arc<AttachedIdentity>,
    /// Whether this session built its own hub (legacy single-identity
    /// constructors) or was handed one. Decides whether `shutdown()` also tears
    /// the shared ATM down.
    ownership: HubOwnership,
    /// The one persistent [`subscribe`] stream feeding [`receive_next`]. Each
    /// subscriber is independent + buffered, so this must be created once (in
    /// [`connect_with_secrets`]) and shared across clones — a fresh `subscribe()`
    /// per `receive_next` call would only see messages that arrive after it.
    ///
    /// [`subscribe`]: affinidi_messaging_delivery::MessagingService::subscribe
    /// [`receive_next`]: Self::receive_next
    /// [`connect_with_secrets`]: Self::connect_with_secrets
    subscriber: Arc<tokio::sync::Mutex<BoxStream<'static, Inbound>>>,
    /// The TSP leg riding this same session — see [`TspLeg`]. Always built (it
    /// costs one extra `subscribe()` receiver) so a `VtaClient` can turn TSP on
    /// for the Trust-Task surface without reconnecting.
    #[cfg(feature = "tsp")]
    tsp: Arc<TspLeg>,
    /// The mediator this session is connected to. The TSP leg's route is
    /// `[mediator_did, recipient]`, and a `VtaClient` compares it against the
    /// VTA's advertised `#tsp` endpoint to decide whether TSP can ride this
    /// socket or needs its own.
    pub(crate) mediator_did: String,
    pub(crate) client_did: String,
    pub(crate) vta_did: String,
    /// Set by [`shutdown`](Self::shutdown). Shared across clones so calling
    /// `shutdown()` on any clone (or the owning [`crate::client::VtaClient`])
    /// marks the whole session closed. The [`LeakGuard`] reads it on the last
    /// drop.
    shutdown: Arc<AtomicBool>,
    /// Whether replies are reaching this session: every request/reply on it
    /// records a reply or a reply timeout here. Shared by clones — the receive
    /// leg is this session's mediator inbox, whichever clone sent — and by the
    /// [`crate::client::VtaClient`] built on it, whose TSP leg counts into the
    /// same leg. See [`receive_health`](Self::receive_health).
    pub(crate) receive_leg: Arc<crate::client::ReceiveLeg>,
    /// Fires a warning iff the last owner drops without `shutdown()`. `Arc`, so
    /// its [`Drop`] runs exactly once — when the truly-last session clone is
    /// dropped, which is when the live connection actually goes away.
    _leak_guard: Arc<LeakGuard>,
}

/// Drop-time leak detector for a [`DIDCommSession`]. Held behind an `Arc` so it
/// fires once, on the final drop. If `shutdown()` was never called it logs a
/// loud warning — turning a silent "leaked reconnecting session" into an
/// immediate signal in the logs.
struct LeakGuard {
    shutdown: Arc<AtomicBool>,
    client_did: String,
    vta_did: String,
}

impl LeakGuard {
    /// `true` iff the session was dropped without `shutdown()` having been
    /// called — i.e. a leaked, still-reconnecting session.
    fn leaked(&self) -> bool {
        !self.shutdown.load(Ordering::Acquire)
    }
}

impl Drop for LeakGuard {
    fn drop(&mut self) {
        // `!panicking()` avoids a double-panic abort if we're already unwinding.
        if self.leaked() && !std::thread::panicking() {
            warn!(
                client_did = %self.client_did,
                vta_did = %self.vta_did,
                "DIDComm session dropped without shutdown() — a live, auto-reconnecting \
                 session leaked. Two sessions for the same DID fight on the mediator and \
                 round-trips time out. Call `client.shutdown().await`, or use \
                 `VtaClient::with_didcomm`."
            );
            debug_assert!(
                false,
                "DIDComm session for `{}` dropped without shutdown() — call \
                 shutdown().await or use VtaClient::with_didcomm",
                self.client_did
            );
        }
    }
}

/// The **TSP leg** of a [`DIDCommSession`] — Trust-Task traffic over TSP on the
/// session's *existing* mediator connection.
///
/// # Why this lives on the DIDComm session
///
/// The mediator permits **one websocket per DID**. A consumer holding a DIDComm
/// session cannot also open a [`TspSession`](crate::session::TspSession) on the
/// same DID against the same mediator — the second socket is rejected with
/// `duplicate-channel` and the two reconnect loops duel. On the reference
/// deployment `#tsp` and `#vta-didcomm` resolve to the *same* mediator, so that
/// is the normal case, not an edge case (#803).
///
/// It does not need a second socket, because neither half of TSP needs one here:
///
/// - **Send** is an HTTP `POST /inbound` to the mediator
///   (`TspOps::send_raw`) — no socket at all.
/// - **Receive** already arrives on the DIDComm socket. The delivery layer's
///   `DidCommTransport` polls `live_stream_next_frame`, which yields **both**
///   protocols off the one pickup socket and tags each `Inbound` with
///   `message.protocol`. A TSP frame carries no DIDComm `thid`, so
///   `MessagingService` routes it to `subscribe()`.
///
/// This mirrors what the VTA itself already does on the server side: it deleted
/// its standalone TSP websocket for exactly this reason and now demuxes TSP off
/// its single delivery-layer socket (`vta-service/src/messaging/service.rs`).
///
/// The leg takes its **own** `subscribe()` receiver. Subscribers are a
/// broadcast, so each one sees every unsolicited frame and ignores what isn't
/// its protocol — the TSP pump cannot eat a DIDComm push, and
/// [`receive_next`](DIDCommSession::receive_next) cannot eat a TSP reply.
#[cfg(feature = "tsp")]
struct TspLeg {
    /// Kept to reach `atm.tsp()` for the outbound seal + route.
    atm: Arc<ATM>,
    /// The profile the TSP keys and mediator endpoint are read from — the same
    /// one the DIDComm transport is bound to.
    profile: Arc<ATMProfile>,
    /// In-flight `request_tsp` waiters + the parking lot for pushes. Shared
    /// implementation with [`TspSession`](crate::session::TspSession).
    demux: crate::tsp_demux::TspDemux,
    /// This leg's own inbound stream. Behind a mutex so whichever task holds it
    /// pumps on behalf of every waiter (leader/followers).
    stream: tokio::sync::Mutex<BoxStream<'static, Inbound>>,
}

/// What one turn at the TSP leg's inbound stream produced.
#[cfg(feature = "tsp")]
enum TspPump {
    /// A frame arrived and went to the request that was waiting for it.
    Delivered,
    /// A frame arrived that no in-flight request wanted.
    Uncorrelated(String),
    /// The slice elapsed with no TSP frame.
    Idle,
}

/// How long one turn at the TSP leg's stream lasts before the holder must
/// release it, bounding lock hand-off latency between concurrent requests.
/// Mirrors `session::PUMP_SLICE`.
#[cfg(feature = "tsp")]
const TSP_PUMP_SLICE: Duration = Duration::from_millis(250);

/// How a [`DIDCommSession`] connects.
///
/// The default is what every connect has always done. Build another with
/// [`ConnectOptions::keep_inbox`] or the setters; the type is
/// `#[non_exhaustive]`, so options can be added without breaking callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectOptions {
    /// Delete every message already queued in the client's mediator inbox
    /// before the session starts (default `true`).
    ///
    /// Right for a CLI that connects per command: what is queued is replies
    /// to an earlier run nobody is waiting for. Wrong for a long-running
    /// session (an agent's `serve`): its inbox legitimately holds messages
    /// sent while it was away (an introduction, a credential grant, a chat, a
    /// room offer) and anything that arrives while it reconnects. With
    /// `false`, nothing is deleted at connect: turning live delivery on makes
    /// the mediator deliver what is queued, so the session's dispatcher
    /// receives it through the same stream as everything after it, and
    /// deletes each message once, as it does any other. A reply to a request
    /// an earlier run made, which no waiter on this session expects, then
    /// arrives as unsolicited inbound (`receive_next`): a receive loop
    /// dispatches by message type and ignores replies it is not waiting for.
    pub flush_inbox: bool,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self { flush_inbox: true }
    }
}

impl ConnectOptions {
    /// Keep the inbox: deliver what is queued rather than deleting it. For a
    /// long-running session.
    #[must_use]
    pub fn keep_inbox() -> Self {
        Self { flush_inbox: false }
    }

    /// Set [`flush_inbox`](Self::flush_inbox).
    #[must_use]
    pub fn with_flush_inbox(mut self, flush: bool) -> Self {
        self.flush_inbox = flush;
        self
    }
}

impl DIDCommSession {
    /// The session's local DID — the one used as the authcrypt
    /// sender on outbound messages. Surfaced so SDK helpers can
    /// pre-check sender == expected DID before sending (the VTA's
    /// `provision-integration` handler enforces sender == VP
    /// holder, for instance).
    pub fn client_did(&self) -> &str {
        &self.client_did
    }

    /// The mediator this session's websocket is connected to.
    ///
    /// Load-bearing for transport selection, not just diagnostics: because the
    /// mediator permits **one websocket per DID**, whether TSP can ride this
    /// session or needs its own connection is decided by comparing this against
    /// the VTA's advertised `#tsp` endpoint. See
    /// [`VtaClient::enable_tsp_trust_tasks`](crate::client::VtaClient::enable_tsp_trust_tasks).
    pub fn mediator_did(&self) -> &str {
        &self.mediator_did
    }

    /// Connect to a VTA via DIDComm through a mediator.
    ///
    /// Opens a **persistent, auto-reconnecting WebSocket** to the mediator for
    /// streaming response delivery (`profile_enable_websocket` below) — without
    /// it the ATM can only REST-poll and may miss responses that arrive after
    /// the initial send returns. Because the mediator enforces one socket per
    /// DID, callers MUST reuse a single session per DID and [`shutdown`] it
    /// rather than connecting per operation; overlapping sessions for the same
    /// DID duel on the mediator and drop in-flight messages (see #302).
    ///
    /// [`shutdown`]: Self::shutdown
    pub async fn connect(
        client_did: &str,
        private_key_multibase: &str,
        vta_did: &str,
        mediator_did: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::connect_with_options(
            client_did,
            private_key_multibase,
            vta_did,
            mediator_did,
            ConnectOptions::default(),
        )
        .await
    }

    /// [`connect`](Self::connect) with [`ConnectOptions`]: for a long-running
    /// session, [`ConnectOptions::keep_inbox`].
    pub async fn connect_with_options(
        client_did: &str,
        private_key_multibase: &str,
        vta_did: &str,
        mediator_did: &str,
        options: ConnectOptions,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // Decode private key and build DIDComm secrets for a `did:key`
        // (Ed25519 signing + X25519 key-agreement derived from it).
        let seed = crate::did_key::decode_private_key_multibase(private_key_multibase)?;
        let secrets = crate::did_key::secrets_from_did_key(client_did, &seed)?;

        // Delegate to the secrets-driven path (signing first, then KA).
        Self::connect_with_secrets_options(
            client_did,
            vec![secrets.signing, secrets.key_agreement],
            vta_did,
            mediator_did,
            options,
        )
        .await
    }

    /// Connect as one identity **on a shared [`SessionHub`]** — the
    /// multi-identity counterpart to [`connect`](Self::connect).
    ///
    /// Same transport behaviour and the same
    /// [`shutdown`](Self::shutdown) contract; the difference is what the session
    /// owns. This one gets its own `ATMProfile` and its own mediator websocket
    /// (the mediator's ceiling is one socket per DID, and that is still
    /// honoured) while sharing the hub's TDK, ATM, secrets resolver, and
    /// background tasks with every sibling identity. `shutdown()` detaches just
    /// this identity and leaves the hub running.
    ///
    /// Fails with [`HubError::AlreadyAttached`] if `client_did` already has a
    /// session on this hub — a second socket for one DID is a duelling socket,
    /// not extra capacity.
    ///
    /// [`HubError::AlreadyAttached`]: crate::session_hub::HubError::AlreadyAttached
    pub async fn connect_on(
        hub: &Arc<SessionHub>,
        client_did: &str,
        private_key_multibase: &str,
        vta_did: &str,
        mediator_did: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::connect_on_with_options(
            hub,
            client_did,
            private_key_multibase,
            vta_did,
            mediator_did,
            ConnectOptions::default(),
        )
        .await
    }

    /// [`connect_on`](Self::connect_on) with [`ConnectOptions`].
    pub async fn connect_on_with_options(
        hub: &Arc<SessionHub>,
        client_did: &str,
        private_key_multibase: &str,
        vta_did: &str,
        mediator_did: &str,
        options: ConnectOptions,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let seed = crate::did_key::decode_private_key_multibase(private_key_multibase)?;
        let secrets = crate::did_key::secrets_from_did_key(client_did, &seed)?;

        Self::connect_with_secrets_on_options(
            hub,
            client_did,
            vec![secrets.signing, secrets.key_agreement],
            vta_did,
            mediator_did,
            options,
        )
        .await
    }

    /// Connect to a VTA via DIDComm using **pre-built** DIDComm secrets.
    ///
    /// Same transport behaviour as [`connect`](Self::connect) — a persistent,
    /// auto-reconnecting WebSocket to the mediator — but the caller supplies
    /// the [`Secret`](affinidi_tdk::secrets_resolver::secrets::Secret)s rather
    /// than deriving them from a `did:key` seed. This is the path for hosted
    /// DIDs (`did:webvh`) whose signing (`#key-0` Ed25519) and key-agreement
    /// (`#key-1` X25519) keys are *independent* and exported as a
    /// [`DidSecretsBundle`](crate::did_secrets::DidSecretsBundle) — build the
    /// secrets with [`crate::did_key::secrets_from_bundle`] and pass them here.
    ///
    /// Secrets are inserted into the resolver in the order given; pass signing
    /// first by convention. Every secret's `id` MUST be a verification-method
    /// id of `client_did` (`{did}#...`) so the mediator/peer can match inbound
    /// JWE recipients against it.
    ///
    /// The same [`shutdown`](Self::shutdown) contract applies — see
    /// [`connect`](Self::connect).
    pub async fn connect_with_secrets(
        client_did: &str,
        secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>,
        vta_did: &str,
        mediator_did: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::connect_with_secrets_options(
            client_did,
            secrets,
            vta_did,
            mediator_did,
            ConnectOptions::default(),
        )
        .await
    }

    /// [`connect_with_secrets`](Self::connect_with_secrets) with
    /// [`ConnectOptions`].
    pub async fn connect_with_secrets_options(
        client_did: &str,
        secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>,
        vta_did: &str,
        mediator_did: &str,
        options: ConnectOptions,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // A private hub for this one identity — the shape this constructor has
        // always had, now expressed in terms of the shared machinery. Its
        // `shutdown()` tears the whole hub down, because nothing else uses it.
        crate::connect_teardown::settle(client_did).await;
        let hub = SessionHub::new().await?;
        let hub_teardown = hub.arm_shutdown(client_did);
        // Stringify before the shutdown await: a `Box<dyn Error>` is not `Send`,
        // and one held across an await makes this whole future non-`Send` —
        // which breaks every caller that `tokio::spawn`s a connect.
        let outcome = Self::attach(
            &hub,
            HubOwnership::Exclusive,
            client_did,
            secrets,
            vta_did,
            mediator_did,
            options,
        )
        .await
        .map_err(|e| e.to_string());

        match outcome {
            Ok(session) => {
                hub_teardown.disarm();
                Ok(session)
            }
            Err(msg) => {
                // The hub owns live background tasks from the moment it exists;
                // a failed connect must not leave them running.
                hub.shutdown().await;
                hub_teardown.disarm();
                Err(msg.into())
            }
        }
    }

    /// Connect with pre-built secrets as one identity **on a shared
    /// [`SessionHub`]** — the bundle-friendly counterpart to
    /// [`connect_on`](Self::connect_on), and the multi-identity counterpart to
    /// [`connect_with_secrets`](Self::connect_with_secrets).
    ///
    /// This is the constructor a multi-tenant front door wants: one hub, one
    /// `connect_with_secrets_on` per tenant DID, one socket each.
    pub async fn connect_with_secrets_on(
        hub: &Arc<SessionHub>,
        client_did: &str,
        secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>,
        vta_did: &str,
        mediator_did: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::connect_with_secrets_on_options(
            hub,
            client_did,
            secrets,
            vta_did,
            mediator_did,
            ConnectOptions::default(),
        )
        .await
    }

    /// [`connect_with_secrets_on`](Self::connect_with_secrets_on) with
    /// [`ConnectOptions`].
    pub async fn connect_with_secrets_on_options(
        hub: &Arc<SessionHub>,
        client_did: &str,
        secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>,
        vta_did: &str,
        mediator_did: &str,
        options: ConnectOptions,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::attach(
            hub,
            HubOwnership::Shared,
            client_did,
            secrets,
            vta_did,
            mediator_did,
            options,
        )
        .await
    }

    /// Attach `client_did` to `hub` and build the session on it.
    ///
    /// Past the attach we own live background tasks: the hub's deletion handler
    /// (shared) and this identity's websocket transport, which reconnects on its
    /// own timer. Dropping the handles does NOT stop them. An abandoned
    /// transport keeps holding — and fighting other sessions for — the
    /// mediator's one-socket-per-DID slot for `client_did`, for the life of the
    /// process.
    ///
    /// So every fallible step past the attach runs inside `finish_connect`, and
    /// a failure detaches the identity here. One place to get right, rather than
    /// one per `?` (a timeout arm that forgot this is exactly how a service that
    /// reconnects on a schedule accumulates duelling ghost sockets). `map_err`
    /// to a `String` before the match: the boxed error is not `Send`, so holding
    /// it across the `detach().await` below would make this whole future
    /// non-`Send` and break callers that `tokio::spawn` a connect.
    async fn attach(
        hub: &Arc<SessionHub>,
        ownership: HubOwnership,
        client_did: &str,
        secrets: Vec<affinidi_tdk::secrets_resolver::secrets::Secret>,
        vta_did: &str,
        mediator_did: &str,
        options: ConnectOptions,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let identity = Arc::new(hub.attach(client_did, secrets, mediator_did).await?);
        // Every await in `finish_connect` is a point the caller may cancel at,
        // the websocket transport's start among them, and that transport
        // reconnects on its own until it is stopped: detach if dropped before
        // the session is handed over (see `connect_teardown`).
        let teardown = identity.arm_teardown();

        let outcome = Self::finish_connect(hub, &identity, ownership, vta_did, options)
            .await
            .map_err(|e| e.to_string());

        match outcome {
            Ok(session) => {
                teardown.disarm();
                Ok(session)
            }
            Err(msg) => {
                identity.detach().await;
                teardown.disarm();
                Err(msg.into())
            }
        }
    }

    /// Fallible tail of the connect path: everything that needs an attached
    /// identity. Split out so a single error path can detach it — see
    /// [`attach`](Self::attach).
    async fn finish_connect(
        hub: &Arc<SessionHub>,
        identity: &Arc<AttachedIdentity>,
        ownership: HubOwnership,
        vta_did: &str,
        options: ConnectOptions,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let atm = hub.atm();
        let profile = &identity.profile;
        let client_did = identity.did.as_str();
        let mediator_did = profile
            .dids()
            .map(|(_, mediator)| mediator.to_string())
            .map_err(|e| format!("attached profile has no mediator: {e}"))?;
        let mediator_did = mediator_did.as_str();

        // Flush stale messages from the inbox (accumulated between CLI runs),
        // unless the caller keeps them (`ConnectOptions::flush_inbox`): a
        // long-running session receives them on the live stream instead.
        if options.flush_inbox {
            use affinidi_tdk::messaging::messages::Folder;
            match tokio::time::timeout(
                MEDIATOR_OP_TIMEOUT,
                atm.list_messages(profile, Folder::Inbox),
            )
            .await
            {
                Ok(Ok(messages)) if !messages.is_empty() => {
                    let ids: Vec<String> = messages.iter().map(|m| m.msg_id.clone()).collect();
                    info!(
                        count = ids.len(),
                        "flushing stale queued messages from inbox"
                    );
                    let delete_req = affinidi_tdk::messaging::messages::DeleteMessageRequest {
                        message_ids: ids,
                    };
                    match tokio::time::timeout(
                        MEDIATOR_OP_TIMEOUT,
                        atm.delete_messages_direct(profile, &delete_req),
                    )
                    .await
                    {
                        Ok(Ok(resp)) => {
                            debug!(
                                deleted = resp.success.len(),
                                errors = resp.errors.len(),
                                "inbox flushed"
                            );
                        }
                        Ok(Err(e)) => warn!("failed to flush stale messages (non-fatal): {e}"),
                        Err(_) => warn!(
                            "timeout flushing stale messages after {}s (non-fatal)",
                            MEDIATOR_OP_TIMEOUT.as_secs()
                        ),
                    }
                }
                Ok(Ok(_)) => {} // Empty inbox
                Ok(Err(e)) => warn!("could not list inbox (non-fatal): {e}"),
                Err(_) => warn!(
                    "timeout listing inbox after {}s (non-fatal)",
                    MEDIATOR_OP_TIMEOUT.as_secs()
                ),
            }
        }

        // Enable WebSocket for streaming message delivery from mediator.
        // Without this, the ATM can only poll via REST and may miss responses
        // that arrive after the initial send_message call returns.
        match tokio::time::timeout(MEDIATOR_OP_TIMEOUT, atm.profile_enable_websocket(profile)).await
        {
            Ok(res) => res?,
            Err(_) => {
                return Err(format!(
                    "timeout enabling WebSocket to mediator after {}s — \
                     mediator may be unreachable",
                    MEDIATOR_OP_TIMEOUT.as_secs()
                )
                .into());
            }
        }

        #[cfg(test)]
        crate::session_hub::tests::pause_point(
            crate::session_hub::tests::Pause::Enabled,
            client_did,
        )
        .await;
        // A hub shut down since the attach may have detached the identity
        // before this transport existed; stop it rather than leave it running.
        hub.refuse_if_shut(identity).await?;

        // Set this client's ACL on the mediator to accept all message types.
        // `set_client_acl_on_connection` is itself fire-and-forget (it spawns a
        // background task and returns immediately), so no extra spawn here — the
        // connect path is not blocked on the mediator round-trip. Only compiled-in
        // when the `acl-setup` feature is enabled (requires `session` +
        // `trust-tasks-rs`). PNM enables `acl-setup`; SDK consumers that omit it
        // are unaffected.
        #[cfg(feature = "acl-setup")]
        crate::acl_setup::set_client_acl_on_connection(
            atm,
            client_did,
            mediator_did,
            "didcomm-session",
            "pnm",
        )
        .await;

        // Build the reliable-messaging delivery layer over the mediator
        // websocket, mirroring `vta-service`/`vtc-service`'s `build_messaging`:
        // wrap the (now websocket-enabled) ATM + profile in a `DidCommTransport`,
        // back an ephemeral in-memory outbox (the client is short-lived — no
        // durability needed), and start the merged inbound dispatcher via
        // `MessagingService::with_receipts`. The dispatcher is what demuxes
        // replies to `request` waiters and unsolicited pushes to `subscribe`,
        // deleting each message from the mediator exactly once (the F5 fix),
        // and it receipts a push that asks for one — a VTA's consent request,
        // a VTC's credential — so its sender's outbox settles `Delivered`
        // across mediators (VTI-TRN-061).
        let transport: Arc<dyn MessageTransport> = Arc::new(
            DidCommTransport::new((**atm).clone(), profile.clone())
                .await
                .map_err(|e| format!("bind DidComm transport: {e}"))?,
        );
        let outbox: Arc<dyn OutboxStore> = Arc::new(InMemoryOutboxStore::new());
        let service = Arc::new(MessagingService::with_receipts(
            transport,
            outbox,
            Arc::new(affinidi_tdk::messaging::delivery::AtmReceiptPacker::new(
                (**atm).clone(),
                profile.clone(),
            )),
        ));
        // ONE persistent subscriber for `receive_next` — a per-call `subscribe()`
        // would miss anything delivered before it started.
        let subscriber = Arc::new(tokio::sync::Mutex::new(service.subscribe()));

        // The TSP leg rides this same socket — see `TspLeg`. Built here rather
        // than on demand so enabling TSP for the Trust-Task surface later never
        // has to reconnect (and so it can never be tempted to open a second
        // socket for this DID). Its cost is one more broadcast receiver.
        #[cfg(feature = "tsp")]
        let tsp = Arc::new(TspLeg {
            atm: Arc::clone(atm),
            profile: Arc::clone(profile),
            demux: crate::tsp_demux::TspDemux::new(),
            stream: tokio::sync::Mutex::new(service.subscribe()),
        });

        debug!("DIDComm session connected via mediator {mediator_did} (delivery-layer mode)");

        let shutdown = Arc::new(AtomicBool::new(false));
        let leak_guard = Arc::new(LeakGuard {
            shutdown: Arc::clone(&shutdown),
            client_did: client_did.to_string(),
            vta_did: vta_did.to_string(),
        });
        Ok(Self {
            service,
            atm: Arc::clone(atm),
            identity: Arc::clone(identity),
            ownership,
            subscriber,
            #[cfg(feature = "tsp")]
            tsp,
            mediator_did: mediator_did.to_string(),
            client_did: client_did.to_string(),
            vta_did: vta_did.to_string(),
            shutdown,
            receive_leg: Arc::default(),
            _leak_guard: leak_guard,
        })
    }

    /// Seal a cleartext JSON value as a `didcomm-authcrypt` JWE addressed to
    /// the VTA — the `sealedSecret` shape `vault/upsert/0.1` expects.
    ///
    /// `body` is the cleartext `VaultSecret` document. The VTA unpacks the JWE,
    /// cross-checks the authcrypt sender DID against the authenticated caller,
    /// and deserialises the body as a `VaultSecret`
    /// (`operations::vault::upsert::unseal_secret`). Authcrypt with the session's
    /// own keys, so the sender is provably this client's DID. The message `type`
    /// is informational — the VTA reads only `from` + `body`.
    pub(crate) async fn seal_to_vta(&self, body: serde_json::Value) -> Result<String, VtaError> {
        const VAULT_SECRET_TYPE: &str =
            "https://trusttasks.org/spec/vault/_shared/0.1/vault-secret";
        let msg_id = uuid::Uuid::new_v4().to_string();
        let msg = Message::build(msg_id, VAULT_SECRET_TYPE.to_string(), body)
            .from(self.client_did.clone())
            .to(self.vta_did.clone())
            .finalize();
        let (packed, _) = self
            .atm
            .pack_encrypted(
                &msg,
                &self.vta_did,
                Some(&self.client_did),
                Some(&self.client_did),
            )
            .await
            .map_err(|e| VtaError::DidcommTransport(format!("failed to seal vault secret: {e}")))?;
        Ok(packed)
    }

    /// Open a `didcomm-authcrypt` JWE the VTA sealed to this client (the
    /// `sealedSecret` / `sealedSessionBlob` returned by `vault/release` and
    /// `vault/proxy-login`), recovering the cleartext body.
    ///
    /// The sealed payload must be authcrypted **by the VTA**: its authcrypt
    /// sender key id must be bound to the key the key agreement used
    /// ([`authcrypt_sender_kid`]), be the key the unpack reports, and belong to
    /// this session's VTA DID, which the plaintext `from` must also name.
    pub(crate) async fn open_from_vta(&self, jwe: &str) -> Result<serde_json::Value, VtaError> {
        let refuse =
            |why: String| VtaError::DidcommTransport(format!("sealed secret refused: {why}"));
        let skid = authcrypt_sender_kid(jwe).map_err(refuse)?;
        let (msg, meta) = self.atm.unpack(jwe).await.map_err(|e| {
            VtaError::DidcommTransport(format!("failed to open sealed secret: {e}"))
        })?;
        let base = |d: &str| d.split('#').next().unwrap_or(d).to_string();
        if !(meta.encrypted && meta.authenticated)
            || meta.encrypted_from_kid.as_deref() != Some(skid.as_str())
        {
            return Err(refuse("not authcrypted by the key its header names".into()));
        }
        if base(&skid) != self.vta_did {
            return Err(refuse(format!(
                "sealed by {} rather than this session's VTA {}",
                base(&skid),
                self.vta_did
            )));
        }
        if msg.from.as_deref().map(base).as_deref() != Some(self.vta_did.as_str()) {
            return Err(refuse("its `from` is not this session's VTA".into()));
        }
        Ok(msg.body)
    }

    /// Pack `body` as an authcrypt DIDComm message of `msg_type` from this
    /// session to `recipient_did` and return the packed JWE string.
    ///
    /// Pack-only: the actual send/forward is done by the delivery layer
    /// ([`MessagingService::send`] / [`MessagingService::request`]), whose
    /// [`DidCommTransport`] wraps the message in a `routing/2.0/forward`
    /// envelope through the mediator internally — so there is no
    /// `forward_and_send_message` call here anymore. Strict mediators
    /// (`local_direct_delivery_allowed: false`) still get a forward-wrapped
    /// message because the transport always routes via the mediator.
    ///
    /// Shared by [`send_and_wait`](Self::send_and_wait) (which then awaits the
    /// reply the dispatcher demuxes to it by `thid`) and
    /// [`send_one_way`](Self::send_one_way) (which fires and forgets).
    ///
    /// [`MessagingService::send`]: affinidi_messaging_delivery::MessagingService::send
    /// [`MessagingService::request`]: affinidi_messaging_delivery::MessagingService::request
    async fn pack_message(
        &self,
        recipient_did: &str,
        msg_id: &str,
        msg_type: &str,
        body: serde_json::Value,
    ) -> Result<String, VtaError> {
        let msg = Message::build(msg_id.to_string(), msg_type.to_string(), body)
            .from(self.client_did.clone())
            .to(recipient_did.to_string())
            .finalize();

        // Pack encrypted (signed + encrypted to recipient)
        let (packed, _) = self
            .atm
            .pack_encrypted(
                &msg,
                recipient_did,
                Some(&self.client_did),
                Some(&self.client_did),
            )
            .await
            .map_err(|e| VtaError::DidcommTransport(format!("failed to pack message: {e}")))?;

        debug!(msg_type, msg_id, recipient_did, "packed DIDComm message");
        Ok(packed)
    }

    /// Send a one-way (fire-and-forget) DIDComm message to `recipient_did` and
    /// return as soon as the mediator accepts it — **no** response is awaited.
    ///
    /// This is the unsolicited-send counterpart to
    /// [`receive_next`](Self::receive_next): the message is authcrypt-packed
    /// with this session's own keys (so the recipient unpacks a
    /// cryptographically-authenticated sender DID) and forwarded via the
    /// mediator, exactly as [`send_and_wait`](Self::send_and_wait) does, minus
    /// the response wait and minus the trust-task envelope. Because it never
    /// touches the inbound live stream it is safe to call concurrently with a
    /// `receive_next` loop (e.g. an async peer-to-peer data plane). See
    /// issue #502.
    pub async fn send_one_way(
        &self,
        recipient_did: &str,
        msg_type: &str,
        body: serde_json::Value,
    ) -> Result<(), VtaError> {
        let msg_id = uuid::Uuid::new_v4().to_string();
        let packed = self
            .pack_message(recipient_did, &msg_id, msg_type, body)
            .await?;
        // `BestEffort`: one truthful hop send — `Err` if the frame wasn't
        // transmitted (no silent `Ok` for a dropped frame, per R1.1).
        self.service
            .send(recipient_did, packed.into_bytes(), Delivery::BestEffort)
            .await
            .map_err(|e| VtaError::DidcommTransport(format!("failed to send message: {e}")))?;
        Ok(())
    }

    /// Whether replies are reaching this session — see
    /// [`ReceiveLegHealth`](crate::client::ReceiveLegHealth). Counts every
    /// request/reply on this session (and its clones); a
    /// [`VtaClient`](crate::client::VtaClient) built on it reports the same
    /// leg from [`receive_health`](crate::client::VtaClient::receive_health).
    pub fn receive_health(&self) -> crate::client::ReceiveLegHealth {
        self.receive_leg.snapshot()
    }

    /// Send a DIDComm message and wait for a matching response.
    ///
    /// Packs the message, sends it to the mediator, then uses the WebSocket
    /// live stream to wait for the response. This handles asynchronous
    /// processing where the VTA takes time to respond.
    ///
    /// Problem-report responses are decoded into typed [`VtaError`] variants
    /// based on their `e.p.msg.*` code so DIDComm and REST surface the same
    /// error taxonomy (conflict, not-found, auth, validation, server).
    pub async fn send_and_wait<T: serde::de::DeserializeOwned>(
        &self,
        msg_type: &str,
        body: serde_json::Value,
        expected_result_type: &str,
        timeout_secs: u64,
    ) -> Result<T, VtaError> {
        self.send_and_wait_accepting(
            msg_type,
            body,
            |typ, _| typ == expected_result_type,
            expected_result_type,
            timeout_secs,
        )
        .await
    }

    /// Send a Trust Task document in the DIDComm binding envelope and wait for
    /// its reply document.
    ///
    /// The binding (§5) carries the reply in the envelope type, and the VTA
    /// does. A VTC still types its reply as the reply document itself (the
    /// document's `type`, either `<request type>#response` or a
    /// `trust-task-error`), because a deployed consumer keys on that. Both are
    /// accepted: the reply is thread-correlated and authcrypt-authenticated
    /// either way, and a message typed as a document must *be* that document —
    /// its body's `type` equal to the message type — answering this request.
    pub async fn send_and_wait_trust_task(
        &self,
        envelope_type: &str,
        document: serde_json::Value,
        timeout_secs: u64,
    ) -> Result<serde_json::Value, VtaError> {
        let request_type = document
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_string();
        let response_type = format!("{request_type}#response");
        self.send_and_wait_accepting(
            envelope_type,
            document,
            |typ, body| {
                typ == envelope_type
                    || ((typ == response_type
                        || typ.starts_with("https://trusttasks.org/spec/trust-task-error/"))
                        && body.get("type").and_then(serde_json::Value::as_str) == Some(typ))
            },
            envelope_type,
            timeout_secs,
        )
        .await
    }

    async fn send_and_wait_accepting<T: serde::de::DeserializeOwned>(
        &self,
        msg_type: &str,
        body: serde_json::Value,
        accept: impl Fn(&str, &serde_json::Value) -> bool,
        expected_result_type: &str,
        timeout_secs: u64,
    ) -> Result<T, VtaError> {
        let msg_id = uuid::Uuid::new_v4().to_string();
        // Pack the message; the delivery layer sends it (forward-wrapped via the
        // mediator) and awaits the reply the dispatcher demuxes to THIS waiter by
        // `thid == msg_id`. Concurrent `send_and_wait`s each register their own
        // waiter, so a peer request's reply can no longer be stolen (F5 fix).
        let packed = self
            .pack_message(&self.vta_did, &msg_id, msg_type, body)
            .await?;

        let received = match self
            .service
            .request(
                &self.vta_did,
                packed.into_bytes(),
                &msg_id,
                Duration::from_secs(timeout_secs),
            )
            .await
        {
            // Any reply — a result, a problem report, even one of the wrong
            // type — came back through the inbox: the receive leg works.
            Ok(received) => {
                self.receive_leg.record_reply();
                received
            }
            // Sent, and nothing came back in time. Counted, not acted on:
            // DIDComm has no re-form/resend to stop, so the error stays the
            // timeout it was.
            Err(e) if e.to_string().contains("timed out") => {
                let consecutive_timeouts = self.receive_leg.record_timeout();
                if consecutive_timeouts == crate::client::REPLY_TIMEOUT_BREAKER {
                    warn!(
                        consecutive_timeouts,
                        vta_did = %self.vta_did,
                        "replies from the VTA are not reaching this DIDComm session; its \
                         mediator inbox is not being collected — rebuild the session"
                    );
                }
                // Preserve the exact timeout message callers/tests match on today.
                return Err(VtaError::DidcommTransport(
                    crate::error::DIDCOMM_REPLY_TIMEOUT.into(),
                ));
            }
            // A send or pickup failure says nothing about the receive leg.
            Err(e) => {
                return Err(VtaError::DidcommTransport(format!(
                    "message pickup error: {e}"
                )));
            }
        };

        // `payload` is the full plaintext DIDComm `Message` JSON.
        let response_msg: Message =
            serde_json::from_slice(&received.payload).map_err(VtaError::from)?;

        debug!(response_type = %response_msg.typ, "received DIDComm response");

        // Check for problem report — map the `e.p.msg.*` code to the
        // matching VtaError variant so callers can `match` on the same
        // error shapes they get from REST (see `VtaError::from_http`).
        if response_msg.typ == PROBLEM_REPORT_TYPE || response_msg.typ.contains("problem-report") {
            let code = response_msg
                .body
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let comment = response_msg
                .body
                .get("comment")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            return Err(VtaError::from_problem_report(code, comment));
        }

        // Verify expected type
        if !accept(&response_msg.typ, &response_msg.body) {
            return Err(VtaError::Protocol(format!(
                "unexpected response type: expected {expected_result_type}, got {}",
                response_msg.typ
            )));
        }

        // Deserialize response body
        serde_json::from_value(response_msg.body).map_err(VtaError::from)
    }

    /// Receive the next **unsolicited** inbound DIDComm message — e.g. an
    /// `auth/step-up/approve-request/0.5` the VTA pushed to this holder via the
    /// mediator. Polls the mediator's live stream for up to `timeout_secs`;
    /// returns `Ok(None)` if nothing arrived in time.
    ///
    /// Unlike [`Self::send_and_wait`], this is not bound to a thread id — it
    /// surfaces whatever the mediator delivers next. The returned string is the
    /// **unpacked** DIDComm message as JSON (`{ id, type, body, from, … }`);
    /// ATM has already decrypted it under the holder key, so the caller works
    /// with plaintext (the application Trust Task rides in `body`).
    ///
    /// Its `from` is the plaintext header and is **not** authenticated: do not
    /// authorise on it. Establish who composed the document from its own Data
    /// Integrity proof ([`crate::agent_session::InboundMessage::verify`]).
    pub async fn receive_next(&self, timeout_secs: u64) -> Result<Option<String>, VtaError> {
        // Pull from the ONE persistent subscriber. This no longer competes with
        // `send_and_wait`: the dispatcher already routed any thread-correlated
        // reply to its `request` waiter, so this stream carries only unsolicited
        // inbound. The lock serialises concurrent `receive_next` calls on the
        // same session (each message goes to exactly one caller).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
        let mut stream = self.subscriber.lock().await;
        // The only `continue` in this loop is the TSP-frame skip below, which is
        // `#[cfg(feature = "tsp")]`. Without that feature every arm returns, so
        // clippy sees a loop that runs exactly once and fires `never_loop`. That
        // is accurate but not actionable: the iteration exists to re-poll after
        // skipping a frame that only exists in the `tsp` build. Allowed only in
        // the configuration where the `continue` is compiled out, so a genuine
        // never-looping regression still fails the `tsp` build.
        #[cfg_attr(not(feature = "tsp"), allow(clippy::never_loop))]
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            match tokio::time::timeout(remaining, stream.next()).await {
                Ok(Some(inbound)) => {
                    // The mediator multiplexes DIDComm and TSP onto one socket, so
                    // this stream carries both. A TSP frame's payload is a bare
                    // Trust-Task document, NOT a DIDComm `Message` — parsing it as
                    // one is a hard error, which would turn an inbound TSP frame
                    // into a failure of the DIDComm inbox that received it. Skip it
                    // here; the TSP leg has its own subscriber and its own copy of
                    // this frame (see `TspLeg`), so nothing is lost.
                    #[cfg(feature = "tsp")]
                    if inbound.message.protocol == affinidi_messaging_core::Protocol::TSP {
                        debug!(
                            "skipping an inbound TSP frame on the DIDComm inbox (the TSP leg has it)"
                        );
                        continue;
                    }
                    // `payload` is the full plaintext DIDComm `Message` JSON;
                    // re-serialise it to preserve the `{ id, type, body, from, … }`
                    // shape callers (`InboundMessage::parse`) expect.
                    let msg: Message =
                        serde_json::from_slice(&inbound.message.payload).map_err(VtaError::from)?;
                    debug!(msg_type = %msg.typ, "received inbound DIDComm message");
                    let json = serde_json::to_string(&msg).map_err(VtaError::from)?;
                    return Ok(Some(json));
                }
                // Stream ended — nothing more will EVER arrive on this session.
                //
                // Distinguish the two ways that happens, because they need opposite
                // reactions from the caller:
                //   * we called `shutdown()` — expected teardown, report idle;
                //   * anything else (mediator dropped us, delivery layer died) — the
                //     session is dead and must be rebuilt.
                //
                // Reporting the second as `Ok(None)` made a dead session look like a
                // quiet one: a polling loop would treat "stream ended" as "nothing
                // yet", call again, get the same answer instantly, and spin at full
                // tilt forever without reconnecting. `Err` is what makes the
                // supervisor reconnect instead.
                Ok(None) => {
                    return if self.shutdown.load(Ordering::Acquire) {
                        Ok(None)
                    } else {
                        Err(VtaError::DidcommTransport(
                            "mediator inbound stream ended — session is no longer live".into(),
                        ))
                    };
                }
                // Poll window elapsed with nothing — the ordinary idle case.
                Err(_) => return Ok(None),
            }
        }
    }

    /// Gracefully shut down the DIDComm session — **required** for every
    /// session (see the type-level docs). Marks the session closed (so the
    /// drop-time leak check stays quiet) and tears down the mediator
    /// connection. Idempotent and safe to call on any clone.
    ///
    /// # What actually stops the socket
    ///
    /// Detaching the identity from the hub is what ends the websocket transport
    /// task: `profile_remove` sends it `Stop`. Nothing else can — the task
    /// transitively owns the only `Sender` for its own command channel, so the
    /// channel never closes on its own, and `ATM::graceful_shutdown` only
    /// reaches profiles that were *registered* with the ATM. Before #830 no
    /// session in this SDK registered one, so `shutdown()` stopped the deletion
    /// handler and left a reconnecting socket behind for the life of the
    /// process.
    /// Provision this session's own mediator ACL over its **live**
    /// socket, awaiting the result.
    ///
    /// The connect-time hook ([`crate::acl_setup::set_client_acl_on_connection`])
    /// is fire-and-forget and builds a second profile for the same DID; this
    /// reuses the profile already attached here, so nothing contends for the
    /// DID's one-socket-per-DID slot at the mediator. Best-effort: errors are
    /// logged inside, not returned. No-op unless `acl-setup` is enabled.
    pub async fn provision_client_acl(&self, client_name: &str) {
        #[cfg(feature = "acl-setup")]
        crate::acl_setup::set_client_acl_with_profile(
            &self.atm,
            &self.identity.profile,
            &self.identity.did,
            "didcomm-session",
            client_name,
        )
        .await;
        #[cfg(not(feature = "acl-setup"))]
        let _ = client_name;
    }

    ///
    /// On a shared hub the detach is the whole teardown: siblings keep running.
    /// On a hub this session built for itself, the hub is torn down too.
    pub async fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        // Drop every TSP waiter first so an in-flight `request_tsp` fails fast
        // with "session shut down" rather than blocking until its own deadline
        // on a connection that is about to disappear.
        #[cfg(feature = "tsp")]
        self.tsp.demux.clear().await;

        // Stop reading before the socket goes. The delivery layer's forwarder
        // polls this profile's inbound stream; removing the profile under it
        // makes the messaging SDK warn twice ("WebSocket channel not set",
        // "inbound stream ending") on every orderly shutdown, which reads as a
        // fault in the host's log (a registry's or mediator's boot-time
        // `integration::startup`, for one). Removing the transport aborts the
        // forwarder first. Idempotent, like the detach below.
        self.service.remove_transport("default");

        // Stop *this* identity's socket and evict its keys. Idempotent, so
        // calling `shutdown()` on several clones is safe.
        self.identity.detach().await;

        if self.ownership == HubOwnership::Exclusive {
            // Nobody else is on this hub — stop its background tasks too.
            self.identity.hub.shutdown().await;
        }
    }

    /// Whether this session's mediator websocket is up **right now**.
    ///
    /// A live signal, not a boot-time latch (R6.2): it reads the transport's
    /// `ConnState` watch, which flips to `Disconnected` on every socket drop and
    /// back on every reconnect, and reports `false` once the transport is gone
    /// (after [`shutdown`](Self::shutdown), or if it was never started).
    ///
    /// Being `false` here does not mean the session is dead — the transport
    /// reconnects on its own timer — so treat it as a health signal, not a
    /// reason to rebuild the session. `false` *after* `shutdown()` is the
    /// contract: it is how a caller can confirm the socket really stopped.
    pub async fn is_connected(&self) -> bool {
        match self.identity.profile.connection_state().await {
            Some(state) => *state.borrow() == affinidi_messaging_core::ConnState::Connected,
            // No transport at all — never started, or stopped by `shutdown()`.
            None => false,
        }
    }

    /// The hub this session runs on.
    ///
    /// Useful for a consumer that took a session from a helper and wants to add
    /// a second identity beside it rather than build a second ATM. Note the
    /// ownership contract: if this session created the hub
    /// ([`connect`](Self::connect) and friends), its `shutdown()` takes the hub
    /// down with it, so anything else attached there dies too. Sessions meant to
    /// be siblings should all be built with the `*_on` constructors from a hub
    /// the caller owns.
    pub fn hub(&self) -> &Arc<SessionHub> {
        &self.identity.hub
    }
}

// ── TSP leg ─────────────────────────────────────────────────────────
//
// Trust-Task traffic over TSP on this session's existing mediator connection.
// See `TspLeg` for why it is here and not in a session of its own.

#[cfg(feature = "tsp")]
impl DIDCommSession {
    /// Send an already-built Trust-Task document to `recipient_did` over TSP,
    /// routed through this session's mediator. Fire-and-forget: any reply
    /// arrives on [`receive_next_tsp`](Self::receive_next_tsp) (or is
    /// correlated by [`request_tsp`](Self::request_tsp) if one is waiting).
    ///
    /// `body` is the serialized Trust-Task document. It goes on the wire inside
    /// the TSP **binding envelope** ([`crate::tsp_binding`]) — that wrapper is
    /// how a TSP payload says "this is a Trust Task", since TSP has neither a
    /// message `type` nor a request path to say it with. Callers pass the
    /// document; carriage is this layer's business and is applied in exactly one
    /// place.
    ///
    /// **Opens no socket.** The send is an HTTP `POST /inbound` to the mediator,
    /// so it never touches the websocket and is safe to call while a
    /// `receive_next` / `receive_next_tsp` is blocked.
    ///
    /// The sender is proven by TSP itself, so the VTA derives authorization from
    /// the sealed `sender_vid` (intrinsic-sender auth) — no bearer token and no
    /// holder proof in the document.
    /// Form a TSP relationship with `recipient_did` on this session's TSP leg.
    ///
    /// **Required before any application message under Rev 3 §7.2.2**: an
    /// endpoint *drops* an application message from a VID it holds no
    /// relationship with — drops, not refuses, so the sender sees only a
    /// timeout and nothing explains it.
    ///
    /// Nothing to await. The peer records the invite on arrival, and a recorded
    /// relationship already admits application messages
    /// (`admits_application_message` is true for any state but `None`, because
    /// §3.6 lets a sender pack user data alongside its invite), so traffic
    /// flows without waiting for an accept.
    ///
    /// The invite is a **direct** control message even though everything else
    /// this session sends is routed — "routed" names the reply path an invite
    /// advertises (§7.2.4), not the carriage of the invite itself. A mediator
    /// that refuses direct delivery answers `e.p.direct_delivery.denied`.
    ///
    /// Idempotent. `SendInvite` is a valid transition only from
    /// `RelationshipState::None`, so re-inviting a peer this session already
    /// holds a relationship with would be an `InvalidTransition` rather than a
    /// no-op — see [`TspSession::relate`](crate::session::TspSession::relate)
    /// for why that bites a consumer with a durable relationship store and not
    /// the default in-memory one.
    pub async fn relate_tsp(&self, recipient_did: &str) -> Result<(), VtaError> {
        let tsp = self.tsp.atm.tsp();

        let state = tsp
            .relationship_state(&self.tsp.profile, recipient_did)
            .await
            .map_err(|e| {
                VtaError::TspTransport(format!("could not read the TSP relationship state: {e}"))
            })?;
        if state.admits_application_message() {
            return Ok(());
        }

        tsp.form_relationship(&self.tsp.profile, recipient_did)
            .await
            .map(|_| ())
            .map_err(|e| crate::error::tsp_relate_error(recipient_did, &e))
    }

    /// Force-re-form the TSP relationship after a reply-timeout that may be a
    /// §7.2.2 silent drop: reset the local half to `None` (clearing thread
    /// digests), then re-invite. [`relate_tsp`](Self::relate_tsp) short-circuits
    /// when the local state already admits, so a stale `Bidirectional` the peer
    /// has since forgotten would never re-invite without this reset —
    /// `SendInvite` is a valid transition only from `None`.
    ///
    /// Safe against a false positive: if the peer *did* keep the relationship,
    /// the fresh invite arrives over its live one and the D2 reconcile
    /// transition has it re-accept rather than error. Design note
    /// `tsp-relationship-recovery.md`, D4.
    pub async fn force_relate_tsp(&self, recipient_did: &str) -> Result<(), VtaError> {
        self.tsp
            .atm
            .tsp()
            .reset_relationship(&self.tsp.profile, recipient_did)
            .await
            .map_err(|e| {
                VtaError::TspTransport(format!("could not reset the TSP relationship: {e}"))
            })?;
        self.relate_tsp(recipient_did).await
    }

    pub async fn send_tsp_document(
        &self,
        recipient_did: &str,
        body: &[u8],
    ) -> Result<(), VtaError> {
        let framed = crate::tsp_binding::wrap_envelope(body);
        self.tsp
            .atm
            .tsp()
            .send_routed(
                &self.tsp.profile,
                &[self.mediator_did.clone(), recipient_did.to_string()],
                &framed,
            )
            .await
            .map_err(|e| VtaError::TspTransport(format!("TSP send failed: {e}")))
    }

    /// Send `document` to `recipient_did` over TSP and wait for **its** reply.
    ///
    /// The TSP counterpart of [`send_and_wait`](Self::send_and_wait), with the
    /// same properties as [`TspSession::request`](crate::session::TspSession::request):
    ///
    /// - **Correlated, never "first frame that parses".** Replies are matched by
    ///   `crate::tsp_demux::correlates` — `threadId`, falling back to an echoed
    ///   `nonce`. The mediator inbox is durable and flushes on connect, so an
    ///   uncorrelated read can hand back a reply from a *previous process run*.
    /// - **Only from `recipient_did`.** A document counts as the reply only
    ///   when its TSP-proven sender is the party the request was sent to, as
    ///   for a DIDComm reply ([`send_and_wait`](Self::send_and_wait)). A
    ///   matching document from anyone else is treated as unsolicited.
    /// - **Concurrent.** Several requests may be in flight; whichever holds the
    ///   stream pumps for all of them.
    /// - **Pushes survive.** A frame matching no in-flight request is parked for
    ///   [`receive_next_tsp`](Self::receive_next_tsp), not discarded.
    /// - **Finite.** Every wait is bounded by `timeout` (R1.2).
    ///
    /// Errors are `String`-flattened internally on purpose: a `Box<dyn Error>`
    /// is not `Send`, and one held across an await would make this future — and
    /// every caller of it, up to `VtaClient::dispatch_trust_task` — `!Send`.
    pub async fn request_tsp(
        &self,
        recipient_did: &str,
        document: &[u8],
        timeout: Duration,
    ) -> Result<String, VtaError> {
        let (request_id, nonce) =
            crate::tsp_demux::TspDemux::request_keys(document).map_err(VtaError::TspTransport)?;
        let mut rx = self
            .tsp
            .demux
            .register(request_id.clone(), recipient_did.to_string(), nonce)
            .await;

        // Registered *before* sending: a reply can land while the send is still
        // returning, and a waiter registered afterwards would miss it.
        let sent = self.send_tsp_document(recipient_did, document).await;
        if sent.is_err() {
            self.tsp.demux.deregister(&request_id).await;
        }
        sent?;

        let deadline = tokio::time::Instant::now() + timeout;
        let outcome = self.await_tsp_reply(&request_id, &mut rx, deadline).await;
        // Always deregister — a timed-out or failed request must not leave a
        // waiter behind for the pump to deliver into.
        self.tsp.demux.deregister(&request_id).await;
        outcome.map_err(VtaError::TspTransport)
    }

    /// Wait up to `timeout_secs` for the next **unsolicited** inbound TSP
    /// document — a VTA-pushed `task-consent/request` and the like — returning
    /// the unpacked Trust-Task document as a JSON string.
    ///
    /// The TSP counterpart of [`receive_next`](Self::receive_next). Same three
    /// outcomes, and the same reason they are distinct: `Ok(Some(doc))` is an
    /// application message, `Ok(None)` is idle (poll again), and `Err(_)` means
    /// the connection is gone (reconnect — polling again cannot help).
    pub async fn receive_next_tsp(&self, timeout_secs: u64) -> Result<Option<String>, VtaError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            // A frame an in-flight `request_tsp` read but did not want is ours.
            // Drain that before touching the stream, or a push that already
            // arrived would sit unseen behind a fresh read.
            if let Some(doc) = self.tsp.demux.take_parked().await {
                return Ok(Some(doc));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }

            let mut guard = self.tsp.stream.lock().await;
            // Bounded so the lock is released periodically even while idle —
            // otherwise a long-polling receive would hold it for its whole
            // budget and stall every concurrent `request_tsp`.
            let slice = TSP_PUMP_SLICE.min(remaining);
            let outcome = self
                .tsp_pump_once(&mut guard, slice)
                .await
                .map_err(VtaError::TspTransport)?;
            match outcome {
                // Not addressed to any in-flight request → it is a push, and
                // pushes are what this method is for.
                TspPump::Uncorrelated(doc) => return Ok(Some(doc)),
                TspPump::Delivered | TspPump::Idle => {
                    drop(guard);
                    continue;
                }
            }
        }
    }

    /// Wait for `request_id`'s reply, taking a turn at pumping the stream
    /// whenever it is free.
    ///
    /// Leader/followers, exactly as in
    /// [`TspSession::await_reply`](crate::session::TspSession): whoever holds
    /// the stream reads and demultiplexes for everyone; the rest park on their
    /// oneshot. Contending for the lock in the same `select!` as the oneshot is
    /// what lets a follower take over the moment the leader finishes.
    async fn await_tsp_reply(
        &self,
        request_id: &str,
        rx: &mut tokio::sync::oneshot::Receiver<String>,
        deadline: tokio::time::Instant,
    ) -> Result<String, String> {
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "{} to request '{request_id}'",
                    crate::error::TSP_REPLY_TIMEOUT_PREFIX
                ));
            }

            tokio::select! {
                biased;

                // Someone else's pump already delivered our reply.
                delivered = &mut *rx => {
                    return delivered.map_err(|_| {
                        "TSP session shut down while waiting for a reply".to_string()
                    });
                }

                // We are the leader for as long as we hold this.
                mut guard = self.tsp.stream.lock() => {
                    let slice = TSP_PUMP_SLICE.min(remaining);
                    // Bound before the `match`: a scrutinee temporary lives for
                    // the whole match body, which contains an `.await`.
                    let outcome = self.tsp_pump_once(&mut guard, slice).await?;
                    match outcome {
                        TspPump::Uncorrelated(doc) => {
                            // Not ours and not any other waiter's — park it for
                            // the push consumer instead of dropping it.
                            self.tsp.demux.park(doc).await;
                        }
                        TspPump::Delivered | TspPump::Idle => {}
                    }
                    // Release before looping so a follower can take a turn.
                    drop(guard);
                }

                () = tokio::time::sleep(remaining) => {
                    return Err(format!(
                        "{} to request '{request_id}'",
                        crate::error::TSP_REPLY_TIMEOUT_PREFIX
                    ));
                }
            }
        }
    }

    /// Read at most one TSP frame off the leg's stream within `slice` and route
    /// it: to the waiter it correlates with, or back to the caller as
    /// [`TspPump::Uncorrelated`].
    ///
    /// DIDComm frames on this stream are **skipped, not consumed from anyone** —
    /// this is the leg's own broadcast receiver, so
    /// [`receive_next`](Self::receive_next) still has its own copy of every one
    /// of them.
    ///
    /// `String` errors for the same `Send` reason as
    /// [`request_tsp`](Self::request_tsp).
    async fn tsp_pump_once(
        &self,
        stream: &mut BoxStream<'static, Inbound>,
        slice: Duration,
    ) -> Result<TspPump, String> {
        let until = tokio::time::Instant::now() + slice;
        loop {
            let remaining = until.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(TspPump::Idle);
            }
            let inbound = match tokio::time::timeout(remaining, stream.next()).await {
                Ok(Some(inbound)) => inbound,
                // Stream ended is an ERROR, not "nothing arrived" — asking again
                // can never produce anything. Same reasoning as `receive_next`:
                // conflating them makes a dead session look like a quiet one and
                // a polling loop spins forever instead of reconnecting.
                Ok(None) => {
                    return Err(if self.shutdown.load(Ordering::Acquire) {
                        "TSP leg closed: the session was shut down".to_string()
                    } else {
                        "mediator inbound stream ended — session is no longer live".to_string()
                    });
                }
                Err(_) => return Ok(TspPump::Idle),
            };

            if inbound.message.protocol != affinidi_messaging_core::Protocol::TSP {
                continue; // a DIDComm frame — `receive_next`'s business, not ours
            }
            // Carriage comes off here, so everything past this line works on the
            // document — the mirror of `send_tsp_document` putting it on. A frame
            // that is not our binding is skipped rather than surfaced: this
            // socket also carries the mediator's own management traffic (which
            // speaks the bare document — see `tsp_binding`) and TSP control
            // frames, so "not an envelope" means "not addressed to this layer",
            // not "malformed".
            let document = match crate::tsp_binding::open_envelope(&inbound.message.payload) {
                Ok(document) => document,
                Err(reason) => {
                    debug!(%reason, "skipping a TSP frame that is not a binding envelope");
                    continue;
                }
            };
            let json = String::from_utf8(document)
                .map_err(|e| format!("TSP payload was not UTF-8: {e}"))?;
            // The sender VID the TSP unpack proved. A reply is matched to a
            // request only when it comes from the request's peer, so a sender
            // the transport did not verify is passed as none.
            let sender = inbound
                .message
                .verified
                .then_some(inbound.message.sender.as_deref())
                .flatten();

            // One correlation rule for every TSP session — see `tsp_demux`.
            return Ok(match self.tsp.demux.route(json, sender).await {
                crate::tsp_demux::Routed::Delivered => TspPump::Delivered,
                crate::tsp_demux::Routed::Uncorrelated(doc) => TspPump::Uncorrelated(doc),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_connect_flushes_the_inbox() {
        assert!(ConnectOptions::default().flush_inbox);
    }

    #[test]
    fn keep_inbox_turns_the_flush_off() {
        assert!(!ConnectOptions::keep_inbox().flush_inbox);
        assert_eq!(
            ConnectOptions::default().with_flush_inbox(false),
            ConnectOptions::keep_inbox()
        );
    }

    fn guard(shutdown: &Arc<AtomicBool>) -> LeakGuard {
        LeakGuard {
            shutdown: Arc::clone(shutdown),
            client_did: "did:key:zClient".into(),
            vta_did: "did:key:zVta".into(),
        }
    }

    #[test]
    fn leak_guard_reports_a_leak_until_shutdown_is_marked() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let g = guard(&shutdown);
        assert!(g.leaked(), "an un-shut-down session is a leak");

        // Marking shutdown (what `shutdown()` does) clears the leak.
        shutdown.store(true, Ordering::Release);
        assert!(!g.leaked(), "after shutdown() the session is not a leak");

        // Drop is a no-op now (shutdown marked) — no panic from the debug_assert.
        drop(g);
    }

    #[test]
    #[should_panic(expected = "dropped without shutdown()")]
    fn dropping_a_leaked_guard_trips_the_debug_assert() {
        // Construct a leaked guard and drop it: the debug_assert must fire (this
        // is the signal that catches a forgotten shutdown() in a developer's
        // own tests). Only meaningful in debug builds.
        if cfg!(debug_assertions) {
            let shutdown = Arc::new(AtomicBool::new(false));
            let _g = guard(&shutdown); // dropped at end of scope → panics
        } else {
            // Release builds compile out debug_assert; satisfy #[should_panic].
            panic!("dropped without shutdown() (release no-op shim)");
        }
    }
}

/// Every TSP-leg future must be `Send`, for the same reason
/// `session::tsp_send_assertions` exists: `VtaClient::dispatch_trust_task`
/// awaits `request_tsp`, and `vta-mcp` puts that future behind `#[tool]`, which
/// demands `Send`. One `Box<dyn Error>` (not `Send`) held across an `.await`
/// inside the leg is enough to break the whole chain — and only once feature
/// unification turns `tsp` on for a workspace build, a long way from the edit
/// that caused it.
///
/// A compile-time check: if these stop being `Send`, this module fails to build.
#[cfg(all(test, feature = "tsp"))]
mod tsp_leg_send_assertions {
    use std::time::Duration;

    fn assert_send<T: Send>(_: T) {}

    #[allow(dead_code)]
    fn tsp_leg_futures_are_send(s: &super::DIDCommSession) {
        assert_send(s.request_tsp("did:vta", b"{}", Duration::from_secs(1)));
        assert_send(s.receive_next_tsp(1));
        assert_send(s.send_tsp_document("did:vta", b"{}"));
        assert_send(s.receive_next(1));
        assert_send(s.shutdown());
    }
}

/// The authcrypt sender key id of the outer JWE in `jwe` (JSON serialization),
/// provided the protected header binds it to the key agreement: an ECDH-1PU
/// `alg`, a `skid` that is a DID URL with a key fragment, and an `apu` that is
/// exactly `BASE64URL(skid)`. The client-side counterpart of
/// `vti_common::auth::verify_authcrypt_header`.
pub(crate) fn authcrypt_sender_kid(jwe: &str) -> Result<String, String> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let value: serde_json::Value =
        serde_json::from_str(jwe.trim()).map_err(|e| format!("not a JWE: {e}"))?;
    let protected = value
        .get("protected")
        .and_then(serde_json::Value::as_str)
        .ok_or("JWE has no protected header")?;
    let header: serde_json::Value = URL_SAFE_NO_PAD
        .decode(protected)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("undecodable protected header")?;
    let alg = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if !alg.contains("1PU") {
        return Err("not authcrypt".into());
    }
    let skid = header
        .get("skid")
        .and_then(serde_json::Value::as_str)
        .ok_or("authcrypt header has no skid")?;
    match skid.split_once('#') {
        Some((did, frag)) if did.starts_with("did:") && !frag.is_empty() => {}
        _ => return Err(format!("skid `{skid}` names no key")),
    }
    let apu = header
        .get("apu")
        .and_then(serde_json::Value::as_str)
        .ok_or("authcrypt header has no apu")?;
    if URL_SAFE_NO_PAD.encode(skid) != apu {
        return Err("apu does not encode skid".into());
    }
    Ok(skid.to_string())
}

#[cfg(test)]
mod authcrypt_sender_kid_tests {
    use super::authcrypt_sender_kid;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    fn jwe(header: serde_json::Value) -> String {
        serde_json::json!({ "protected": URL_SAFE_NO_PAD.encode(header.to_string()), "ciphertext": "AA" })
            .to_string()
    }

    const KID: &str = "did:key:z6MkVta#z6LSVta";

    #[test]
    fn a_consistent_header_names_its_key() {
        let h = serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": KID, "apu": URL_SAFE_NO_PAD.encode(KID) });
        assert_eq!(authcrypt_sender_kid(&jwe(h)).as_deref(), Ok(KID));
    }

    #[test]
    fn a_split_or_incomplete_header_is_refused() {
        let other = URL_SAFE_NO_PAD.encode("did:key:z6MkAttacker#z6LSAttacker");
        for h in [
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": KID, "apu": other }),
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": KID }),
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "apu": URL_SAFE_NO_PAD.encode(KID) }),
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": "did:key:z6MkVta", "apu": URL_SAFE_NO_PAD.encode("did:key:z6MkVta") }),
            serde_json::json!({ "alg": "ECDH-ES+A256KW" }),
        ] {
            assert!(authcrypt_sender_kid(&jwe(h.clone())).is_err(), "{h}");
        }
    }
}
