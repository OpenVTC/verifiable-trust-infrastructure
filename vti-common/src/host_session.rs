//! A host service's mediator session, and its supervisor: how an identity a VTA
//! provisioned for a host service (a witness, a ballot box) is reached over TSP
//! and DIDComm.
//!
//! The service supplies a [`Responder`] — one inbound Trust Task document from
//! a transport-proven sender in, at most one signed reply out — and this module
//! owns everything else: the socket, the reconnect loop, the TSP relationship
//! answers, the binding envelopes and the acks.
//!
//! # One socket per DID, both protocols on it
//!
//! A mediator permits one websocket per DID and evicts a second as
//! `duplicate-channel`, so each identity holds exactly one: its own ATM, its
//! own profile, its own `DidCommTransport`, whose inbound stream surfaces
//! DIDComm and TSP frames off that one socket, tagged by protocol. TSP send is
//! routed through the same profile. Nothing here opens a second socket.
//!
//! One ATM per identity rather than one shared, for isolation: an identity's
//! ATM holds only that identity's secrets, so nothing can pack or seal as
//! another identity, and tearing one session down cannot touch another's.
//! A service holding several identities (the witness holds up to ten) runs one
//! [`supervise`] per identity.
//!
//! # The supervisor (CLAUDE.md *Mediator connection*)
//!
//! [`supervise`] owns an identity's whole connection lifecycle: gate → connect
//! → serve → reconnect.
//!
//! - **Gate.** The mediator authenticates the identity by resolving its DID,
//!   so a connect is not attempted until that DID resolves over the network —
//!   through the configured resolver, never an HTTP probe of the log URL.
//!   `did:key` is not gated. A success is trusted for
//!   [`SELF_RESOLUTION_FRESH_FOR`], the resolver cache's own document TTL.
//! - **Connect with retry**: capped exponential backoff with full jitter
//!   ([`CONNECT_RETRY_BASE`] … [`CONNECT_RETRY_CAP`]), self-resolution
//!   re-confirmed before every attempt.
//! - **Teardown.** Every error path after the ATM exists ends in
//!   `ATM::graceful_shutdown`: the ATM has no `Drop`, and an abandoned socket
//!   keeps reconnecting while holding the mediator's one slot for this DID.
//! - **[`MIN_HEALTHY_SESSION`].** A session must last that long before it
//!   resets the backoff, so a flapping mediator is not retried at full rate.
//! - **Shutdown** is checked at every await that can wait: the gate, the
//!   connect, the backoff sleep, the serve loop. Nothing here runs on `run`'s
//!   startup path, so the process reaches its signal wait at once.
//!
//! The VTA's supervisor (`vta-service` `server::MessagingConnect`) and the
//! VTC's connect loop do the same; their code is bound to their own config
//! and state types. This module is the host services' one copy.
//!
//! # Requests out ([`Requester`])
//!
//! A host can also be the one asking: [`IdentitySession::with_requester`]
//! hands it a [`Requester`] that sends a Trust Task document to a DID over the
//! identity's live session (DIDComm, the binding envelope, authcrypted as the
//! identity) and waits for the correlated answer. A waiter is registered under
//! the request document's `id` **before** the send, so a fast answer is never
//! lost, and an inbound envelope completes it when its DIDComm `thid` or its
//! document's `threadId` names that id **and** it comes from the DID the request
//! went to. Such an answer is not dispatched to the [`Responder`]. A send that
//! returns is "handed to the mediator", never "delivered" (R1.1): a call is
//! complete only when its answer arrives, and none within the window is
//! [`RequestError::Timeout`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
use affinidi_messaging_core::{
    ConnState, Inbound, InboundKind, MessageTransport, Protocol, RelationshipRequest,
};
use affinidi_messaging_sdk::DidCommTransport;
use affinidi_messaging_sdk::protocols::tsp::RelationshipState;
use affinidi_secrets_resolver::SecretsResolver as _;
use affinidi_secrets_resolver::secrets::Secret;
use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::didcomm::Message;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::messaging::profiles::ATMProfile;
use futures_util::StreamExt as _;
use rand::RngExt as _;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, info, warn};
use trust_tasks_didcomm::ENVELOPE_TYPE;

use crate::inbound_places::{Held, InboundPlaces, Verdict};
use crate::inbox::{Escalation, InboxWatch, ReconnectGovernor};
use crate::sender_order::{FrameOrder, SenderOrder};

/// What a host service does with one inbound Trust Task document.
///
/// Called only with a sender the transport proved; the document is the bytes
/// the binding envelope carried, exactly as received. The answer is the signed
/// reply to send back to that sender, or `None` to send nothing (a reply, an
/// error, bytes that are not a document). An implementation signs its own
/// replies: this module never does, and sends nothing unsigned.
#[async_trait::async_trait]
pub trait Responder: Send + Sync + 'static {
    /// The identity's operator-facing name, for logs.
    fn name(&self) -> &str;
    /// The identity's DID: the one its socket is held for and its replies are from.
    fn did(&self) -> &str;
    /// Whether `sender` takes a known sender's place
    /// ([`crate::inbound_places`]): one the operator named. Decided from the DID
    /// alone, before anything is looked up.
    fn knows(&self, sender: &str) -> bool;
    /// Answer `document` from `sender`.
    async fn answer(&self, sender: &str, document: &[u8]) -> Option<Value>;
}

/// First wait between failed connects.
pub const CONNECT_RETRY_BASE: Duration = Duration::from_secs(2);
/// Longest wait between failed connects.
pub const CONNECT_RETRY_CAP: Duration = Duration::from_secs(60);
/// A session must last this long to count as healthy and reset the backoff.
pub const MIN_HEALTHY_SESSION: Duration = Duration::from_secs(60);
/// How long a successful self-resolution is trusted.
pub const SELF_RESOLUTION_FRESH_FOR: Duration = Duration::from_secs(300);
/// Bound on enabling the websocket, which can hang against a `did:webvh` mediator.
const WEBSOCKET_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Dropped frames waiting to be acknowledged. Each takes room in the inbox at
/// the mediator, which by default has far less than this.
const MAX_UNACKED_DROPS: usize = 4096;

/// What every identity's session shares.
pub struct Shared {
    /// One DID-document cache for the process, used by every ATM (and, in the
    /// service, every proof check), so a rotation followed in one place is
    /// followed in all.
    pub did_resolver: DIDCacheClient,
    /// The resolver sidecar self-resolution goes through, when configured.
    pub resolver_url: Option<String>,
    /// The inbound frames held, for every identity together.
    pub held: HeldByHost,
}

/// See [`Shared::held`].
#[derive(Clone, Default)]
pub struct HeldByHost {
    /// Of senders with a `did:key` the identity does not know.
    did_key: Held,
    others: Held,
}

/// The places of one session. Anyone can make a `did:key`, but its document
/// comes from no one's host: those senders have places apart, where neither
/// others' look-ups hold them up nor they others.
struct HostPlaces {
    did_key: InboundPlaces,
    others: Arc<InboundPlaces>,
}

impl HostPlaces {
    fn new(held: HeldByHost) -> Self {
        let others = InboundPlaces::new(held.others);
        Self {
            did_key: others.beside(held.did_key),
            others: Arc::new(others),
        }
    }
}

/// One identity, ready to connect: who answers for it, where it is reached,
/// and its keys.
pub struct IdentitySession {
    identity: Arc<dyn Responder>,
    mediator_did: String,
    secrets: Vec<Secret>,
    /// Where this identity's TSP relationships are kept. `None` keeps them in
    /// the SDK's in-memory default — lost on every reconnect as well as every
    /// restart, since each session builds a fresh ATM.
    relationships: Option<Arc<crate::relationship_store::KeyspaceRelationshipStore>>,
    /// Requests this identity sends, when it sends any.
    requester: Option<Requester>,
}

/// Hand-written: `secrets` holds private keys.
impl std::fmt::Debug for IdentitySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySession")
            .field("identity", &self.identity.did())
            .field("mediator_did", &self.mediator_did)
            .field("durable_relationships", &self.relationships.is_some())
            .field(
                "secrets",
                &format_args!("<{} redacted>", self.secrets.len()),
            )
            .finish()
    }
}

impl IdentitySession {
    /// An identity's session, before it connects.
    pub fn new(identity: Arc<dyn Responder>, mediator_did: String, secrets: Vec<Secret>) -> Self {
        Self {
            identity,
            mediator_did,
            secrets,
            relationships: None,
            requester: None,
        }
    }

    /// Let the service send Trust Tasks as this identity through `requester`,
    /// while a session is live. Keep a clone of `requester` to call
    /// [`Requester::request`] on.
    pub fn with_requester(mut self, requester: Requester) -> Self {
        self.requester = Some(requester);
        self
    }

    /// Keep this identity's TSP relationships in `store`, so they outlive both
    /// a reconnect and a restart.
    ///
    /// Without it a peer that formed a relationship before the session was
    /// rebuilt still holds its half, sends without re-inviting, and every frame
    /// it sends is dropped here unanswered (TSP §7.2.2) — which is how a ballot
    /// box restarted under a live community stopped registering its elections.
    /// Build `store` once per process
    /// ([`crate::relationship_store::build_relationship_store`]) and run its
    /// [`crate::relationship_store::maintenance_loop`] once, beside it.
    pub fn with_relationship_store(
        mut self,
        store: Arc<crate::relationship_store::KeyspaceRelationshipStore>,
    ) -> Self {
        self.relationships = Some(store);
        self
    }
}

/// A connected session: the ATM, the registered profile, and the transport
/// bound to the profile's one socket.
struct Live {
    atm: Arc<ATM>,
    profile: Arc<ATMProfile>,
    transport: Arc<DidCommTransport>,
    /// This session's inbox watch, which the dispatcher hands the mediator's
    /// resync signal.
    inbox: InboxWatch,
    /// Set when the session is over; handlers may still be at work.
    ended: AtomicBool,
}

impl Live {
    fn is_up(&self) -> bool {
        !self.ended.load(Ordering::SeqCst)
            && *self.transport.connection_state().borrow() == ConnState::Connected
    }
}

/// An answer to a request, as it is sent.
struct Reply {
    to: String,
    body: ReplyBody,
}

enum ReplyBody {
    Tsp(Vec<u8>),
    Didcomm(Box<Message>),
}

/// The frames of one identity being handled or done with, by ack id. Kept
/// across its sessions: the mediator offers a frame again until it is
/// acknowledged, to a new session too, and it is handled once.
#[derive(Default)]
struct Handled(Mutex<HandledIds>);

#[derive(Default)]
struct HandledIds {
    working: HashSet<String>,
    done: HashSet<String>,
    /// `done`, oldest first.
    order: VecDeque<String>,
    /// Replies that did not go out because the session was lost, oldest first.
    /// Each goes out when its request is offered again, which is not handled
    /// again.
    owed: VecDeque<(String, Arc<Reply>)>,
}

/// How many replies are kept: more than one loop's handlers can owe.
const OWED_KEPT: usize = 64;

/// How many frames done with are remembered.
const HANDLED_KEPT: usize = 4096;

/// What is known of a frame that arrives.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    No,
    /// It is being handled, and acknowledged after that.
    Working,
    /// It is to be acknowledged again: the first time was lost. One whose reply
    /// is owed is not done.
    Done,
}

impl HandledIds {
    fn finish(&mut self, id: String) {
        if self.done.insert(id.clone()) {
            self.order.push_back(id);
        }
        if self.order.len() > HANDLED_KEPT
            && let Some(oldest) = self.order.pop_front()
        {
            self.done.remove(&oldest);
        }
    }
}

impl Handled {
    fn ids(&self) -> std::sync::MutexGuard<'_, HandledIds> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn seen(&self, id: &str) -> Seen {
        let ids = self.ids();
        if ids.working.contains(id) {
            Seen::Working
        } else if ids.done.contains(id) {
            Seen::Done
        } else {
            Seen::No
        }
    }

    fn start(self: &Arc<Self>, id: &str) -> Working {
        self.ids().working.insert(id.to_string());
        Working {
            handled: Arc::clone(self),
            id: id.to_string(),
        }
    }
}

/// A frame being handled. Dropped without [`done`](Self::done), it was not,
/// and is taken again.
struct Working {
    handled: Arc<Handled>,
    id: String,
}

impl Working {
    /// The reply owed to this frame, if it was handled before.
    fn owed(&self) -> Option<Arc<Reply>> {
        let mut ids = self.handled.ids();
        let at = ids.owed.iter().position(|(id, _)| *id == self.id)?;
        ids.owed.remove(at).map(|(_, reply)| reply)
    }

    /// Handled, and `reply` is still to go out.
    fn owe(self, reply: Arc<Reply>) {
        let mut ids = self.handled.ids();
        if ids.owed.len() >= OWED_KEPT
            && let Some((oldest, _)) = ids.owed.pop_front()
        {
            // Rather unanswered than handled twice.
            ids.finish(oldest);
        }
        ids.owed.push_back((self.id.clone(), reply));
        // Before `self` goes, which takes the lock again.
        drop(ids);
    }

    fn done(self) {
        self.handled.ids().finish(self.id.clone());
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        self.handled.ids().working.remove(&self.id);
    }
}

/// Why a session ended.
enum SessionEnd {
    /// The process is stopping.
    Shutdown,
    /// The session was lost; the supervisor builds another.
    Lost(String),
}

/// Keep `session` connected and served until `shutdown` turns true.
pub async fn supervise(
    session: IdentitySession,
    shared: Arc<Shared>,
    shutdown: watch::Receiver<bool>,
) {
    supervise_reporting(session, shared, shutdown, watch::channel(false).0).await;
}

/// [`supervise`], reporting on `connected` whether the identity can be reached
/// through its mediator right now.
///
/// `true` only while a session is being served **and** its socket reports
/// [`ConnState::Connected`]; it turns `false` again when the socket drops (the
/// messaging SDK reconnecting under a live session), when the session is lost,
/// and when the supervisor returns. It is driven by the transport's own state,
/// never latched at the first connect (R6.2), so a health check reading it
/// sees an outage while it lasts.
pub async fn supervise_reporting(
    session: IdentitySession,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
    connected: watch::Sender<bool>,
) {
    let _not_connected_on_return = NotConnectedOnDrop(&connected);
    let name = session.identity.name().to_string();
    let did = session.identity.did().to_string();
    let mut probe = SelfResolution::new(&did, shared.resolver_url.as_deref());
    // Kept across sessions: a fresh session is not a reason to reconnect sooner.
    let governor = Arc::new(ReconnectGovernor::new(Escalation::EndSession));
    let handled = Arc::new(Handled::default());
    let mut attempt: u32 = 0;

    loop {
        if stopping(&shutdown) {
            return;
        }

        // Gate: the mediator resolves this DID to authenticate it.
        let Some(resolvable) = until_shutdown(&mut shutdown, probe.is_resolvable()).await else {
            return;
        };
        let failure = if !resolvable {
            "its own DID does not resolve over the network yet (the mediator authenticates it \
             by resolving it)"
                .to_string()
        } else {
            match until_shutdown(&mut shutdown, connect(&session, &shared)).await {
                None => return,
                Some(Err(e)) => e,
                Some(Ok(live)) => {
                    let live = Arc::new(live);
                    info!(
                        identity = %name,
                        did = %did,
                        mediator = %session.mediator_did,
                        "host identity connected to its mediator — serving Trust Tasks over TSP \
                         and DIDComm"
                    );
                    let started = tokio::time::Instant::now();
                    if let Some(requester) = &session.requester {
                        requester.attach(live.clone(), &did);
                    }
                    let end = serve(
                        &live,
                        &session,
                        &governor,
                        &handled,
                        shared.held.clone(),
                        &mut shutdown,
                        &connected,
                    )
                    .await;
                    if let Some(requester) = &session.requester {
                        requester.detach();
                    }
                    connected.send_replace(false);
                    // Always: the ATM has no `Drop`, and an abandoned socket
                    // keeps this DID's one slot at the mediator.
                    live.atm.graceful_shutdown().await;
                    match end {
                        SessionEnd::Shutdown => return,
                        SessionEnd::Lost(why) => {
                            if started.elapsed() >= MIN_HEALTHY_SESSION {
                                attempt = 0;
                            }
                            why
                        }
                    }
                }
            }
        };

        let wait = connect_backoff(attempt);
        warn!(
            identity = %name,
            attempt = attempt + 1,
            retry_in_secs = wait.as_secs_f64(),
            "host identity is not connected: {failure}; retrying"
        );
        if until_shutdown(&mut shutdown, tokio::time::sleep(wait))
            .await
            .is_none()
        {
            return;
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Reports not-connected however the supervisor returns.
struct NotConnectedOnDrop<'a>(&'a watch::Sender<bool>);

impl Drop for NotConnectedOnDrop<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

fn stopping(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow()
}

/// Run `fut`, or return `None` as soon as shutdown is signalled (or its
/// sender is gone).
async fn until_shutdown<F: std::future::Future>(
    shutdown: &mut watch::Receiver<bool>,
    fut: F,
) -> Option<F::Output> {
    if stopping(shutdown) {
        return None;
    }
    tokio::pin!(fut);
    loop {
        tokio::select! {
            out = &mut fut => return Some(out),
            changed = shutdown.changed() => {
                if changed.is_err() || stopping(shutdown) {
                    return None;
                }
            }
        }
    }
}

/// Build an identity's ATM, register its profile, and bind the transport to
/// its one socket. Every failure after the ATM exists tears it down.
async fn connect(session: &IdentitySession, shared: &Shared) -> Result<Live, String> {
    let tdk_config = TDKConfig::builder()
        .with_did_resolver(shared.did_resolver.clone())
        .build()
        .map_err(|e| format!("build TDK config: {e}"))?;
    let tdk = TDKSharedState::new(tdk_config)
        .await
        .map_err(|e| format!("create TDK shared state: {e}"))?;
    for secret in &session.secrets {
        tdk.secrets_resolver().insert(secret.clone()).await;
    }

    // Frames this identity cannot unpack are deleted by the messaging SDK, the
    // one owner of that decision; left alone, one would be redelivered on
    // every reconnect forever. The unpack policy accepts `anoncrypt(sign)`
    // beside the default, as every VTI receiver does (VTI-KEY-152).
    let mut atm_config = ATMConfig::builder()
        .with_delete_unprocessable(true)
        .with_unpack_policy(vta_sdk::didcomm_policy::unpack_policy());
    if let Some(store) = &session.relationships {
        atm_config = atm_config.with_relationship_store(store.clone());
    }
    let atm_config = atm_config
        .build()
        .map_err(|e| format!("build ATM config: {e}"))?;
    let atm = Arc::new(
        ATM::new(atm_config, Arc::new(tdk))
            .await
            .map_err(|e| format!("create ATM: {e}"))?,
    );

    match bind(&atm, session).await {
        Ok((profile, transport)) => Ok(Live {
            atm,
            profile,
            transport: Arc::new(transport),
            inbox: InboxWatch::new(),
            ended: AtomicBool::new(false),
        }),
        Err(e) => {
            atm.graceful_shutdown().await;
            Err(e)
        }
    }
}

/// The fallible steps that leave a profile or a socket behind.
async fn bind(
    atm: &Arc<ATM>,
    session: &IdentitySession,
) -> Result<(Arc<ATMProfile>, DidCommTransport), String> {
    let profile = ATMProfile::new(
        atm,
        None,
        session.identity.did().to_string(),
        Some(session.mediator_did.clone()),
    )
    .await
    .map_err(|e| format!("create ATM profile: {e}"))?;
    // Registered with the ATM, so `graceful_shutdown` (which walks the
    // ATM's profiles) can stop its socket.
    let profile = atm
        .profile_add(&profile, false)
        .await
        .map_err(|e| format!("register ATM profile: {e}"))?;
    match tokio::time::timeout(
        WEBSOCKET_CONNECT_TIMEOUT,
        atm.profile_enable_websocket(&profile),
    )
    .await
    {
        Ok(res) => res.map_err(|e| format!("enable websocket: {e}"))?,
        Err(_) => {
            return Err(format!(
                "timed out enabling the websocket to {} after {}s",
                session.mediator_did,
                WEBSOCKET_CONNECT_TIMEOUT.as_secs()
            ));
        }
    }
    let transport = DidCommTransport::new((**atm).clone(), profile.clone())
        .await
        .map_err(|e| format!("bind the transport: {e}"))?;
    Ok((profile, transport))
}

/// Serve one connected session until it is lost or the process stops.
async fn serve(
    live: &Arc<Live>,
    session: &IdentitySession,
    governor: &Arc<ReconnectGovernor>,
    handled: &Arc<Handled>,
    held: HeldByHost,
    shutdown: &mut watch::Receiver<bool>,
    connected: &watch::Sender<bool>,
) -> SessionEnd {
    let mut inbound = live.transport.inbound();
    let mut conn = live.transport.connection_state();
    connected.send_replace(*conn.borrow_and_update() == ConnState::Connected);
    // Collect what live delivery missed, and end the session when the
    // receive leg stops delivering and a reconnect has not helped (VTI-50).
    let mut watch_task = tokio::spawn(crate::inbox::run_inbox_watch(
        live.atm.clone(),
        live.profile.clone(),
        Some(live.transport.connection_state()),
        live.inbox.clone(),
        governor.clone(),
    ));
    let places = HostPlaces::new(held);
    let ask_task = tokio::spawn(crate::inbox::ask_for_left(
        live.atm.clone(),
        live.profile.clone(),
        places.others.clone(),
        live.inbox.clone(),
    ));
    // A frame dropped or done with is acknowledged too, or it would come back;
    // apart from the loop, which must not wait for the mediator.
    let (dropped, mut to_ack) = mpsc::channel(MAX_UNACKED_DROPS);
    let ack_task = tokio::spawn({
        let live = live.clone();
        async move {
            while let Some(ack) = to_ack.recv().await {
                if let Err(e) = live.transport.ack(ack).await {
                    debug!(error = %e, "could not ack a frame that is not handled");
                }
            }
        }
    });
    let sender_order = SenderOrder::new();

    let end = loop {
        tokio::select! {
            frame = inbound.next() => {
                let Some(frame) = frame else {
                    break SessionEnd::Lost("the inbound stream ended".to_string());
                };
                let admission = match admit(&places, session, handled, &frame) {
                    Verdict::Admitted(admission) => admission,
                    Verdict::Left => continue,
                    Verdict::Dropped => {
                        let _ = dropped.try_send(frame.ack.clone());
                        continue;
                    }
                };
                let working = handled.start(&frame.ack.0);
                let ticket = sender_order.admit(frame.message.sender.as_deref(), frame_order(&frame));
                let live = live.clone();
                let identity = session.identity.clone();
                let mediator_did = session.mediator_did.clone();
                let requester = session.requester.clone();
                tokio::spawn(async move {
                    ticket.ready().await;
                    let _ticket = ticket;
                    // The place is held for the handler, unless it gives it back
                    // before a deliberate wait (`inbound_slot::release`).
                    let place = admission.place().await;
                    crate::inbound_slot::hold(place, async move {
                        handle_frame(frame, working, &live, &*identity, &mediator_did, requester.as_ref()).await;
                    })
                    .await;
                });
            }
            // A dropped sender disables this arm for the iteration; the
            // session's end is the inbound stream's or the watch's to call.
            Ok(()) = conn.changed() => {
                connected.send_replace(*conn.borrow_and_update() == ConnState::Connected);
            }
            exit = &mut watch_task => {
                break SessionEnd::Lost(format!(
                    "the mediator inbox watch ended the session ({exit:?})"
                ));
            }
            changed = shutdown.changed() => {
                if changed.is_err() || stopping(shutdown) {
                    break SessionEnd::Shutdown;
                }
            }
        }
    };
    watch_task.abort();
    ask_task.abort();
    ack_task.abort();
    live.ended.store(true, Ordering::SeqCst);
    end
}

/// Whether `frame` is handled. Known are this session's mediator, a peer that
/// owes it an answer, and whom the identity [`knows`](Responder::knows).
fn admit(
    places: &HostPlaces,
    session: &IdentitySession,
    handled: &Handled,
    frame: &Inbound,
) -> Verdict {
    let id = frame.ack.0.as_str();
    match handled.seen(id) {
        Seen::No => {}
        Seen::Working => return Verdict::Left,
        Seen::Done => return Verdict::Dropped,
    }
    let message = &frame.message;
    let sender = message.sender.as_deref().filter(|_| message.verified);
    let known = sender.is_some_and(|sender| {
        sender == session.mediator_did
            || session.requester.as_ref().is_some_and(|r| r.awaits(sender))
            || session.identity.knows(sender)
    });
    let bytes = message.payload.len();
    let places = match sender {
        Some(sender) if !known && sender.starts_with("did:key:") => &places.did_key,
        _ => &places.others,
    };
    // A relationship message stays ahead of what its sender sends next.
    if known
        && frame.is_relationship_control()
        && let Some(admission) = places.admit_taken(sender, known, true, bytes)
    {
        return Verdict::Admitted(admission);
    }
    places.decide(id, sender, known, bytes)
}

/// A TSP relationship-control frame is a barrier for that sender's later
/// frames; other TSP traffic follows it; DIDComm frames are unordered.
fn frame_order(frame: &Inbound) -> FrameOrder {
    match frame.message.protocol {
        Protocol::TSP if frame.is_relationship_control() => FrameOrder::Barrier,
        Protocol::TSP => FrameOrder::Follower,
        _ => FrameOrder::Unordered,
    }
}

/// What became of a reply.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// The mediator took it, or it cannot be sent.
    Settled,
    /// The session was lost before it went out.
    SessionLost,
}

/// Handle a frame once and send its reply, or send the reply still owed for it.
/// `false` leaves the frame with the mediator, for the reply to go out when it
/// is offered to the next session.
async fn answer_once<F, S>(
    working: Working,
    handle: impl FnOnce() -> F,
    send: impl FnOnce(Arc<Reply>) -> S,
) -> bool
where
    F: std::future::Future<Output = Option<Reply>>,
    S: std::future::Future<Output = Sent>,
{
    let reply = match working.owed() {
        Some(reply) => Some(reply),
        None => handle().await.map(Arc::new),
    };
    if let Some(reply) = reply
        && send(Arc::clone(&reply)).await == Sent::SessionLost
    {
        working.owe(reply);
        return false;
    }
    working.done();
    true
}

/// Send `reply`. One that fails while the session is up cannot be sent, and is
/// given up; after a reconnect meanwhile it is tried once more.
async fn send_reply(
    reply: &Reply,
    live: &Live,
    identity: &dyn Responder,
    mediator_did: &str,
) -> Sent {
    let to = reply.to.as_str();
    for _ in 0..2 {
        let mut conn = live.transport.connection_state();
        conn.borrow_and_update();
        let sent = match &reply.body {
            // Routed to the sender's own mediator when it is not ours.
            ReplyBody::Tsp(bytes) => {
                crate::tsp_route::send_reply(&live.atm, &live.profile, mediator_did, to, bytes)
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string())
            }
            ReplyBody::Didcomm(message) => send_didcomm(live, identity, to, message).await,
        };
        match sent {
            // "Handed to the mediator", not "delivered" (R1.1).
            Ok(()) => {
                debug!(identity = %identity.name(), sender = %to, "reply handed to the mediator");
                return Sent::Settled;
            }
            Err(e) => {
                warn!(identity = %identity.name(), sender = %to, error = %e, "could not send a reply")
            }
        }
        if !live.is_up() {
            return Sent::SessionLost;
        }
        if !conn.has_changed().unwrap_or(false) {
            break;
        }
    }
    Sent::Settled
}

/// Handle one inbound frame, then acknowledge it.
///
/// The ack comes after any reply is away, never before. Every way out reaches
/// it, but for a frame whose reply is owed because the session was lost: an
/// unacked frame is not dropped, the mediator offers it to the next session.
async fn handle_frame(
    frame: Inbound,
    working: Working,
    live: &Live,
    identity: &dyn Responder,
    mediator_did: &str,
    requester: Option<&Requester>,
) {
    if frame.is_relationship_control() {
        // Not remembered: the relationship's own state tells a copy.
        handle(&frame, live, identity, requester).await;
        drop(working);
    } else {
        let settled = answer_once(
            working,
            || handle(&frame, live, identity, requester),
            |reply| async move { send_reply(&reply, live, identity, mediator_did).await },
        )
        .await;
        if !settled {
            return;
        }
    }
    if let Err(e) = live.transport.ack(frame.ack.clone()).await {
        debug!(identity = %identity.name(), error = %e, "could not ack an inbound frame");
    }
}

async fn handle(
    frame: &Inbound,
    live: &Live,
    identity: &dyn Responder,
    requester: Option<&Requester>,
) -> Option<Reply> {
    // The transport proved the sender, or there is nobody to answer.
    let Some(sender) = frame
        .message
        .sender
        .clone()
        .filter(|_| frame.message.verified)
    else {
        debug!(identity = %identity.name(), "inbound frame has no verified sender — dropped");
        return None;
    };

    if let InboundKind::RelationshipControl {
        request,
        thread_digest,
        reply_expected,
        ..
    } = &frame.kind
    {
        answer_relationship(
            live,
            identity,
            &sender,
            *request,
            *thread_digest,
            *reply_expected,
        )
        .await;
        return None;
    }

    match frame.message.protocol {
        Protocol::TSP => handle_tsp(frame, identity, &sender).await,
        Protocol::DIDComm => {
            // An answer to a request this identity sent goes to its waiter.
            if let Some(requester) = requester
                && requester.complete(&sender, &frame.message.payload)
            {
                return None;
            }
            handle_didcomm(frame, live, identity, &sender).await
        }
        other => {
            debug!(
            identity = %identity.name(),
            protocol = ?other,
            "inbound frame in a protocol this service does not speak — dropped"
            );
            None
        }
    }
}

/// Answer a TSP relationship request. No authorization here: a host service's
/// identity is public, and a relationship confers no authority — every
/// document still meets the responder's checks.
async fn answer_relationship(
    live: &Live,
    identity: &dyn Responder,
    sender: &str,
    request: RelationshipRequest,
    thread_digest: [u8; 32],
    reply_expected: bool,
) {
    match request {
        RelationshipRequest::Invite => {
            let tsp = live.atm.tsp();
            // Only an invite the transport left awaiting our answer is answered. A fresh
            // re-invite over a live relationship (the peer lost its half) is moved back to
            // `InviteReceived` by the transport, so it is answered too; a copy of an invite
            // already accepted leaves the relationship `Bidirectional`, and accepting it again
            // is refused by the state machine. Copies arrive in bulk when this identity was
            // offline while a peer kept re-sending.
            if let Ok(state) = tsp.relationship_state(&live.profile, sender).await
                && state != RelationshipState::InviteReceived
            {
                debug!(
                    identity = %identity.name(), %sender, ?state,
                    "TSP relationship invite already answered — nothing to accept"
                );
                return;
            }
            match tsp
                .accept_relationship(&live.profile, sender, thread_digest)
                .await
            {
                Ok(_) => info!(
                    identity = %identity.name(), %sender,
                    "accepted a TSP relationship request"
                ),
                // Two copies of one invite handled at once: the other accepted it first.
                Err(_)
                    if matches!(
                        tsp.relationship_state(&live.profile, sender).await,
                        Ok(RelationshipState::Bidirectional)
                    ) =>
                {
                    debug!(
                        identity = %identity.name(), %sender,
                        "TSP relationship invite accepted concurrently — nothing more to send"
                    );
                }
                Err(e) => warn!(
                    identity = %identity.name(), %sender, error = %e,
                    "could not send a TSP relationship accept; the relationship stays recorded"
                ),
            }
        }
        // The transport sends the §7.3 answer itself; `reply_expected` means
        // its send failed and the answer is still owed.
        RelationshipRequest::Cancel if reply_expected => {
            if let Err(e) = live
                .atm
                .tsp()
                .answer_cancellation(&live.profile, sender, thread_digest)
                .await
            {
                warn!(
                    identity = %identity.name(), %sender, error = %e,
                    "could not answer a TSP relationship cancellation"
                );
            }
        }
        _ => debug!(
            identity = %identity.name(), %sender, ?request,
            "recorded a TSP relationship message; no answer is due"
        ),
    }
}

/// A TSP frame: open the binding envelope, dispatch, and answer in the
/// carriage the request came in — a peer still sending the bare document
/// could not open an envelope.
async fn handle_tsp(frame: &Inbound, identity: &dyn Responder, sender: &str) -> Option<Reply> {
    let payload = &frame.message.payload;
    let wrapped = vta_sdk::tsp_binding::open_envelope(payload);
    let document = match &wrapped {
        Ok(document) => document.as_slice(),
        Err(_) => payload.as_slice(),
    };
    let Some(reply) = identity.answer(sender, document).await else {
        debug!(identity = %identity.name(), %sender, "TSP frame dropped unanswered");
        return None;
    };
    let bytes = serde_json::to_vec(&reply).ok()?;
    let bytes = if wrapped.is_ok() {
        vta_sdk::tsp_binding::wrap_envelope(&bytes)
    } else {
        bytes
    };
    Some(Reply {
        to: sender.to_string(),
        body: ReplyBody::Tsp(bytes),
    })
}

/// A DIDComm frame: only a Trust-Task binding envelope is a request. A
/// problem report, a ping or a pickup status is not answered — though the
/// mediator's resync signal, a pickup status, is handed to the inbox watch.
async fn handle_didcomm(
    frame: &Inbound,
    live: &Live,
    identity: &dyn Responder,
    sender: &str,
) -> Option<Reply> {
    let Some((thread, document)) = didcomm_request(&frame.message.payload) else {
        if let Ok(msg) = serde_json::from_slice::<Message>(&frame.message.payload)
            && live.inbox.note_mediator_status(
                &msg.typ,
                msg.thid.as_deref(),
                &msg.body,
                Some(sender),
                &live.profile,
            )
        {
            debug!(
                identity = %identity.name(),
                "the mediator reports messages it could not push; asking for redelivery"
            );
            return None;
        }
        debug!(identity = %identity.name(), %sender, "DIDComm message is not a Trust-Task envelope — not answered");
        return None;
    };
    let Some(reply) = identity.answer(sender, &document).await else {
        debug!(identity = %identity.name(), %sender, "DIDComm request dropped unanswered");
        return None;
    };
    let message = Message::build(
        uuid::Uuid::new_v4().to_string(),
        ENVELOPE_TYPE.to_string(),
        reply,
    )
    .from(identity.did().to_string())
    .to(sender.to_string())
    .thid(thread)
    .finalize();
    Some(Reply {
        to: sender.to_string(),
        body: ReplyBody::Didcomm(Box::new(message)),
    })
}

async fn send_didcomm(
    live: &Live,
    identity: &dyn Responder,
    sender: &str,
    message: &Message,
) -> Result<(), String> {
    let packed = crate::didcomm_pack::pack_authcrypt(&live.atm, message, sender, identity.did())
        .await
        .map_err(|e| e.to_string())?;
    live.transport
        .send(sender, packed.into_bytes())
        .await
        .map(drop)
        .map_err(|e| e.to_string())
}

/// Why a [`Requester::request`] did not return an answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RequestError {
    /// The identity has no live session right now.
    #[error("not connected to the mediator")]
    NotConnected,
    /// The request has no `id` to correlate its answer by.
    #[error("the request document has no id")]
    NoId,
    /// Packing or handing the request to the mediator failed.
    #[error("could not send: {0}")]
    Send(String),
    /// No answer within the window. Retryable.
    #[error("no answer within {0:?}")]
    Timeout(Duration),
}

/// Sends Trust Tasks as an identity and waits for their answers (see the
/// module docs, *Requests out*). Clone-cheap; every clone is the same one.
#[derive(Clone, Default)]
pub struct Requester {
    inner: Arc<RequesterInner>,
}

#[derive(Default)]
struct RequesterInner {
    live: RwLock<Option<(Arc<Live>, String)>>,
    /// Request document id → (the DID it went to, the waiter).
    pending: Mutex<HashMap<String, (String, oneshot::Sender<Value>)>>,
}

impl std::fmt::Debug for Requester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Requester")
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl Requester {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a session is live to send through.
    pub fn is_connected(&self) -> bool {
        self.inner.live.read().map(|l| l.is_some()).unwrap_or(false)
    }

    fn attach(&self, live: Arc<Live>, did: &str) {
        if let Ok(mut slot) = self.inner.live.write() {
            *slot = Some((live, did.to_string()));
        }
    }

    fn detach(&self) {
        if let Ok(mut slot) = self.inner.live.write() {
            *slot = None;
        }
    }

    /// Send `document` (a signed Trust Task with an `id`) to `peer` over
    /// DIDComm, and wait up to `timeout` for the document that answers it.
    pub async fn request(
        &self,
        peer: &str,
        document: Value,
        timeout: Duration,
    ) -> Result<Value, RequestError> {
        let id = document
            .get("id")
            .and_then(Value::as_str)
            .ok_or(RequestError::NoId)?
            .to_string();
        let (live, from) = self
            .inner
            .live
            .read()
            .ok()
            .and_then(|l| l.clone())
            .ok_or(RequestError::NotConnected)?;
        let (tx, rx) = oneshot::channel();
        // Before the send, so a fast answer finds its waiter.
        if let Ok(mut pending) = self.inner.pending.lock() {
            pending.insert(id.clone(), (peer.to_string(), tx));
        }
        let _forget = ForgetOnDrop(&self.inner, &id);
        let message = Message::build(id.clone(), ENVELOPE_TYPE.to_string(), document)
            .from(from.clone())
            .to(peer.to_string())
            .finalize();
        let packed = crate::didcomm_pack::pack_authcrypt(&live.atm, &message, peer, &from)
            .await
            .map_err(|e| RequestError::Send(format!("pack: {e}")))?;
        live.transport
            .send(peer, packed.into_bytes())
            .await
            .map_err(|e| RequestError::Send(e.to_string()))?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(answer)) => Ok(answer),
            // The waiter went without an answer: the same as none arriving.
            Ok(Err(_)) | Err(_) => Err(RequestError::Timeout(timeout)),
        }
    }

    /// Whether an answer from `peer` is outstanding.
    fn awaits(&self, peer: &str) -> bool {
        self.inner
            .pending
            .lock()
            .is_ok_and(|pending| pending.values().any(|(p, _)| p == peer))
    }

    /// Complete the waiter `payload` answers, if any: a binding envelope from
    /// `sender` whose DIDComm `thid`, or whose document's `threadId`, names a
    /// pending request sent to `sender`. Returns whether it did.
    fn complete(&self, sender: &str, payload: &[u8]) -> bool {
        let Ok(message) = serde_json::from_slice::<Value>(payload) else {
            return false;
        };
        if message.get("type").and_then(Value::as_str) != Some(ENVELOPE_TYPE) {
            return false;
        }
        let Some(body) = message.get("body") else {
            return false;
        };
        let keys = [
            message.get("thid").and_then(Value::as_str),
            body.get("threadId").and_then(Value::as_str),
        ];
        let Ok(mut pending) = self.inner.pending.lock() else {
            return false;
        };
        for key in keys.into_iter().flatten() {
            if pending.get(key).is_some_and(|(peer, _)| peer == sender)
                && let Some((_, tx)) = pending.remove(key)
            {
                let _ = tx.send(body.clone());
                return true;
            }
        }
        false
    }
}

/// Drops a request's waiter however the call ends.
struct ForgetOnDrop<'a>(&'a RequesterInner, &'a str);

impl Drop for ForgetOnDrop<'_> {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.0.pending.lock() {
            pending.remove(self.1);
        }
    }
}

/// The document a DIDComm binding envelope carries, and the thread to answer
/// on (the envelope's own `id`, which is what a DIDComm caller correlates on).
/// `None` for anything that is not a Trust-Task envelope.
pub fn didcomm_request(payload: &[u8]) -> Option<(String, Vec<u8>)> {
    let message: serde_json::Value = serde_json::from_slice(payload).ok()?;
    if message.get("type")?.as_str()? != ENVELOPE_TYPE {
        return None;
    }
    let thread = message.get("id")?.as_str()?.to_string();
    let document = serde_json::to_vec(message.get("body")?).ok()?;
    Some((thread, document))
}

/// Full jitter over `min(cap, base · 2^attempt)`.
fn connect_backoff(attempt: u32) -> Duration {
    let ceiling = connect_backoff_ceiling(attempt);
    let max_ms = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(rand::rng().random_range(0..=max_ms))
}

/// `min(cap, base · 2^attempt)`, saturating.
fn connect_backoff_ceiling(attempt: u32) -> Duration {
    let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    CONNECT_RETRY_BASE
        .saturating_mul(factor)
        .min(CONNECT_RETRY_CAP)
}

/// "Does this identity's own DID resolve over the network right now?",
/// asked at most once per [`SELF_RESOLUTION_FRESH_FOR`] while it keeps
/// succeeding. Each real check resolves through a throwaway resolver, so no
/// cached copy can answer for the network.
struct SelfResolution {
    did: String,
    resolver_url: Option<String>,
    last_confirmed: Option<tokio::time::Instant>,
}

impl SelfResolution {
    fn new(did: &str, resolver_url: Option<&str>) -> Self {
        Self {
            did: did.to_string(),
            resolver_url: resolver_url.map(str::to_string),
            last_confirmed: None,
        }
    }

    async fn is_resolvable(&mut self) -> bool {
        if !needs_network_probe(&self.did) {
            return true;
        }
        let now = tokio::time::Instant::now();
        if self
            .last_confirmed
            .is_some_and(|at| now.saturating_duration_since(at) < SELF_RESOLUTION_FRESH_FOR)
        {
            return true;
        }
        let ok = resolves_now(&self.did, self.resolver_url.as_deref()).await;
        self.last_confirmed = ok.then_some(now);
        ok
    }
}

/// Only methods resolved over the network are gated: did:web, did:webvh, a
/// did:scid:vh:1, whose log is a did:webvh log, and did:webs.
fn needs_network_probe(did: &str) -> bool {
    vta_sdk::did_scid::is_network_resolved(did)
}

async fn resolves_now(did: &str, resolver_url: Option<&str>) -> bool {
    let mut builder = DIDCacheConfigBuilder::default()
        .with_host_policy(vta_sdk::resolver::webvh_host_policy())
        .with_max_did_size_in_bytes(vta_sdk::resolver::MAX_RESOLVABLE_DID_BYTES);
    if let Some(url) = resolver_url {
        builder = builder.with_network_mode(url);
    }
    let resolver = match DIDCacheClient::new(builder.build()).await {
        Ok(r) => r,
        Err(e) => {
            debug!(error = %e, "could not build a resolver for the self-resolution check");
            return false;
        }
    };
    let resolved = resolver.resolve(did).await;
    // Must stop before dropping: in network mode the client holds a
    // reconnecting websocket task that a drop would abandon.
    resolver.stop();
    match resolved {
        Ok(_) => true,
        Err(e) => {
            debug!(%did, error = %e, "own DID does not resolve yet");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn waiting(requester: &Requester, id: &str, peer: &str) -> oneshot::Receiver<Value> {
        let (tx, rx) = oneshot::channel();
        requester
            .inner
            .pending
            .lock()
            .unwrap()
            .insert(id.to_string(), (peer.to_string(), tx));
        rx
    }

    fn envelope(thid: Option<&str>, body: Value) -> Vec<u8> {
        let mut m = json!({ "id": "m-2", "type": ENVELOPE_TYPE, "body": body });
        if let Some(t) = thid {
            m["thid"] = json!(t);
        }
        serde_json::to_vec(&m).unwrap()
    }

    struct Knows(&'static str);

    #[async_trait::async_trait]
    impl Responder for Knows {
        fn name(&self) -> &str {
            "test"
        }
        fn did(&self) -> &str {
            "did:example:host"
        }
        fn knows(&self, sender: &str) -> bool {
            sender == self.0
        }
        async fn answer(&self, _: &str, _: &[u8]) -> Option<Value> {
            None
        }
    }

    /// Senders the host does not know leave room for whom it knows, its
    /// mediator and a peer that owes it an answer.
    #[tokio::test]
    async fn unknown_senders_leave_places_for_those_the_host_knows() {
        let requester = Requester::new();
        let _answer = waiting(&requester, "req-1", "did:example:registry");
        let session = IdentitySession::new(
            Arc::new(Knows("did:example:community")),
            "did:example:mediator".into(),
            Vec::new(),
        )
        .with_requester(requester);
        let handled = Handled::default();
        let places = HostPlaces::new(HeldByHost::default());
        let admit = |id: &str, sender: &str| admit(&places, &session, &handled, &frame(id, sender));
        let mut held = Vec::new();
        for i in 0..crate::inbound_places::UNKNOWN.held.frames {
            let unknown = format!("did:example:unknown-{i}");
            match admit(&unknown, &unknown) {
                Verdict::Admitted(admission) => held.push(admission),
                _ => panic!("no room for {unknown}"),
            }
        }
        assert!(matches!(admit("late", "did:example:late"), Verdict::Left));
        // Senders with a `did:key` have places apart from both.
        for i in 0..crate::inbound_places::UNKNOWN.held.frames {
            let unknown = format!("did:key:z{i}");
            match admit(&unknown, &unknown) {
                Verdict::Admitted(admission) => held.push(admission),
                _ => panic!("no room for {unknown}"),
            }
        }
        for known in [
            "did:example:community",
            "did:example:mediator",
            "did:example:registry",
        ] {
            let Verdict::Admitted(admission) = admit(known, known) else {
                panic!("no room for {known}");
            };
            tokio::time::timeout(Duration::from_secs(5), admission.place())
                .await
                .expect("a place at once");
        }
    }

    fn frame(id: &str, sender: &str) -> Inbound {
        Inbound::new(
            affinidi_messaging_core::ReceivedMessage {
                id: id.to_string(),
                sender: Some(sender.to_string()),
                recipient: "did:example:host".to_string(),
                payload: b"{}".to_vec(),
                protocol: Protocol::DIDComm,
                verified: true,
                encrypted: true,
            },
            None,
            affinidi_messaging_core::InboundAck(id.to_string()),
        )
    }

    /// A frame offered again while it is handled is left alone, by the next
    /// session too; one done with is acknowledged again. Neither needs room.
    #[tokio::test]
    async fn a_frame_offered_again_is_handled_once() {
        let session = IdentitySession::new(
            Arc::new(Knows("did:example:community")),
            "did:example:mediator".into(),
            Vec::new(),
        );
        let handled = Arc::new(Handled::default());
        let one = frame("one", "did:example:someone");
        // Each call as in a new session: only `handled` is kept.
        let offer = || {
            admit(
                &HostPlaces::new(HeldByHost::default()),
                &session,
                &handled,
                &one,
            )
        };

        assert!(matches!(offer(), Verdict::Admitted(_)));
        let working = handled.start("one");
        assert!(matches!(offer(), Verdict::Left));
        working.done();
        assert!(matches!(offer(), Verdict::Dropped), "acknowledged again");

        // A handler that did not come to its end leaves the frame unhandled.
        let two = frame("two", "did:example:someone");
        drop(handled.start("two"));
        let again = admit(
            &HostPlaces::new(HeldByHost::default()),
            &session,
            &handled,
            &two,
        );
        assert!(matches!(again, Verdict::Admitted(_)));
    }

    /// A reply that did not go out with its session goes out with the next, and
    /// its request is not handled again.
    #[tokio::test]
    async fn a_reply_lost_with_its_session_is_sent_by_the_next() {
        use std::sync::atomic::AtomicUsize;

        let handled = Arc::new(Handled::default());
        let runs = AtomicUsize::new(0);
        let sent = Mutex::new(Vec::new());
        let sent_replies = &sent;
        for (outcome, settled) in [
            (Sent::SessionLost, false),
            (Sent::SessionLost, false),
            (Sent::Settled, true),
        ] {
            assert_eq!(handled.seen("one"), Seen::No, "it is taken");
            let done = answer_once(
                handled.start("one"),
                || async {
                    let run = runs.fetch_add(1, Ordering::SeqCst);
                    Some(Reply {
                        to: "did:example:someone".into(),
                        body: ReplyBody::Tsp(vec![run as u8]),
                    })
                },
                |reply| async move {
                    if let ReplyBody::Tsp(bytes) = &reply.body {
                        sent_replies.lock().unwrap().push(bytes.clone());
                    }
                    outcome
                },
            )
            .await;
            assert_eq!(done, settled);
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(*sent.lock().unwrap(), vec![vec![0]; 3]);
        assert_eq!(handled.seen("one"), Seen::Done);
        assert!(handled.ids().owed.is_empty());
    }

    #[test]
    fn a_reply_owed_too_long_is_given_up() {
        let handled = Arc::new(Handled::default());
        for i in 0..=OWED_KEPT {
            let reply = Reply {
                to: "did:example:someone".into(),
                body: ReplyBody::Tsp(Vec::new()),
            };
            handled.start(&i.to_string()).owe(Arc::new(reply));
        }
        assert_eq!(handled.seen("0"), Seen::Done);
        assert_eq!(handled.seen("1"), Seen::No);
        assert_eq!(handled.ids().owed.len(), OWED_KEPT);
    }

    #[test]
    fn only_so_many_handled_frames_are_remembered() {
        let handled = Arc::new(Handled::default());
        for i in 0..=HANDLED_KEPT {
            handled.start(&i.to_string()).done();
        }
        assert_eq!(handled.seen("0"), Seen::No);
        assert_eq!(handled.seen("1"), Seen::Done);
        assert_eq!(handled.ids().done.len(), HANDLED_KEPT);
        assert!(handled.ids().working.is_empty());
    }

    #[test]
    fn an_answer_completes_its_request_by_thid_or_thread_id() {
        let requester = Requester::new();
        let mut by_thid = waiting(&requester, "req-1", "did:example:registry");
        let answer = json!({ "id": "a-1", "type": "x#response" });
        assert!(requester.complete(
            "did:example:registry",
            &envelope(Some("req-1"), answer.clone())
        ));
        assert_eq!(by_thid.try_recv().unwrap(), answer);

        let mut by_thread = waiting(&requester, "req-2", "did:example:registry");
        let answer = json!({ "id": "a-2", "threadId": "req-2" });
        assert!(requester.complete("did:example:registry", &envelope(None, answer.clone())));
        assert_eq!(by_thread.try_recv().unwrap(), answer);
        assert!(requester.inner.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn only_the_peer_asked_answers_and_anything_else_is_a_request() {
        let requester = Requester::new();
        let _rx = waiting(&requester, "req-1", "did:example:registry");
        // Another sender naming the same thread is not the answer.
        assert!(!requester.complete("did:example:mallory", &envelope(Some("req-1"), json!({}))));
        // An unknown thread, or a message that is not a binding envelope, is not one either.
        assert!(!requester.complete("did:example:registry", &envelope(Some("other"), json!({}))));
        assert!(!requester.complete("did:example:registry", b"{\"type\":\"ping\"}"));
        assert_eq!(requester.inner.pending.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_request_without_a_session_is_not_connected() {
        let requester = Requester::new();
        assert!(!requester.is_connected());
        let err = requester
            .request(
                "did:example:registry",
                json!({ "id": "req-1" }),
                Duration::from_millis(10),
            )
            .await
            .unwrap_err();
        assert_eq!(err, RequestError::NotConnected);
        let err = requester
            .request("did:example:registry", json!({}), Duration::from_millis(10))
            .await
            .unwrap_err();
        assert_eq!(err, RequestError::NoId);
    }

    #[test]
    fn the_backoff_grows_to_its_cap_and_never_past_it() {
        assert_eq!(connect_backoff_ceiling(0), CONNECT_RETRY_BASE);
        assert_eq!(connect_backoff_ceiling(1), CONNECT_RETRY_BASE * 2);
        assert_eq!(connect_backoff_ceiling(5), CONNECT_RETRY_CAP);
        assert_eq!(connect_backoff_ceiling(u32::MAX), CONNECT_RETRY_CAP);
        for attempt in [0, 3, 40] {
            assert!(connect_backoff(attempt) <= connect_backoff_ceiling(attempt));
        }
    }

    #[test]
    fn only_network_resolved_methods_are_gated() {
        assert!(needs_network_probe("did:webvh:QmScid:example.com:w"));
        assert!(needs_network_probe("did:web:example.com"));
        assert!(!needs_network_probe("did:key:z6MkExample"));
        assert!(!needs_network_probe("did:peer:2zExample"));
    }

    #[test]
    fn a_didcomm_envelope_threads_on_its_own_id() {
        let document = json!({ "id": "urn:uuid:doc", "type": "https://trusttasks.org/spec/x/0.1" });
        let payload = serde_json::to_vec(&json!({
            "id": "urn:uuid:envelope",
            "type": ENVELOPE_TYPE,
            "body": document,
        }))
        .unwrap();
        let (thread, body) = didcomm_request(&payload).expect("an envelope");
        assert_eq!(thread, "urn:uuid:envelope");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            document
        );
    }

    #[test]
    fn a_didcomm_message_that_is_not_an_envelope_is_not_a_request() {
        for typ in [
            "https://didcomm.org/report-problem/2.0/problem-report",
            "https://didcomm.org/trust-ping/2.0/ping",
            "https://trusttasks.org/spec/trust-task-discovery/0.3",
        ] {
            let payload =
                serde_json::to_vec(&json!({ "id": "urn:uuid:x", "type": typ, "body": {} }))
                    .unwrap();
            assert!(didcomm_request(&payload).is_none(), "{typ}");
        }
        assert!(didcomm_request(b"not json").is_none());
    }

    #[tokio::test]
    async fn a_did_key_identity_is_never_gated() {
        let mut probe = SelfResolution::new("did:key:z6MkExample", None);
        assert!(probe.is_resolvable().await);
    }

    #[tokio::test]
    async fn shutdown_interrupts_a_wait() {
        let (tx, mut rx) = watch::channel(false);
        let waiting = tokio::spawn(async move {
            until_shutdown(&mut rx, tokio::time::sleep(Duration::from_secs(3600))).await
        });
        tx.send(true).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("shutdown must not wait out the sleep")
            .unwrap();
        assert!(out.is_none());
    }
}
