//! The **collector**: the connections the VTA holds for the principal's persona
//! DIDs (VTI-NTF-080 – 098). Who collects for which identifier is decided in
//! [`crate::operations::collection`]; this module only acts on it.
//!
//! # Shape
//!
//! One supervisor ([`run`]) reconciles the connections it holds with the plan
//! every [`RECONCILE_INTERVAL`] and whenever a claim, a release or a change of
//! a context's setting asks it to. For each identifier the plan gives the VTA it opens **one**
//! session: its own TDK and ATM, holding only that identifier's keys, one
//! profile, one websocket at the mediator the identifier's document names, and
//! the delivery layer over it, which carries DIDComm and TSP on that one socket.
//!
//! - **One socket per DID.** [`CollectionControl::insert`] refuses a second
//!   session for an identifier; a session is opened only under the identifier's
//!   lock after re-reading its claim, and closed (`graceful_shutdown`, which
//!   stops the websocket) before a grant is answered. The VTA's own DID is
//!   never a candidate and is refused here again.
//! - **No connection for several contexts** (VTI-NTF-089): a session holds one
//!   identifier, so it serves one context. What the connections of different
//!   contexts reveal in common to the mediator is the network address of this
//!   node, and when they were opened — `docs/02-vta/collection.md`.
//! - **Inside the boundary** (VTI-NTF-089): the keys are loaded under internal
//!   authority in this process — inside the enclave, for a TEE VTA — and never
//!   leave it; what the host carries is what the mediator sees.
//! - **Eviction** (VTI-NTF-085): the transport backs off on a connection that
//!   dies young (`affinidi-messaging-sdk`'s escalating reconnect). The session
//!   counts such closures, and after [`CONFLICT_BOUND`] within
//!   [`CONFLICT_WINDOW`] it stops, records the conflict, and audits it.
//! - **Rotation, mediator change** (VTI-NTF-090): a session is rebuilt when the
//!   identifier's methods or mediator change; the claim is untouched. The VTA
//!   does not keep collecting at a mediator the document no longer names
//!   (a SHOULD it does not meet yet; see the docs).
//! - **An identifier that no longer resolves** (#3179): before loading an
//!   identifier's keys — each load is an audit row — the supervisor resolves
//!   it, since the mediator authenticates the session by resolving it too. One
//!   that does not resolve is retried with the usual backoff without loading
//!   anything, and after [`UNRESOLVED_PARK_AFTER`] such failures in a row it is
//!   **parked**: tried again only every [`PARKED_RETRY_DELAY`], with one warning
//!   naming the command that deletes it if it is retired. A held session whose
//!   identifier stops resolving is closed, so its token refresh does not
//!   re-authenticate in a loop. Nothing here deletes an identifier: a log that
//!   is not served looks the same as a host that is down.
//!
//! [`CollectionControl::insert`]: crate::operations::collection::CollectionControl::insert

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use affinidi_messaging_core::{ConnState, Inbound, MessageTransport, Protocol};
use affinidi_messaging_delivery::{Delivery, InMemoryOutboxStore, MessagingService};
use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::messaging::profiles::ATMProfile;
use affinidi_tdk::messaging::{ATM, DidCommTransport};
use affinidi_tdk::secrets_resolver::SecretsResolver;
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use vta_sdk::notifications::identity;

use crate::operations::collection::{
    self as engine, Assignment, Candidate, CollectingSession, ConflictRecord,
};
use crate::server::AppState;
use crate::trust_tasks::collection::{CollectedIdentity, answer_collected};

/// How often the supervisor reconciles without being asked.
pub const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
/// A connection closed sooner than this after it opened counts towards a
/// conflict.
pub const STABLE_CONNECTION: Duration = Duration::from_secs(30);
/// The bound VTI-NTF-085 requires the VTA to state: after this many
/// short-lived connections within [`CONFLICT_WINDOW`], it stops.
pub const CONFLICT_BOUND: usize = 5;
/// The window [`CONFLICT_BOUND`] is counted over.
pub const CONFLICT_WINDOW: Duration = Duration::from_secs(15 * 60);
/// How long a session's websocket may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a session goes between checks that its keys are still in force,
/// at most. A rotation's switch and the end of its overlap are on the clock
/// and are met exactly ([`watch_key_force`]); a retirement off the clock (a
/// record retired, a change removing the key being published) is seen within
/// this, and at once where the operation kicks the collector.
pub const KEY_FORCE_POLL: Duration = Duration::from_secs(1);
/// Collected documents handled at once, per identifier.
const MAX_INFLIGHT: usize = 8;
/// The longest the supervisor waits before retrying an identifier whose
/// session would not open.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(600);
/// Failures in a row to resolve an identifier after which it is parked
/// (#3179): with [`MAX_RETRY_DELAY`]'s backoff, about half an hour of trying.
pub const UNRESOLVED_PARK_AFTER: u32 = 6;
/// How often a parked identifier is tried again.
pub const PARKED_RETRY_DELAY: Duration = Duration::from_secs(6 * 3600);
/// Failures in a row to resolve a held session's identifier after which the
/// session is closed: one failed resolution is a blip, not a retirement.
pub const HELD_CLOSE_AFTER: u32 = 3;
/// Outage passes in a row after which an identifier is parked (or a held
/// session closed) anyway: about six hours at [`MAX_RETRY_DELAY`]. A VTA whose
/// only collected identifiers are all gone sees every pass as an outage, and
/// the exemption must not keep it trying them for ever.
pub const OUTAGE_PARK_AFTER: u32 = 36;

/// Why a session would not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The identifier did not resolve, so no key was loaded.
    Unresolved,
    /// The identifier did not resolve, but neither did any other this pass:
    /// the resolver, or this VTA's network, is down. Backed off and counted
    /// apart, towards the much later [`OUTAGE_PARK_AFTER`] — not a reset of
    /// a running count of plain failures.
    Outage,
    /// Anything else.
    Other,
}

/// When an identifier is tried again, and what its failures so far say.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Backoff {
    failures: u32,
    unresolved_in_a_row: u32,
    outages_in_a_row: u32,
}

impl Backoff {
    /// Record one failure; answers the wait before the next attempt and
    /// whether this failure parked the identifier (true once, on the failure
    /// that reaches [`UNRESOLVED_PARK_AFTER`]).
    fn fail(&mut self, why: Failure) -> (Duration, bool) {
        let was_parked = self.parked();
        self.failures = self.failures.saturating_add(1);
        match why {
            Failure::Unresolved => {
                self.unresolved_in_a_row = self.unresolved_in_a_row.saturating_add(1);
            }
            Failure::Outage => self.outages_in_a_row = self.outages_in_a_row.saturating_add(1),
            Failure::Other => {
                self.unresolved_in_a_row = 0;
                self.outages_in_a_row = 0;
            }
        }
        if self.parked() {
            return (PARKED_RETRY_DELAY, !was_parked);
        }
        let delay = RECONCILE_INTERVAL
            .saturating_mul(1 << self.failures.min(5))
            .min(MAX_RETRY_DELAY);
        (delay, false)
    }

    fn parked(&self) -> bool {
        self.unresolved_in_a_row >= UNRESOLVED_PARK_AFTER
            || self.outages_in_a_row >= OUTAGE_PARK_AFTER
    }
}

/// DIDComm trust ping, which a recipient answers as its transport's
/// specification requires (VTI-NTF-087's last sentence).
const TRUST_PING: &str = "https://didcomm.org/trust-ping/2.0/ping";
const TRUST_PING_RESPONSE: &str = "https://didcomm.org/trust-ping/2.0/ping-response";

/// One identifier's session. See the module docs.
pub struct PersonaSession {
    atm: Arc<ATM>,
    cancel: CancellationToken,
    fingerprint: String,
}

impl CollectingSession for PersonaSession {
    fn close(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.cancel.cancel();
            // What actually stops the websocket: `graceful_shutdown` walks the
            // profile map and stops each transport. Dropping the ATM would
            // abandon the socket, which keeps reconnecting and holding the
            // mediator's one slot for the DID.
            self.atm.graceful_shutdown().await;
        })
    }

    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

/// Run the collector until `shutdown`, then close every connection it holds.
///
/// Before its first pass it records integrations provisioned before this
/// release ([`engine::backfill_provisioned`]), and opens nothing until that has
/// succeeded: collection is on by default (VTI-NTF-094), and an integration's
/// DID not yet recorded would be one the VTA connects for beside its holder.
pub async fn run(state: AppState, shutdown: CancellationToken) {
    if let Err(e) = engine::record_suspension(&state).await {
        warn!(error = %e, "could not record the operator's suspension of collection");
    }
    info!(
        suspended = state.collection.suspended(),
        "collector started (VTI-NTF-080 – 098)"
    );
    let mut backfilled = false;
    let mut retry: HashMap<String, (Instant, Backoff)> = HashMap::new();
    loop {
        if !backfilled {
            match engine::backfill_provisioned(&state).await {
                Ok(_) => backfilled = true,
                Err(e) => warn!(error = %e,
                    "could not record integrations provisioned before this release; collecting \
                     for nothing until it succeeds"),
            }
        }
        if backfilled && let Err(e) = reconcile(&state, &shutdown, &mut retry).await {
            warn!(error = %e, "collection pass failed; trying again on the next");
        }
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = state.collection.kicked() => {}
            _ = tokio::time::sleep(RECONCILE_INTERVAL) => {}
        }
    }
    state.collection.stop_all().await;
    info!("collector stopped; every collection connection is closed");
}

fn own_did(state_vta_did: Option<&str>, cand: &Candidate) -> bool {
    state_vta_did.is_some_and(|own| {
        let own = identity(own);
        own == identity(&cand.identifier) || own == identity(&cand.log_did)
    })
}

/// One pass: close what the plan no longer gives the VTA, open what it does.
async fn reconcile(
    state: &AppState,
    shutdown: &CancellationToken,
    retry: &mut HashMap<String, (Instant, Backoff)>,
) -> Result<(), vti_common::error::AppError> {
    let now = crate::clock::now();
    let plan = engine::current_plan(state, now).await?;
    let candidates: Vec<Candidate> = plan.iter().map(|(c, _)| c.clone()).collect();
    if let Err(e) = engine::sweep(state, &candidates, now).await {
        warn!(error = %e, "collection sweep failed");
    }
    let vta_did = state.config.read().await.vta_did.clone();
    let desired: HashMap<String, &Candidate> = plan
        .iter()
        .filter(|(c, a)| {
            matches!(a, Assignment::Vta { open_now: true }) && !own_did(vta_did.as_deref(), c)
        })
        .map(|(c, _)| (identity(&c.log_did), c))
        .collect();

    // Close what is no longer ours, or whose identifier changed under it —
    // its document, or the rotation phase of one of its keys: a switch is a
    // schedule, not a document change, and from it the retiring key is used
    // no more (VTI-KEY-122).
    // Resolution failures are judged together at the end of the pass: when no
    // identifier resolved at all, the resolver (or this VTA's network) is
    // down, and nothing is counted towards closing or parking (#3179 review).
    let mut any_resolved = false;
    let mut held_unresolved: Vec<(String, String, String)> = Vec::new();
    for held in state.collection.collecting() {
        let stale = match desired.get(&held) {
            None => true,
            Some(c) => {
                let current = c
                    .session_fingerprint(&state.keys_ks, crate::clock::unix_secs(now))
                    .await;
                if state.collection.session_fingerprint(&held).as_deref() != Some(current.as_str())
                {
                    true
                } else {
                    match identifier_resolves(state, c).await {
                        Ok(()) => {
                            any_resolved = true;
                            retry.remove(&held);
                        }
                        Err(e) => held_unresolved.push((held.clone(), c.identifier.clone(), e)),
                    }
                    false
                }
            }
        };
        if stale {
            let _guard = state.collection.lock_identifier(&held).await;
            state.collection.stop(&held).await;
            debug!(identifier = %held, "collection connection closed");
        }
    }
    retry.retain(|k, _| desired.contains_key(k));

    // Resolved before the keys are loaded: each load is an audit row, and the
    // mediator authenticates the session by resolving the identifier, so one
    // that does not resolve cannot open (#3179).
    let mut ready: Vec<(String, &Candidate)> = Vec::new();
    let mut due_unresolved: Vec<(String, String, String)> = Vec::new();
    for (key, cand) in &desired {
        if shutdown.is_cancelled() {
            break;
        }
        if state.collection.is_collecting(key) {
            continue;
        }
        if retry.get(key).is_some_and(|(at, _)| Instant::now() < *at) {
            continue;
        }
        match identifier_resolves(state, cand).await {
            Ok(()) => {
                any_resolved = true;
                ready.push((key.clone(), *cand));
            }
            Err(e) => due_unresolved.push((key.clone(), cand.identifier.clone(), e)),
        }
    }
    let outage = !any_resolved && held_unresolved.len() + due_unresolved.len() >= 2;
    let why = if outage {
        Failure::Outage
    } else {
        Failure::Unresolved
    };

    // A held session whose identifier keeps failing to resolve: its token
    // refresh would fail and re-authenticate in a loop, so it is closed after
    // [`HELD_CLOSE_AFTER`] failures in a row and retried like a session that
    // would not open.
    for (key, identifier, e) in held_unresolved {
        // Counted at most once per retry interval, so a burst of kicked passes
        // cannot close a session within seconds.
        if retry.get(&key).is_some_and(|(at, _)| Instant::now() < *at) {
            continue;
        }
        let mut backoff = retry.get(&key).map(|(_, b)| *b).unwrap_or_default();
        let (delay, _) = backoff.fail(why);
        retry.insert(key.clone(), (Instant::now() + delay, backoff));
        if backoff.unresolved_in_a_row >= HELD_CLOSE_AFTER
            || backoff.outages_in_a_row >= OUTAGE_PARK_AFTER
        {
            let _guard = state.collection.lock_identifier(&key).await;
            state.collection.stop(&key).await;
            warn!(identifier = %identifier, error = %e,
                "closed a collection connection: its identifier has not resolved for too \
                 long");
        } else {
            debug!(identifier = %identifier, error = %e,
                "a held identifier did not resolve; kept open for now");
        }
    }
    for (key, identifier, e) in due_unresolved {
        note_failure(retry, key, &identifier, why, &e);
    }

    for (key, cand) in ready {
        if shutdown.is_cancelled() {
            break;
        }
        let _guard = state.collection.lock_identifier(&key).await;
        // Re-read under the lock: a grant that landed since the plan was made
        // must win (VTI-NTF-081).
        if !may_open(state, cand).await? {
            continue;
        }
        match open_session(state, cand).await {
            Ok(session) => {
                let session: Arc<dyn CollectingSession> = session;
                if state.collection.insert(&key, Arc::clone(&session)).is_err() {
                    // Unreachable under the lock; closed rather than kept.
                    session.close().await;
                    continue;
                }
                retry.remove(&key);
                info!(identifier = %cand.identifier, mediator = %cand.mediator_did,
                    "collecting for a persona");
            }
            Err(e) => note_failure(retry, key, &cand.identifier, Failure::Other, &e),
        }
    }
    Ok(())
}

/// Record a failed attempt for `key` and log it: at WARN until the identifier
/// is parked, once at WARN when it is, and at DEBUG while it stays parked.
fn note_failure(
    retry: &mut HashMap<String, (Instant, Backoff)>,
    key: String,
    identifier: &str,
    why: Failure,
    error: &str,
) {
    let mut backoff = retry.get(&key).map(|(_, b)| *b).unwrap_or_default();
    let was_parked = backoff.parked();
    let (delay, parked_now) = backoff.fail(why);
    retry.insert(key, (Instant::now() + delay, backoff));
    if parked_now {
        warn!(identifier = %identifier, error = %error, retry_in = ?delay,
            "an identifier this VTA collects for has kept failing to resolve; trying it only \
             every {}h from now. If it is retired (a purged room's DID, say), delete it: \
             pnm did-mgmt dids delete {identifier} --yes",
            PARKED_RETRY_DELAY.as_secs() / 3600);
    } else if was_parked {
        debug!(identifier = %identifier, error = %error, retry_in = ?delay,
            "a parked identifier still does not resolve");
    } else if why == Failure::Unresolved {
        warn!(identifier = %identifier, error = %error, retry_in = ?delay,
            "could not open a collection connection: the identifier does not resolve");
    } else if why == Failure::Outage {
        warn!(identifier = %identifier, error = %error, retry_in = ?delay,
            "could not open a collection connection: no identifier resolves (the resolver or \
             this VTA's network may be down); parked only after {OUTAGE_PARK_AFTER} such passes");
    } else {
        warn!(identifier = %identifier, error = %error, retry_in = ?delay,
            "could not open a collection connection");
    }
}

/// Whether `cand`'s identifier resolves now. Answers `Ok` when this VTA has no
/// resolver to ask, since the session's own authentication is then the check.
async fn identifier_resolves(state: &AppState, cand: &Candidate) -> Result<(), String> {
    let Some(resolver) = state.did_resolver.as_ref() else {
        return Ok(());
    };
    resolver
        .resolve(&cand.identifier)
        .await
        .map(|_| ())
        .map_err(|e| format!("resolve {}: {e}", cand.identifier))
}

/// Whether the VTA may open its connection for `cand` now, read under the
/// identifier's lock.
async fn may_open(state: &AppState, cand: &Candidate) -> Result<bool, vti_common::error::AppError> {
    // The operator's suspension, then the context's own setting, re-read under
    // the lock a `settings/set` that disables it closes connections under
    // (VTI-NTF-095, VTI-NTF-098).
    if state.collection.suspended()
        || !engine::context_collects_by_default(&state.collection_ks, &cand.context_id).await?
    {
        return Ok(false);
    }
    // A room being retired: its keys are out of force from the retirement's first write and
    // its retirement closes the session under this lock (`rooms/owner/retire/0.1`).
    if crate::operations::room_retirement::did_marked_retiring(&state.keys_ks, &cand.log_did)
        .await?
    {
        return Ok(false);
    }
    let skew = std::time::Duration::from_secs(state.config.read().await.collection.clock_skew_secs);
    let now = crate::clock::now();
    if engine::get_claim(&state.collection_ks, &cand.context_id, &cand.log_did)
        .await?
        .is_some_and(|c| c.keeps_vta_off(now, skew))
    {
        return Ok(false);
    }
    Ok(
        engine::get_conflict(&state.collection_ks, &cand.context_id, &cand.log_did)
            .await?
            .is_none(),
    )
}

/// Open `cand`'s session. Every error after the ATM holds a profile tears it
/// down, so a failed attempt leaves no socket behind.
async fn open_session(state: &AppState, cand: &Candidate) -> Result<Arc<PersonaSession>, String> {
    // Taken before the keys are loaded: a switch passing while they load
    // leaves the session stale at the next pass, never current with the
    // wrong keys (VTI-KEY-122).
    let fingerprint = cand
        .session_fingerprint(&state.keys_ks, crate::clock::now_secs())
        .await;
    let (secrets, signing_id) = engine::collection_secrets(state, cand)
        .await
        .map_err(|e| format!("load the identifier's keys: {e}"))?;
    if secrets.is_empty() {
        return Err("this VTA holds none of the identifier's keys".into());
    }
    let signing_fragment = signing_id
        .as_deref()
        .and_then(|id| id.split_once('#').map(|(_, f)| f.to_string()))
        .ok_or("the identifier publishes no signing key this VTA holds")?;
    let signing: Vec<_> = secrets
        .iter()
        .filter(|s| {
            s.id.split_once('#')
                .is_some_and(|(_, f)| f == signing_fragment)
        })
        .map(|s| s.secret.clone())
        .collect();

    let (atm, profile) = identifier_atm(state, cand, secrets).await?;
    let transport = match connect(&atm, &profile).await {
        Ok(t) => t,
        Err(e) => {
            atm.graceful_shutdown().await;
            return Err(e);
        }
    };
    #[cfg(feature = "tsp")]
    let tsp = crate::messaging::tsp_transport::TspTransport::new((*atm).clone(), profile.clone());
    // A notify / relay pushed to the persona may ask for a receipt; it is
    // answered as the persona, whose session this is, to a sender with standing
    // with the principal (VTI-TRN-061).
    let service = Arc::new(
        MessagingService::with_receipts(
            transport.clone(),
            Arc::new(InMemoryOutboxStore::new()),
            Arc::new(affinidi_tdk::messaging::delivery::AtmReceiptPacker::new(
                (*atm).clone(),
                profile.clone(),
            )),
        )
        .with_receipt_policy(crate::messaging::receipt_policy::VtaReceiptPolicy::shared(
            state,
        )),
    );

    let cancel = CancellationToken::new();
    let me = Arc::new(CollectedIdentity {
        context_id: cand.context_id.clone(),
        identifier: cand.identifier.clone(),
        log_did: cand.log_did.clone(),
        signing,
    });
    let ctx = Arc::new(SessionCtx {
        state: state.clone(),
        me,
        atm: Arc::clone(&atm),
        #[cfg(feature = "tsp")]
        profile,
        service,
        #[cfg(feature = "tsp")]
        tsp,
        cancel: cancel.clone(),
    });
    tokio::spawn(inbound_loop(Arc::clone(&ctx), cancel.clone()));
    tokio::spawn(watch_key_force(
        state.clone(),
        cand.clone(),
        fingerprint.clone(),
        cancel.clone(),
        Some(Arc::clone(&atm)),
    ));
    tokio::spawn(watch_for_conflict(
        state.clone(),
        cand.clone(),
        transport.connection_state(),
        cancel.clone(),
    ));
    Ok(Arc::new(PersonaSession {
        atm,
        cancel,
        fingerprint,
    }))
}

/// An ATM holding only `cand`'s keys, with one profile for it routed through the mediator its
/// document names — and **no** websocket. The collector opens the websocket on it; sending as
/// the identifier (`operations::send_as`, VTI-TRN-024) never does, so it posts through the
/// transports' own send paths and evicts nobody.
pub(crate) async fn identifier_atm(
    state: &AppState,
    cand: &Candidate,
    secrets: Vec<engine::CollectionSecret>,
) -> Result<(Arc<ATM>, Arc<ATMProfile>), String> {
    let resolver = state
        .did_resolver
        .as_ref()
        .ok_or("no DID resolver is configured")?;
    let tdk_config = TDKConfig::builder()
        .with_load_environment(false)
        .with_did_resolver(resolver.clone())
        .build()
        .map_err(|e| format!("build TDK config: {e}"))?;
    let tdk = TDKSharedState::new(tdk_config)
        .await
        .map_err(|e| format!("create TDK state: {e}"))?;
    for s in secrets {
        tdk.secrets_resolver().insert(s.secret).await;
    }
    let atm_config = ATMConfig::builder().with_delete_unprocessable(true);
    #[cfg(feature = "tsp")]
    let atm_config = {
        let ks = state
            .store
            .keyspace(crate::keyspaces::RELATIONSHIPS)
            .map_err(|e| format!("open the relationships keyspace: {e}"))?;
        atm_config.with_relationship_store(Arc::new(
            affinidi_messaging_sdk::PersistentRelationshipStore::new(
                crate::messaging::tsp_relationship_store::KeyspaceRelationshipKv::new(ks),
            ),
        ))
    };
    let atm = Arc::new(
        ATM::new(
            atm_config
                .build()
                .map_err(|e| format!("build ATM config: {e}"))?,
            Arc::new(tdk),
        )
        .await
        .map_err(|e| format!("create ATM: {e}"))?,
    );
    let profile = ATMProfile::new(
        &atm,
        None,
        cand.identifier.clone(),
        Some(cand.mediator_did.clone()),
    )
    .await
    .map_err(|e| format!("create profile: {e}"))?;
    let profile = match atm.profile_add(&profile, false).await {
        Ok(p) => p,
        Err(e) => {
            atm.graceful_shutdown().await;
            return Err(format!("register profile: {e}"));
        }
    };
    Ok((atm, profile))
}

async fn connect(
    atm: &Arc<ATM>,
    profile: &Arc<ATMProfile>,
) -> Result<Arc<dyn MessageTransport>, String> {
    match tokio::time::timeout(CONNECT_TIMEOUT, atm.profile_enable_websocket(profile)).await {
        Ok(res) => res.map_err(|e| format!("enable websocket: {e}"))?,
        Err(_) => return Err("timed out opening the mediator websocket".into()),
    }
    Ok(Arc::new(
        DidCommTransport::new((**atm).clone(), profile.clone())
            .await
            .map_err(|e| format!("bind transport: {e}"))?,
    ))
}

/// Everything a collected frame is handled with.
struct SessionCtx {
    state: AppState,
    me: Arc<CollectedIdentity>,
    atm: Arc<ATM>,
    /// The TSP relationship ops' handle; only TSP reads it.
    #[cfg(feature = "tsp")]
    profile: Arc<ATMProfile>,
    service: Arc<MessagingService>,
    #[cfg(feature = "tsp")]
    tsp: Option<crate::messaging::tsp_transport::TspTransport>,
    /// The session's token: cancelled when one of its keys leaves force.
    cancel: CancellationToken,
}

impl SessionCtx {
    /// Whether the session was stopped — a key it holds left force
    /// ([`watch_key_force`]). Checked by a handler already running before it
    /// signs or encrypts its answer, so nothing in flight answers with a
    /// retiring key after the switch (VTI-KEY-122).
    fn stopped(&self) -> bool {
        if self.cancel.is_cancelled() {
            debug!(identifier = %self.me.identifier,
                "a collected session stopped while an answer was being built — not sent");
            return true;
        }
        false
    }
}

async fn inbound_loop(ctx: Arc<SessionCtx>, cancel: CancellationToken) {
    let mut stream = ctx.service.subscribe();
    let inflight = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            next = stream.next() => {
                let Some(inbound) = next else { break };
                let Ok(permit) = Arc::clone(&inflight).acquire_owned().await else { break };
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle(&ctx, inbound).await;
                });
            }
        }
    }
}

async fn handle(ctx: &SessionCtx, inbound: Inbound) {
    match inbound.message.protocol {
        Protocol::DIDComm => handle_didcomm(ctx, inbound).await,
        #[cfg(feature = "tsp")]
        Protocol::TSP => handle_tsp(ctx, inbound).await,
        other => debug!(protocol = ?other, identifier = %ctx.me.identifier,
            "a collected frame in a protocol this VTA does not take for a persona — dropped"),
    }
}

async fn handle_didcomm(ctx: &SessionCtx, inbound: Inbound) {
    use affinidi_messaging_didcomm::Message;
    let msg: Message = match serde_json::from_slice(&inbound.message.payload) {
        Ok(m) => m,
        Err(e) => {
            debug!(error = %e, "a collected DIDComm frame did not parse — dropped");
            return;
        }
    };
    // Only an encrypted frame from a proven sender is answered: an answer to
    // anyone else would go nowhere it could be checked.
    let sender = match inbound.message.sender.as_deref() {
        Some(s) if inbound.message.encrypted && inbound.message.verified => s.to_string(),
        _ => {
            debug!(identifier = %ctx.me.identifier, "a collected DIDComm frame without a proven sender — dropped");
            return;
        }
    };
    let (typ, body) = if msg.typ == trust_tasks_didcomm::ENVELOPE_TYPE {
        let doc = serde_json::to_vec(&msg.body).unwrap_or_default();
        let Some(reply) = answer_collected(&ctx.state, &ctx.me, &sender, &doc).await else {
            return;
        };
        let Ok(reply) = serde_json::from_slice::<serde_json::Value>(&reply) else {
            return;
        };
        (trust_tasks_didcomm::ENVELOPE_TYPE.to_string(), reply)
    } else if msg.typ == TRUST_PING {
        if msg.body["response_requested"].as_bool() == Some(false) {
            return;
        }
        (TRUST_PING_RESPONSE.to_string(), serde_json::json!({}))
    } else {
        debug!(identifier = %ctx.me.identifier, typ = %msg.typ,
            "a collected DIDComm message that carries no operation — dropped");
        return;
    };
    if ctx.stopped() {
        return;
    }
    let me = ctx.me.identifier.as_str();
    let reply = Message::build(format!("urn:uuid:{}", uuid::Uuid::new_v4()), typ, body)
        .from(me.to_string())
        .to(sender.clone())
        .thid(msg.id.clone())
        .finalize();
    match vti_common::didcomm_pack::pack_authcrypt(&ctx.atm, &reply, &sender, me).await {
        Ok(packed) => {
            if let Err(e) = ctx
                .service
                .send(&sender, packed.into_bytes(), Delivery::BestEffort)
                .await
            {
                warn!(identifier = %me, recipient = %sender, error = %e,
                    "could not send an answer as a collected identifier");
            }
        }
        Err(e) => {
            warn!(identifier = %me, error = %e, "could not pack an answer as a collected identifier")
        }
    }
}

#[cfg(feature = "tsp")]
async fn handle_tsp(ctx: &SessionCtx, inbound: Inbound) {
    use crate::messaging::tsp_inbound::{ControlDecision, decide_control};
    let Some(sender) = inbound.message.sender.clone() else {
        return;
    };
    if let affinidi_messaging_core::InboundKind::RelationshipControl {
        request,
        thread_digest,
        reply_expected,
        ..
    } = &inbound.kind
    {
        // The transport's own exchange, answered as its specification
        // requires of a recipient — as the persona.
        if ctx.stopped() {
            return;
        }
        let tsp = ctx.atm.tsp();
        let result = match decide_control(*request, *reply_expected) {
            ControlDecision::Accept => tsp
                .accept_relationship(&ctx.profile, &sender, *thread_digest)
                .await
                .map(|_| ()),
            ControlDecision::Cancel(_) => tsp
                .answer_cancellation(&ctx.profile, &sender, *thread_digest)
                .await
                .map(|_| ()),
            ControlDecision::Nothing => Ok(()),
        };
        if let Err(e) = result {
            debug!(identifier = %ctx.me.identifier, error = %e, "a TSP relationship answer was not sent");
        }
        return;
    }
    let document = match vta_sdk::tsp_binding::open_envelope(&inbound.message.payload) {
        Ok(d) => d,
        Err(reason) => {
            debug!(identifier = %ctx.me.identifier, %reason, "a collected TSP frame is not a binding envelope — dropped");
            return;
        }
    };
    let Some(reply) = answer_collected(&ctx.state, &ctx.me, &sender, &document).await else {
        return;
    };
    if ctx.stopped() {
        return;
    }
    let Some(tsp) = ctx.tsp.as_ref() else {
        return;
    };
    if let Err(e) = tsp
        .send_reply(&sender, &vta_sdk::tsp_binding::wrap_envelope(&reply))
        .await
    {
        warn!(identifier = %ctx.me.identifier, recipient = %sender, error = %e,
            "could not send a TSP answer as a collected identifier");
    }
}

/// Whether a session built on `fingerprint` must stop at `now`: one of its
/// keys changed phase or went out of force since it was opened
/// (VTI-KEY-122, VTI-KEY-125).
pub(crate) async fn session_out_of_force(
    keys_ks: &crate::store::KeyspaceHandle,
    cand: &Candidate,
    fingerprint: &str,
    now: i64,
) -> bool {
    cand.session_fingerprint(keys_ks, now).await != fingerprint
}

/// Stop the session the moment one of its keys leaves force: sleep to the
/// next switch or overlap end of its keys (exactly), or [`KEY_FORCE_POLL`] at
/// most, and cancel the session — its inbound loop stops answering, so it
/// signs and encrypts nothing more with the key — then kick the collector to
/// close its socket and reopen it with the keys in force. The rule is "a
/// retired key can't be used", and from the switch "the node MUST NOT sign
/// with the retiring key" (VTI-KEY-122): the collector's own interval would
/// leave up to 30 s.
pub(crate) async fn watch_key_force(
    state: AppState,
    cand: Candidate,
    fingerprint: String,
    cancel: CancellationToken,
    atm: Option<Arc<ATM>>,
) {
    loop {
        let now_ms = crate::clock::unix_millis(crate::clock::now());
        let boundary = cand
            .next_key_boundary(&state.keys_ks, now_ms.div_euclid(1000))
            .await;
        let wait = boundary
            .map(|t| Duration::from_millis(u64::try_from(t * 1000 - now_ms).unwrap_or(0)))
            .map_or(KEY_FORCE_POLL, |d| d.min(KEY_FORCE_POLL));
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        let now = crate::clock::now_secs();
        if session_out_of_force(&state.keys_ks, &cand, &fingerprint, now).await {
            cancel.cancel();
            warn!(
                identifier = %cand.identifier,
                "a key of a collected identifier left force; its session is stopped and reopened"
            );
            // Close the socket here too, not only at the collector's next
            // pass: until it is closed the profile still holds the retiring
            // keys for the messaging layer's own sends (pickup
            // acknowledgements).
            if let Some(atm) = atm {
                atm.graceful_shutdown().await;
            }
            state.collection.kick();
            return;
        }
    }
}

/// VTI-NTF-085: count the connections that another one closed, and stop at the
/// bound.
async fn watch_for_conflict(
    state: AppState,
    cand: Candidate,
    mut conn: tokio::sync::watch::Receiver<ConnState>,
    cancel: CancellationToken,
) {
    let mut closures = ClosureCounter::default();
    let mut connected_at: Option<Instant> = None;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            changed = conn.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let now = Instant::now();
        match *conn.borrow() {
            ConnState::Connected => connected_at = Some(now),
            ConnState::Disconnected => {
                let Some(since) = connected_at.take() else {
                    continue;
                };
                if now.duration_since(since) >= STABLE_CONNECTION {
                    continue;
                }
                warn!(identifier = %cand.identifier,
                    "a collection connection closed soon after it opened — another connection \
                     for this identifier may be collecting");
                if closures.record(now) {
                    break;
                }
            }
            _ => {}
        }
    }
    // At the bound: stop, record, audit. Spawned apart from the session's own
    // tasks, because stopping the session cancels them.
    tokio::spawn(async move {
        let _guard = state.collection.lock_identifier(&cand.log_did).await;
        let record = ConflictRecord {
            context_id: cand.context_id.clone(),
            log_did: cand.log_did.clone(),
            since: crate::clock::now(),
            closures: CONFLICT_BOUND as u32,
        };
        if let Err(e) = engine::record_conflict(&state.collection_ks, &record).await {
            warn!(error = %e, "could not record a collection conflict");
        }
        state.collection.stop(&cand.log_did).await;
        vta_audit::record_with_detail_best_effort(
            &state.audit_sink,
            "collection.conflict",
            "system:collector",
            Some(&cand.identifier),
            "failure",
            Some("collection"),
            Some(&cand.context_id),
            Some(&format!(
                "another connection closed this VTA's {CONFLICT_BOUND} times within {} minutes; \
                 stopped collecting until a client claims the identifier (VTI-NTF-085)",
                CONFLICT_WINDOW.as_secs() / 60
            )),
        )
        .await;
        warn!(identifier = %cand.identifier,
            "stopped collecting for a persona: another connection keeps closing the VTA's — \
             listed as `conflict` until a client claims it");
    });
}

/// Short-lived connections within [`CONFLICT_WINDOW`].
#[derive(Default)]
struct ClosureCounter {
    at: VecDeque<Instant>,
}

impl ClosureCounter {
    /// Record one; `true` once the bound is reached.
    fn record(&mut self, now: Instant) -> bool {
        self.at.push_back(now);
        while self
            .at
            .front()
            .is_some_and(|t| now.duration_since(*t) > CONFLICT_WINDOW)
        {
            self.at.pop_front();
        }
        self.at.len() >= CONFLICT_BOUND
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3179: an identifier that keeps failing to resolve is parked after
    /// [`UNRESOLVED_PARK_AFTER`] failures in a row, reported once, and then
    /// tried only every [`PARKED_RETRY_DELAY`].
    #[test]
    fn an_identifier_that_never_resolves_is_parked_once() {
        let mut b = Backoff::default();
        let mut parked_reports = 0;
        for n in 1..=UNRESOLVED_PARK_AFTER + 3 {
            let (delay, parked_now) = b.fail(Failure::Unresolved);
            parked_reports += usize::from(parked_now);
            if n < UNRESOLVED_PARK_AFTER {
                assert!(delay <= MAX_RETRY_DELAY, "attempt {n}: {delay:?}");
                assert!(!b.parked());
            } else {
                assert_eq!(delay, PARKED_RETRY_DELAY, "attempt {n}");
                assert!(b.parked());
            }
        }
        assert_eq!(parked_reports, 1, "the parking is reported once");
    }

    /// A pass in which nothing resolved (the resolver is down) backs off, does
    /// not reset a count already running, and parks only after
    /// [`OUTAGE_PARK_AFTER`] such passes — so identifiers that are all gone are
    /// still parked in the end (#3179 review).
    #[test]
    fn an_outage_parks_only_much_later_and_keeps_the_count() {
        let mut b = Backoff::default();
        let mut reports = 0;
        for n in 1..=OUTAGE_PARK_AFTER + 2 {
            let (delay, parked_now) = b.fail(Failure::Outage);
            reports += usize::from(parked_now);
            if n < OUTAGE_PARK_AFTER {
                assert!(delay <= MAX_RETRY_DELAY && !b.parked(), "pass {n}");
            } else {
                assert_eq!(delay, PARKED_RETRY_DELAY, "pass {n}");
            }
        }
        assert_eq!(reports, 1, "parking is reported once");
        let mut b = Backoff::default();
        for _ in 0..5 {
            b.fail(Failure::Outage);
        }
        assert!(!b.parked());
        for _ in 1..UNRESOLVED_PARK_AFTER {
            b.fail(Failure::Unresolved);
        }
        b.fail(Failure::Outage);
        let (_, parked_now) = b.fail(Failure::Unresolved);
        assert!(parked_now, "the outage left the running count alone");
    }

    /// Only failures to resolve, in a row, park: any other failure resets the
    /// count, and keeps the ordinary capped backoff.
    #[test]
    fn other_failures_neither_park_nor_count_towards_parking() {
        let mut b = Backoff::default();
        for _ in 1..UNRESOLVED_PARK_AFTER {
            b.fail(Failure::Unresolved);
        }
        let (delay, parked_now) = b.fail(Failure::Other);
        assert!(!parked_now && !b.parked());
        assert_eq!(delay, MAX_RETRY_DELAY);
        for _ in 0..20 {
            let (delay, _) = b.fail(Failure::Other);
            assert_eq!(delay, MAX_RETRY_DELAY);
        }
        assert!(!b.parked());
    }

    /// VTI-NTF-085: the bound is reached only by enough closures inside the
    /// window; older ones age out.
    #[test]
    fn vti_ntf_085_the_conflict_bound_counts_within_its_window() {
        let mut c = ClosureCounter::default();
        let t0 = Instant::now();
        for i in 0..CONFLICT_BOUND - 1 {
            assert!(!c.record(t0 + Duration::from_secs(i as u64)));
        }
        assert!(c.record(t0 + Duration::from_secs(10)));

        let mut c = ClosureCounter::default();
        for i in 0..CONFLICT_BOUND {
            let at = t0 + CONFLICT_WINDOW.saturating_mul(i as u32 + 1);
            assert!(!c.record(at), "spread past the window, never a conflict");
        }
    }
}
