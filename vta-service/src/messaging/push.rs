//! Pushing a signed Trust Task to a peer — an approver's device, a requester —
//! over whichever transport it speaks, durably, with escalation.
//!
//! The engine is node-neutral and lives in [`vti_common::trust_task_push`],
//! which documents the selection, the evidence and the escalation
//! (VTI-TRN-030, -040, -041, -042). This module lends it what is the VTA's own:
//! the encrypted `trust_task_pushes` keyspace, the outbox, the resolver, the
//! current session's messaging, and what the VTA has learned about which peers
//! are listening on TSP.
//!
//! The session is read from [`crate::didcomm_bridge::DIDCommBridge::push_wiring`]
//! on every call rather than held, because the VTA republishes its messaging on
//! each mediator reconnect.

use std::sync::Arc;
use std::time::Duration;

use affinidi_messaging_core::MessageTransport;
use affinidi_messaging_delivery::{MessagingService, OutboxStore};
use affinidi_tdk::messaging::{ATM, profiles::ATMProfile};
use serde_json::Value;
use tracing::warn;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_common::trust_task_push::{
    self, AttemptEvidence, PushContext, PushMessaging, PushReissuer,
};

use crate::server::AppState;

/// How long the durable-push sweep waits between passes.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// The least time between two passes, when a TSP frame from a watched
/// recipient wakes the sweep early (`TspReachability::watched_seen`).
const MIN_WOKEN_GAP: Duration = Duration::from_secs(2);

/// How often key changes that ended long ago are removed
/// (`operations::dids::held_change::prune`).
#[cfg(feature = "webvh")]
const HELD_CHANGES_TIDY: Duration = Duration::from_secs(3_600);

/// How often a named push transport's drain loop looks for due entries.
const DRAIN_INTERVAL: Duration = Duration::from_secs(2);

/// Every `(recipient, document)` handed to [`push_trust_task`], in order — the
/// unit tests' view of what a push site sent. Recorded before the engine runs,
/// so it holds even where a test has no live messaging session to queue on.
#[cfg(test)]
pub(crate) type PushLog = Arc<std::sync::Mutex<Vec<(String, Value)>>>;

/// One document a push site handed to delivery (unit tests).
#[cfg(test)]
pub(crate) struct Pushed {
    pub recipient_did: String,
    pub body: Value,
}

/// Drain what the push sites of `state` have handed to delivery so far.
#[cfg(test)]
pub(crate) fn take_pushes(state: &AppState) -> Vec<Pushed> {
    std::mem::take(&mut *state.push_log.lock().expect("push log"))
        .into_iter()
        .map(|(recipient_did, body)| Pushed {
            recipient_did,
            body,
        })
        .collect()
}

/// Push a **signed** Trust Task document to `recipient`, durably. `Ok` means
/// the first attempt is queued (VTI-TRN-030), not that it was delivered — see
/// [`trust_task_push::push_trust_task`].
pub async fn push_trust_task(
    state: &AppState,
    recipient: &str,
    document: Value,
    deliver_by: Duration,
) -> Result<String, AppError> {
    #[cfg(test)]
    state
        .push_log
        .lock()
        .expect("push log")
        .push((recipient.to_string(), document.clone()));
    let wiring = state.didcomm_bridge.push_wiring();
    trust_task_push::push_trust_task(&context(state, &wiring), recipient, document, deliver_by)
        .await
}

/// [`push_trust_task`] for a document its recipient must answer: an HCP
/// revocation notice, or a key-change notice to a holder of record, repeated as a fresh document per attempt on the push
/// engine's schedule until the client acknowledges it, refuses it for good, or
/// `deliver_by` passes ([`trust_task_push::push_trust_task_until_answered`];
/// hcp.md §8). The push engine stays the one retry owner.
#[cfg_attr(not(any(feature = "hcp", feature = "webvh")), allow(dead_code))]
pub async fn push_trust_task_until_answered(
    state: &AppState,
    recipient: &str,
    document: Value,
    deliver_by: Duration,
) -> Result<String, AppError> {
    #[cfg(test)]
    state
        .push_log
        .lock()
        .expect("push log")
        .push((recipient.to_string(), document.clone()));
    let wiring = state.didcomm_bridge.push_wiring();
    trust_task_push::push_trust_task_until_answered(
        &context(state, &wiring),
        recipient,
        document,
        deliver_by,
    )
    .await
}

/// One pass over every push: settle, escalate, and expire. Then, with `hcp`,
/// queue again every revocation notice still owed that no push carries
/// (`trust_tasks::hcp::requeue_notices`) and every removal notice likewise
/// (`operations::hcp::requeue_removal_notices`), and record the end of every one the
/// engine has stopped sending for 24 hours after its first attempt
/// (`vta_hcp::notify::expire_due`), and deliver every grant owed to a site
/// whose request the VTA fetched and that no push carries
/// (`trust_tasks::hcp::fetch::deliver_due`). And queue every key-change notice
/// a holder of record is owed and no push carries
/// (`trust_tasks::held_changes::send_due`).
pub async fn sweep(state: &AppState) -> Result<(), AppError> {
    let wiring = state.didcomm_bridge.push_wiring();
    let swept = trust_task_push::sweep(&context(state, &wiring)).await;
    #[cfg(feature = "webvh")]
    crate::trust_tasks::held_changes::send_due(state).await;
    #[cfg(feature = "hcp")]
    {
        crate::trust_tasks::hcp::requeue_notices(state).await;
        crate::operations::hcp::requeue_removal_notices(state).await;
        crate::trust_tasks::hcp::expire_notices(state).await;
        crate::trust_tasks::hcp::fetch::deliver_due(state).await;
    }
    swept
}

/// Run [`sweep`] every [`SWEEP_INTERVAL`], for the life of the process. Spawn
/// once at startup, not per session: each pass reads the current session.
pub async fn sweep_loop(state: AppState) {
    // What was learned about each peer's transport before the restart: a
    // notice to an agent last seen on TSP goes over TSP first again.
    #[cfg(feature = "tsp")]
    match state.tsp_reach.restore(&state.trust_task_pushes_ks).await {
        Ok(n) => tracing::debug!(sightings = n, "restored transport sightings"),
        Err(e) => warn!(error = %e, "could not restore transport sightings"),
    }
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    let mut last = tokio::time::Instant::now();
    #[cfg(feature = "webvh")]
    let mut tidied: Option<tokio::time::Instant> = None;
    loop {
        // A TSP frame from the recipient of an unsettled TSP attempt wakes the
        // pass early, so an attempt lost with a dropped session is sent again
        // at once (`trust_task_push::RESEND_AFTER_RECONNECT`). Woken passes
        // are at least `MIN_WOKEN_GAP` apart, so a chatty peer cannot spin it.
        tokio::select! {
            _ = tick.tick() => {}
            () = woken(&state) => {
                let due = last + MIN_WOKEN_GAP;
                if tokio::time::Instant::now() < due {
                    tokio::time::sleep_until(due).await;
                }
            }
        }
        last = tokio::time::Instant::now();
        if let Err(e) = sweep(&state).await {
            warn!(error = %e, "trust-task push sweep failed; retrying next tick");
        }
        #[cfg(feature = "webvh")]
        if tidied.is_none_or(|at| at.elapsed() >= HELD_CHANGES_TIDY) {
            tidied = Some(tokio::time::Instant::now());
            tidy_held_changes(&state).await;
        }
    }
}

/// Drop the key changes kept no longer, and audit the revocations that ended
/// without every answer.
#[cfg(feature = "webvh")]
pub(crate) async fn tidy_held_changes(state: &AppState) {
    match crate::operations::dids::held_change::prune(&state.webvh_ks, &state.acl_ks).await {
        Ok(ended) => {
            crate::trust_tasks::held_changes::record_unanswered(state, &ended).await;
            crate::trust_tasks::held_changes::record_silent(state).await;
        }
        Err(e) => warn!(error = %e, "ended key changes not tidied up; retrying later"),
    }
}

/// Resolves when a TSP frame arrives from the recipient of an unsettled TSP
/// attempt; never, in a build without TSP.
async fn woken(state: &AppState) {
    #[cfg(feature = "tsp")]
    state.tsp_reach.watched_seen().await;
    #[cfg(not(feature = "tsp"))]
    {
        let _ = state;
        std::future::pending::<()>().await;
    }
}

fn context<'a>(
    state: &'a AppState,
    wiring: &'a Option<(Arc<MessagingService>, ATM, String)>,
) -> PushContext<'a> {
    PushContext {
        records: &state.trust_task_pushes_ks,
        outbox: &state.outbox_ks,
        resolver: state.did_resolver.as_ref(),
        messaging: wiring
            .as_ref()
            .map(|(service, atm, own_did)| PushMessaging {
                service,
                atm,
                own_did,
            }),
        tsp: cfg!(feature = "tsp"),
        #[cfg(feature = "tsp")]
        learned_tsp: Some(&state.tsp_reach),
        #[cfg(not(feature = "tsp"))]
        learned_tsp: None,
        reissuer: Some(state),
    }
}

/// The VTA signs a new attempt at a push as it signed the original: every push
/// it originates is a request, under its operational key with `proofPurpose:
/// authentication` ([`crate::trust_tasks::sign_outbound_request`]).
///
/// With `hcp`, a revocation notice is owed only while the provider says so
/// (pending, inside its 24 hours), and each attempt signed is counted on it.
#[async_trait::async_trait]
impl PushReissuer for AppState {
    async fn sign_new_attempt(&self, _previous: &Value, next: &mut Value) -> Result<(), AppError> {
        // A grant push carries a fresh response with a newly minted token on
        // every attempt (`hcp/grants/issued`, Delivery rule 3).
        #[cfg(feature = "hcp")]
        crate::trust_tasks::hcp::fetch::reissue(self, next)
            .await
            .map_err(AppError::Internal)?;
        // A key-change notice carries fresh challenges on every attempt.
        #[cfg(feature = "webvh")]
        crate::trust_tasks::held_changes::reissue(self, next)
            .await
            .map_err(AppError::Internal)?;
        if crate::trust_tasks::sign_outbound_request(self, next).await {
            #[cfg(feature = "hcp")]
            crate::trust_tasks::hcp::notice_attempted(self, next).await;
            Ok(())
        } else {
            Err(AppError::Internal(
                "a new attempt at the push could not be signed".into(),
            ))
        }
    }

    async fn still_owed(&self, document: &Value) -> bool {
        #[cfg(feature = "webvh")]
        if let Some(owed) = crate::trust_tasks::held_changes::still_owed(self, document).await {
            return owed;
        }
        #[cfg(feature = "hcp")]
        {
            match crate::trust_tasks::hcp::fetch::still_owed(self, document).await {
                Some(owed) => owed,
                None => crate::trust_tasks::hcp::notice_still_owed(self, document).await,
            }
        }
        #[cfg(not(feature = "hcp"))]
        {
            let _ = document;
            true
        }
    }

    async fn attempt_settled(&self, document: &Value, evidence: AttemptEvidence) {
        #[cfg(feature = "hcp")]
        crate::trust_tasks::hcp::notice_settled(self, document, evidence).await;
        #[cfg(not(feature = "hcp"))]
        let _ = (document, evidence);
    }

    async fn redact_settled(&self, document: &mut Value) {
        #[cfg(feature = "hcp")]
        crate::trust_tasks::hcp::fetch::redact(document);
        #[cfg(not(feature = "hcp"))]
        let _ = document;
    }
}

/// Add the push engine's named TSP and REST transports to one session's
/// service, the TSP one with its session-scoped drain loop. Called from
/// [`crate::messaging::service::build_messaging`] for every new session, since
/// a named transport belongs to the service it was added to.
pub(crate) fn register_transports(
    service: &MessagingService,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] outbox: Arc<dyn OutboxStore>,
    pushes: KeyspaceHandle,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] atm: &Arc<ATM>,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] profile: &Arc<ATMProfile>,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] mediator_did: &str,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] own_did: &str,
    #[cfg_attr(not(feature = "tsp"), allow(unused))]
    tasks: &crate::messaging::service::SessionTasks,
) {
    #[cfg(feature = "tsp")]
    if let Some(primary) = service.primary_transport() {
        let tsp: Arc<dyn MessageTransport> = Arc::new(trust_task_push::TspPushTransport::new(
            atm.clone(),
            profile.clone(),
            mediator_did.to_string(),
            pushes.clone(),
            primary.connection_state(),
        ));
        service.add_transport(trust_task_push::TSP_TRANSPORT_ID.into(), tsp.clone());
        // Held, like the REST drain, while this VTA's own keys are refused
        // or the pushes its replaced keys signed wait to be re-issued (#3284
        // sixth review, L21): the REST drain re-issues them.
        let drain = spawn_drain_via(
            outbox.clone(),
            trust_task_push::TSP_TRANSPORT_ID,
            tsp,
            own_keys_gate(Some(own_did.to_string())),
            tokio_util::sync::CancellationToken::new(),
        );
        tasks.push(drain.abort_handle());
    }
    // The REST transport is registered on each session's service, so a push
    // can name it; its drain is the messaging generation's ([`spawn_rest_push_drain`]):
    // it needs no session, and runs while the VTA is off its mediator
    // (#3284 fourth review, S6).
    service.add_transport(
        trust_task_push::REST_TRANSPORT_ID.into(),
        rest_transport(pushes),
    );
}

/// The REST push transport. A recipient's REST endpoint comes from its DID
/// document: the URL guard and the client's resolver both hold it to this
/// process's endpoint policy (loopback and private networks only with
/// `VTA_ALLOW_PRIVATE_ENDPOINTS`).
fn rest_transport(pushes: KeyspaceHandle) -> Arc<dyn MessageTransport> {
    let push_policy = vta_sdk::http::EndpointPolicy::process_default();
    Arc::new(trust_task_push::RestPushTransport::new(
        pushes,
        vta_sdk::http::foreign_fetch_client_for(push_policy),
        Arc::new(move |url: &str| {
            vta_sdk::http::guard_peer_endpoint(url, push_policy).map_err(|e| e.to_string())
        }),
    ))
}

/// Drain the REST pushes of the outbox until `stop`: one drain per messaging
/// generation (`server::run_with`'s `didcomm_shutdown`), not one per session
/// (#3284 fourth review, S6). The REST transport uses no mediator session,
/// so its drain is not the session's: one per session duplicated it (each
/// ended session's leaked), and one stopped with the session (third review,
/// S4) left REST pushes undrained while the VTA was off its mediator (an
/// outage, a pending rotation of its own DID), their delivery windows
/// closing. The TSP drain, bound to the session's ATM, stays the session's.
///
/// Every push this VTA queues is signed as its own DID, `own_did`, and the
/// drain sends none signed by a key that is retired:
///
/// - while the keys held for it are refused (`own_identity::own_keys_refused`:
///   a rotation of the DID is published and not yet completed), it sends
///   nothing, and what is queued stays queued, its attempts not counted
///   (fifth review, L18);
/// - once its keys are replaced (`own_identity::own_push_reissue_due`), it
///   first re-issues every push not yet handed off, signed by the successors
///   (`trust_task_push::reissue_unsent` through `reissuer`), and sends only
///   then (sixth review, L21).
///
/// A push whose delivery window closes meanwhile is settled `Failed` by the
/// confirmation sweep, as one whose transport never returns.
pub fn spawn_rest_push_drain(
    outbox: KeyspaceHandle,
    pushes: KeyspaceHandle,
    own_did: Option<String>,
    reissuer: Arc<dyn PushReissuer>,
    stop: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    spawn_drain_via(
        Arc::new(vti_common::outbox_store::VtiOutboxStore::new(
            outbox.clone(),
        )),
        trust_task_push::REST_TRANSPORT_ID,
        rest_transport(pushes.clone()),
        reissuing_gate(own_did, pushes, outbox, reissuer),
        stop,
    )
}

/// Whether a drain pass may run; checked before every pass.
pub(crate) type DrainGate =
    Arc<dyn Fn() -> futures_util::future::BoxFuture<'static, bool> + Send + Sync>;

/// A drain's gate for pushes signed as `own_did`: closed while its keys are
/// refused, or while the pushes they signed wait to be re-issued (the TSP
/// drain: the REST drain re-issues them).
#[cfg(any(feature = "tsp", test))]
pub(crate) fn own_keys_gate(own_did: Option<String>) -> DrainGate {
    Arc::new(move || {
        let open = own_did.as_deref().is_none_or(|did| {
            !crate::operations::own_identity::own_keys_refused(did)
                && !crate::operations::own_identity::own_push_reissue_due(did)
        });
        Box::pin(async move { open })
    })
}

/// [`own_keys_gate`], re-issuing the pushes signed by replaced keys when they
/// are due, and opening once that is done.
fn reissuing_gate(
    own_did: Option<String>,
    pushes: KeyspaceHandle,
    outbox: KeyspaceHandle,
    reissuer: Arc<dyn PushReissuer>,
) -> DrainGate {
    Arc::new(move || {
        let (own_did, pushes, outbox, reissuer) = (
            own_did.clone(),
            pushes.clone(),
            outbox.clone(),
            reissuer.clone(),
        );
        Box::pin(async move {
            let Some(did) = own_did else {
                return true;
            };
            if crate::operations::own_identity::own_keys_refused(&did) {
                return false;
            }
            if !crate::operations::own_identity::own_push_reissue_due(&did) {
                return true;
            }
            match trust_task_push::reissue_unsent(&pushes, &outbox, &*reissuer, &did).await {
                Ok(n) => {
                    crate::operations::own_identity::set_own_push_reissue_due(&did, false);
                    if n > 0 {
                        tracing::info!(
                            reissued = n,
                            "pushes signed by this VTA's replaced keys were re-issued, signed by \
                             their successors"
                        );
                    }
                    true
                }
                Err(e) => {
                    warn!(error = %e, "could not re-issue pushes signed by replaced keys; holding them");
                    false
                }
            }
        })
    })
}

/// The drain of one named transport over `outbox`, until `stop`, skipping
/// every pass `gate` closes: nothing is sent, and nothing queued is touched.
pub(crate) fn spawn_drain_via(
    outbox: Arc<dyn OutboxStore>,
    transport_id: &str,
    transport: Arc<dyn MessageTransport>,
    gate: DrainGate,
    stop: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let transport_id = transport_id.to_string();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DRAIN_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut was_held = false;
        loop {
            tokio::select! {
                _ = stop.cancelled() => return,
                _ = ticker.tick() => {}
            }
            if !gate().await {
                if !was_held {
                    warn!(
                        transport = %transport_id,
                        "queued pushes are held: this VTA's own keys are refused, or pushes \
                         signed by keys it replaced wait to be re-issued"
                    );
                }
                was_held = true;
                continue;
            }
            was_held = false;
            let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
                continue;
            };
            let now_ms = now.as_millis().min(u64::MAX as u128) as u64;
            if let Err(e) = affinidi_messaging_delivery::drain_once_via(
                outbox.as_ref(),
                &transport_id,
                transport.as_ref(),
                now_ms,
            )
            .await
            {
                warn!(
                    transport = %transport_id,
                    error = %e,
                    "outbox drain pass failed; retrying next tick"
                );
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_messaging_core::{
        ConnState, Inbound, InboundAck, MessagingError, SendReceipt, TransportKind,
    };
    use affinidi_messaging_delivery::{OutboxEntry, OutboxState};
    use futures_util::stream::BoxStream;
    use tokio::sync::watch;

    /// A REST-like transport that records what it is asked to send.
    struct Recording {
        sent: std::sync::Mutex<Vec<String>>,
        conn: watch::Sender<ConnState>,
    }

    #[async_trait::async_trait]
    impl MessageTransport for Recording {
        fn kind(&self) -> TransportKind {
            TransportKind::Didcomm
        }
        async fn send(&self, dest: &str, _packed: Vec<u8>) -> Result<SendReceipt, MessagingError> {
            self.sent.lock().unwrap().push(dest.to_string());
            Ok(SendReceipt {
                via: TransportKind::Didcomm,
                hop_id: None,
            })
        }
        fn connection_state(&self) -> watch::Receiver<ConnState> {
            self.conn.subscribe()
        }
        fn inbound(&self) -> BoxStream<'static, Inbound> {
            Box::pin(futures_util::stream::empty())
        }
        async fn ack(&self, _ack: InboundAck) -> Result<(), MessagingError> {
            Ok(())
        }
    }

    /// #3284 fourth review, S6: a REST push queued while no messaging
    /// session exists is drained, by the generation's drain, which holds no
    /// session.
    #[tokio::test]
    async fn rest_pushes_drain_while_no_session_is_up() {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            dir.path(),
            &[crate::keyspaces::OUTBOX],
        )
        .unwrap();
        let outbox: Arc<dyn OutboxStore> = Arc::new(vti_common::outbox_store::VtiOutboxStore::new(
            store.keyspace(crate::keyspaces::OUTBOX).unwrap(),
        ));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        outbox
            .put(
                OutboxEntry::new("push-1", "did:example:bob", vec![1], now, now + 600_000)
                    .with_via(trust_task_push::REST_TRANSPORT_ID),
            )
            .await
            .unwrap();
        let transport = Arc::new(Recording {
            sent: Default::default(),
            conn: watch::channel(ConnState::Connected).0,
        });
        let stop = tokio_util::sync::CancellationToken::new();
        let drain = spawn_drain_via(
            outbox.clone(),
            trust_task_push::REST_TRANSPORT_ID,
            transport.clone(),
            own_keys_gate(None),
            stop.clone(),
        );
        tokio::time::timeout(Duration::from_secs(20), async {
            while transport.sent.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the queued REST push was drained");
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let state = outbox.get("push-1").await.unwrap().unwrap().state;
                if state == OutboxState::Sent {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("and recorded sent");
        stop.cancel();
        drain.await.unwrap();
    }

    /// #3284 fifth review, L18: while the host refuses this VTA's own keys,
    /// the REST drain sends none of the pushes they signed, and leaves them
    /// queued, their attempts uncounted; once the rotation completes (the
    /// refusal cleared), they go.
    #[tokio::test]
    async fn rest_pushes_wait_while_the_own_keys_are_refused() {
        let did = format!("did:example:refused-{}", uuid::Uuid::new_v4());
        crate::operations::own_identity::set_own_keys_refused(&did, true);
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            dir.path(),
            &[crate::keyspaces::OUTBOX],
        )
        .unwrap();
        let outbox: Arc<dyn OutboxStore> = Arc::new(vti_common::outbox_store::VtiOutboxStore::new(
            store.keyspace(crate::keyspaces::OUTBOX).unwrap(),
        ));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        outbox
            .put(
                OutboxEntry::new("push-held", "did:example:bob", vec![1], now, now + 600_000)
                    .with_via(trust_task_push::REST_TRANSPORT_ID),
            )
            .await
            .unwrap();
        let transport = Arc::new(Recording {
            sent: Default::default(),
            conn: watch::channel(ConnState::Connected).0,
        });
        let stop = tokio_util::sync::CancellationToken::new();
        let drain = spawn_drain_via(
            outbox.clone(),
            trust_task_push::REST_TRANSPORT_ID,
            transport.clone(),
            own_keys_gate(Some(did.clone())),
            stop.clone(),
        );
        // Three drain passes.
        tokio::time::sleep(DRAIN_INTERVAL * 3).await;
        assert!(transport.sent.lock().unwrap().is_empty(), "nothing sent");
        let entry = outbox.get("push-held").await.unwrap().unwrap();
        assert_eq!(entry.state, OutboxState::Queued, "still queued");
        assert_eq!(entry.attempts, 0, "no attempt counted");

        crate::operations::own_identity::set_own_keys_refused(&did, false);
        tokio::time::timeout(Duration::from_secs(20), async {
            while transport.sent.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the push goes once the rotation completes");
        stop.cancel();
        drain.await.unwrap();
    }
}
