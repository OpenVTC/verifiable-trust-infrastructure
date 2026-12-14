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
/// revocation notice, repeated as a fresh document per attempt on the push
/// engine's schedule until the client acknowledges it, refuses it for good, or
/// `deliver_by` passes ([`trust_task_push::push_trust_task_until_answered`];
/// hcp.md §8). The push engine stays the one retry owner.
#[cfg_attr(not(feature = "hcp"), allow(dead_code))]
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
/// (`trust_tasks::hcp::fetch::deliver_due`).
pub async fn sweep(state: &AppState) -> Result<(), AppError> {
    let wiring = state.didcomm_bridge.push_wiring();
    let swept = trust_task_push::sweep(&context(state, &wiring)).await;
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
/// service, each with its own drain loop. Called from
/// [`crate::messaging::service::build_messaging`] for every new session, since
/// a named transport belongs to the service it was added to.
pub(crate) fn register_transports(
    service: &MessagingService,
    outbox: Arc<dyn OutboxStore>,
    pushes: KeyspaceHandle,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] atm: &Arc<ATM>,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] profile: &Arc<ATMProfile>,
    #[cfg_attr(not(feature = "tsp"), allow(unused))] mediator_did: &str,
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
        let drain = tokio::spawn(affinidi_messaging_delivery::drain_loop_via(
            outbox.clone(),
            trust_task_push::TSP_TRANSPORT_ID.into(),
            tsp,
            DRAIN_INTERVAL,
        ));
        tasks.push(drain.abort_handle());
    }
    // A recipient's REST endpoint comes from its DID document: the URL guard
    // and the client's resolver both hold it to this process's endpoint
    // policy (loopback and private networks only with
    // `VTA_ALLOW_PRIVATE_ENDPOINTS`).
    let push_policy = vta_sdk::http::EndpointPolicy::process_default();
    let rest: Arc<dyn MessageTransport> = Arc::new(trust_task_push::RestPushTransport::new(
        pushes,
        vta_sdk::http::foreign_fetch_client_for(push_policy),
        Arc::new(move |url: &str| {
            vta_sdk::http::guard_peer_endpoint(url, push_policy).map_err(|e| e.to_string())
        }),
    ));
    service.add_transport(trust_task_push::REST_TRANSPORT_ID.into(), rest.clone());
    let drain = tokio::spawn(affinidi_messaging_delivery::drain_loop_via(
        outbox,
        trust_task_push::REST_TRANSPORT_ID.into(),
        rest,
        DRAIN_INTERVAL,
    ));
    tasks.push(drain.abort_handle());
}
