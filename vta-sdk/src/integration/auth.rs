//! Transport selection and authentication for the integration layer.
//!
//! The workspace order, TSP, then DIDComm, then REST, limited to the transports
//! [`TransportPreference`] allows:
//!
//! 1. **TSP**, when this build has the `tsp` feature and the VTA's DID document
//!    names a mediator in a `TSPTransport` service. The connect forms the
//!    relationship the VTA requires before it answers.
//! 2. **DIDComm**, when [`VtaContextConfig::mediator_did`] or the VTA's DID
//!    document (`DIDCommMessaging`) names a mediator. As with TSP, the sender
//!    is authenticated by the message, so there is no token to fetch.
//! 3. **REST** at the VTA's URL: [`VtaClient::from_credential`], then, for a
//!    VTA whose DID method that cannot resolve,
//!    [`crate::session::challenge_response`] through the full TDK stack.
//!    Network errors at the first are final: the VTA is unreachable.
//!
//! A transport that cannot be connected, or on which the VTA does not answer,
//! gives way to the next with a `transport_downgrade` event. An answer from the
//! VTA, a refusal included, is final: the next transport would carry the same
//! one. A failure after more than one transport is [`VtaError::NotReached`],
//! with every transport's error: a refusal over REST after silence on TSP or
//! DIDComm does not say that the VTA refuses the credential.
//!
//! **Silence can force the step down.** Whoever can stop the messages of one
//! transport (its mediator, or the network before it) can move a service to the
//! next, REST included under [`TransportPreference::Auto`]. Where that matters,
//! leave REST out with [`TransportPreference::Allow`]: a transport left out is
//! never used, whatever fails.
//!
//! **A mediator's rate limiter refusing (HTTP 429) is not silence**: the route
//! works, and the message was not taken. The step waits as long as the mediator
//! asks and tries again, within its own share of the time (`Patience`). Only
//! then does the next transport get its turn. Over REST the refusal is the
//! VTA's own, so it is final like any other.
//!
//! Every step has a deadline: an equal share of the time left among the steps
//! left, closing its session included, so a dead route cannot use up what the
//! next one needs. The time, for all of them together, is
//! [`VtaAuthConfig::timeout`].
//!
//! [`VtaContextConfig::mediator_did`]: super::VtaContextConfig::mediator_did
//! [`VtaAuthConfig::timeout`]: super::VtaAuthConfig::timeout

use std::collections::VecDeque;
use std::time::Duration;

use tokio::time::Instant;

use crate::client::VtaClient;
use crate::connect_teardown::{Route, Teardown};
use crate::error::VtaError;
use crate::protocol::matching::Protocol;

use super::{AllowedTransports, DEFAULT_STARTUP_TIMEOUT, TransportPreference, VtaServiceConfig};

/// How long, in seconds, the reachability check waits for the VTA. The step's
/// own deadline usually comes first.
const PROBE_TIMEOUT_SECS: u64 = 15;

/// The first wait after a rate limiter refused, doubled each time; the wait it
/// asks for counts when it is longer. A mediator that asks for none, or for zero
/// seconds, is still not asked again at once.
const RATE_LIMIT_BASE: Duration = Duration::from_secs(1);

/// The longest single wait. A mediator that asks for more is given up on: asked
/// sooner it would only refuse again, and it does not get to say how long a
/// service takes to start.
const RATE_LIMIT_MAX_WAIT: Duration = Duration::from_secs(10);

/// One transport to try, with the mediator it goes through.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Tsp { mediator_did: String },
    DidComm { mediator_did: String },
    Rest,
}

impl Step {
    fn protocol(&self) -> Protocol {
        match self {
            Self::Tsp { .. } => Protocol::Tsp,
            Self::DidComm { .. } => Protocol::Didcomm,
            Self::Rest => Protocol::Rest,
        }
    }

    fn mediator_did(&self) -> Option<&str> {
        match self {
            Self::Tsp { mediator_did } | Self::DidComm { mediator_did } => Some(mediator_did),
            Self::Rest => None,
        }
    }

    /// Whether `e` leaves the VTA's answer open, so that another transport may do
    /// better: silence, or a refusal by the mediator's rate limiter.
    fn gave_no_answer(&self, e: &VtaError) -> bool {
        went_unanswered(e) || (self.mediator_did().is_some() && e.is_rate_limited())
    }

    /// The error for a deadline that passed on this transport.
    fn timed_out(&self, doing: &str) -> VtaError {
        let msg = format!("timed out {doing}");
        match self {
            Self::Tsp { .. } => VtaError::TspTransport(msg),
            Self::DidComm { .. } => VtaError::DidcommTransport(msg),
            Self::Rest => VtaError::Server {
                status: 504,
                body: msg,
            },
        }
    }
}

/// The mediators a VTA can be reached through.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Mediators {
    tsp: Option<String>,
    didcomm: Option<String>,
}

/// The transports to try, in order. Never empty.
///
/// REST is left out when the VTA has no URL and a mediator transport was
/// found: trying it could only replace that transport's error with "no URL".
fn plan(
    allowed: AllowedTransports,
    mediators: &Mediators,
    has_rest_url: bool,
    vta_did: &str,
) -> Result<Vec<Step>, VtaError> {
    let mut steps = Vec::new();
    if allowed.contains(Protocol::Tsp)
        && cfg!(feature = "tsp")
        && let Some(mediator_did) = mediators.tsp.clone()
    {
        steps.push(Step::Tsp { mediator_did });
    }
    if allowed.contains(Protocol::Didcomm)
        && let Some(mediator_did) = mediators.didcomm.clone()
    {
        steps.push(Step::DidComm { mediator_did });
    }
    if allowed.contains(Protocol::Rest) && (has_rest_url || steps.is_empty()) {
        steps.push(Step::Rest);
    }
    if steps.is_empty() {
        return Err(VtaError::NoMatchingProtocol {
            counterparty_did: vta_did.to_string(),
            ours: allowed
                .iter()
                .filter(|p| *p != Protocol::Tsp || cfg!(feature = "tsp"))
                .collect(),
            theirs: [
                (Protocol::Tsp, mediators.tsp.is_some()),
                (Protocol::Didcomm, mediators.didcomm.is_some()),
                (Protocol::Rest, has_rest_url),
            ]
            .into_iter()
            .filter_map(|(p, offered)| offered.then_some(p))
            .collect(),
        });
    }
    Ok(steps)
}

/// `true` when the VTA did not answer: the message or its reply was lost, so
/// another transport may do better. `false` for anything the VTA said.
fn went_unanswered(e: &VtaError) -> bool {
    e.is_network()
        || matches!(
            e,
            VtaError::TspTransport(_)
                | VtaError::DidcommTransport(_)
                | VtaError::DeliveryRefused { .. }
                | VtaError::RepliesNotArriving { .. }
                | VtaError::UnsupportedTransport(_)
        )
}

/// Authenticate to the VTA over the first transport it answers on, among those
/// [`TransportPreference`] allows. See the module docs for the order.
///
/// On a mediator transport that is not the last to try, the VTA is asked to
/// answer a `messaging/ping` first: the mediator accepting a message does not
/// show that the VTA reads it, and a caller whose own request goes unanswered
/// cannot know whether sending it again is safe.
///
/// Call [`VtaClient::shutdown`] when done, on an error too: a TSP or DIDComm
/// client holds a session that reconnects until it is shut down.
pub async fn authenticate(config: &VtaServiceConfig) -> Result<VtaClient, VtaError> {
    let (live, ()) = first_to_answer(config, &Ping).await?;
    Ok(live.into_client())
}

/// What to ask the VTA on each transport, until it answers.
///
/// A trait rather than an async closure, whose future is not provably `Send`
/// for a caller that spawns it.
pub(super) trait Ask {
    type Answer: Send;

    /// `last` says no other transport is left to try.
    fn ask(
        &self,
        client: &VtaClient,
        last: bool,
    ) -> impl Future<Output = Result<Self::Answer, VtaError>> + Send;
}

/// Only whether it answers at all.
struct Ping;

impl Ask for Ping {
    type Answer = ();

    async fn ask(&self, client: &VtaClient, last: bool) -> Result<(), VtaError> {
        if last || client.trust_task_transport() == crate::client::SurfaceTransport::Rest {
            return Ok(());
        }
        let answer = client
            .dispatch_trust_task(
                crate::trust_tasks::TASK_MESSAGING_PING_0_2,
                serde_json::json!({}),
                PROBE_TIMEOUT_SECS,
            )
            .await;
        match answer {
            // Asked on a mediator transport only, so a rate limit is the
            // mediator's: the VTA has not seen the message.
            Err(e) if went_unanswered(&e) || e.is_rate_limited() => Err(e),
            // Any answer shows the route works, a refusal too: what this DID
            // may do is for the caller's own request to find out.
            _ => Ok(()),
        }
    }
}

/// Connect over each allowed transport in turn and put `question` to the
/// VTA, until it answers.
///
/// The client of a transport given up on is shut down here. The one returned
/// is live until its [`Live`] is closed, dropped or turned into the client.
pub(super) async fn first_to_answer<Q: Ask + Sync>(
    config: &VtaServiceConfig,
    question: &Q,
) -> Result<(Live, Q::Answer), VtaError> {
    let deadline = Instant::now() + config.auth.timeout.unwrap_or(DEFAULT_STARTUP_TIMEOUT);
    let allowed = config.context.transport_preference.allowed();
    let (mediators, unresolved) = discover_mediators(config, allowed, deadline).await?;
    let has_rest_url =
        config.auth.url_override.is_some() || config.auth.credential.vta_url.is_some();
    let mut steps = VecDeque::from(plan(
        allowed,
        &mediators,
        has_rest_url,
        &config.auth.credential.vta_did,
    )?);

    // What went wrong on the transports given up on, in order. Those the VTA's
    // unresolved DID kept from being tried count: they went unanswered too.
    let mut given_up = unresolved;
    while let Some(step) = steps.pop_front() {
        let next = steps.front().map(Step::protocol);
        let until = share_of(deadline, 1 + steps.len());
        let failed = match try_step(config, &step, question, next.is_none(), until).await {
            Ok(answered) => return Ok(answered),
            Err(e) if step.gave_no_answer(&e) => e,
            Err(e) => return Err(all_errors(given_up, step.protocol(), e)),
        };
        let Some(next) = next else {
            if config.context.transport_preference == TransportPreference::DidCommOnly {
                tracing::error!(
                    event = "transport_didcomm_only_failed",
                    context = %config.context.id,
                    error = %failed,
                    "DIDComm failed and transport_preference is DidCommOnly; \
                     not falling back to REST",
                );
            }
            return Err(all_errors(given_up, step.protocol(), failed));
        };
        // `event = "transport_downgrade"` is a stable, machine-grep-able tag
        // ops dashboards can count without parsing the human-readable message.
        // A rising rate of this event on an otherwise healthy deployment is a
        // DoS / routing signal worth paging on.
        tracing::warn!(
            event = "transport_downgrade",
            from = %step.protocol(),
            to = %next,
            context = %config.context.id,
            vta_did = %config.auth.credential.vta_did,
            error = %failed,
            "the VTA was not reached over {}; trying {}",
            step.protocol(),
            next,
        );
        given_up.push((step.protocol(), failed));
    }
    unreachable!("plan() returns at least one step, and the last one returns")
}

/// Connect over `step` and put `question` to the VTA, by `until`: again while
/// the mediator's rate limiter refuses and there is time to wait for it.
///
/// A client that got no answer is shut down before this returns. A refused
/// question is asked again on the session it has, since connecting again would
/// cost more of what the limiter counts.
async fn try_step<Q: Ask + Sync>(
    config: &VtaServiceConfig,
    step: &Step,
    question: &Q,
    last: bool,
    until: Instant,
) -> Result<(Live, Q::Answer), VtaError> {
    let mut patience = Patience::new(until);
    let client = loop {
        match tokio::time::timeout_at(until, connect(config, step)).await {
            Ok(Ok(client)) => break client,
            Ok(Err(e)) => patience.after(step, e).await?,
            Err(_) => return Err(patience.out_of_time(step.timed_out("connecting to the VTA"))),
        }
    };
    let live = Live::new(client, step, &config.auth.credential.did);
    loop {
        let asked = tokio::time::timeout_at(until, question.ask(live.client(), last)).await;
        let failed = match asked {
            Ok(Ok(answer)) => return Ok((live, answer)),
            Ok(Err(e)) => match patience.after(step, e).await {
                Ok(()) => continue,
                Err(e) => e,
            },
            Err(_) => patience.out_of_time(step.timed_out("waiting for the VTA's answer")),
        };
        live.close(until).await;
        return Err(failed);
    }
}

/// Waiting for a mediator's rate limiter, never past the step's own deadline.
///
/// Every wait is at least [`RATE_LIMIT_BASE`] and ends before the deadline, so
/// refusals without end cost a step its share of the time and no more, in a
/// number of attempts that the time bounds.
struct Patience {
    until: Instant,
    /// The next wait, unless the mediator asks for longer.
    next: Duration,
    /// The refusal last waited for.
    refused: Option<VtaError>,
}

impl Patience {
    fn new(until: Instant) -> Self {
        Self {
            until,
            next: RATE_LIMIT_BASE,
            refused: None,
        }
    }

    /// Wait before trying again after `e`, or give `e` back when that would not
    /// help: it is no rate limit of the mediator, or asks for longer than there
    /// is.
    async fn after(&mut self, step: &Step, e: VtaError) -> Result<(), VtaError> {
        let VtaError::RateLimited { retry_after, .. } = &e else {
            return Err(e);
        };
        if step.mediator_did().is_none() {
            return Err(e);
        }
        let asked = retry_after
            .and_then(|at| at.duration_since(affinidi_time::now()).ok())
            .unwrap_or_default();
        let wait = asked.max(self.next);
        let left = self.until.saturating_duration_since(Instant::now());
        if wait > RATE_LIMIT_MAX_WAIT || wait >= left {
            return Err(e);
        }
        tracing::info!(
            transport = %step.protocol(),
            wait_ms = wait.as_millis(),
            error = %e,
            "the mediator limits how fast it is asked; waiting before the next attempt",
        );
        self.next = (self.next * 2).min(RATE_LIMIT_MAX_WAIT);
        self.refused = Some(e);
        tokio::time::sleep(wait).await;
        Ok(())
    }

    /// The error when the deadline passed: the refusal that used the time up, if
    /// there was one, since "timed out" would not name the cause.
    fn out_of_time(&mut self, timed_out: VtaError) -> VtaError {
        self.refused.take().unwrap_or(timed_out)
    }
}

/// `last`, with the errors of the transports given up on before it.
///
/// After an unanswered transport the last one's refusal is not the VTA's whole
/// answer: it may refuse over REST what it does over TSP or DIDComm.
fn all_errors(
    mut given_up: Vec<(Protocol, VtaError)>,
    protocol: Protocol,
    last: VtaError,
) -> VtaError {
    if given_up.is_empty() {
        return last;
    }
    given_up.push((protocol, last));
    VtaError::NotReached { attempts: given_up }
}

/// A connected client that is shut down when dropped, in the background.
///
/// The connects clean up after themselves when cancelled part way; from there
/// until the client is handed to the caller, its session is ours to close,
/// whatever becomes of the future holding it.
pub(super) struct Live {
    client: VtaClient,
    teardown: Teardown,
}

impl Live {
    fn new(client: VtaClient, step: &Step, did: &str) -> Self {
        let closing = client.clone();
        // REST holds no session, so nothing ever waits for its teardown.
        let mediator_did = step.mediator_did().unwrap_or_default();
        let teardown = Teardown::arm(
            Route::new(did, mediator_did),
            "integration client",
            async move { closing.shutdown().await },
        );
        Self { client, teardown }
    }

    pub(super) fn client(&self) -> &VtaClient {
        &self.client
    }

    /// Hand the client over, live: closing it is now the caller's to do.
    fn into_client(self) -> VtaClient {
        self.teardown.disarm();
        self.client
    }

    /// Shut the session down, waiting for it no later than `until`.
    ///
    /// A DIDComm session whose mediator stopped answering takes up to a minute
    /// to close, which must not be taken from the next transport or the
    /// caller. What is left then runs in the background, and the next connect
    /// for this DID at the same mediator waits for it within its own time.
    pub(super) async fn close(self, until: Instant) -> VtaClient {
        let Self { client, teardown } = self;
        if tokio::time::timeout_at(until, client.shutdown())
            .await
            .is_ok()
        {
            teardown.disarm();
        } else {
            drop(teardown);
        }
        client
    }
}

/// When the next of `steps_left` steps must end: an equal share of the time to
/// `deadline`.
fn share_of(deadline: Instant, steps_left: usize) -> Instant {
    let now = Instant::now();
    let left = deadline.saturating_duration_since(now);
    now + left / u32::try_from(steps_left.max(1)).unwrap_or(u32::MAX)
}

/// The mediators to reach the VTA through, for the transports allowed.
///
/// [`VtaContextConfig::mediator_did`](super::VtaContextConfig::mediator_did)
/// names the DIDComm mediator outright. Everything else comes from one
/// resolution of the VTA's DID, skipped when nothing would be read from it. A
/// VTA that does not resolve leaves what the configuration names, and is an
/// error only when that is nothing and REST is not allowed; otherwise the
/// transports it kept from being tried are returned beside, with the reason.
async fn discover_mediators(
    config: &VtaServiceConfig,
    allowed: AllowedTransports,
    deadline: Instant,
) -> Result<(Mediators, Vec<(Protocol, VtaError)>), VtaError> {
    let mut found = Mediators::default();
    let mut want_didcomm = false;
    if allowed.contains(Protocol::Didcomm) {
        found.didcomm.clone_from(&config.context.mediator_did);
        want_didcomm = found.didcomm.is_none();
    }
    let want_tsp = allowed.contains(Protocol::Tsp) && cfg!(feature = "tsp");
    if !want_tsp && !want_didcomm {
        return Ok((found, Vec::new()));
    }

    let vta_did = &config.auth.credential.vta_did;
    let resolve = async {
        match config.context.did_resolver.as_ref() {
            Some(resolver) => {
                crate::session::advertised_mediators(vta_did, resolver.as_ref()).await
            }
            None => {
                let resolver = crate::resolver::shared_did_resolver_from_env()
                    .await
                    .map_err(|e| format!("DID resolver init failed: {e}"))?;
                crate::session::advertised_mediators(vta_did, &resolver).await
            }
        }
        .map_err(|e| e.to_string())
    };
    // The resolution is one more step before those it finds.
    let until = share_of(deadline, 1 + allowed.iter().count());
    let resolved: Result<_, String> = tokio::time::timeout_at(until, resolve)
        .await
        .unwrap_or_else(|_| Err("timed out".to_string()));

    match resolved {
        Ok((tsp, didcomm)) => {
            if want_didcomm {
                found.didcomm = didcomm;
            }
            if tsp.is_some() && allowed.contains(Protocol::Tsp) && !cfg!(feature = "tsp") {
                tracing::debug!(
                    context = %config.context.id,
                    vta_did = %vta_did,
                    "the VTA advertises TSP, but this build has no `tsp` feature",
                );
            }
            found.tsp = tsp.filter(|_| want_tsp);
            tracing::debug!(
                context = %config.context.id,
                vta_did = %vta_did,
                tsp_mediator = ?found.tsp,
                didcomm_mediator = ?found.didcomm,
                "mediators the VTA can be reached through",
            );
            Ok((found, Vec::new()))
        }
        Err(e) if found.didcomm.is_none() && !allowed.contains(Protocol::Rest) => {
            Err(VtaError::UnsupportedTransport(format!(
                "the VTA's DID {vta_did} could not be resolved to find its mediator, and only \
                 {allowed} may be used: {e}"
            )))
        }
        Err(e) => {
            tracing::warn!(
                context = %config.context.id,
                vta_did = %vta_did,
                error = %e,
                "the VTA's DID could not be resolved to find its mediators; using what is \
                 configured",
            );
            let unresolved = [(Protocol::Tsp, want_tsp), (Protocol::Didcomm, want_didcomm)]
                .into_iter()
                .filter(|(_, wanted)| *wanted)
                .map(|(protocol, _)| {
                    let why =
                        format!("the VTA's DID could not be resolved to find a mediator: {e}");
                    (protocol, VtaError::UnsupportedTransport(why))
                })
                .collect();
            Ok((found, unresolved))
        }
    }
}

/// Open a client over one transport.
async fn connect(config: &VtaServiceConfig, step: &Step) -> Result<VtaClient, VtaError> {
    let credential = &config.auth.credential;
    // What a mediator client's REST-only calls (`health()`) use. With REST not
    // allowed it gets no URL, so it cannot call one. `DidCommOnly` keeps it, as
    // it always has: it chooses the transport, and leaves those calls alone.
    let rest_url = match config.context.transport_preference {
        TransportPreference::Allow(allowed) if !allowed.contains(Protocol::Rest) => None,
        _ => credential.vta_url.clone(),
    };
    let (client, mediator_did) = match step {
        Step::Rest => return try_rest(config, config.auth.url_override.as_deref()).await,
        #[cfg(feature = "tsp")]
        Step::Tsp { mediator_did } => (
            VtaClient::connect_tsp(
                &credential.did,
                &credential.private_key_multibase,
                &credential.vta_did,
                mediator_did,
                rest_url,
            )
            .await?,
            mediator_did,
        ),
        #[cfg(not(feature = "tsp"))]
        Step::Tsp { .. } => {
            return Err(VtaError::UnsupportedTransport(
                "this build has no `tsp` feature".into(),
            ));
        }
        Step::DidComm { mediator_did } => (
            VtaClient::connect_didcomm(
                &credential.did,
                &credential.private_key_multibase,
                &credential.vta_did,
                mediator_did,
                rest_url,
            )
            .await?,
            mediator_did,
        ),
    };
    tracing::info!(
        context = %config.context.id,
        transport = %step.protocol(),
        mediator_did = %mediator_did,
        vta_did = %credential.vta_did,
        "Connected to the VTA's mediator",
    );
    Ok(client)
}

/// REST. Lightweight (auto-refresh) first, session-REST as
/// a defensive fallback for non-network errors at the first. Network errors
/// propagate immediately — retrying a different REST packer against an
/// unreachable VTA won't help.
async fn try_rest(
    config: &VtaServiceConfig,
    url_override: Option<&str>,
) -> Result<VtaClient, VtaError> {
    let context_id = &config.context.id;
    match VtaClient::from_credential(&config.auth.credential, url_override).await {
        Ok(client) => {
            tracing::info!(
                context = context_id,
                vta_url = client.endpoint_label(),
                "Connected to VTA (REST, auto-refresh enabled)",
            );
            Ok(client)
        }
        Err(e) if e.is_network() => Err(e),
        Err(e) => {
            tracing::debug!(
                context = context_id,
                error = %e,
                "Lightweight REST auth failed (non-network); trying session REST",
            );

            let credential = &config.auth.credential;
            let vta_url = url_override
                .or(credential.vta_url.as_deref())
                .ok_or_else(|| {
                    VtaError::Validation("VTA URL not found in credential or url_override".into())
                })?;

            let token_result = crate::session::challenge_response(
                vta_url,
                &credential.did,
                &credential.private_key_multibase,
                &credential.vta_did,
            )
            .await
            // Keep a typed error typed: a 429 flattened into `Auth` would tell
            // the operator to re-authenticate.
            .map_err(|e| match e.downcast::<VtaError>() {
                Ok(typed) => *typed,
                Err(e) => VtaError::Auth(format!("session challenge-response failed: {e}")),
            })?;

            let client = VtaClient::new(vta_url);
            client.set_token_async(token_result.access_token).await;

            tracing::info!(
                context = context_id,
                vta_url = vta_url,
                "Connected to VTA (REST, session auth)",
            );
            Ok(client)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VTA: &str = "did:example:vta";

    fn mediators(tsp: Option<&str>, didcomm: Option<&str>) -> Mediators {
        Mediators {
            tsp: tsp.map(Into::into),
            didcomm: didcomm.map(Into::into),
        }
    }

    fn order(preference: TransportPreference, found: &Mediators, url: bool) -> Vec<Protocol> {
        plan(preference.allowed(), found, url, VTA)
            .expect("a transport")
            .iter()
            .map(Step::protocol)
            .collect()
    }

    fn allow(list: &str) -> TransportPreference {
        TransportPreference::Allow(list.parse().expect("valid list"))
    }

    /// TSP when this build has it, then whatever follows.
    fn tsp_then(rest: &[Protocol]) -> Vec<Protocol> {
        let mut v = vec![Protocol::Tsp];
        v.retain(|_| cfg!(feature = "tsp"));
        v.extend_from_slice(rest);
        v
    }

    #[test]
    fn auto_goes_tsp_didcomm_rest() {
        use Protocol::*;
        let both = mediators(Some("did:t"), Some("did:d"));
        assert_eq!(
            order(TransportPreference::Auto, &both, true),
            tsp_then(&[Didcomm, Rest])
        );
        assert_eq!(
            order(
                TransportPreference::Auto,
                &mediators(None, Some("did:d")),
                true
            ),
            [Didcomm, Rest],
            "no #tsp: straight to DIDComm"
        );
        assert_eq!(
            order(TransportPreference::Auto, &Mediators::default(), true),
            [Rest]
        );
    }

    #[test]
    fn a_vta_without_a_url_is_not_tried_over_rest_when_it_has_a_mediator() {
        use Protocol::*;
        let found = mediators(None, Some("did:d"));
        assert_eq!(order(TransportPreference::Auto, &found, false), [Didcomm]);
        // Nothing else to try: REST says what is missing.
        assert_eq!(
            order(TransportPreference::Auto, &Mediators::default(), false),
            [Rest]
        );
    }

    #[test]
    fn the_older_preferences_mean_what_they_did() {
        use Protocol::*;
        let both = mediators(Some("did:t"), Some("did:d"));
        assert_eq!(order(TransportPreference::PreferRest, &both, true), [Rest]);
        assert_eq!(
            order(TransportPreference::DidCommOnly, &both, true),
            [Didcomm]
        );
    }

    #[test]
    fn without_rest_there_is_never_a_rest_step() {
        use Protocol::*;
        let both = mediators(Some("did:t"), Some("did:d"));
        assert_eq!(
            order(allow("tsp,didcomm"), &both, true),
            tsp_then(&[Didcomm])
        );
        for preference in [allow("tsp,didcomm"), TransportPreference::DidCommOnly] {
            let err = plan(preference.allowed(), &Mediators::default(), true, VTA)
                .expect_err("nothing to use");
            assert!(matches!(err, VtaError::NoMatchingProtocol { .. }), "{err}");
        }
    }

    /// Services run these on a spawned task.
    #[test]
    fn the_entry_points_are_send() {
        fn send<T: Send>(_: T) {}
        let config = VtaServiceConfig::new(
            crate::credentials::CredentialBundle::new("did:example:me", "z", VTA),
            "ctx",
            super::super::KeyRelease::Sealed,
        );
        send(authenticate(&config));
        send(super::super::startup(&config, &NoCache));
    }

    struct NoCache;

    impl super::super::SecretCache for NoCache {
        async fn store(
            &self,
            _: &super::super::KeptSecrets,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn load(
            &self,
        ) -> Result<Option<super::super::KeptSecrets>, Box<dyn std::error::Error + Send + Sync>>
        {
            Ok(None)
        }
        async fn clear(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
    }

    #[test]
    fn only_a_lost_message_moves_on() {
        for e in [
            VtaError::TspTransport("x".into()),
            VtaError::DidcommTransport("x".into()),
            VtaError::DeliveryRefused {
                recipient: VTA.into(),
                detail: String::new(),
            },
        ] {
            assert!(went_unanswered(&e), "{e}");
        }
        for e in [
            VtaError::Auth("x".into()),
            VtaError::Forbidden("x".into()),
            VtaError::Conflict("x".into()),
            VtaError::UnsignedReply("x".into()),
        ] {
            assert!(!went_unanswered(&e), "{e}");
        }
    }

    fn limited(secs: Option<u64>) -> VtaError {
        VtaError::RateLimited {
            limited_by: crate::error::RateLimitSource::Mediator,
            retry_after: secs.map(|s| affinidi_time::now() + Duration::from_secs(s)),
            limiter: None,
            url: None,
        }
    }

    fn tsp() -> Step {
        Step::Tsp {
            mediator_did: "did:example:mediator".into(),
        }
    }

    #[test]
    fn a_rate_limit_is_an_answer_only_over_rest() {
        assert!(tsp().gave_no_answer(&limited(None)));
        assert!(!Step::Rest.gave_no_answer(&limited(None)));
        assert!(!tsp().gave_no_answer(&VtaError::Forbidden("x".into())));
    }

    /// Whatever the mediator asks for, refusals without end stop at the step's
    /// deadline, after few attempts.
    #[tokio::test(start_paused = true)]
    async fn a_flood_of_refusals_ends_with_the_step() {
        for asked in [None, Some(0), Some(1), Some(3)] {
            for share in [10, 200] {
                let start = Instant::now();
                let share = Duration::from_secs(share);
                let mut patience = Patience::new(start + share);
                let mut attempts = 1;
                let last = loop {
                    match patience.after(&tsp(), limited(asked)).await {
                        Ok(()) => attempts += 1,
                        Err(e) => break e,
                    }
                };
                assert!(last.is_rate_limited(), "{last}");
                assert!(start.elapsed() < share, "{asked:?} in {share:?}");
                assert!((3..=25).contains(&attempts), "{asked:?}: {attempts}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_is_the_mediators_up_to_a_limit() {
        let hour = Duration::from_secs(3600);
        let start = Instant::now();
        let mut patience = Patience::new(start + hour);
        patience.after(&tsp(), limited(Some(4))).await.unwrap();
        // The hint is an instant on the real clock, a little of which has passed.
        assert!((3_900..=4_010).contains(&start.elapsed().as_millis()));

        // Too long, or past the step's own time: given back at once, typed.
        for (share, asked) in [(hour, 60), (Duration::from_secs(5), 8)] {
            let start = Instant::now();
            let mut patience = Patience::new(start + share);
            let e = patience.after(&tsp(), limited(Some(asked))).await;
            assert!(e.unwrap_err().is_rate_limited());
            assert_eq!(start.elapsed(), Duration::ZERO);
        }

        // Nothing else is waited for, nor the VTA's own limiter over REST.
        let mut patience = Patience::new(Instant::now() + hour);
        let lost = VtaError::TspTransport("lost".into());
        assert!(patience.after(&tsp(), lost).await.is_err());
        assert!(patience.after(&Step::Rest, limited(Some(1))).await.is_err());
    }

    #[test]
    fn time_used_up_by_refusals_names_them() {
        let mut patience = Patience::new(Instant::now());
        let timed_out = || VtaError::TspTransport("timed out".into());
        assert!(!patience.out_of_time(timed_out()).is_rate_limited());
        patience.refused = Some(limited(None));
        assert!(patience.out_of_time(timed_out()).is_rate_limited());
    }

    #[tokio::test(start_paused = true)]
    async fn each_step_gets_an_equal_share_of_what_is_left() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(30);
        assert_eq!(share_of(deadline, 3) - start, Duration::from_secs(10));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(
            share_of(deadline, 2) - Instant::now(),
            Duration::from_secs(10)
        );
        // An early failure leaves its time to the others.
        assert_eq!(
            share_of(deadline, 1) - Instant::now(),
            Duration::from_secs(20)
        );
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(share_of(deadline, 1), Instant::now(), "past is now");
    }
}
