//! Whether the community's VTA is answering (services slice 5, decision D2).
//!
//! At key assurance level 2 the VTA signs every credential and status list
//! the community issues, so a VTA that does not answer stops issuance. The
//! work that needs it fails closed and retries on its own schedule. This
//! module only *reports*: it says whether the link works, and it raises an
//! alert to administrators when that changes.
//!
//! # The reading
//!
//! [`VtaLinkHealth`] is fed by the outcome of every exchange with the VTA
//! ([`super::VtaLink::exchange`]) and by a prober ([`spawn_prober`]) that asks
//! `trust-task-discovery/0.3` while nothing else does. Each outcome is a
//! reading:
//!
//! - **reachable**: the VTA answered, whatever it answered;
//! - **unreachable**: no answer within the deadline, or no transport;
//! - **refusing**: the VTA answered with a refusal that means this community
//!   holds no grant there (`permissionDenied`, `unauthorized`, `forbidden`).
//!   The fix is an ACL entry at the VTA, named in [`VtaLinkReport::fix`].
//!
//! # Nothing latches (R6.2, VTI-TRN-052, VTI-TRN-053)
//!
//! A reading older than [`DECAY`] is reported as `unknown`, so a link nobody
//! has used or probed for a while is never shown as up (or down) on old
//! evidence. The prober keeps a reading fresh: every 5 minutes while the link
//! works, and from 5 seconds doubling to 60 seconds while it does not. A
//! probe's answer does not clear a fresh refusal, since discovery needs no
//! grant: only work the VTA accepts, or the refusal ageing past [`DECAY`],
//! does.
//!
//! # Not a retry owner
//!
//! The prober retries no work. When the link comes back it wakes the owners
//! of the work that waited (the status-list publisher, with its backoff
//! reset; the events sweeper; the room-binding reconciler), which then try
//! on their own schedules.
//!
//! Each change of state is logged once as a `security_alert`, never once per
//! failure.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Notify;
use trust_tasks_rs::TrustTask;

use crate::outbound::PeerError;

/// How long a reading stands before it is reported as `unknown`: twice the
/// prober's healthy interval, so a working prober always keeps it fresh.
pub const DECAY: Duration = Duration::from_secs(10 * 60);
/// The prober's interval while the link works.
pub const HEALTHY_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// The prober's first retry after a failed probe, doubling to [`DOWN_CAP`].
pub const DOWN_FIRST: Duration = Duration::from_secs(5);
/// The longest the prober waits while the link does not work.
pub const DOWN_CAP: Duration = Duration::from_secs(60);
/// How long one probe may take, start to finish.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(20);

/// `trust-task-discovery/0.3`, the probe.
pub const DISCOVERY: &str = "https://trusttasks.org/spec/trust-task-discovery/0.3";
/// The task a level-2 community needs its VTA to serve.
pub const ATTEST: &str = "https://trusttasks.org/spec/vta/dids/attest/0.1";

/// Refusal codes that mean this community holds no grant at the VTA.
const GRANT_REFUSALS: &[&str] = &["permissionDenied", "unauthorized", "forbidden"];

/// The link's state, as reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum LinkState {
    /// No reading, or none newer than [`DECAY`].
    Unknown,
    /// The VTA answered.
    Reachable,
    /// The VTA did not answer.
    Unreachable,
    /// The VTA answered with a refusal: this community holds no grant there.
    Refusing,
}

impl LinkState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Reachable => "reachable",
            Self::Unreachable => "unreachable",
            Self::Refusing => "refusing",
        }
    }
}

/// The link's health, as diagnostics and the action list report it
/// (`ext["org.openvtc"].vtaLink`).
#[derive(Debug, Clone, PartialEq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct VtaLinkReport {
    /// The VTA this community is linked to; absent when none is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vta_did: Option<String>,
    pub state: LinkState,
    /// Since when the link has been in `state` (absent while `unknown`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, with = "affinidi_time::serde_rfc3339_option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub since: Option<SystemTime>,
    /// When the reading behind `state` was taken (absent while `unknown`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, with = "affinidi_time::serde_rfc3339_option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub observed_at: Option<SystemTime>,
    /// Exchanges in a row the VTA did not answer.
    pub consecutive_failures: u32,
    /// Why the last exchange the VTA did not answer failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// The VTA's refusal code, while `refusing`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal_code: Option<String>,
    /// Whether the VTA's last discovery answer listed `vta/dids/attest/0.1`,
    /// which a community at key assurance level 2 or 3 signs through. Absent
    /// before a probe has been answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attest_served: Option<bool>,
    /// What an operator does about it, when something can be done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Raw {
    None,
    Reachable,
    Unreachable,
    Refusing,
}

#[derive(Debug)]
struct Inner {
    raw: Raw,
    since: Option<SystemTime>,
    observed: Option<(Instant, SystemTime)>,
    consecutive: u32,
    last_error: Option<String>,
    refusal: Option<(String, String)>,
    attest_served: Option<bool>,
    /// The link was unreachable or refusing and has not been reachable since:
    /// the next reachable reading is a recovery, even after decay.
    was_down: bool,
}

/// What [`VtaLinkHealth::observe`] read from one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reading {
    Reachable,
    Unreachable(String),
    Refusing { code: String, message: String },
}

impl Reading {
    /// The reading one exchange's outcome gives.
    pub(crate) fn of(outcome: &Result<TrustTask<Value>, PeerError>) -> Self {
        match outcome {
            Err(e) => Self::Unreachable(e.to_string()),
            Ok(reply) if reply.type_uri.slug() == "trust-task-error" => {
                let code = reply
                    .payload
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if GRANT_REFUSALS.contains(&code) {
                    Self::Refusing {
                        code: code.to_string(),
                        message: reply
                            .payload
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    }
                } else {
                    Self::Reachable
                }
            }
            Ok(_) => Self::Reachable,
        }
    }
}

type RecoveryHook = Box<dyn Fn() + Send + Sync>;

/// The community's VTA link health. Cheap to share (`Arc`); never held
/// across an await.
pub struct VtaLinkHealth {
    vta_did: Option<String>,
    inner: Mutex<Inner>,
    /// Woken on every change of state, so the prober recomputes its wait.
    changed: Notify,
    on_recovery: Mutex<Vec<RecoveryHook>>,
}

impl std::fmt::Debug for VtaLinkHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VtaLinkHealth")
            .field("vta_did", &self.vta_did)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl Default for VtaLinkHealth {
    fn default() -> Self {
        Self::new(None)
    }
}

impl VtaLinkHealth {
    pub fn new(vta_did: Option<String>) -> Self {
        Self {
            vta_did,
            inner: Mutex::new(Inner {
                raw: Raw::None,
                since: None,
                observed: None,
                consecutive: 0,
                last_error: None,
                refusal: None,
                attest_served: None,
                was_down: false,
            }),
            changed: Notify::new(),
            on_recovery: Mutex::new(Vec::new()),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Run `hook` each time the link recovers (it was unreachable or refusing,
    /// and now answers). Hooks wake work owners; they must not block.
    pub fn on_recovery(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.on_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Box::new(hook));
    }

    /// Record the outcome of one exchange of `type_uri` with the VTA.
    pub(crate) fn observe(&self, type_uri: &str, outcome: &Result<TrustTask<Value>, PeerError>) {
        let reading = Reading::of(outcome);
        let attest = match outcome {
            Ok(reply) if type_uri == DISCOVERY && reply.type_uri.is_response() => {
                Some(discovery_lists_attest(&reply.payload))
            }
            _ => None,
        };
        self.record(
            reading,
            type_uri == DISCOVERY,
            attest,
            Instant::now(),
            SystemTime::now(),
        );
    }

    /// Record `reading`, taken at `now`. `probe` says it came from the prober,
    /// whose answer never clears a fresh refusal (discovery needs no grant).
    pub(crate) fn record(
        &self,
        reading: Reading,
        probe: bool,
        attest_served: Option<bool>,
        now: Instant,
        wall: SystemTime,
    ) {
        let (transition, recovered) = {
            let mut s = self.inner();
            if let Some(a) = attest_served {
                s.attest_served = Some(a);
            }
            let fresh_refusal = s.raw == Raw::Refusing
                && s.observed
                    .is_some_and(|(at, _)| now.duration_since(at) < DECAY);
            if probe && fresh_refusal && reading == Reading::Reachable {
                return;
            }
            let before = s.raw;
            let next = match &reading {
                Reading::Reachable => Raw::Reachable,
                Reading::Unreachable(_) => Raw::Unreachable,
                Reading::Refusing { .. } => Raw::Refusing,
            };
            if next != before {
                s.since = Some(wall);
            }
            s.raw = next;
            s.observed = Some((now, wall));
            let mut recovered = false;
            match reading {
                Reading::Reachable => {
                    s.consecutive = 0;
                    s.last_error = None;
                    s.refusal = None;
                    recovered = std::mem::take(&mut s.was_down);
                }
                Reading::Unreachable(why) => {
                    s.consecutive = s.consecutive.saturating_add(1);
                    s.last_error = Some(why);
                    s.refusal = None;
                    s.was_down = true;
                }
                Reading::Refusing { code, message } => {
                    s.consecutive = 0;
                    s.refusal = Some((code, message));
                    s.was_down = true;
                }
            }
            ((next != before).then_some((before, next)), recovered)
        };
        if let Some((before, next)) = transition {
            self.alert(before, next);
            self.changed.notify_waiters();
        }
        if recovered {
            let hooks = self
                .on_recovery
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for hook in hooks.iter() {
                hook();
            }
        }
    }

    fn alert(&self, before: Raw, next: Raw) {
        let report = self.report_at(Instant::now());
        let from = raw_name(before);
        match next {
            Raw::Reachable => tracing::warn!(
                security_alert = true,
                event = "vta_link_recovered",
                vta = self.vta_did.as_deref().unwrap_or_default(),
                from,
                "the community's VTA answers again; work that waited for it is woken"
            ),
            Raw::Unreachable => tracing::warn!(
                security_alert = true,
                event = "vta_link_unreachable",
                vta = self.vta_did.as_deref().unwrap_or_default(),
                from,
                error = report.last_error.as_deref().unwrap_or_default(),
                "the community's VTA does not answer: at key assurance level 2 nothing can be \
                 signed and status lists fall behind until it does"
            ),
            Raw::Refusing => tracing::warn!(
                security_alert = true,
                event = "vta_link_refusing",
                vta = self.vta_did.as_deref().unwrap_or_default(),
                from,
                code = report.refusal_code.as_deref().unwrap_or_default(),
                fix = report.fix.as_deref().unwrap_or_default(),
                "the community's VTA refuses it: this community holds no grant there"
            ),
            Raw::None => {}
        }
    }

    /// The link's health now.
    pub fn report(&self) -> VtaLinkReport {
        self.report_at(Instant::now())
    }

    /// The link's health at `now`: a reading older than [`DECAY`] is `unknown`.
    pub(crate) fn report_at(&self, now: Instant) -> VtaLinkReport {
        let s = self.inner();
        let fresh = s
            .observed
            .is_some_and(|(at, _)| now.saturating_duration_since(at) < DECAY);
        let state = match (fresh, s.raw) {
            (false, _) | (_, Raw::None) => LinkState::Unknown,
            (true, Raw::Reachable) => LinkState::Reachable,
            (true, Raw::Unreachable) => LinkState::Unreachable,
            (true, Raw::Refusing) => LinkState::Refusing,
        };
        let known = state != LinkState::Unknown;
        let refusal_code = (state == LinkState::Refusing)
            .then(|| s.refusal.as_ref().map(|(c, _)| c.clone()))
            .flatten();
        let fix = match state {
            LinkState::Refusing => Some(
                "give this community's DID an entry at its VTA that carries its attestation \
                 grant: `pnm acl create --did <vtc-did> --role initiator --contexts <context> \
                 --attestation-grant <vtc-did>` (the room and group pages print the full \
                 command)"
                    .to_string(),
            ),
            LinkState::Reachable if s.attest_served == Some(false) => Some(
                "the VTA does not serve vta/dids/attest/0.1, which a community at key assurance \
                 level 2 signs through: upgrade the VTA"
                    .to_string(),
            ),
            _ => None,
        };
        VtaLinkReport {
            vta_did: self.vta_did.clone(),
            state,
            since: known.then_some(s.since).flatten(),
            observed_at: known.then(|| s.observed.map(|(_, w)| w)).flatten(),
            consecutive_failures: s.consecutive,
            last_error: (state == LinkState::Unreachable)
                .then(|| s.last_error.clone())
                .flatten(),
            refusal_code,
            attest_served: s.attest_served,
            fix,
        }
    }

    /// How long the prober waits before its next probe, given the reading at
    /// `now`: none yet → at once; reachable → until [`HEALTHY_INTERVAL`] after
    /// the reading (work keeps it fresh without a probe); otherwise the
    /// backoff after `probe_failures` failed probes.
    pub(crate) fn next_probe_in(&self, now: Instant, probe_failures: u32) -> Duration {
        let s = self.inner();
        match (s.raw, s.observed) {
            (Raw::None, _) | (_, None) => Duration::ZERO,
            (Raw::Reachable, Some((at, _))) => {
                HEALTHY_INTERVAL.saturating_sub(now.saturating_duration_since(at))
            }
            _ => down_backoff(probe_failures),
        }
    }
}

fn raw_name(r: Raw) -> &'static str {
    match r {
        Raw::None => LinkState::Unknown.as_str(),
        Raw::Reachable => LinkState::Reachable.as_str(),
        Raw::Unreachable => LinkState::Unreachable.as_str(),
        Raw::Refusing => LinkState::Refusing.as_str(),
    }
}

/// [`DOWN_FIRST`] doubling per failed probe, capped at [`DOWN_CAP`].
pub(crate) fn down_backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(16);
    DOWN_FIRST.saturating_mul(1u32 << shift).min(DOWN_CAP)
}

/// Whether a `trust-task-discovery` answer lists `vta/dids/attest/0.1`.
fn discovery_lists_attest(payload: &Value) -> bool {
    payload
        .get("supportedTypes")
        .and_then(Value::as_array)
        .is_some_and(|types| types.iter().any(|t| t.as_str() == Some(ATTEST)))
}

/// Run the prober until shutdown: probe at once, then on the cadence
/// [`VtaLinkHealth::next_probe_in`] gives, and again whenever the state
/// changes. Each probe is one `trust-task-discovery/0.3` over `link`, which
/// records its own outcome; the prober retries no work.
pub fn spawn_prober(
    link: Arc<dyn crate::rooms::vta_storage::VtaChannel>,
    health: Arc<VtaLinkHealth>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut failures = 0u32;
        loop {
            let wait = health.next_probe_in(Instant::now(), failures);
            if !wait.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = health.changed.notified() => continue,
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return;
                        }
                        continue;
                    }
                }
            }
            if *shutdown.borrow() {
                return;
            }
            let outcome = probe(link.as_ref()).await;
            failures = match outcome {
                Reading::Reachable => 0,
                _ => failures.saturating_add(1),
            };
        }
    });
}

/// One probe: `trust-task-discovery/0.3` for `vta/dids/attest`. The link
/// records the outcome; the reading is returned for the prober's backoff.
pub(crate) async fn probe(link: &dyn crate::rooms::vta_storage::VtaChannel) -> Reading {
    let outcome = link
        .exchange(
            DISCOVERY,
            &json!({ "patterns": ["vta/dids/attest"] }),
            PROBE_DEADLINE,
        )
        .await;
    Reading::of(&outcome)
}

/// A [`VtaChannel`](crate::rooms::vta_storage::VtaChannel) whose every
/// exchange is recorded in a [`VtaLinkHealth`], under one total deadline
/// (VTI-TRN-050). [`super::VtaLink`] records its own exchanges the same way;
/// this wraps any other channel, such as a test's stand-in.
pub struct Monitored<C> {
    pub inner: C,
    pub health: Arc<VtaLinkHealth>,
}

#[async_trait::async_trait]
impl<C: crate::rooms::vta_storage::VtaChannel> crate::rooms::vta_storage::VtaChannel
    for Monitored<C>
{
    async fn exchange(
        &self,
        type_uri: &str,
        payload: &Value,
        timeout: Duration,
    ) -> Result<TrustTask<Value>, PeerError> {
        let outcome = within(timeout, self.inner.exchange(type_uri, payload, timeout)).await;
        self.health.observe(type_uri, &outcome);
        outcome
    }
}

/// `exchange` under one total deadline (VTI-TRN-050): selecting a transport,
/// sending and awaiting the reply together take at most `deadline`.
pub(crate) async fn within<F>(
    deadline: Duration,
    exchange: F,
) -> Result<TrustTask<Value>, PeerError>
where
    F: std::future::Future<Output = Result<TrustTask<Value>, PeerError>>,
{
    match tokio::time::timeout(deadline, exchange).await {
        Ok(outcome) => outcome,
        Err(_) => Err(PeerError::Transient(format!(
            "no answer from the VTA within {}s",
            deadline.as_secs()
        ))),
    }
}

/// `ext["org.openvtc"].vtaLink` on the action list: the link's health beside
/// how far the status lists are behind, with a `severity` the console shows
/// as an item to act on — `critical` when the link does not work at key
/// assurance level 2 or above (nothing can be signed there), `warning` when
/// it does not work at level 1 (only what the VTA holds is affected),
/// otherwise `none`. `null` when the community names no VTA.
pub async fn attention(state: &crate::server::AppState) -> Value {
    let report = state.vta_link_health.report();
    if report.vta_did.is_none() {
        return Value::Null;
    }
    let behind: Vec<String> = state
        .status_list_publication
        .report()
        .into_iter()
        .filter(|p| !p.current)
        .map(|p| p.purpose)
        .collect();
    let level = crate::credentials::issuer::community_level(state)
        .await
        .ok();
    let attested = level.is_some_and(|l| l != vta_sdk::key_assurance::KeyAssuranceLevel::SingleKey);
    let down = matches!(report.state, LinkState::Unreachable | LinkState::Refusing);
    let severity = match (down, attested) {
        (true, true) => "critical",
        (true, false) => "warning",
        (false, _) => "none",
    };
    let mut v = json!({
        "severity": severity,
        "link": report,
        "statusListsBehind": behind,
        "owed": behind.len(),
    });
    if severity == "critical" {
        v["message"] = json!(
            "The community's VTA is not answering: nothing can be signed, and the status lists \
             fall behind (revocations since the last signature are not yet published)."
        );
    }
    v
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
