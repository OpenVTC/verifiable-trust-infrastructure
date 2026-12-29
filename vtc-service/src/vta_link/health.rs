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
//! - **refusing**: the VTA refused `vta/dids/attest` or the probe itself with
//!   a refusal of authority (`permissionDenied`, `unauthorized`,
//!   `forbidden`): this community holds no entry, or no attestation grant,
//!   there. The fix is named in [`VtaLinkReport::fix`]. A refusal of any
//!   other task (an OpenID4VP identity's `keys/sign-jws`, a storage
//!   account's credential) is that task's own trouble, reported where that
//!   task is, and reads here as an answer.
//!
//! Discovery is not grant-free: a VTA built with `hcp` answers a caller it
//! holds no ACL entry for with only the tasks such a caller may use, so a
//! discovery answer that does not list `vta/dids/attest/0.1` means either a
//! VTA that predates it or a community with no entry there. The fix says
//! both.
//!
//! # A refusal ends only on evidence
//!
//! A refusal stands until the VTA shows the grant is there: an attestation
//! it accepts, or — for a refusal of the probe itself — a discovery answer
//! that lists `vta/dids/attest/0.1`; only that is a recovery. It is
//! *reported* only on fresh evidence, a refusal within [`DECAY`]: a probe
//! that merely answers is not evidence, so once the operator has added the
//! grant and nothing has tried to attest since, the link reads `unknown`
//! (unconfirmed) rather than a stale `refusing` — and still raises no
//! recovery until an attestation succeeds.
//!
//! The action list follows the same report, so where attestations are rare
//! a refusal that has decayed drops off it, and comes back with the next
//! refused attestation: an item that comes and goes between attempts is
//! the refusal being re-confirmed, not the VTA changing its mind.
//!
//! # Nothing latches (R6.2, VTI-TRN-052, VTI-TRN-053)
//!
//! A reading older than [`DECAY`] is reported as `unknown`, so a link nobody
//! has used or probed for a while is never shown as up (or down) on old
//! evidence. The prober keeps a reading fresh: every 5 minutes while the link
//! works, and from 5 seconds doubling to 60 seconds while it does not
//! (unreachable or refusing). A prober that has stopped is reported, never
//! read as "not checked yet".
//!
//! # Not a retry owner
//!
//! The prober retries no work. When the link comes back — a fresh answer
//! after it was unreachable or refusing — it wakes the owners of the work
//! that waited (the status-list publisher, whose backoff is kept; the events
//! sweeper; the room-binding reconciler), which then try on their own
//! schedules.
//!
//! Each change of the *reported* state is logged once as a `security_alert`,
//! never once per failure, and never for the first reading after boot when it
//! is good news. Alerts follow the report, freshness included, so the two
//! never disagree: a refusal that decayed to `unknown` raises no `refusing`
//! alert when an answer comes, and a fresh refusal after the decay raises one.
//! `recovered` is raised only on positive evidence (a recovery, above).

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
/// How long the community's key assurance level, read for the action list,
/// is kept before it is read again.
const LEVEL_CACHE: Duration = Duration::from_secs(5 * 60);

/// `trust-task-discovery/0.3`, the probe. A framework specification, so not
/// pinned in `vti_specs`; 0.3 is the version every VTA serves (0.4 only
/// since it added the acceptance window, which the probe does not read).
pub const DISCOVERY: &str = "https://trusttasks.org/spec/trust-task-discovery/0.3";
/// The task a level-2 community needs its VTA to serve.
pub const ATTEST: &str = "https://trusttasks.org/spec/vta/dids/attest/0.1";

/// Refusal codes that mean this community holds no entry or grant at the VTA.
const GRANT_REFUSALS: &[&str] = &["permissionDenied", "unauthorized", "forbidden"];

/// The link's state, as reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum LinkState {
    /// No reading, or none newer than [`DECAY`].
    Unknown,
    /// The VTA answered.
    Reachable,
    /// The VTA did not answer.
    Unreachable,
    /// The VTA refused this community: it holds no entry, or no attestation
    /// grant, there.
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

/// Whether the prober is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ProberState {
    /// Not started (no VTA link, or before boot finished).
    NotStarted,
    /// Running.
    Running,
    /// Stopped: shut down, or ended by a fault. Nothing keeps the reading
    /// fresh any more.
    Stopped,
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
    /// Whether the prober that keeps this reading fresh is running.
    pub prober: ProberState,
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

/// A refusal that stands, and what ends it.
#[derive(Debug, Clone)]
struct Refusal {
    code: String,
    /// Refused `vta/dids/attest` (an entry without the attestation grant):
    /// only an attestation the VTA accepts ends it. Otherwise the probe
    /// itself was refused (no entry), which a discovery answer listing
    /// `vta/dids/attest/0.1` also ends.
    of_attest: bool,
}

#[derive(Debug)]
struct Inner {
    raw: Raw,
    since: Option<SystemTime>,
    observed: Option<(Instant, SystemTime)>,
    consecutive: u32,
    last_error: Option<String>,
    refusal: Option<Refusal>,
    /// When the VTA last refused (attest or the probe): the only evidence a
    /// refusal is reported on, so it decays like any other reading.
    refused_at: Option<(Instant, SystemTime)>,
    attest_served: Option<bool>,
    /// The link was unreachable or refusing and has not come back since: the
    /// next answer that ends it is a recovery, even after decay.
    was_down: bool,
    prober: ProberState,
    /// Whether the community signs through the VTA (level ≥ 2), and when
    /// that was read.
    attested: Option<(Instant, bool)>,
}

/// What one exchange told the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reading {
    pub(crate) kind: ReadingKind,
    /// The answer shows this community's grant is there: an attestation the
    /// VTA accepted.
    pub(crate) attested: bool,
    /// A discovery answer: whether it listed `vta/dids/attest/0.1`.
    pub(crate) attest_served: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadingKind {
    Reachable,
    Unreachable(String),
    Refusing { code: String, of_attest: bool },
}

impl Reading {
    pub(crate) fn reachable() -> Self {
        Self {
            kind: ReadingKind::Reachable,
            attested: false,
            attest_served: None,
        }
    }

    /// The reading one exchange of `type_uri` gives.
    pub(crate) fn of(type_uri: &str, outcome: &Result<TrustTask<Value>, PeerError>) -> Self {
        let reply = match outcome {
            Err(e) => {
                return Self {
                    kind: ReadingKind::Unreachable(e.to_string()),
                    attested: false,
                    attest_served: None,
                };
            }
            Ok(reply) => reply,
        };
        let refused = reply.type_uri.slug() == "trust-task-error";
        if refused {
            let code = reply
                .payload
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let ours = type_uri == ATTEST || type_uri == DISCOVERY;
            if ours && GRANT_REFUSALS.contains(&code) {
                return Self {
                    kind: ReadingKind::Refusing {
                        code: code.to_string(),
                        of_attest: type_uri == ATTEST,
                    },
                    attested: false,
                    attest_served: None,
                };
            }
            return Self::reachable();
        }
        Self {
            kind: ReadingKind::Reachable,
            attested: type_uri == ATTEST && reply.type_uri.is_response(),
            attest_served: (type_uri == DISCOVERY && reply.type_uri.is_response())
                .then(|| discovery_lists_attest(&reply.payload)),
        }
    }

    /// Whether this reading ends `refusal`.
    fn ends(&self, refusal: &Refusal) -> bool {
        self.attested || (!refusal.of_attest && self.attest_served == Some(true))
    }
}

type RecoveryHook = Arc<dyn Fn() + Send + Sync>;

/// The community's VTA link health. Cheap to share (`Arc`); never held
/// across an await.
pub struct VtaLinkHealth {
    vta_did: Option<String>,
    inner: Mutex<Inner>,
    /// Woken on every change of state, so the prober recomputes its wait.
    changed: Notify,
    on_recovery: Mutex<Vec<RecoveryHook>>,
    /// The alerts raised, for tests: (event, refusal code, fix).
    #[cfg(test)]
    alerts: Mutex<Vec<(&'static str, String, String)>>,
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
                refused_at: None,
                attest_served: None,
                was_down: false,
                prober: ProberState::NotStarted,
                attested: None,
            }),
            changed: Notify::new(),
            on_recovery: Mutex::new(Vec::new()),
            #[cfg(test)]
            alerts: Mutex::new(Vec::new()),
        }
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Run `hook` each time the link recovers (it was unreachable or refusing,
    /// and a fresh answer ends that). Hooks wake work owners; they must not
    /// block. They run outside every lock here, inside the exchange that
    /// recorded the recovery; one that panics is logged and the others still
    /// run.
    pub fn on_recovery(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.on_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Arc::new(hook));
    }

    /// Record the outcome of one exchange of `type_uri` with the VTA.
    pub(crate) fn observe(&self, type_uri: &str, outcome: &Result<TrustTask<Value>, PeerError>) {
        self.record(
            Reading::of(type_uri, outcome),
            Instant::now(),
            SystemTime::now(),
        );
    }

    /// Record `reading`, taken at `now`.
    pub(crate) fn record(&self, reading: Reading, now: Instant, wall: SystemTime) {
        let (alert, changed, recovered) = {
            let mut s = self.inner();
            let shown_before = state_of(&s, now).0;
            if let Some(a) = reading.attest_served {
                s.attest_served = Some(a);
            }
            let before = s.raw;
            let mut recovered = false;
            let next = match reading.kind.clone() {
                ReadingKind::Unreachable(why) => {
                    s.consecutive = s.consecutive.saturating_add(1);
                    s.last_error = Some(why);
                    s.was_down = true;
                    Raw::Unreachable
                }
                ReadingKind::Refusing { code, of_attest } => {
                    s.consecutive = 0;
                    s.last_error = None;
                    s.refusal = Some(Refusal { code, of_attest });
                    s.refused_at = Some((now, wall));
                    s.was_down = true;
                    Raw::Refusing
                }
                ReadingKind::Reachable => {
                    s.consecutive = 0;
                    s.last_error = None;
                    match s.refusal.clone() {
                        // The VTA answers, but nothing shows the grant is
                        // there: the refusal stands. An answer is no fresh
                        // evidence of it either, so `refused_at` is left to
                        // decay (R6.2): after `DECAY` it reads `unknown`,
                        // never a stale "refusing", and never a recovery.
                        Some(r) if !reading.ends(&r) => Raw::Refusing,
                        _ => {
                            s.refusal = None;
                            s.refused_at = None;
                            recovered = std::mem::take(&mut s.was_down);
                            Raw::Reachable
                        }
                    }
                }
            };
            s.raw = next;
            s.observed = Some((now, wall));
            let shown = state_of(&s, now).0;
            let changed = next != before || shown != shown_before;
            if changed {
                s.since = Some(wall);
            }
            // Alerts follow what is reported, freshness included (#3450
            // third review): never the raw reading, which a decayed refusal
            // would turn into a stale `refusing` alert, or keep silent
            // through a fresh one.
            let event = match shown {
                LinkState::Reachable if recovered => Some("vta_link_recovered"),
                LinkState::Unreachable if shown_before != LinkState::Unreachable => {
                    Some("vta_link_unreachable")
                }
                LinkState::Refusing if shown_before != LinkState::Refusing => {
                    Some("vta_link_refusing")
                }
                _ => None,
            };
            let alert = event.map(|e| (e, shown_before, self.report_of(&s, now)));
            (alert, changed, recovered)
        };
        if let Some((event, from, report)) = alert {
            self.alert(event, from, &report);
        }
        if changed {
            self.changed.notify_waiters();
        }
        if recovered {
            self.run_recovery_hooks();
        }
    }

    fn run_recovery_hooks(&self) {
        let hooks: Vec<RecoveryHook> = self
            .on_recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for hook in hooks {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook())).is_err() {
                tracing::error!(
                    event = "vta_link_recovery_hook_panicked",
                    "a VTA-link recovery hook panicked; the others still ran"
                );
            }
        }
    }

    fn alert(&self, event: &'static str, from: LinkState, report: &VtaLinkReport) {
        let vta = self.vta_did.as_deref().unwrap_or_default();
        let from = from.as_str();
        let code = report.refusal_code.as_deref().unwrap_or_default();
        let fix = report.fix.as_deref().unwrap_or_default();
        #[cfg(test)]
        self.alerts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((event, code.to_string(), fix.to_string()));
        match event {
            "vta_link_recovered" => tracing::warn!(
                security_alert = true,
                event,
                vta,
                from,
                "the community's VTA answers again; work that waited for it is woken"
            ),
            "vta_link_unreachable" => tracing::warn!(
                security_alert = true,
                event,
                vta,
                from,
                error = report.last_error.as_deref().unwrap_or_default(),
                "the community's VTA does not answer: at key assurance level 2 nothing can be \
                 signed and status lists fall behind until it does"
            ),
            _ => tracing::warn!(
                security_alert = true,
                event,
                vta,
                from,
                code,
                fix,
                "the community's VTA refuses it: this community holds no entry or attestation \
                 grant there"
            ),
        }
    }

    /// The alerts raised so far: (event, refusal code, fix).
    #[cfg(test)]
    pub(crate) fn alerts(&self) -> Vec<(&'static str, String, String)> {
        self.alerts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The link's health now.
    pub fn report(&self) -> VtaLinkReport {
        self.report_at(Instant::now())
    }

    /// The link's health at `now`: a reading older than [`DECAY`] is `unknown`.
    pub(crate) fn report_at(&self, now: Instant) -> VtaLinkReport {
        let s = self.inner();
        self.report_of(&s, now)
    }

    /// The report of `s` at `now`; the caller holds the lock.
    fn report_of(&self, s: &Inner, now: Instant) -> VtaLinkReport {
        let (state, evidence) = state_of(s, now);
        let known = state != LinkState::Unknown;
        let refusal = (state == LinkState::Refusing)
            .then(|| s.refusal.clone())
            .flatten();
        const ENTRY: &str = "`pnm acl create --did <vtc-did> --role initiator --contexts \
                             <context> --attestation-grant <vtc-did>` (the room and group pages \
                             print the full command)";
        let fix = match state {
            LinkState::Refusing if refusal.as_ref().is_some_and(|r| r.of_attest) => Some(format!(
                "the VTA refuses to attest for this community: give its entry at the VTA the \
                 attestation grant for the community's DID, {ENTRY}"
            )),
            LinkState::Refusing => Some(format!(
                "the VTA holds no entry for this community's DID: create one, {ENTRY}"
            )),
            LinkState::Reachable if s.attest_served == Some(false) => Some(format!(
                "the VTA does not list vta/dids/attest/0.1 to this community, which a community \
                 at key assurance level 2 signs through: either the VTA predates it (upgrade the \
                 VTA) or it holds no entry for this community (a VTA lists only what a caller may \
                 use) — create one, {ENTRY}"
            )),
            LinkState::Unknown if s.prober == ProberState::Stopped => Some(
                "the VTA link's prober has stopped, so nothing checks the link: see the VTC's \
                 log, and restart the VTC"
                    .to_string(),
            ),
            _ => None,
        };
        VtaLinkReport {
            vta_did: self.vta_did.clone(),
            state,
            since: known.then_some(s.since).flatten(),
            observed_at: known.then(|| evidence.map(|(_, w)| w)).flatten(),
            consecutive_failures: s.consecutive,
            last_error: (state == LinkState::Unreachable)
                .then(|| s.last_error.clone())
                .flatten(),
            refusal_code: refusal.map(|r| r.code),
            attest_served: s.attest_served,
            prober: s.prober,
            fix,
        }
    }

    /// Whether the last reading says the link works (not unreachable, not
    /// refusing).
    fn working(&self) -> bool {
        self.inner().raw == Raw::Reachable
    }

    /// How long the prober waits before its next probe, given the reading at
    /// `now`: none yet → at once; reachable → until [`HEALTHY_INTERVAL`] after
    /// the reading (work keeps it fresh without a probe); unreachable or
    /// refusing → the backoff after `probe_failures` probes in a row that did
    /// not find the link working.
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

    fn set_prober(&self, state: ProberState) {
        self.inner().prober = state;
    }

    /// Whether the community signs through the VTA (key assurance level 2 or
    /// above), read at most once per [`LEVEL_CACHE`]. A level that cannot be
    /// read counts as yes: the action list then says too much, never too
    /// little. The second value is whether it was read.
    async fn attested(&self, state: &crate::server::AppState) -> (bool, bool) {
        let now = Instant::now();
        let cached = self.inner().attested;
        if let Some((at, v)) = cached
            && now.saturating_duration_since(at) < LEVEL_CACHE
        {
            return (v, true);
        }
        match crate::credentials::issuer::community_level(state).await {
            Ok(level) => {
                let v = level != vta_sdk::key_assurance::KeyAssuranceLevel::SingleKey;
                self.inner().attested = Some((now, v));
                (v, true)
            }
            Err(_) => (true, false),
        }
    }
}

/// The state `s` reports at `now`, and the evidence it rests on: a refusal on
/// its own evidence, the last refusal; every other state on the last reading.
/// A state whose evidence is older than [`DECAY`] is `unknown`.
fn state_of(s: &Inner, now: Instant) -> (LinkState, Option<(Instant, SystemTime)>) {
    let evidence = if s.raw == Raw::Refusing {
        s.refused_at
    } else {
        s.observed
    };
    let fresh = evidence.is_some_and(|(at, _)| now.saturating_duration_since(at) < DECAY);
    let state = match (fresh, s.raw) {
        (false, _) | (_, Raw::None) => LinkState::Unknown,
        (true, Raw::Reachable) => LinkState::Reachable,
        (true, Raw::Unreachable) => LinkState::Unreachable,
        (true, Raw::Refusing) => LinkState::Refusing,
    };
    (state, evidence)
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

/// Marks the prober stopped when its task ends, however it ends.
struct ProberRunning(Arc<VtaLinkHealth>);

impl Drop for ProberRunning {
    fn drop(&mut self) {
        self.0.set_prober(ProberState::Stopped);
        if !std::thread::panicking() {
            return;
        }
        tracing::error!(
            security_alert = true,
            event = "vta_link_prober_stopped",
            "the VTA link's prober panicked; nothing checks the link until the VTC restarts"
        );
    }
}

/// Run the prober until shutdown: probe at once, then on the cadence
/// [`VtaLinkHealth::next_probe_in`] gives, and again whenever the state
/// changes. Each probe is one `trust-task-discovery/0.3` over `link`, which
/// records its own outcome; the prober retries no work. Its state is
/// reported ([`ProberState`]).
pub fn spawn_prober(
    link: Arc<dyn crate::rooms::vta_storage::VtaChannel>,
    health: Arc<VtaLinkHealth>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    health.set_prober(ProberState::Running);
    tokio::spawn(async move {
        let _running = ProberRunning(health.clone());
        let mut failures = 0u32;
        loop {
            let wait = health.next_probe_in(Instant::now(), failures);
            if !wait.is_zero() {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = health.changed.notified() => continue,
                    changed = shutdown.changed() => {
                        // A dropped sender is a shutdown too: never spin on it.
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                        continue;
                    }
                }
            }
            if *shutdown.borrow() {
                return;
            }
            probe(link.as_ref()).await;
            // Backed off by what the link reads now, not by the probe's own
            // answer: discovery may well answer while a refusal stands.
            failures = if health.working() {
                0
            } else {
                failures.saturating_add(1)
            };
        }
    });
}

/// One probe: `trust-task-discovery/0.3` for `vta/dids/attest`. The link
/// records the outcome.
pub(crate) async fn probe(link: &dyn crate::rooms::vta_storage::VtaChannel) {
    let _ = link
        .exchange(
            DISCOVERY,
            &json!({ "patterns": ["vta/dids/attest"] }),
            PROBE_DEADLINE,
        )
        .await;
}

/// A [`VtaChannel`](crate::rooms::vta_storage::VtaChannel) stand-in whose
/// every exchange is recorded in a [`VtaLinkHealth`], as [`super::VtaLink`]
/// records its own. No timer of its own: the deadline belongs to the
/// exchange (`PeerTasks::exchange_by`), and the stand-in answers as it
/// likes.
#[cfg(test)]
pub(crate) struct Monitored<C> {
    pub(crate) inner: C,
    pub(crate) health: Arc<VtaLinkHealth>,
}

#[cfg(test)]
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
        let outcome = self.inner.exchange(type_uri, payload, timeout).await;
        self.health.observe(type_uri, &outcome);
        outcome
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
    let (attested, level_read) = state.vta_link_health.attested(state).await;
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
    if !level_read {
        // Read as level 2 or above: the severity says too much, never too
        // little.
        v["keyAssuranceLevel"] = json!("unknown");
    }
    if severity == "critical" {
        v["message"] = json!(if report.state == LinkState::Refusing {
            "The community's VTA refuses it: nothing can be signed, and the status lists fall \
             behind (revocations since the last signature are not yet published)."
        } else {
            "The community's VTA is not answering: nothing can be signed, and the status lists \
             fall behind (revocations since the last signature are not yet published)."
        });
    }
    v
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
