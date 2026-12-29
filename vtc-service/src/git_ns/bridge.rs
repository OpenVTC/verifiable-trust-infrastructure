//! The VTC's side of the bridge conversation: `git-ns/bridge/job` out,
//! `git-ns/bridge/result` and `git-ns/bridge/event` in.
//!
//! # Transport
//!
//! A bridge is a peer with its own DID, so it is reached the way every peer
//! is (CLAUDE.md, *Prefer TSP, then DIDComm, then REST*): its DID document is
//! resolved, the highest-preference protocol both sides advertise is chosen by
//! service **type**, and an empty intersection is a typed refusal rather than
//! a downgrade. The job is a signed Trust Task document — the specification
//! requires the proof, because it is what lets the bridge tell its own VTC's
//! jobs from anyone else's on every transport — and the bridge's
//! acknowledgement comes back on the shared inbound stream, correlated by
//! `threadId` through the same [`PendingReplies`](crate::hooks::PendingReplies)
//! the registry client and the hook relay use.
//!
//! # Durability
//!
//! Every job except the two `begin*` kinds is queued in
//! [`GIT_NS_JOBS`](crate::store::keyspaces::GIT_NS_JOBS) before it is sent,
//! and a send `Ok` is never read as delivery (R1.1): a job is `accepted` only
//! when the bridge says so, and finished only when its result arrives. Jobs
//! are convergent (the bridge checks the forge and changes only what
//! differs), so re-sending is always safe; a `projectRoles` job — the one that
//! removes a departed member's forge role — retries forever, the others
//! within a budget. The two `begin*` kinds are sent in-line, because their
//! answer (`next.url`) is what the member's request is waiting for.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use tracing::{debug, info, warn};
use trust_tasks_rs::TrustTask;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_specs::git_ns::bridge::{
    event::v0_6 as event_wire, job::v0_8 as job_wire, result::v0_2 as result_wire,
};

use crate::credentials::LocalSigner;
use crate::hooks::PendingReplies;
use crate::messaging::VtcMessaging;
use crate::server::AppState;

use super::model::{
    FORGE_REPORT_EXT, ForgeAccount, LinkState, Mode, Namespace, NamespaceForgeStatus,
    NamespaceState, OwnerKind, Repo, RepoForgeReport, RepoState, Resource, Right, RightRow, Scope,
    SyncState, SyncStatus, Visibility, new_id,
};
use super::ops::{self, Audit, OpError, OpResult, audit, now};
use super::projection::ProjectionView;
use super::rules;
use super::store::{self, Snapshot};
use super::wire;

/// `git-ns/bridge/job/0.8` — the job version the VTC sends to a bridge that
/// lists it in its `trust-task-discovery` answer ([`bridge_job_support`]).
/// 0.8 is 0.7 over `git-ns/_shared/0.7`, whose `Did` admits 4,096 characters
/// (an ML-DSA-65 or -87 `did:key`), with the array bounds a latest version
/// must declare (`desiredRoles` 10,000, `removeAccounts` 1,000, `steps` 64),
/// so it does not extend 0.7 (trust-tasks-tf #1544).
pub const JOB_TYPE: &str = <job_wire::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// `git-ns/bridge/job/0.7` — sent to a bridge that lists 0.7 and not 0.8, and
/// only a job whose every DID fits 0.7's 2,048 characters
/// ([`fits_job_version`]). `vgi-bridge` has taken 0.7 since v0.31.0. Never
/// anything older: a bridge before 0.4 would read a `git.ns.admin` entry as
/// ownership. The schema is 0.6's: what 0.7 adds is the bridge's — binding an
/// owner again, and a job naming an orphaned namespace returning it to bound.
// The 0.7 module is deprecated (superseded by 0.8); it is still sent here.
#[allow(deprecated)]
pub const JOB_TYPE_0_7: &str =
    <vti_specs::git_ns::bridge::job::v0_7::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `trust-task-discovery/0.3`: the VTC asks a bridge whether it takes
/// [`JOB_TYPE`] before sending it a job.
pub const DISCOVERY_TYPE: &str = "https://trusttasks.org/spec/trust-task-discovery/0.3";

/// How long to wait for a bridge's `trust-task-discovery` answer.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a bridge's answer is trusted before it is asked again — so an
/// upgraded bridge is noticed without a VTC restart.
const DISCOVERY_TTL_MINUTES: u64 = 60;

/// How long an in-line `begin*` job waits for the bridge's acknowledgement.
const INLINE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a queued job's send waits for the acknowledgement.
const QUEUED_TIMEOUT: Duration = Duration::from_secs(60);
/// A job the bridge accepted and never reported on is sent again after this —
/// the specification's recovery path: "for a `jobId` it has already finished,
/// answers `accepted: false` … and sends its result again".
const RESULT_WAIT_MINUTES: u64 = 30;
/// Attempts before a bounded job gives up.
const MAX_ATTEMPTS: u32 = 20;
const BACKOFF_BASE_SECONDS: u64 = 5;
const BACKOFF_CAP_SECONDS: u64 = 3600;

// ── the job record ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobKind {
    ProjectRoles,
    CreateRepo,
    Bootstrap,
    Archive,
    Inspect,
    BeginBind,
    BeginAccountLink,
    /// `git-ns/bridge/job` 0.5 only: comment on a pull request the
    /// pull-request policy does not allow, then close it ([`super::pr_gate`]).
    ClosePullRequest,
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            JobKind::ProjectRoles => "projectRoles",
            JobKind::CreateRepo => "createRepo",
            JobKind::Bootstrap => "bootstrap",
            JobKind::Archive => "archive",
            JobKind::Inspect => "inspect",
            JobKind::BeginBind => "beginBind",
            JobKind::BeginAccountLink => "beginAccountLink",
            JobKind::ClosePullRequest => "closePullRequest",
        }
    }

    fn is_begin(self) -> bool {
        matches!(self, JobKind::BeginBind | JobKind::BeginAccountLink)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum JobState {
    /// Queued, not yet accepted by the bridge.
    Pending,
    /// The bridge recorded it; its result has not arrived.
    Accepted,
    Succeeded,
    Partial,
    /// The result reported failure, or the bridge refused the job, or a
    /// bounded job ran out of attempts.
    Failed,
    /// Superseded by a newer job for the same target, or its namespace was
    /// unbound.
    Cancelled,
}

impl JobState {
    pub fn is_open(self) -> bool {
        matches!(self, JobState::Pending | JobState::Accepted)
    }
}

/// One job, as the VTC keeps it until its result is recorded.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeJob {
    pub job_id: String,
    pub namespace_id: String,
    /// The bridge it was sent to — recorded so a result is accepted only from
    /// that DID even after the namespace itself is gone.
    pub bridge_did: String,
    pub kind: JobKind,
    /// The exact `git-ns/bridge/job` payload. Re-sent byte-for-byte on a
    /// retry: a repeat with different content is `jobIdReused`.
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_id: Option<String>,
    pub state: JobState,
    pub attempts: u32,
    /// Revokes and role removals retry forever (R7.2); the rest give up.
    pub retry_forever: bool,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub next_attempt_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub accepted_at: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// The bridge's `git-ns/bridge/result` payload, once recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// For a `closePullRequest` job: what the audit of the close needs, and
    /// nothing more (`git-ns/bridge/event/0.4`, *Retention*).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_request: Option<PullRequestClose>,
}

/// What a `closePullRequest` job is recorded with: the pull request, its
/// author's forge login (what the forge already shows) and the policy level
/// that refused it. No DID, no membership state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullRequestClose {
    pub number: u64,
    pub author_login: String,
    /// `members`, `committers`, `maintainers` or `roles`.
    pub level: String,
}

/// What a caller asks to be queued.
pub struct NewJob {
    pub namespace_id: String,
    pub kind: JobKind,
    /// The job payload without `jobId`, which [`enqueue`] assigns.
    pub payload: Value,
    pub repo_id: Option<String>,
    pub link_id: Option<String>,
}

fn job_key(id: &str) -> String {
    format!("job:{id}")
}

pub async fn get_job(ks: &KeyspaceHandle, id: &str) -> Result<Option<BridgeJob>, AppError> {
    ks.get(job_key(id)).await
}

pub async fn put_job(ks: &KeyspaceHandle, job: &BridgeJob) -> Result<(), AppError> {
    ks.insert(job_key(&job.job_id), job).await
}

pub async fn list_jobs(ks: &KeyspaceHandle) -> Result<Vec<BridgeJob>, AppError> {
    let rows = ks.prefix_iter_raw(b"job:".to_vec()).await?;
    let mut out: Vec<BridgeJob> = rows
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice(&v).ok())
        .collect();
    out.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then(a.job_id.cmp(&b.job_id))
    });
    Ok(out)
}

fn target_of(job: &BridgeJob) -> Option<&str> {
    job.payload.get("repo").and_then(Value::as_str)
}

/// Queue a job for its namespace's bridge.
///
/// A `projectRoles` job carries the *complete* desired set, so a newer one
/// for the same target makes an older one that has not yet been sent
/// pointless: it is cancelled rather than sent first and then overwritten.
pub async fn enqueue(state: &AppState, new: NewJob) -> Result<Option<String>, AppError> {
    enqueue_with(state, new, None).await
}

/// Queue a `closePullRequest` job ([`super::pr_gate`]) — unless one for the
/// same pull request is still open, which a repeated event would otherwise
/// duplicate (the job is idempotent, so this is tidiness, not correctness).
pub async fn enqueue_close_pull_request(
    state: &AppState,
    new: NewJob,
    pr: PullRequestClose,
) -> Result<Option<String>, AppError> {
    let repo = new.payload.get("repo").cloned();
    if list_jobs(&state.git_ns.jobs_ks).await?.iter().any(|j| {
        j.kind == JobKind::ClosePullRequest
            && j.namespace_id == new.namespace_id
            && j.state.is_open()
            && j.payload.get("repo") == repo.as_ref()
            && j.pull_request.as_ref().map(|p| p.number) == Some(pr.number)
    }) {
        return Ok(None);
    }
    enqueue_with(state, new, Some(pr)).await
}

async fn enqueue_with(
    state: &AppState,
    new: NewJob,
    pull_request: Option<PullRequestClose>,
) -> Result<Option<String>, AppError> {
    let Some(ns) = store::get_namespace(&state.git_ns.ks, &new.namespace_id).await? else {
        return Ok(None);
    };
    let (Mode::Bridge, Some(bridge_did)) = (ns.mode, ns.bridge_did.clone()) else {
        return Ok(None);
    };
    // `git-ns/bridge/job` 0.4: there is no namespace-level `projectRoles`.
    if new.kind == JobKind::ProjectRoles && new.payload.get("repo").is_none() {
        return Err(AppError::Internal(
            "a projectRoles job must name its repository".into(),
        ));
    }
    let job_id = new_id("job");
    let mut payload = new.payload;
    payload["jobId"] = json!(job_id);
    if new.kind == JobKind::ProjectRoles {
        let target = payload
            .get("repo")
            .and_then(Value::as_str)
            .map(str::to_string);
        for mut old in list_jobs(&state.git_ns.jobs_ks).await? {
            if old.kind == JobKind::ProjectRoles
                && old.namespace_id == new.namespace_id
                && old.state == JobState::Pending
                && target_of(&old).map(str::to_string) == target
            {
                old.state = JobState::Cancelled;
                old.last_error = Some(format!("superseded by {job_id}"));
                put_job(&state.git_ns.jobs_ks, &old).await?;
            }
        }
    }
    let t = now();
    let job = BridgeJob {
        job_id: job_id.clone(),
        namespace_id: new.namespace_id,
        bridge_did,
        kind: new.kind,
        payload,
        repo_id: new.repo_id,
        link_id: new.link_id,
        state: JobState::Pending,
        attempts: 0,
        retry_forever: new.kind == JobKind::ProjectRoles,
        created_at: t,
        next_attempt_at: t,
        accepted_at: None,
        last_error: None,
        result: None,
        pull_request,
    };
    put_job(&state.git_ns.jobs_ks, &job).await?;
    debug!(job_id, kind = job.kind.as_str(), "git-ns bridge job queued");
    Ok(Some(job_id))
}

/// Record a `begin*` job that was sent in-line and accepted, so its result
/// and completion event can be matched to it.
pub async fn record_inline_job(
    state: &AppState,
    bridge_did: &str,
    namespace_id: &str,
    kind: JobKind,
    payload: Value,
    repo_id: Option<String>,
    link_id: Option<String>,
) -> Result<(), AppError> {
    let job_id = payload
        .get("jobId")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let t = now();
    put_job(
        &state.git_ns.jobs_ks,
        &BridgeJob {
            job_id,
            namespace_id: namespace_id.to_string(),
            bridge_did: bridge_did.to_string(),
            kind,
            payload,
            repo_id,
            link_id,
            state: JobState::Accepted,
            attempts: 1,
            retry_forever: false,
            created_at: t,
            next_attempt_at: t,
            accepted_at: Some(t),
            last_error: None,
            result: None,
            pull_request: None,
        },
    )
    .await
}

/// Cancel every open job of a namespace that is being unbound.
pub async fn cancel_namespace_jobs(state: &AppState, namespace_id: &str) -> Result<(), AppError> {
    for mut job in list_jobs(&state.git_ns.jobs_ks).await? {
        if job.namespace_id == namespace_id && job.state.is_open() {
            job.state = JobState::Cancelled;
            job.last_error = Some("namespace unbound".into());
            put_job(&state.git_ns.jobs_ks, &job).await?;
        }
    }
    Ok(())
}

// ── sending ─────────────────────────────────────────────────────────────────

/// A job send that did not end in an acknowledgement.
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeSendError {
    /// Worth another attempt: no transport yet, no reply in the window, a
    /// send that failed below the Trust Task layer.
    Transient(String),
    /// The bridge answered with a `trust-task-error`. Not retried — the same
    /// document would be refused again.
    Rejected { code: String, message: String },
    /// The bridge takes no `git-ns/bridge/job` version that can carry this
    /// job, so nothing was sent.
    /// A queued job waits for the bridge to be upgraded.
    Outdated(String),
}

impl std::fmt::Display for BridgeSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeSendError::Transient(m) => write!(f, "transient: {m}"),
            BridgeSendError::Rejected { code, message } => write!(f, "{code}: {message}"),
            BridgeSendError::Outdated(m) => write!(f, "{m}"),
        }
    }
}

/// Sends one `git-ns/bridge/job` payload to a bridge and returns its
/// acknowledgement. Production is [`MessagingBridgeClient`]; tests
/// substitute a fake bridge.
#[async_trait]
pub trait BridgeClient: Send + Sync {
    /// Send `payload` as a job of `type_uri`.
    async fn send_job(
        &self,
        bridge_did: &str,
        type_uri: &str,
        payload: &Value,
        timeout: Duration,
    ) -> Result<job_wire::Response, BridgeSendError>;

    /// Ask the bridge, with `trust-task-discovery`, which
    /// `git-ns/bridge/job` versions it takes: the bare type URIs it lists.
    async fn discover_jobs(
        &self,
        bridge_did: &str,
        timeout: Duration,
    ) -> Result<Vec<String>, BridgeSendError>;
}

// ── the bridge's job version ────────────────────────────────────────────────

/// What a bridge answered when asked which job versions it takes.
///
/// A record written by an earlier VTC also carries `takesV06` (or the older
/// `takesV04` / `takesV05`); they are ignored, since no job goes out at those
/// versions any more.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeJobSupport {
    /// Lists `git-ns/bridge/job/0.7`. Absent in a record written before 0.7
    /// existed, which reads as "no" until the record is next refreshed.
    #[serde(default)]
    pub takes_v0_7: bool,
    /// Lists `git-ns/bridge/job/0.8`. Absent in a record written before 0.8
    /// existed, which reads as "no" until the record is next refreshed.
    #[serde(default)]
    pub takes_v0_8: bool,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub checked_at: SystemTime,
}

impl BridgeJobSupport {
    /// The version a job goes out as, or `None` when this bridge may be sent
    /// no job: the newer of 0.8 and 0.7 that it lists.
    pub fn job_type(&self) -> Option<&'static str> {
        if self.takes_v0_8 {
            Some(JOB_TYPE)
        } else {
            self.takes_v0_7.then_some(JOB_TYPE_0_7)
        }
    }

    /// Whether the bridge lists a job version with `closePullRequest`.
    pub fn closes_pull_requests(&self) -> bool {
        self.takes_any()
    }

    /// Whether the bridge lists any job version the VTC sends.
    pub fn takes_any(&self) -> bool {
        self.takes_v0_7 || self.takes_v0_8
    }
}

/// Whether `payload` is a job of the version `type_uri` names.
///
/// A job is built once, as 0.8's. At 0.8 it must meet 0.8's array bounds; at
/// 0.7 it must also name no DID longer than 0.7's 2,048 characters, so a job
/// for a member whose DID is an ML-DSA-65 or -87 `did:key` waits for a bridge
/// that takes 0.8 rather than go out as a document its version cannot carry.
fn fits_job_version(type_uri: &str, payload: &Value) -> Result<(), String> {
    use trust_tasks_rs::validate::ValidatedPayload;
    if type_uri == JOB_TYPE_0_7 {
        // The 0.7 module is deprecated (superseded by 0.8); it is still sent.
        #[allow(deprecated)]
        let checked =
            <vti_specs::git_ns::bridge::job::v0_7::Payload as ValidatedPayload>::validate_value(
                payload,
            );
        return checked.map_err(|e| e.to_string());
    }
    <job_wire::Payload as ValidatedPayload>::validate_value(payload).map_err(|e| e.to_string())
}

fn support_key(bridge_did: &str) -> String {
    format!("bridgever:{bridge_did}")
}

fn outdated(bridge_did: &str) -> BridgeSendError {
    BridgeSendError::Outdated(format!(
        "the git-ns bridge {bridge_did} takes neither git-ns/bridge/job 0.8 nor 0.7, the \
         versions this VTC sends; upgrade the bridge (vgi-bridge v0.31.0 or later)"
    ))
}

/// The bridge's last answer, if it is still fresh — without asking it. For a
/// caller that must not wait on the bridge (an event handler holding the
/// store lock while the bridge waits for its acknowledgement).
pub async fn cached_job_support(state: &AppState, bridge_did: &str) -> Option<BridgeJobSupport> {
    let cached: Option<BridgeJobSupport> = state
        .git_ns
        .jobs_ks
        .get(support_key(bridge_did))
        .await
        .ok()
        .flatten();
    cached.filter(|c| {
        vti_rooms::clock::add(
            c.checked_at,
            Duration::from_secs(DISCOVERY_TTL_MINUTES * 60),
        ) > now()
    })
}

/// Which `git-ns/bridge/job` versions `bridge_did` takes, asking it with
/// `trust-task-discovery` when the last answer is missing or stale.
///
/// `git-ns/bridge/job` forbids sending a version to a bridge that has not
/// shown it takes it: a bridge before 0.4 — including one that reads later
/// minor versions forward-compatibly — would take a `git.ns.admin` entry as
/// ownership. So a bridge that refuses discovery, or does not list 0.7, is
/// sent nothing. Only a transient failure is passed on as one.
pub async fn bridge_job_support(
    state: &AppState,
    bridge_did: &str,
) -> Result<BridgeJobSupport, BridgeSendError> {
    let ks = &state.git_ns.jobs_ks;
    let cached: Option<BridgeJobSupport> = ks.get(support_key(bridge_did)).await.ok().flatten();
    if let Some(c) = &cached
        && vti_rooms::clock::add(
            c.checked_at,
            Duration::from_secs(DISCOVERY_TTL_MINUTES * 60),
        ) > now()
    {
        return Ok(c.clone());
    }
    let (takes_v0_7, takes_v0_8) = match state
        .git_ns
        .bridge
        .discover_jobs(bridge_did, DISCOVERY_TIMEOUT)
        .await
    {
        Ok(types) => (
            types.iter().any(|t| t == JOB_TYPE_0_7),
            types.iter().any(|t| t == JOB_TYPE),
        ),
        Err(BridgeSendError::Rejected { code, .. }) => {
            debug!(bridge = %bridge_did, %code, "the bridge refused trust-task-discovery");
            (false, false)
        }
        Err(e) => return Err(e),
    };
    let record = BridgeJobSupport {
        takes_v0_7,
        takes_v0_8,
        checked_at: now(),
    };
    let takes = record.takes_any();
    let took = cached.as_ref().map(BridgeJobSupport::takes_any);
    if !takes && took.is_none_or(|t| t) {
        warn!(
            bridge = %bridge_did,
            "the git-ns bridge takes neither git-ns/bridge/job 0.8 nor 0.7, the versions this \
             VTC sends; no job is sent to it until it is upgraded"
        );
    } else if takes && took == Some(false) {
        info!(bridge = %bridge_did, "the git-ns bridge now takes git-ns/bridge/job");
    }
    if let Err(e) = ks.insert(support_key(bridge_did), &record).await {
        warn!(error = %e, "could not record the bridge's job versions");
    }
    Ok(record)
}

/// Send one job as `git-ns/bridge/job/0.8`, or as 0.7 to a bridge that lists
/// only 0.7 — once the bridge has shown it takes the version
/// ([`bridge_job_support`]). A job the version cannot carry is not sent
/// ([`fits_job_version`]): it waits, as it does for an outdated bridge.
pub async fn send_versioned(
    state: &AppState,
    bridge_did: &str,
    payload: &Value,
    timeout: Duration,
) -> Result<job_wire::Response, BridgeSendError> {
    let support = bridge_job_support(state, bridge_did).await?;
    let Some(type_uri) = support.job_type() else {
        return Err(outdated(bridge_did));
    };
    if let Err(why) = fits_job_version(type_uri, payload) {
        return Err(BridgeSendError::Outdated(format!(
            "the job is not one {type_uri} can carry ({why}); the git-ns bridge {bridge_did} \
             takes no newer job version, and a job naming a DID longer than 2,048 characters \
             needs one that takes git-ns/bridge/job 0.8"
        )));
    }
    let out = state
        .git_ns
        .bridge
        .send_job(bridge_did, type_uri, payload, timeout)
        .await;
    // A bridge that listed a version and then refuses it (downgraded since)
    // is asked again next time rather than trusted for the rest of the hour.
    if let Err(BridgeSendError::Rejected { code, .. }) = &out
        && matches!(code.as_str(), "unsupportedType" | "unsupportedVersion")
    {
        let _ = state.git_ns.jobs_ks.remove(support_key(bridge_did)).await;
        return Err(outdated(bridge_did));
    }
    out
}

/// Send a `begin*` job and wait for its acknowledgement, for a request that
/// is waiting on the answer.
pub async fn send_inline(
    state: &AppState,
    bridge_did: &str,
    payload: &Value,
) -> OpResult<job_wire::Response> {
    match send_versioned(state, bridge_did, payload, INLINE_TIMEOUT).await {
        Ok(ack) if ack.accepted => Ok(ack),
        Ok(_) => Err(OpError::Unavailable(
            "the bridge reports it already finished this job, which a fresh one cannot be; \
             try again"
                .into(),
        )),
        Err(BridgeSendError::Transient(m)) => Err(OpError::Unavailable(format!(
            "the bridge {bridge_did} did not answer: {m}"
        ))),
        Err(BridgeSendError::Rejected { code, message }) => Err(OpError::Unavailable(format!(
            "the bridge {bridge_did} refused the job ({code}): {message}"
        ))),
        Err(BridgeSendError::Outdated(m)) => Err(OpError::Unavailable(m)),
    }
}

/// Send a job in-line and return the bridge's own answer, refusal included —
/// for a caller that must tell a refusal from a timeout.
pub async fn send_job_inline(
    state: &AppState,
    bridge_did: &str,
    payload: &Value,
) -> Result<job_wire::Response, BridgeSendError> {
    send_versioned(state, bridge_did, payload, INLINE_TIMEOUT).await
}

/// The production [`BridgeClient`]: resolves the bridge's DID, picks the
/// transport both parties advertise, signs the job with the community's key,
/// and awaits the acknowledgement by `threadId`.
pub struct MessagingBridgeClient {
    peers: crate::outbound::PeerTasks,
}

impl MessagingBridgeClient {
    pub fn new(
        didcomm: Arc<OnceCell<Arc<VtcMessaging>>>,
        signer: Option<Arc<LocalSigner>>,
        replies: PendingReplies,
        resolver: Option<affinidi_did_resolver_cache_sdk::DIDCacheClient>,
    ) -> Self {
        Self {
            peers: crate::outbound::PeerTasks {
                didcomm,
                signer,
                replies,
                resolver,
            },
        }
    }
}

#[async_trait]
impl BridgeClient for MessagingBridgeClient {
    async fn send_job(
        &self,
        bridge_did: &str,
        type_uri: &str,
        payload: &Value,
        timeout: Duration,
    ) -> Result<job_wire::Response, BridgeSendError> {
        let reply = self
            .exchange(bridge_did, type_uri, payload, timeout)
            .await?;
        classify_reply(&reply)
    }

    async fn discover_jobs(
        &self,
        bridge_did: &str,
        timeout: Duration,
    ) -> Result<Vec<String>, BridgeSendError> {
        let reply = self
            .exchange(
                bridge_did,
                DISCOVERY_TYPE,
                &json!({ "patterns": ["git-ns/bridge/job"] }),
                timeout,
            )
            .await?;
        discovered_job_types(&reply, bridge_did)
    }
}

/// The `git-ns/bridge/job` type URIs a `trust-task-discovery` answer lists.
///
/// The answer is acted on — it decides whether namespace admins are sent —
/// so it must be the bridge's own (SPEC §10.5): issued by `bridge_did` and
/// typed as a discovery response. Anything else is a refusal.
pub fn discovered_job_types(
    reply: &TrustTask<Value>,
    bridge_did: &str,
) -> Result<Vec<String>, BridgeSendError> {
    if reply.type_uri.slug() == "trust-task-error" {
        return classify_reply(reply).map(|_| Vec::new());
    }
    let from_bridge = reply.issuer.as_deref() == Some(bridge_did);
    let is_answer = reply.type_uri.to_string() == format!("{DISCOVERY_TYPE}#response")
        || (reply.type_uri.slug() == "trust-task-discovery" && reply.type_uri.is_response());
    if !from_bridge || !is_answer {
        return Err(BridgeSendError::Rejected {
            code: "malformedResponse".into(),
            message: "the discovery answer is not the bridge's own".into(),
        });
    }
    Ok(reply
        .payload
        .get("supportedTypes")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|i| i.as_str().or_else(|| i.get("type").and_then(Value::as_str)))
                .filter(|t| t.starts_with("https://trusttasks.org/spec/git-ns/bridge/job/"))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default())
}

impl MessagingBridgeClient {
    /// Sign and send one document of `type_uri` to the bridge, and await its
    /// correlated reply.
    async fn exchange(
        &self,
        bridge_did: &str,
        type_uri: &str,
        payload: &Value,
        timeout: Duration,
    ) -> Result<TrustTask<Value>, BridgeSendError> {
        use crate::outbound::PeerError;
        self.peers
            .exchange(bridge_did, type_uri, payload, timeout)
            .await
            .map_err(|e| match e {
                PeerError::Transient(m) => BridgeSendError::Transient(m),
                PeerError::NoMatchingProtocol(message) => BridgeSendError::Rejected {
                    code: "noMatchingProtocol".into(),
                    message,
                },
            })
    }
}

/// A correlated reply as an acknowledgement or a refusal.
pub fn classify_reply(reply: &TrustTask<Value>) -> Result<job_wire::Response, BridgeSendError> {
    if reply.type_uri.slug() == "trust-task-error" {
        let code = reply
            .payload
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let message = reply
            .payload
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        return match code.as_str() {
            "internalError" | "unavailable" => {
                Err(BridgeSendError::Transient(format!("{code}: {message}")))
            }
            _ => Err(BridgeSendError::Rejected { code, message }),
        };
    }
    serde_json::from_value(reply.payload.clone()).map_err(|e| {
        BridgeSendError::Transient(format!("the bridge's acknowledgement is unreadable: {e}"))
    })
}

fn backoff(attempts: u32) -> Duration {
    let secs = BACKOFF_BASE_SECONDS
        .saturating_mul(2u64.saturating_pow(attempts.min(16)))
        .min(BACKOFF_CAP_SECONDS);
    Duration::from_secs(secs)
}

/// Send every due job, in queue order.
pub async fn dispatch_due(state: &AppState) -> Result<(), AppError> {
    let t = now();
    for mut job in list_jobs(&state.git_ns.jobs_ks).await? {
        let read_state = job.state;
        // An accepted job whose result never came is asked for again.
        if job.state == JobState::Accepted
            && !job.kind.is_begin()
            && job.accepted_at.is_some_and(|a| {
                vti_rooms::clock::add(a, Duration::from_secs(RESULT_WAIT_MINUTES * 60)) < t
            })
        {
            job.state = JobState::Pending;
            job.next_attempt_at = t;
        }
        if job.state != JobState::Pending || job.next_attempt_at > t {
            continue;
        }
        // `git-ns/bridge/job` 0.4 has no namespace-level `projectRoles`: one
        // queued before it is dropped, never delivered.
        if job.kind == JobKind::ProjectRoles && job.payload.get("repo").is_none() {
            job.state = JobState::Cancelled;
            job.last_error = Some(
                "a namespace-level projectRoles job no longer exists (git-ns/bridge/job 0.4)"
                    .into(),
            );
            let _guard = store::write_lock().await;
            if let Some(current) = get_job(&state.git_ns.jobs_ks, &job.job_id).await?
                && current.state == read_state
            {
                put_job(&state.git_ns.jobs_ks, &job).await?;
            }
            continue;
        }
        let outcome = send_versioned(state, &job.bridge_did, &job.payload, QUEUED_TIMEOUT).await;
        job.attempts += 1;
        let mut pr_gate_unenforced = false;
        match outcome {
            Ok(_ack) => {
                // `accepted: false` means the bridge already finished it and
                // is sending the result again — either way, the result is
                // what is awaited now.
                job.state = JobState::Accepted;
                job.accepted_at = Some(now());
                job.last_error = None;
            }
            Err(BridgeSendError::Rejected { code, message }) => {
                warn!(
                    job_id = %job.job_id,
                    kind = job.kind.as_str(),
                    %code,
                    "the bridge refused a git-ns job"
                );
                job.state = JobState::Failed;
                job.last_error = Some(format!("{code}: {message}"));
            }
            // `git-ns/bridge/job` 0.5: a bridge that does not take 0.5 is
            // sent no `closePullRequest`. Waiting for an upgrade would close
            // the pull request long after anyone could tell why, so the job is
            // dropped and the namespace's administrators are told the gate is
            // not enforced there ([`super::pr_gate::note_unenforced`]).
            Err(BridgeSendError::Outdated(m)) if job.kind == JobKind::ClosePullRequest => {
                job.state = JobState::Cancelled;
                job.last_error = Some(m);
                pr_gate_unenforced = true;
            }
            Err(BridgeSendError::Transient(m) | BridgeSendError::Outdated(m)) => {
                job.last_error = Some(m);
                if !job.retry_forever && job.attempts >= MAX_ATTEMPTS {
                    job.state = JobState::Failed;
                } else {
                    job.next_attempt_at = vti_rooms::clock::add(t, backoff(job.attempts));
                }
            }
        }
        // Write back under the store lock, and only over the row this pass
        // read: while the send was in flight the bridge may already have
        // reported the result, or an unbind cancelled the job, and a stale
        // "accepted" written over either would lose it.
        let written = {
            let _guard = store::write_lock().await;
            match get_job(&state.git_ns.jobs_ks, &job.job_id).await? {
                Some(current) if current.result.is_none() && current.state == read_state => {
                    put_job(&state.git_ns.jobs_ks, &job).await?;
                    true
                }
                _ => false,
            }
        };
        if written && job.state == JobState::Failed {
            note_job_failure(state, &job).await?;
        }
        if written && pr_gate_unenforced {
            super::pr_gate::note_unenforced(state, &job.namespace_id, &job.bridge_did).await;
        }
        // A bridge that took this job and lists 0.5 can close pull requests:
        // a notice that it could not is out of date, and a later loss of 0.5
        // is told again.
        if written
            && job.state == JobState::Accepted
            && cached_job_support(state, &job.bridge_did)
                .await
                .is_some_and(|s| s.closes_pull_requests())
        {
            super::pr_gate::clear_unenforced(state, &job.namespace_id).await;
        }
    }
    Ok(())
}

/// Surface a job that will not complete on the repository it was for.
async fn note_job_failure(state: &AppState, job: &BridgeJob) -> Result<(), AppError> {
    let Some(repo_id) = &job.repo_id else {
        return Ok(());
    };
    let _guard = store::write_lock().await;
    if let Some(mut repo) = store::get_repo(&state.git_ns.ks, repo_id).await? {
        repo.last_error = job.last_error.clone();
        if job.kind == JobKind::CreateRepo {
            repo.failed_step = Some("create".into());
        }
        store::put_repo(&state.git_ns.ks, &repo).await?;
    }
    Ok(())
}

// ── forge accounts ──────────────────────────────────────────────────────────

/// Does `m` hold the account `id` on `forge` — linked to a row that has not
/// been removed? A member whose access lapsed but whose row stands still
/// holds it: the account is theirs until they unlink or leave, and giving it
/// to someone else in the meantime would hand them the forge roles back.
pub(crate) fn holds_account(m: &crate::members::Member, forge: &str, id: &str) -> bool {
    m.removed_at.is_none()
        && m.extensions
            .get("forges")
            .and_then(|f| f.get(forge))
            .and_then(|a| a.get("id"))
            .and_then(Value::as_str)
            == Some(id)
}

/// Every current member's linked forge accounts: DID → forge host → account.
///
/// Stored on the member row, `extensions.forges[<host>] = {id, login}`
/// (design §4.4), so the binding is erased with the member.
pub async fn linked_accounts(
    state: &AppState,
) -> Result<HashMap<String, BTreeMap<String, ForgeAccount>>, AppError> {
    let mut out = HashMap::new();
    for m in crate::members::list_members(&state.members_ks).await? {
        if m.removed_at.is_some() {
            continue;
        }
        let Some(forges) = m.extensions.get("forges").and_then(Value::as_object) else {
            continue;
        };
        // Only a current member's accounts are projected or adopted: one whose
        // access lapsed keeps the link (and the account stays theirs, see
        // [`holds_account`]) but gets no forge role through it.
        if !super::ops::standing(state, &m.did).await?.member {
            continue;
        }
        let mut map = BTreeMap::new();
        for (host, acct) in forges {
            let (Some(id), Some(login)) = (
                acct.get("id").and_then(Value::as_str),
                acct.get("login").and_then(Value::as_str),
            ) else {
                continue;
            };
            map.insert(
                host.clone(),
                ForgeAccount {
                    forge: host.clone(),
                    id: id.to_string(),
                    login: login.to_string(),
                },
            );
        }
        if !map.is_empty() {
            out.insert(m.did.clone(), map);
        }
    }
    Ok(out)
}

// ── role projection ─────────────────────────────────────────────────────────

/// The right each subject is projected at on a repository: the one right per
/// person that goes into its `desiredRoles`.
///
/// Counted only from rights recorded in the subject's own name — `own`,
/// `maintain` or `commit.sign` on the repository, or `commit.sign` on its
/// namespace — never from what `git.ns.admin` implies (`git-ns/bridge/job`,
/// `desiredRoles`): a namespace admin gets no forge role. A namespace admin
/// with no right of their own there is listed as `git.ns.admin`, which every
/// adapter maps to no role, so the bridge takes off any role it manages that
/// they still hold rather than leave it and report drift. One who is also an
/// explicit owner is listed as the owner.
pub fn highest_repo_rights(
    ns_res: &Resource,
    ns_rows: &[RightRow],
    repo_res: &Resource,
    repo_rows: &[RightRow],
    t: SystemTime,
) -> BTreeMap<String, Right> {
    let mut out: BTreeMap<String, Right> = BTreeMap::new();
    let consider = |rows: &[RightRow], on: &Resource, out: &mut BTreeMap<String, Right>| {
        for row in rows
            .iter()
            .filter(|r| r.is_live(t) && r.right != Right::NsAdmin)
        {
            if let Some(best) = rules::conferred(row.right, on, repo_res)
                .into_iter()
                .filter(|r| matches!(r, Right::RepoOwn | Right::RepoMaintain | Right::CommitSign))
                .max_by_key(|r| r.rank())
            {
                let e = out.entry(row.subject.clone()).or_insert(best);
                if best.rank() > e.rank() {
                    *e = best;
                }
            }
        }
    };
    consider(ns_rows, ns_res, &mut out);
    consider(repo_rows, repo_res, &mut out);
    // Admins with nothing of their own here: listed, at no role.
    for row in ns_rows.iter().filter(|r| {
        r.right == Right::NsAdmin
            && r.is_live(t)
            && !rules::conferred(r.right, ns_res, repo_res).is_empty()
    }) {
        out.entry(row.subject.clone()).or_insert(Right::NsAdmin);
    }
    out
}

/// The right `member` is projected at on `repo` — the one right
/// [`highest_repo_rights`] lists them at in its `desiredRoles` — counting only
/// rights recorded in their own name: `own`, `maintain` or `commit.sign` on
/// the repository, or `commit.sign` on its namespace. `git.ns.admin` projects
/// to no forge role, so what it implies does not count, and a namespace admin
/// with nothing of their own there has no projected right (`None`).
///
/// It is `git-ns/drift/resolve` 0.3's *projected right of a member*, which a
/// `roleChanged` adoption must strictly raise. It goes through
/// [`highest_repo_rights`] — the projector itself — with namespace-admin rows
/// left out, so it is the same function the projector uses and agrees with it
/// whether or not the projector already leaves them out.
pub fn projected_repo_right(
    snap: &Snapshot,
    ns: &Namespace,
    repo: &Repo,
    member: &str,
    t: SystemTime,
) -> Option<Right> {
    let repo_res = repo.resource()?;
    let own_name = |rows: &[RightRow]| -> Vec<RightRow> {
        rows.iter()
            .filter(|r| r.subject == member && r.right != Right::NsAdmin)
            .cloned()
            .collect()
    };
    highest_repo_rights(
        &ns.resource(),
        &own_name(snap.rows(&Scope::Namespace(ns.id.clone()))),
        &repo_res,
        &own_name(snap.rows(&Scope::Repo(repo.id.clone()))),
        t,
    )
    .remove(member)
    .filter(|r| matches!(r, Right::RepoOwn | Right::RepoMaintain | Right::CommitSign))
}

fn desired_role_json(subject: &str, right: Right, account: &ForgeAccount) -> Value {
    json!({
        "subject": subject,
        "right": right.as_str(),
        "account": { "forge": account.forge, "id": account.id, "login": account.login },
    })
}

/// The desired forge roles for a repository being created, before it is in
/// the snapshot: its owners plus everyone the namespace's rows reach — as
/// the projection sees them, so a suspended subject's namespace right gives
/// it no role on the new repository (`vtc-action-list.md` §8.2).
pub async fn desired_roles_for_repo(
    state: &AppState,
    view: &ProjectionView,
    ns: &Namespace,
    repo: &Repo,
    owners: &[String],
) -> Result<Vec<Value>, AppError> {
    let accounts = linked_accounts(state).await?;
    let t = now();
    let Some(repo_res) = repo.resource() else {
        return Ok(Vec::new());
    };
    let owner_rows: Vec<RightRow> = owners
        .iter()
        .map(|o| RightRow {
            subject: o.clone(),
            right: Right::RepoOwn,
            granted_by: o.clone(),
            granted_at: t,
            expires_at: None,
            reason: None,
            subject_was_member: true,
            granter_was_member: true,
            break_glass: None,
            review: None,
            single_admin: None,
        })
        .collect();
    let rights = highest_repo_rights(
        &ns.resource(),
        view.rows(&Scope::Namespace(ns.id.clone())),
        &repo_res,
        &owner_rows,
        t,
    );
    Ok(render_roles(&rights, &ns.forge, &accounts))
}

/// The complete desired forge roles for a recorded repository, as the
/// projector would send them now — from the [`ProjectionView`], so a
/// suspended subject is in none of them.
pub async fn desired_roles_now(
    state: &AppState,
    view: &ProjectionView,
    ns: &Namespace,
    repo: &Repo,
) -> Result<Vec<Value>, AppError> {
    let accounts = linked_accounts(state).await?;
    let Some(repo_res) = repo.resource() else {
        return Ok(Vec::new());
    };
    let rights = highest_repo_rights(
        &ns.resource(),
        view.rows(&Scope::Namespace(ns.id.clone())),
        &repo_res,
        view.rows(&Scope::Repo(repo.id.clone())),
        now(),
    );
    Ok(render_roles(&rights, &ns.forge, &accounts))
}

/// Order by the forge role a right projects to, lowest first: `git.ns.admin`
/// projects to none.
fn role_order(r: Right) -> u8 {
    match r {
        Right::NsAdmin | Right::RepoCreate => 0,
        Right::CommitSign => 1,
        Right::RepoMaintain => 2,
        Right::RepoOwn => 3,
    }
}

/// The `desiredRoles` of a projection: one entry per linked forge account
/// (`git-ns/bridge/job` 0.4). Should two subjects ever share an account, it
/// is listed once, at the lower role — never the higher one by accident.
fn render_roles(
    rights: &BTreeMap<String, Right>,
    forge: &str,
    accounts: &HashMap<String, BTreeMap<String, ForgeAccount>>,
) -> Vec<Value> {
    let mut by_account: BTreeMap<(String, String), (&str, Right, &ForgeAccount)> = BTreeMap::new();
    for (subject, right) in rights {
        let Some(a) = accounts.get(subject).and_then(|m| m.get(forge)) else {
            continue;
        };
        let key = (a.forge.clone(), a.id.clone());
        match by_account.get(&key) {
            Some((other, r, _)) => {
                warn!(
                    forge = %a.forge,
                    account = %a.id,
                    first = %other,
                    second = %subject,
                    "two subjects are linked to one forge account; projecting it once, at the lower role"
                );
                if role_order(*right) < role_order(*r) {
                    by_account.insert(key, (subject.as_str(), *right, a));
                }
            }
            None => {
                by_account.insert(key, (subject.as_str(), *right, a));
            }
        }
    }
    let mut out: Vec<Value> = by_account
        .into_values()
        .map(|(subject, right, a)| desired_role_json(subject, right, a))
        .collect();
    out.sort_by(|a, b| a["subject"].as_str().cmp(&b["subject"].as_str()));
    out
}

fn digest(roles: &[Value]) -> String {
    let bytes = serde_json_canonicalizer::to_vec(&roles).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

/// Queue a `projectRoles` job for every target whose desired role set has
/// changed since the last one was queued.
///
/// The desired set is recomputed from the records every time — never
/// patched — so a departed member, a revoked right, an unlinked account, a
/// renamed repository or a subject suspended pending a cooling-off
/// reduction (`vtc-action-list.md` §8.2, through the [`ProjectionView`]) all
/// reach the forge the same way: the next set simply does not contain them.
/// A cancelled cooling-off reaches it the same way too: the next set, read
/// from the stored rights, contains them again.
pub async fn project_roles(state: &AppState, force: bool) -> Result<(), AppError> {
    // The projector ticks every few seconds on every VTC, and most bind no
    // namespace. `linked_accounts` lists and decodes every member record, so
    // run it only when some namespace could consume it (VTI-47: an idle
    // community spent ~7% CPU on this scan). A namespace bound between this
    // check and the locked load below is projected on the next tick.
    if !Snapshot::load(&state.git_ns)
        .await?
        .namespaces
        .iter()
        .any(projects_roles)
    {
        return Ok(());
    }
    let accounts = linked_accounts(state).await?;
    let t = now();
    let _guard = store::write_lock().await;
    // Read through the projection view; the only write below is each
    // repository's `roles_digest`, on its own (unfiltered) record.
    let view = ProjectionView::load(state).await?;
    for ns in view.namespaces().iter().filter(|n| projects_roles(n)) {
        let ns_scope = Scope::Namespace(ns.id.clone());
        let ns_res = ns.resource();

        // No namespace-level job: `git.ns.admin` projects to no forge role
        // (`git-ns/bridge/job`, `desiredRoles`), so nothing projects to the
        // organisation's own roles, and a bridge refuses one `notCapable`.

        for repo in view.repos().iter().filter(|r| {
            r.namespace_id == ns.id && matches!(r.state, RepoState::Active | RepoState::Orphaned)
        }) {
            let Some(repo_res) = repo.resource() else {
                continue;
            };
            let rights = highest_repo_rights(
                &ns_res,
                view.rows(&ns_scope),
                &repo_res,
                view.rows(&Scope::Repo(repo.id.clone())),
                t,
            );
            let roles = render_roles(&rights, &ns.forge, &accounts);
            let d = digest(&roles);
            if force || repo.roles_digest.as_deref() != Some(d.as_str()) {
                let mut updated = repo.clone();
                updated.roles_digest = Some(d);
                store::put_repo(&state.git_ns.ks, &updated).await?;
                enqueue(
                    state,
                    NewJob {
                        namespace_id: ns.id.clone(),
                        kind: JobKind::ProjectRoles,
                        payload: json!({
                            "namespace": ns.id,
                            "kind": "projectRoles",
                            "repo": repo.resource,
                            "desiredRoles": roles,
                        }),
                        repo_id: Some(repo.id.clone()),
                        link_id: None,
                    },
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// Whether role projection runs for `ns`: a bridge-mode namespace that is
/// bound and whose forge installation is still present.
fn projects_roles(ns: &Namespace) -> bool {
    ns.mode == Mode::Bridge && ns.state == NamespaceState::Bound && !ns.installation_removed
}

// ── git-ns/bridge/result/0.2 ────────────────────────────────────────────────

fn step_ok(outcome: &str) -> bool {
    matches!(outcome, "applied" | "unchanged")
}

/// Apply reported steps to a repository's bootstrap status. Steps the report
/// does not mention keep their last known value.
fn apply_steps(repo: &mut Repo, steps: &[Value]) -> Option<String> {
    let mut first_failed = None;
    for s in steps {
        let (Some(name), Some(outcome)) = (
            s.get("step").and_then(Value::as_str),
            s.get("outcome").and_then(Value::as_str),
        ) else {
            continue;
        };
        let ok = step_ok(outcome);
        match name {
            "workflow" => repo.bootstrap.workflow = ok,
            "keyring" => repo.bootstrap.keyring = ok,
            "variables" => repo.bootstrap.variables = ok,
            "requiredCheck" => repo.bootstrap.required_check = ok,
            _ => {}
        }
        if outcome == "failed" && first_failed.is_none() {
            first_failed = Some(name.to_string());
        }
    }
    first_failed
}

pub async fn handle_result(
    state: &AppState,
    issuer: &str,
    p: result_wire::Payload,
) -> OpResult<result_wire::Response> {
    let job_id = p.job_id.to_string();
    let unknown = || OpError::Declared {
        code: result_wire::error_codes::UNKNOWN_JOB.code,
        message: format!("this VTC sent no job `{job_id}` to this bridge"),
    };
    let _guard = store::write_lock().await;
    // A job record the VTC cannot read is not an unknown job: the bridge is
    // told to try again, never that the job does not exist.
    let mut job = get_job(&state.git_ns.jobs_ks, &job_id)
        .await
        .map_err(|e| {
            warn!(job = %job_id, error = %e, "could not read a bridge job for its result");
            OpError::Unavailable(format!(
                "this VTC cannot read job `{job_id}` now; send the result again later"
            ))
        })?
        .ok_or_else(unknown)?;
    // Only the bridge the job went to may report on it.
    if job.bridge_did != issuer {
        return Err(OpError::PermissionDenied(
            "only the bridge that serves this job's namespace may report its result".into(),
        ));
    }
    let ack: result_wire::Response = wire::into(json!({ "jobId": job_id }))?;
    // Item 2 — recorded once.
    if job.result.is_some() {
        return Ok(ack);
    }
    let raw = serde_json::to_value(&p).map_err(AppError::from)?;
    let outcome = raw
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("failed")
        .to_string();
    let steps: Vec<Value> = raw
        .get("steps")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let error_code = raw
        .pointer("/error/code")
        .and_then(Value::as_str)
        .map(str::to_string);
    let error_message = raw
        .pointer("/error/message")
        .and_then(Value::as_str)
        .map(str::to_string);
    let forge_id = raw
        .pointer("/repo/forgeId")
        .and_then(Value::as_str)
        .map(str::to_string);
    let describe = || {
        error_code.as_deref().map(|c| match &error_message {
            Some(m) => format!("{c}: {m}"),
            None => c.to_string(),
        })
    };

    job.result = Some(raw.clone());
    job.state = match outcome.as_str() {
        "succeeded" => JobState::Succeeded,
        "partial" => JobState::Partial,
        _ => JobState::Failed,
    };
    job.last_error = describe();

    match job.kind {
        JobKind::CreateRepo | JobKind::Bootstrap | JobKind::Inspect => {
            if let Some(repo_id) = job.repo_id.clone()
                && let Some(mut repo) = store::get_repo(&state.git_ns.ks, &repo_id).await?
            {
                // Item 4 — `repo.resource` is never taken as a rename; the id
                // is recorded where it was unknown — unless another live
                // repository already holds it, which would put two rows on one
                // forge repository. That is left unrecorded, and said.
                if repo.forge_id.is_none()
                    && let Some(fid) = forge_id.clone()
                {
                    let snap = Snapshot::load(&state.git_ns).await?;
                    match snap.forge_id_held_elsewhere(&fid, &repo.id) {
                        Some(other) => {
                            warn!(
                                forge_id = %fid,
                                resource = %repo.resource,
                                other = %other.resource,
                                "an inspection reported a forge id another governed repository \
                                 holds; not recorded"
                            );
                            repo.last_error = Some(format!(
                                "the forge reports this repository as {fid}, which the VTC \
                                 records for {}; an administrator must resolve it",
                                other.resource
                            ));
                        }
                        None => repo.forge_id = Some(fid),
                    }
                }
                let failed_step = apply_steps(&mut repo, &steps);
                let t = now();
                match (job.kind, outcome.as_str()) {
                    (JobKind::CreateRepo, "succeeded") => {
                        if repo.state == RepoState::PendingCreate {
                            repo.state = RepoState::Active;
                        }
                        repo.failed_step = None;
                        repo.last_error = None;
                        repo.sync = SyncStatus {
                            state: SyncState::InSync,
                            checked_at: Some(t),
                            drift: repo.sync.drift.clone(),
                        };
                        audit(
                            state,
                            issuer,
                            None,
                            Audit {
                                action: "gitNs.repo.activated",
                                namespace: Some(&repo.namespace_id),
                                resource: Some(repo.resource.clone()),
                                right: None,
                                policy_version: None,
                                detail: forge_id.clone(),
                            },
                        )
                        .await;
                    }
                    (JobKind::CreateRepo, _) => {
                        repo.failed_step = failed_step.or(Some("create".into()));
                        repo.last_error = describe();
                    }
                    (JobKind::Inspect, _) if error_code.as_deref() == Some("notFound") => {
                        // "If the inspection finds no such repository, the
                        // VTC sets it detached."
                        detach(state, issuer, &mut repo, "notFound").await?;
                    }
                    (JobKind::Inspect, "succeeded") => {
                        repo.sync.checked_at = Some(t);
                        if repo.sync.state == SyncState::Pending {
                            repo.sync.state = SyncState::InSync;
                        }
                        let missing = repo.bootstrap.missing_steps();
                        if !missing.is_empty() && repo.state == RepoState::Active {
                            enqueue(
                                state,
                                NewJob {
                                    namespace_id: repo.namespace_id.clone(),
                                    kind: JobKind::Bootstrap,
                                    payload: json!({
                                        "namespace": repo.namespace_id,
                                        "kind": "bootstrap",
                                        "repo": repo.resource,
                                        "steps": missing,
                                    }),
                                    repo_id: Some(repo.id.clone()),
                                    link_id: None,
                                },
                            )
                            .await?;
                        }
                    }
                    _ => {
                        repo.failed_step = failed_step;
                        repo.last_error = describe();
                        repo.sync.checked_at = Some(t);
                    }
                }
                store::put_repo(&state.git_ns.ks, &repo).await?;
            }
        }
        JobKind::BeginBind => {
            // A failed binding ends the pending namespace; success already
            // arrived as `bindCompleted`.
            if job.state == JobState::Failed
                && let Some(ns) = store::get_namespace(&state.git_ns.ks, &job.namespace_id).await?
                && ns.state == NamespaceState::Pending
                && ns.bind_job_id.as_deref() == Some(job.job_id.as_str())
            {
                store::delete_namespace(&state.git_ns.ks, &ns.id).await?;
                audit(
                    state,
                    issuer,
                    None,
                    Audit {
                        action: "gitNs.namespace.bindFailed",
                        namespace: Some(&ns.id),
                        resource: Some(ns.resource().to_string()),
                        right: None,
                        policy_version: None,
                        detail: error_code.clone(),
                    },
                )
                .await;
            }
        }
        JobKind::BeginAccountLink => {
            if job.state == JobState::Failed
                && let Some(link_id) = &job.link_id
                && let Some(mut attempt) = store::get_link(&state.git_ns.ks, link_id).await?
                && attempt.state == LinkState::Pending
            {
                attempt.state = if error_code.as_deref() == Some("expired") {
                    LinkState::Expired
                } else {
                    LinkState::Failed
                };
                attempt.finished_at = Some(now());
                store::put_link(&state.git_ns.ks, &attempt).await?;
            }
        }
        JobKind::ClosePullRequest => {
            super::pr_gate::record_close_result(state, issuer, &job, &steps).await;
        }
        JobKind::ProjectRoles | JobKind::Archive => {
            if job.state != JobState::Succeeded {
                warn!(
                    job_id = %job.job_id,
                    kind = job.kind.as_str(),
                    error = ?job.last_error,
                    "a git-ns bridge job did not succeed"
                );
            } else if job.kind == JobKind::ProjectRoles {
                clear_stale(state, &job).await?;
            }
        }
    }
    // The bridge's report beyond the specification: the per-step outcomes
    // (for the console's create-progress view), and anything in `ext`.
    let (ns_status, mut repo_report) = ext_report(&raw);
    if matches!(
        job.kind,
        JobKind::CreateRepo | JobKind::Bootstrap | JobKind::Inspect
    ) && !steps.is_empty()
    {
        repo_report.get_or_insert_with(Default::default).steps = steps.clone();
    }
    if let (Some(report), Some(repo_id)) = (repo_report, job.repo_id.as_ref())
        && let Some(mut repo) = store::get_repo(&state.git_ns.ks, repo_id).await?
    {
        merge_repo_report(&mut repo, report);
        store::put_repo(&state.git_ns.ks, &repo).await?;
    }
    if let Some(status) = ns_status
        && let Some(mut ns) = store::get_namespace(&state.git_ns.ks, &job.namespace_id).await?
    {
        merge_ns_status(&mut ns, status);
        store::put_namespace(&state.git_ns.ks, &ns).await?;
    }
    put_job(&state.git_ns.jobs_ks, &job).await?;
    Ok(ack)
}

/// A repository's roles were projected: it is no longer projected under an
/// earlier role map (`git-ns/bridge/event/0.3`, request step 5.4). Only a job
/// queued after the report counts — one queued before it may have run on the
/// bridge before its map changed, and its result can arrive late.
async fn clear_stale(state: &AppState, job: &BridgeJob) -> Result<(), AppError> {
    let Some(repo_id) = job.repo_id.as_deref() else {
        return Ok(());
    };
    let Some(repo) = store::get_repo(&state.git_ns.ks, repo_id).await? else {
        return Ok(());
    };
    let Some(mut ns) = store::get_namespace(&state.git_ns.ks, &job.namespace_id).await? else {
        return Ok(());
    };
    let Some(report) = ns.role_map.as_mut() else {
        return Ok(());
    };
    if job.created_at < report.received_at || !report.stale.contains(&repo.resource) {
        return Ok(());
    }
    report.stale.retain(|r| *r != repo.resource);
    store::put_namespace(&state.git_ns.ks, &ns).await
}

/// The bridge's `ext` report ([`FORGE_REPORT_EXT`]) on a result or event.
/// Unreadable parts are ignored: the report is for display, and a malformed
/// one must not fail the result it rides on.
fn ext_report(raw: &Value) -> (Option<NamespaceForgeStatus>, Option<RepoForgeReport>) {
    let Some(ext) = raw.get("ext").and_then(|e| e.get(FORGE_REPORT_EXT)) else {
        return (None, None);
    };
    let ns = ext
        .get("namespace")
        .and_then(|v| serde_json::from_value::<NamespaceForgeStatus>(v.clone()).ok());
    let repo = ext
        .get("repo")
        .and_then(|v| serde_json::from_value::<RepoForgeReport>(v.clone()).ok());
    (ns, repo)
}

/// Overwrite what the bridge reported; keep what it did not mention.
fn merge_ns_status(ns: &mut Namespace, s: NamespaceForgeStatus) {
    // A report naming an installation says the bridge has access again, so a
    // past `installationRemoved` no longer describes the namespace.
    if s.installation_id.is_some() {
        ns.installation_removed = false;
    }
    let cur = ns.forge_status.get_or_insert_with(Default::default);
    macro_rules! take {
        ($($f:ident),*) => { $( if s.$f.is_some() { cur.$f = s.$f.clone(); } )* };
    }
    take!(
        installation_id,
        app_name,
        app_slug,
        app_registration,
        permission_upgrade_pending,
        org_rulesets,
        required_workflow,
        bridge_posted_check
    );
    if !s.missing_permissions.is_empty() || s.permission_upgrade_pending.is_some() {
        cur.missing_permissions = s.missing_permissions;
    }
    cur.reported_at = Some(now());
}

fn merge_repo_report(repo: &mut Repo, r: RepoForgeReport) {
    if r.guard.is_some() {
        repo.forge_report.guard = r.guard;
    }
    if r.last_check.is_some() {
        repo.forge_report.last_check = r.last_check;
    }
    if !r.steps.is_empty() {
        repo.forge_report.steps = r.steps;
    }
}

/// Remove a repository row and whatever rights it still records. Its
/// published tuples, keyed to it in the mirror, are withdrawn by the projector
/// as wanted by no source.
async fn fold_away(state: &AppState, repo_id: &str) -> Result<(), AppError> {
    store::delete_repo(&state.git_ns.ks, repo_id).await?;
    store::put_rights(
        &state.git_ns,
        &Scope::Repo(repo_id.to_string()),
        &Default::default(),
    )
    .await
}

/// Set a repository detached and withdraw its rights — a repository deleted
/// on the forge, moved out of every bound namespace, or not found when
/// adopted.
async fn detach(state: &AppState, actor: &str, repo: &mut Repo, why: &str) -> Result<(), AppError> {
    let scope = Scope::Repo(repo.id.clone());
    let set = store::get_rights(&state.git_ns, &scope).await?;
    for row in &set.rows {
        audit(
            state,
            actor,
            Some(&row.subject),
            Audit {
                action: "gitNs.right.revoked",
                namespace: Some(&repo.namespace_id),
                resource: Some(repo.resource.clone()),
                right: Some(row.right),
                policy_version: None,
                detail: Some(why.to_string()),
            },
        )
        .await;
    }
    store::put_rights(&state.git_ns, &scope, &Default::default()).await?;
    repo.state = RepoState::Detached;
    repo.roles_digest = None;
    // The forge id leaves with the repository: a detached row is not
    // addressable by it, and keeping it would put a second row on the forge
    // id the moment another repository is recorded under it. The audit rows
    // above keep the history.
    repo.forge_id = None;
    audit(
        state,
        actor,
        None,
        Audit {
            action: "gitNs.repo.detached",
            namespace: Some(&repo.namespace_id),
            resource: Some(repo.resource.clone()),
            right: None,
            policy_version: None,
            detail: Some(why.to_string()),
        },
    )
    .await;
    Ok(())
}

// ── git-ns/bridge/event/0.6 ─────────────────────────────────────────────────

fn s(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

/// The framework's `unavailable`, for a bridge document the VTC cannot answer
/// because it cannot read its own records.
fn cannot_tell(ns_id: &str, e: &AppError) -> OpError {
    warn!(namespace = %ns_id, error = %e, "could not read the git-ns records for a bridge event");
    OpError::Unavailable(format!(
        "this VTC cannot read its records for namespace `{ns_id}` now; send the event again later"
    ))
}

/// The refusal for an event naming a namespace the snapshot does not hold.
///
/// `git-ns/bridge/event/0.6`, *Orphaned namespaces*, VTC step 1: a bridge
/// that implements 0.6 stops acting in a namespace on
/// `git-ns:unknownNamespace`, so the VTC sends that code only when it knows it
/// does not have the namespace. A snapshot skips a row it cannot read, so the
/// namespace's own record is read directly: absent, the namespace is unknown;
/// present but unreadable, or unreadable at all, the VTC cannot tell and
/// answers `unavailable`.
async fn unknown_namespace(state: &AppState, ns_id: &str) -> OpError {
    match store::get_namespace(&state.git_ns.ks, ns_id).await {
        Ok(None) => OpError::Declared {
            code: event_wire::error_codes::UNKNOWN_NAMESPACE.code,
            message: format!("no namespace `{ns_id}` is bound to this VTC"),
        },
        Ok(Some(_)) => cannot_tell(
            ns_id,
            &AppError::Internal(
                "the namespace's record reads, but the snapshot left it out".into(),
            ),
        ),
        Err(e) => cannot_tell(ns_id, &e),
    }
}

/// `issued_at` is the event document's `issuedAt`, which orders role-map
/// reports (`git-ns/bridge/event/0.3`, request step 5.2).
pub async fn handle_event(
    state: &AppState,
    issuer: &str,
    issued_at: SystemTime,
    p: event_wire::Payload,
) -> OpResult<event_wire::Response> {
    let ns_id = p.namespace.to_string();
    let raw = serde_json::to_value(&p).map_err(AppError::from)?;
    let event = raw.get("event").cloned().unwrap_or(Value::Null);
    let kind = s(&event, "type").unwrap_or_default();
    let drift: Vec<Value> = raw
        .get("drift")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let _guard = store::write_lock().await;
    let snap = Snapshot::load(&state.git_ns)
        .await
        .map_err(|e| cannot_tell(&ns_id, &e))?;
    let ns = match snap.namespace(&ns_id) {
        Some(ns) => ns.clone(),
        None => return Err(unknown_namespace(state, &ns_id).await),
    };
    // Only the bridge that serves the namespace may report on it.
    if ns.bridge_did.as_deref() != Some(issuer) {
        return Err(OpError::PermissionDenied(
            "only the bridge that serves this namespace may report events for it".into(),
        ));
    }
    let ack: event_wire::Response = wire::into(json!({}))?;
    let t = now();
    let mut concerned: Vec<String> = Vec::new();

    // Every lookup is scoped to the event's own namespace: a bridge speaks for
    // the namespace it serves and for nothing else, so neither a repository
    // in another namespace nor one whose resource lies outside this one can
    // be moved, detached or annotated by it.
    let ns_res = ns.resource();
    let inside = |raw: &str| -> OpResult<Resource> {
        let r = Resource::parse(raw).map_err(OpError::Malformed)?;
        if r.is_namespace() || !ns_res.contains(&r) {
            return Err(OpError::PermissionDenied(format!(
                "{raw} is not a repository of {ns_res}, which is all this bridge reports for"
            )));
        }
        Ok(r)
    };
    // By forge id first — the identity that survives a rename. By name only
    // where the recorded repository's forge id is unknown or is the same one:
    // a repository recorded at a name, but with *another* forge id, is a
    // different repository, and taking it for this one is how a renamed-away
    // repository's rights would land on whatever was later created in its
    // place (design §9, *Rename attacks*).
    let find = |forge_id: Option<&str>, resource: Option<&str>| -> Option<Repo> {
        forge_id
            .and_then(|f| snap.repo_by_forge_id(&ns.id, f))
            .or_else(|| {
                resource.and_then(|r| {
                    snap.repos.iter().find(|repo| {
                        repo.namespace_id == ns.id
                            && repo.state != RepoState::Detached
                            && repo.resource == r
                            && (repo.forge_id.is_none()
                                || forge_id.is_none()
                                || repo.forge_id.as_deref() == forge_id)
                    })
                })
            })
            .cloned()
    };

    // `git-ns/bridge/event` 0.2, step 2: nothing of an event is applied when
    // any resource it names lies outside its namespace — the drift items'
    // included, checked before anything is written.
    for item in &drift {
        if let Some(r) = item.get("resource").and_then(Value::as_str) {
            inside(r)?;
        }
    }

    match kind.as_str() {
        "repoRenamed" => {
            let forge_id = s(&event, "forgeId");
            let from = s(&event, "from").unwrap_or_default();
            let to = s(&event, "to").unwrap_or_default();
            inside(&from)?;
            // A rename stays under the owner; a rename that lands elsewhere is
            // not a rename, and is refused rather than guessed at.
            inside(&to)?;
            // Matched by forge id alone. A rename names the repository by the
            // identity that survives it; a row whose forge id is not yet known
            // (adopted, awaiting its inspection) may be a different repository
            // that took the name, so it is never moved on a name — the next
            // inspection reconciles it.
            let by_id = forge_id
                .as_deref()
                .and_then(|f| snap.repo_by_forge_id(&ns.id, f))
                .cloned();
            if let Some(mut repo) = by_id {
                {
                    // Stale records at the new name — an unmanaged row in this
                    // namespace, or a detached row left in any namespace by a
                    // deletion, a transfer or an unbind — are folded away, so
                    // the name is never recorded twice.
                    let stale: Vec<&Repo> = snap
                        .repos
                        .iter()
                        .filter(|r| {
                            r.resource == to
                                && r.id != repo.id
                                && (r.namespace_id == ns.id || r.state == RepoState::Detached)
                        })
                        .collect();
                    if stale
                        .iter()
                        .any(|r| !matches!(r.state, RepoState::Unmanaged | RepoState::Detached))
                    {
                        warn!(
                            %to,
                            "a repository was renamed onto a name another governed \
                             repository holds; left for an admin to resolve"
                        );
                        return Ok(ack);
                    }
                    for r in stale {
                        fold_away(state, &r.id).await?;
                    }
                    repo.resource = to.clone();
                    if repo.forge_id.is_none() {
                        repo.forge_id = forge_id.clone();
                    }
                    repo.roles_digest = None;
                    audit(
                        state,
                        issuer,
                        None,
                        Audit {
                            action: "gitNs.repo.renamed",
                            namespace: Some(&ns.id),
                            resource: Some(to.clone()),
                            right: None,
                            policy_version: None,
                            detail: Some(from.clone()),
                        },
                    )
                    .await;
                }
                store::put_repo(&state.git_ns.ks, &repo).await?;
                concerned.push(repo.resource.clone());
            }
        }
        "repoTransferred" => {
            // A namespace is one owner on one forge, so every transfer leaves
            // it: the repository is detached and its rights withdrawn,
            // **wherever `to` is** — another owner, another forge, or another
            // namespace this VTC governs, whose admins granted none of these
            // rights (`git-ns/bridge/event` 0.2, trust-tasks #627). `to` is
            // exempt from containment: it says where the repository went, is
            // recorded, and nothing there is acted on.
            let forge_id = s(&event, "forgeId");
            let from = s(&event, "from").unwrap_or_default();
            let to = s(&event, "to").unwrap_or_default();
            inside(&from)?;
            // By forge id alone, as for a rename.
            let by_id = forge_id
                .as_deref()
                .and_then(|f| snap.repo_by_forge_id(&ns.id, f))
                .cloned();
            if let Some(mut repo) = by_id {
                detach(state, issuer, &mut repo, &format!("transferredTo {to}")).await?;
                store::put_repo(&state.git_ns.ks, &repo).await?;
                concerned.push(repo.resource.clone());
            }
        }
        "repoCreatedUnmanaged" => {
            let forge_id = s(&event, "forgeId");
            let resource = s(&event, "resource").unwrap_or_default();
            inside(&resource)?;
            // A governed repository recorded at this name under a *different*
            // forge id has left the name (renamed or deleted, and the event
            // saying so was lost). The name now belongs to someone else, so the
            // old repository's rights must not stay published there: it is
            // detached, and the new repository starts unmanaged with nothing.
            let fid = forge_id.as_deref();
            let differs =
                |r: &Repo| fid.is_some() && r.forge_id.is_some() && r.forge_id.as_deref() != fid;
            // The repository this is, if the VTC knows it under its forge id —
            // perhaps at another name, the rename having gone unreported.
            let by_id = fid.and_then(|f| snap.repo_by_forge_id(&ns.id, f)).cloned();
            // A reservation still being created holds the name, whether or
            // not the forge id is known elsewhere; its `createRepo` job will
            // report the name taken (bridge/event 0.2, step 3). Nothing is
            // recorded over it.
            if snap.repos.iter().any(|r| {
                r.namespace_id == ns.id
                    && r.resource == resource
                    && r.state == RepoState::PendingCreate
            }) {
                info!(%resource, "a repository appeared at a name reserved for creation");
                return Ok(ack);
            }
            let by_id_id = by_id.as_ref().map(|r| r.id.clone());
            let mut target = by_id;
            // Decide everything first, write only if nothing conflicts: a
            // conflict leaves the records exactly as they were.
            let mut displaced: Vec<Repo> = Vec::new();
            let mut folded: Vec<String> = Vec::new();
            let conflict = |why: &str| {
                warn!(
                    %resource,
                    "{why}; the event is not applied, left for an administrator to resolve"
                );
            };
            for r in snap
                .repos
                .iter()
                .filter(|r| r.resource == resource && Some(&r.id) != by_id_id.as_ref())
            {
                let live_here = r.namespace_id == ns.id && r.state != RepoState::Detached;
                if live_here && differs(r) {
                    // A governed repository recorded at this name under a
                    // different forge id has left the name — renamed or
                    // deleted, the event saying so lost. Its rights must not
                    // stay published over someone else's repository: detached,
                    // then folded away.
                    displaced.push(r.clone());
                } else if live_here {
                    if target.is_some() {
                        // A governed row at this name whose forge id is not
                        // known (or is this one), while the repository is
                        // already recorded elsewhere: two live rows would
                        // follow whichever way it went.
                        conflict("a governed repository without a known forge id holds this name");
                        return Ok(ack);
                    }
                    // The row already recorded for this very repository.
                    target = Some(r.clone());
                } else if r.state == RepoState::Detached {
                    // Left at this name by a deletion, a transfer or an
                    // unbind, in any namespace: taken up again if it is this
                    // repository, folded away if not.
                    if target.is_none() && !differs(r) {
                        target = Some(r.clone());
                    } else {
                        folded.push(r.id.clone());
                    }
                } else {
                    // Governed elsewhere at the same name cannot happen — the
                    // name is inside exactly one namespace — but never record
                    // a second row over it.
                    conflict("a repository name is recorded in another namespace");
                    return Ok(ack);
                }
            }
            // The forge id goes on one live row only.
            if let (Some(f), Some(t)) = (fid, target.as_ref())
                && t.forge_id.is_none()
                && snap.forge_id_held_elsewhere(f, &t.id).is_some()
            {
                conflict("the reported forge id is already recorded for another repository");
                return Ok(ack);
            }
            if let (Some(f), None) = (fid, target.as_ref())
                && snap.forge_id_held_elsewhere(f, "").is_some()
            {
                conflict("the reported forge id is already recorded for another repository");
                return Ok(ack);
            }
            for mut old in displaced {
                detach(state, issuer, &mut old, "nameReused").await?;
                fold_away(state, &old.id).await?;
            }
            for id in folded {
                fold_away(state, &id).await?;
            }
            match target {
                Some(mut repo) => {
                    if repo.resource != resource {
                        repo.resource = resource.clone();
                        repo.roles_digest = None;
                    }
                    if repo.forge_id.is_none() {
                        repo.forge_id = forge_id;
                    }
                    if repo.state == RepoState::Detached {
                        repo.state = RepoState::Unmanaged;
                        repo.namespace_id = ns.id.clone();
                    }
                    store::put_repo(&state.git_ns.ks, &repo).await?;
                }
                None => {
                    let repo = Repo {
                        id: new_id("repo"),
                        namespace_id: ns.id.clone(),
                        resource: resource.clone(),
                        forge_id,
                        visibility: Visibility::Public,
                        description: None,
                        state: RepoState::Unmanaged,
                        created_by: None,
                        created_at: t,
                        bootstrap: Default::default(),
                        sync: SyncStatus::new(SyncState::Unchecked),
                        failed_step: None,
                        last_error: None,
                        roles_digest: None,
                        forge_report: Default::default(),
                    };
                    store::put_repo(&state.git_ns.ks, &repo).await?;
                }
            }
            concerned.push(resource);
        }
        "repoDeleted" => {
            let forge_id = s(&event, "forgeId");
            let resource = s(&event, "resource");
            if let Some(r) = &resource {
                inside(r)?;
            }
            if let Some(mut repo) = find(forge_id.as_deref(), resource.as_deref()) {
                detach(state, issuer, &mut repo, "deleted").await?;
                store::put_repo(&state.git_ns.ks, &repo).await?;
                concerned.push(repo.resource.clone());
            }
        }
        "roleChanged" => {
            let resource = s(&event, "resource");
            if let Some(r) = &resource {
                inside(r)?;
            }
            if let Some(mut repo) = find(s(&event, "forgeId").as_deref(), resource.as_deref()) {
                if super::policy::active_settings(state)
                    .await
                    .enforce_role_drift
                {
                    // Forget what was sent, so the projector sends it again.
                    repo.roles_digest = None;
                    store::put_repo(&state.git_ns.ks, &repo).await?;
                }
                concerned.push(repo.resource.clone());
            }
        }
        "protectionChanged" => {
            let resource = s(&event, "resource");
            if let Some(r) = &resource {
                inside(r)?;
            }
            let required = event
                .get("requiredCheck")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if let Some(mut repo) = find(s(&event, "forgeId").as_deref(), resource.as_deref()) {
                repo.bootstrap.required_check = required;
                store::put_repo(&state.git_ns.ks, &repo).await?;
                if !required && repo.state == RepoState::Active {
                    // The one drift that silently removes the guarantee: put
                    // it back by default, and say so.
                    enqueue(
                        state,
                        NewJob {
                            namespace_id: ns.id.clone(),
                            kind: JobKind::Bootstrap,
                            payload: json!({
                                "namespace": ns.id,
                                "kind": "bootstrap",
                                "repo": repo.resource,
                                "steps": ["requiredCheck"],
                            }),
                            repo_id: Some(repo.id.clone()),
                            link_id: None,
                        },
                    )
                    .await?;
                    audit(
                        state,
                        issuer,
                        None,
                        Audit {
                            action: "gitNs.repo.protectionWeakened",
                            namespace: Some(&ns.id),
                            resource: Some(repo.resource.clone()),
                            right: None,
                            policy_version: None,
                            detail: Some("requiredCheck".into()),
                        },
                    )
                    .await;
                }
                concerned.push(repo.resource.clone());
            }
        }
        "installationRemoved" => {
            let mut updated = ns.clone();
            updated.installation_removed = true;
            store::put_namespace(&state.git_ns.ks, &updated).await?;
            for mut repo in snap
                .repos
                .iter()
                .filter(|r| r.namespace_id == ns.id)
                .cloned()
            {
                repo.sync.state = SyncState::Unchecked;
                store::put_repo(&state.git_ns.ks, &repo).await?;
            }
            audit(
                state,
                issuer,
                None,
                Audit {
                    action: "gitNs.namespace.installationRemoved",
                    namespace: Some(&ns.id),
                    resource: Some(ns.resource().to_string()),
                    right: None,
                    policy_version: None,
                    detail: None,
                },
            )
            .await;
        }
        "accountLinked" => {
            let job_id = s(&event, "jobId").unwrap_or_default();
            let account = event.get("account").cloned().unwrap_or(Value::Null);
            complete_account_link(state, issuer, &ns, &job_id, &account).await?;
        }
        "bindCompleted" => {
            let job_id = s(&event, "jobId").unwrap_or_default();
            complete_binding(state, issuer, &ns, &job_id, &event).await?;
        }
        "pullRequestOpened" => {
            // `git-ns/bridge/event` 0.4, request step 6. The event is
            // acknowledged whatever the gate decides: a close is a queued job,
            // sent after this answer, and nothing about the pull request is
            // kept beyond what that job's audit needs.
            let parsed: event_wire::ForgeEvent = serde_json::from_value(event.clone())
                .map_err(|e| OpError::Malformed(format!("pullRequestOpened: {e}")))?;
            let pr = super::pr_gate::PullRequestOpened::from_wire(parsed)
                .ok_or_else(|| OpError::Malformed("not a pullRequestOpened event".into()))?;
            inside(&pr.resource)?;
            let repo = find(Some(pr.forge_id.as_str()), Some(pr.resource.as_str()));
            super::pr_gate::on_pull_request_opened(state, &snap, &ns, repo.as_ref(), &pr).await?;
        }
        "roleMapReported" => {
            // `git-ns/bridge/event` 0.3, request step 5.
            let mut report =
                super::role_map::read_report(&event, &ns, issuer, issued_at, t, inside)?
                    .map_err(OpError::Malformed)?;
            // 5.2: the newest report wins. One issued before the report held
            // from this bridge is an earlier statement arriving late: it is
            // acknowledged, so the bridge stops sending it, and applied in
            // no part.
            if let Some(held) = super::role_map::current_report(&ns)
                && report.issued_at < held.issued_at
            {
                info!(
                    namespace = %ns.id,
                    issued_at = %vta_sdk::tt_time::display_utc(report.issued_at),
                    held = %vta_sdk::tt_time::display_utc(held.issued_at),
                    "ignoring a role-map report issued before the one held"
                );
                return Ok(ack);
            }
            // 5.3: only a repository the VTC re-projects stays stale — one it
            // records active or orphaned here. Any other would be shown as
            // stale for good.
            report.stale.retain(|resource| {
                snap.repos.iter().any(|r| {
                    r.namespace_id == ns.id
                        && r.resource == *resource
                        && matches!(r.state, RepoState::Active | RepoState::Orphaned)
                })
            });
            // 5.4: re-project each stale repository, without waiting for
            // anyone. Forgetting what was sent makes the projector send its
            // complete desiredRoles again on its next pass; the entry leaves
            // `stale` when that job succeeds (`handle_result`).
            for resource in &report.stale {
                if let Some(mut repo) = snap
                    .repos
                    .iter()
                    .find(|r| {
                        r.namespace_id == ns.id
                            && r.resource == *resource
                            && matches!(r.state, RepoState::Active | RepoState::Orphaned)
                    })
                    .cloned()
                {
                    repo.roles_digest = None;
                    store::put_repo(&state.git_ns.ks, &repo).await?;
                }
            }
            if let Some(mut current) = store::get_namespace(&state.git_ns.ks, &ns.id).await? {
                let changed = current
                    .role_map
                    .as_ref()
                    .is_none_or(|old| old.role_map != report.role_map || old.repos != report.repos);
                let stale = report.stale.len();
                current.role_map = Some(report);
                store::put_namespace(&state.git_ns.ks, &current).await?;
                if changed || stale > 0 {
                    audit(
                        state,
                        issuer,
                        None,
                        Audit {
                            action: "gitNs.roleMap.reported",
                            namespace: Some(&ns.id),
                            resource: Some(ns_res.to_string()),
                            right: None,
                            policy_version: None,
                            detail: Some(json!({ "changed": changed, "stale": stale }).to_string()),
                        },
                    )
                    .await;
                }
            }
        }
        other => {
            // A newer bridge speaking a newer vocabulary: recorded in the log,
            // changes nothing.
            info!(
                event = other,
                "ignoring a bridge event type this VTC does not know"
            );
        }
    }

    // The drift for each repository the event concerns replaces what was held.
    for item in &drift {
        if let Some(r) = item.get("resource").and_then(Value::as_str)
            && !concerned.iter().any(|c| c == r)
        {
            concerned.push(r.to_string());
        }
    }
    if !concerned.is_empty() {
        let snap = Snapshot::load(&state.git_ns).await?;
        for resource in concerned {
            let Some(mut repo) = snap
                .repos
                .iter()
                .find(|r| {
                    r.namespace_id == ns.id
                        && r.resource == resource
                        && r.state != RepoState::Detached
                })
                .cloned()
            else {
                continue;
            };
            let items: Vec<Value> = drift
                .iter()
                .filter(|d| d.get("resource").and_then(Value::as_str) == Some(resource.as_str()))
                .cloned()
                .collect();
            repo.sync.state = if items.is_empty() {
                SyncState::InSync
            } else {
                SyncState::Drift
            };
            if !items.is_empty() {
                // For the namespace admins' activity feed: the drift, counted.
                // The items themselves (forge accounts of people outside the
                // VTC) stay on the repository, not in the audit log.
                audit(
                    state,
                    issuer,
                    None,
                    Audit {
                        action: "gitNs.drift.reported",
                        namespace: Some(&repo.namespace_id),
                        resource: Some(repo.resource.clone()),
                        right: None,
                        policy_version: None,
                        detail: Some(items.len().to_string()),
                    },
                )
                .await;
            }
            repo.sync.drift = items;
            repo.sync.checked_at = Some(t);
            if let Some(report) = ext_report(&raw).1 {
                merge_repo_report(&mut repo, report);
            }
            store::put_repo(&state.git_ns.ks, &repo).await?;
        }
    }
    if let Some(status) = ext_report(&raw).0
        && let Some(mut ns) = store::get_namespace(&state.git_ns.ks, &ns.id).await?
    {
        merge_ns_status(&mut ns, status);
        store::put_namespace(&state.git_ns.ks, &ns).await?;
    }
    Ok(ack)
}

/// A `bindCompleted` event's `supersedes`, when present and non-empty.
fn supersedes(event: &Value) -> Option<Vec<String>> {
    let ids: Vec<String> = event
        .get("supersedes")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    (!ids.is_empty()).then_some(ids)
}

/// `bindCompleted`: accepted only for the `beginBind` job this VTC sent this
/// bridge and has not yet seen completed.
async fn complete_binding(
    state: &AppState,
    issuer: &str,
    ns: &Namespace,
    job_id: &str,
    event: &Value,
) -> OpResult<()> {
    if ns.state != NamespaceState::Pending || ns.bind_job_id.as_deref() != Some(job_id) {
        return Err(OpError::PermissionDenied(
            "no binding of this namespace is waiting on that job".into(),
        ));
    }
    let job = get_job(&state.git_ns.jobs_ks, job_id).await?;
    if !job.is_some_and(|j| j.kind == JobKind::BeginBind && j.bridge_did == issuer) {
        return Err(OpError::PermissionDenied(
            "that job is not a binding this VTC sent this bridge".into(),
        ));
    }
    let mut bound = ns.clone();
    bound.owner_id = s(event, "ownerId");
    bound.kind = match s(event, "kind").as_deref() {
        Some("organization") => Some(OwnerKind::Organization),
        Some("user") => Some(OwnerKind::User),
        _ => None,
    };
    bound.state = NamespaceState::Bound;
    bound.bound_at = Some(now());
    bound.bind_job_id = None;
    bound.installation_removed = false;
    store::put_namespace(&state.git_ns.ks, &bound).await?;
    audit(
        state,
        &ns.bound_by,
        None,
        Audit {
            action: "gitNs.namespace.bound",
            namespace: Some(&ns.id),
            resource: Some(ns.resource().to_string()),
            right: None,
            policy_version: None,
            detail: Some("bridge".into()),
        },
    )
    .await;
    // `git-ns/bridge/event/0.6`: the earlier namespace ids under which the
    // bridge held this owner, whose forge-side state the binding took over.
    // Recorded for the audit history, as the bridge's statement; nothing is
    // restored from them — no record, right or job of any namespace by those
    // ids is read or changed.
    if let Some(ids) = supersedes(event) {
        audit(
            state,
            issuer,
            None,
            Audit {
                action: "gitNs.namespace.superseded",
                namespace: Some(&ns.id),
                resource: Some(ns.resource().to_string()),
                right: None,
                policy_version: None,
                detail: Some(json!({ "supersedes": ids }).to_string()),
            },
        )
        .await;
    }
    // The administrator who asked receives the first `git.ns.admin` — if they
    // are still a member; the floor holds for this grant as for any other.
    let binder = ops::standing(state, &ns.bound_by).await?;
    if binder.member {
        let scope = Scope::Namespace(ns.id.clone());
        let mut set = store::get_rights(&state.git_ns, &scope).await?;
        if !set
            .rows
            .iter()
            .any(|r| r.subject == ns.bound_by && r.right == Right::NsAdmin)
        {
            set.rows.push(RightRow {
                subject: ns.bound_by.clone(),
                right: Right::NsAdmin,
                granted_by: ns.bound_by.clone(),
                granted_at: now(),
                expires_at: None,
                reason: None,
                subject_was_member: true,
                granter_was_member: true,
                break_glass: None,
                review: None,
                single_admin: None,
            });
            store::put_rights(&state.git_ns, &scope, &set).await?;
            audit(
                state,
                &ns.bound_by,
                Some(&ns.bound_by),
                Audit {
                    action: "gitNs.right.granted",
                    namespace: Some(&ns.id),
                    resource: Some(ns.resource().to_string()),
                    right: Some(Right::NsAdmin),
                    policy_version: None,
                    detail: Some("binding".into()),
                },
            )
            .await;
        }
    } else {
        warn!(
            namespace = %ns.id,
            "the administrator who began this binding is no longer a member; the namespace is \
             bound with no admin"
        );
    }
    service_grant(state, &bound).await?;
    super::projection::warn_hook_overlaps_for(state, &bound).await;
    Ok(())
}

/// The bridge's own `git.commit.sign` on the namespace — a **service grant**.
///
/// The bridge re-signs Dependabot pull requests with its own DID (design §9,
/// *Dependabot re-sign bot*), so the commits it authors must pass the check
/// like anyone else's. It is not a member and holds no right anyone granted:
/// the community grants it, as itself (`grantedBy` = the VTC's DID), when a
/// bridge-mode namespace becomes bound, and the grant ends with the binding
/// (unbind revokes every record in the namespace). A namespace's bridge is
/// recorded at bind and never changes, so there is no other moment for it to
/// move.
///
/// It is still a grant to a non-member, so it goes through the community's
/// policy as `bridge.serviceGrant`; the shipped default admits exactly this —
/// `git.commit.sign`, on the namespace, to that namespace's own bridge — and
/// nothing else for a non-member. A policy that refuses it leaves the
/// namespace bound without it, which is logged.
pub async fn service_grant(state: &AppState, ns: &Namespace) -> OpResult<()> {
    let Some(bridge_did) = ns.bridge_did.clone() else {
        return Ok(());
    };
    let Some(vtc_did) = state.config.read().await.vtc_did.clone() else {
        return Ok(());
    };
    let scope = Scope::Namespace(ns.id.clone());
    let mut set = store::get_rights(&state.git_ns, &scope).await?;
    if set
        .rows
        .iter()
        .any(|r| r.subject == bridge_did && r.right == Right::CommitSign)
    {
        return Ok(());
    }
    let resource = ns.resource();
    let vtc = ops::standing(state, &vtc_did).await?;
    let bridge = ops::standing(state, &bridge_did).await?;
    let passed = rules::service_grant_admitted(ns, &bridge_did, Right::CommitSign, &resource)
        .map_err(OpError::from)?;
    let version = match ops::check_policy(
        state,
        ops::PolicyInput {
            action: "bridge.serviceGrant",
            actor: &ops::Standing {
                did: vtc_did.clone(),
                member: true,
                ..vtc
            },
            actor_rights: vec![],
            resource: &resource,
            right: Some(Right::CommitSign),
            subject: Some((&bridge, vec![])),
            visibility: None,
            expires_at: None,
            namespace: Some(ns),
            passed,
        },
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            warn!(
                namespace = %ns.id,
                error = %e,
                "the git-namespace policy refused the bridge's service grant; the bridge's own \
                 commits will not pass the check"
            );
            return Ok(());
        }
    };
    set.rows.push(RightRow {
        subject: bridge_did.clone(),
        right: Right::CommitSign,
        granted_by: vtc_did.clone(),
        granted_at: now(),
        expires_at: None,
        reason: None,
        subject_was_member: false,
        granter_was_member: false,
        break_glass: None,
        review: None,
        single_admin: None,
    });
    store::put_rights(&state.git_ns, &scope, &set).await?;
    audit(
        state,
        &vtc_did,
        Some(&bridge_did),
        Audit {
            action: "gitNs.right.granted",
            namespace: Some(&ns.id),
            resource: Some(resource.to_string()),
            right: Some(Right::CommitSign),
            policy_version: version,
            detail: Some("serviceGrant".into()),
        },
    )
    .await;
    Ok(())
}

/// `accountLinked`: completes the link begun with `git-ns/account/link`.
async fn complete_account_link(
    state: &AppState,
    issuer: &str,
    ns: &Namespace,
    job_id: &str,
    account: &Value,
) -> OpResult<()> {
    let job = get_job(&state.git_ns.jobs_ks, job_id)
        .await?
        .filter(|j| {
            j.kind == JobKind::BeginAccountLink && j.bridge_did == issuer && j.namespace_id == ns.id
        })
        .ok_or_else(|| {
            OpError::PermissionDenied(
                "that job is not an account link this VTC sent this bridge".into(),
            )
        })?;
    let Some(link_id) = job.link_id else {
        return Ok(());
    };
    let Some(mut attempt) = store::get_link(&state.git_ns.ks, &link_id).await? else {
        return Ok(());
    };
    if attempt.state != LinkState::Pending {
        // Already completed: a repeated event is harmless.
        return Ok(());
    }
    let (Some(id), Some(login)) = (s(account, "id"), s(account, "login")) else {
        return Err(OpError::Malformed(
            "accountLinked carries no account".into(),
        ));
    };
    let t = now();
    // The account must be on the forge the member asked to link, which is the
    // namespace's forge — a bridge serving `github.com` cannot hand a member a
    // `codeberg.org` identity — and must arrive while the attempt is open.
    let Some(forge) = s(account, "forge") else {
        return Err(OpError::Malformed(
            "accountLinked carries an account with no forge".into(),
        ));
    };
    if forge != attempt.forge || forge != ns.forge {
        attempt.state = LinkState::Failed;
        attempt.finished_at = Some(t);
        store::put_link(&state.git_ns.ks, &attempt).await?;
        return Err(OpError::PermissionDenied(format!(
            "the linked account is on {forge}, but the member asked to link {} through a \
             namespace on {}",
            attempt.forge, ns.forge
        )));
    }
    if attempt.expires_at <= t {
        attempt.state = LinkState::Expired;
        attempt.finished_at = Some(t);
        store::put_link(&state.git_ns.ks, &attempt).await?;
        return Err(OpError::PermissionDenied(
            "the link attempt had already lapsed when the account arrived".into(),
        ));
    }

    // Item 4 — a forge account links to one member at most. The check and
    // the write are one step under the member-row lock, which every writer
    // of a member row holds (`members::storage::edit_lock`); this handler
    // also holds the git-ns store lock, which serialises every link. So no
    // second member can take the account between the check and the write.
    let entry = json!({ "id": id, "login": login, "linkedAt": wire::timestamp(t) });
    let linked = {
        let _rows = crate::members::storage::edit_lock().await;
        let taken_by_other = crate::members::list_members(&state.members_ks)
            .await?
            .iter()
            .any(|m| m.did != attempt.member && holds_account(m, &forge, &id));
        match crate::members::get_member(&state.members_ks, &attempt.member).await? {
            Some(mut m) if !taken_by_other && m.removed_at.is_none() => {
                if !m.extensions.is_object() {
                    m.extensions = json!({});
                }
                if let Some(o) = m.extensions.as_object_mut() {
                    let forges = o.entry("forges").or_insert_with(|| json!({}));
                    if !forges.is_object() {
                        *forges = json!({});
                    }
                    forges[&forge] = entry.clone();
                }
                crate::members::store_member(&state.members_ks, &m).await?;
                Some(m)
            }
            _ => None,
        }
    };
    match linked {
        Some(_) => {
            attempt.state = LinkState::Linked;
            attempt.account = Some(ForgeAccount {
                forge: forge.clone(),
                id,
                login,
            });
            audit(
                state,
                &attempt.member,
                Some(&attempt.member),
                Audit {
                    action: "gitNs.account.linked",
                    namespace: Some(&ns.id),
                    resource: None,
                    right: None,
                    policy_version: None,
                    detail: Some(forge),
                },
            )
            .await;
        }
        _ => {
            attempt.state = LinkState::Failed;
        }
    }
    attempt.finished_at = Some(t);
    store::put_link(&state.git_ns.ks, &attempt).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Job-queue and mirror records chrono wrote read back and write out byte
    /// for byte (RFC 3339, `Z`, as many fraction digits as the instant had).
    #[test]
    fn stored_job_and_mirror_records_written_by_chrono_round_trip() {
        fn round_trips<T: Serialize + serde::de::DeserializeOwned>(fixture: &str) {
            let parsed: T = serde_json::from_str(fixture).unwrap();
            assert_eq!(serde_json::to_string(&parsed).unwrap(), fixture);
        }
        round_trips::<BridgeJob>(
            r#"{"jobId":"j1","namespaceId":"ns1","bridgeDid":"did:key:zBridge","kind":"createRepo","payload":{},"state":"accepted","attempts":2,"retryForever":false,"createdAt":"2026-09-23T12:00:00.123Z","nextAttemptAt":"2026-09-23T12:00:05Z","acceptedAt":"2026-09-23T12:00:01.000001Z"}"#,
        );
        round_trips::<BridgeJobSupport>(
            r#"{"takesV07":true,"takesV08":false,"checkedAt":"2026-09-23T12:00:00.500Z"}"#,
        );
        round_trips::<super::super::projection::Published>(
            r#"{"entity":"did:key:zB","action":"git.repo.own","resource":"github.com/acme/widgets","context":{},"publishedAt":"2026-09-23T12:00:00Z"}"#,
        );
    }

    /// Only 0.7 goes out, and only to a bridge that lists it; a record
    /// written by an earlier VTC — `takesV06` beside it — still reads, and a
    /// bridge it says took only 0.6 is sent nothing (`git-ns/bridge/job/0.7`).
    #[test]
    fn a_job_goes_out_as_0_7_only_to_a_bridge_that_lists_it() {
        let takes = BridgeJobSupport {
            takes_v0_7: true,
            takes_v0_8: false,
            checked_at: now(),
        };
        assert_eq!(takes.job_type(), Some(JOB_TYPE_0_7));
        assert!(takes.closes_pull_requests());
        let old: BridgeJobSupport = serde_json::from_value(json!({
            "takesV06": true,
            "checkedAt": "2026-09-25T12:00:00Z",
        }))
        .unwrap();
        assert_eq!(old.job_type(), None);
        assert!(!old.closes_pull_requests());
        assert!(!old.takes_any());
        assert_eq!(
            JOB_TYPE_0_7,
            "https://trusttasks.org/spec/git-ns/bridge/job/0.7"
        );
    }

    /// 0.8 goes out to a bridge that lists it, 0.7 to one that lists only
    /// 0.7, and a job naming an ML-DSA-87 `did:key` (over 2,048 characters)
    /// fits 0.8 and not 0.7 (`git-ns/_shared/0.7` `Did`, trust-tasks-tf #1544).
    #[test]
    fn a_job_goes_out_as_0_8_where_listed_and_a_pq_did_fits_only_0_8() {
        let both = BridgeJobSupport {
            takes_v0_7: true,
            takes_v0_8: true,
            checked_at: now(),
        };
        assert_eq!(both.job_type(), Some(JOB_TYPE));
        assert_eq!(
            JOB_TYPE,
            "https://trusttasks.org/spec/git-ns/bridge/job/0.8"
        );
        let job = |subject: &str| {
            json!({
                "jobId": "job-1",
                "namespace": "ns-1",
                "kind": "beginAccountLink",
                "subject": subject,
            })
        };
        let ed25519 = job("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");
        assert_eq!(fits_job_version(JOB_TYPE, &ed25519), Ok(()));
        assert_eq!(fits_job_version(JOB_TYPE_0_7, &ed25519), Ok(()));
        let did = crate::git_ns::tests::ml_dsa_87_did_key();
        assert!(did.len() > 2048 && did.len() <= 4096, "{}", did.len());
        let pq = job(&did);
        assert_eq!(fits_job_version(JOB_TYPE, &pq), Ok(()));
        assert!(fits_job_version(JOB_TYPE_0_7, &pq).is_err());
    }

    const ADMIN: &str = "did:key:admin";
    const ADMIN_OWNER: &str = "did:key:admin-owner";
    const OWNER: &str = "did:key:owner";
    const MAINTAINER: &str = "did:key:maintainer";
    const NS_SIGNER: &str = "did:key:ns-signer";
    const ADMIN_SIGNER: &str = "did:key:admin-signer";

    fn t() -> SystemTime {
        vti_rooms::clock::parse_rfc3339("2026-09-25T12:00:00Z").unwrap()
    }

    fn row(subject: &str, right: Right) -> RightRow {
        RightRow {
            subject: subject.into(),
            right,
            granted_by: ADMIN.into(),
            granted_at: t(),
            expires_at: None,
            reason: None,
            subject_was_member: true,
            granter_was_member: true,
            break_glass: None,
            review: None,
            single_admin: None,
        }
    }

    fn rights(ns_rows: &[RightRow], repo_rows: &[RightRow]) -> BTreeMap<String, Right> {
        highest_repo_rights(
            &Resource::parse("github.com/acme").unwrap(),
            ns_rows,
            &Resource::parse("github.com/acme/widgets").unwrap(),
            repo_rows,
            t(),
        )
    }

    #[test]
    fn a_namespace_admin_with_nothing_of_their_own_is_sent_as_ns_admin() {
        let got = rights(&[row(ADMIN, Right::NsAdmin)], &[row(OWNER, Right::RepoOwn)]);
        // Not `own` — which it implies — and not left out, so the bridge
        // maps it to no role and takes off a stale one.
        assert_eq!(got.get(ADMIN), Some(&Right::NsAdmin));
        assert_eq!(got.get(OWNER), Some(&Right::RepoOwn));
    }

    #[test]
    fn a_namespace_admin_keeps_the_rights_recorded_in_their_own_name() {
        let got = rights(
            &[
                row(ADMIN_OWNER, Right::NsAdmin),
                row(MAINTAINER, Right::NsAdmin),
            ],
            &[
                row(ADMIN_OWNER, Right::RepoOwn),
                row(MAINTAINER, Right::RepoMaintain),
            ],
        );
        assert_eq!(got.get(ADMIN_OWNER), Some(&Right::RepoOwn));
        assert_eq!(got.get(MAINTAINER), Some(&Right::RepoMaintain));
    }

    #[test]
    fn a_namespace_commit_right_projects_as_before() {
        let got = rights(
            &[
                row(NS_SIGNER, Right::CommitSign),
                row(ADMIN_SIGNER, Right::NsAdmin),
                row(ADMIN_SIGNER, Right::CommitSign),
            ],
            &[],
        );
        assert_eq!(got.get(NS_SIGNER), Some(&Right::CommitSign));
        // Recorded in their own name, so it wins over the admin's no-role.
        assert_eq!(got.get(ADMIN_SIGNER), Some(&Right::CommitSign));
    }

    #[test]
    fn an_admin_whose_own_lapsed_falls_back_to_ns_admin() {
        let mut own = row(ADMIN_OWNER, Right::RepoOwn);
        own.expires_at = Some(vti_rooms::clock::sub(t(), Duration::from_secs(86_400)));
        let got = rights(&[row(ADMIN_OWNER, Right::NsAdmin)], &[own]);
        assert_eq!(got.get(ADMIN_OWNER), Some(&Right::NsAdmin));
    }

    #[test]
    fn one_account_is_listed_once_at_the_lower_role() {
        let acct = ForgeAccount {
            forge: "github.com".into(),
            id: "1".into(),
            login: "shared".into(),
        };
        let mut accounts = HashMap::new();
        for did in [OWNER, ADMIN] {
            accounts.insert(
                did.to_string(),
                BTreeMap::from([("github.com".to_string(), acct.clone())]),
            );
        }
        let rights = BTreeMap::from([
            (OWNER.to_string(), Right::RepoOwn),
            (ADMIN.to_string(), Right::NsAdmin),
        ]);
        let roles = render_roles(&rights, "github.com", &accounts);
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0]["right"], "git.ns.admin");
    }

    #[test]
    fn a_lapsed_admin_is_not_sent() {
        let mut lapsed = row(ADMIN, Right::NsAdmin);
        lapsed.expires_at = Some(vti_rooms::clock::sub(t(), Duration::from_secs(86_400)));
        assert!(rights(&[lapsed], &[]).is_empty());
    }
}
