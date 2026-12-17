//! `MembershipSyncer` — Phase 3 M3.4.
//!
//! The async task that drives trust-registry reconciliation.
//! Spec §8.3.
//!
//! ## Tick loop
//!
//! Every `tick_interval` the task does, in order:
//!
//! 1. **Boot recovery** (first tick only) — walk
//!    `sync_queue:` and flip any `InFlight` rows back to
//!    `Pending`. The daemon may have crashed between
//!    "marked InFlight" and "wrote outcome"; we re-dispatch
//!    rather than wait for the client to time out a row that's
//!    already been delivered.
//!
//! 2. **Tail walk** — call [`super::tail::walk`] to enqueue
//!    fresh jobs from new audit envelopes. Advance the
//!    `sync_cursor` row.
//!
//! 3. **Dispatch** — for each `Pending` row where
//!    `now >= next_attempt_at`:
//!    - Resolve what the job does from current state: a member is
//!      published only while their `publish_consent` is `true`
//!      (and `registry.rego`'s `publish_on_join` agrees, on first
//!      publication); a member who withdrew consent has their
//!      record removed. See `MembershipSyncer::resolve`.
//!    - Flip to `InFlight`.
//!    - Call the appropriate `TrustRegistryClient` method.
//!    - On success: delete the row + emit
//!      `RegistrySyncSucceeded` + update the local
//!      `registry_records` mirror.
//!    - On retriable failure: `record_failure` (bumps
//!      attempts, reschedules per backoff). Row stays in
//!      the queue.
//!    - On permanent failure: flip immediately to `Failed` +
//!      emit `RegistrySyncFailed`.
//!    - After every dispatch, [`super::RegistryHealth`] is
//!      updated (success → Active, failure → Degraded).
//!
//! ## Failure isolation
//!
//! One job's failure can't cascade — every dispatch is its
//! own `Result<()>` boundary. A registry that's down keeps
//! producing `RegistryError::Unreachable`; the queue grows;
//! `RegistryHealth.status()` flips to Degraded; the
//! diagnostics endpoint surfaces queue depth + oldest pending.
//! No retry storms — backoff caps at 1h.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tracing::{debug, info, warn};
use vtc_audit::{
    AuditEvent, AuditWriter, RegistryRecordPolicyOverrideData, RegistrySyncOutcomeData,
};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::client::{RegistryError, TrustRegistryClient};
use super::health::RegistryHealth;
use super::model::{RegistryRecord, SyncJob, SyncJobKind, SyncJobState};
use super::policy::{PublishOnJoinDecision, evaluate_publish_on_join, publish_input};
use super::storage::{
    delete_sync_job, get_record, get_sync_cursor, list_sync_jobs, set_sync_cursor, store_record,
    store_sync_job,
};
use super::tail::walk;
use crate::members::get_member;

/// Default tick interval. Mirrors the spec §8.3 ≥-1h-behind
/// threshold by being well under it.
pub const DEFAULT_TICK_INTERVAL_SECONDS: u64 = 5;

/// Owned handle to the syncer task. Spawn via [`Self::run`];
/// shutdown via the workspace's `watch::Receiver<bool>`
/// channel (same pattern the REST/DIDComm threads use).
pub struct MembershipSyncer {
    audit_ks: KeyspaceHandle,
    sync_queue_ks: KeyspaceHandle,
    sync_cursor_ks: KeyspaceHandle,
    registry_records_ks: KeyspaceHandle,
    policies_ks: KeyspaceHandle,
    active_policies_ks: KeyspaceHandle,
    /// The member rows — read at dispatch time for
    /// [`crate::members::Member::publish_consent`], the member's own
    /// consent to publication. Required: a syncer that cannot see
    /// consent cannot honour it.
    members_ks: KeyspaceHandle,
    /// The member directory — read at dispatch time for the member's published
    /// external card, whose pointer rides their recognition record. `None`:
    /// no pointer is ever written.
    directory_ks: Option<KeyspaceHandle>,
    client: Arc<dyn TrustRegistryClient>,
    health: RegistryHealth,
    audit_writer: Option<AuditWriter>,
    actor_did: String,
    tick_interval: Duration,
    /// RTBF batch coalescing window (hours). Sourced from
    /// [`crate::config::RegistryConfig::rtbf_batch_window_hours`]
    /// at construction. `0` disables batching (RTBF jobs
    /// dispatch immediately — test convenience only).
    rtbf_batch_window_hours: u64,
}

/// What one sync job does against the registry, decided at dispatch time
/// by `MembershipSyncer::resolve`.
#[derive(Debug, Clone, PartialEq)]
enum SyncAction {
    /// Write this record (an `Active` publication or a `Departed` update).
    Publish(RegistryRecord),
    /// Remove the member's record — a `DeleteMember` job for a member the
    /// mirror says was published.
    Delete,
    /// A `DeleteMember` job for a member the mirror holds no record of: ask
    /// the registry whether it holds one, and delete only if it does.
    ///
    /// Not a plain skip, because a purge is an erasure (right to be
    /// forgotten): if the mirror were ever wrong, skipping would leave a
    /// published membership in the registry. Not a plain delete either: for a
    /// member who never consented there is nothing to remove, and the
    /// registry's refusal used to fail the job outright.
    DeleteIfPresent,
    /// Remove the record of a live member who does not (or no longer)
    /// consent to publication. The same registry call as [`Self::Delete`];
    /// kept distinct so the log says why.
    Withdraw,
    /// Nothing to do; the job completes without a registry call.
    Skip(&'static str),
}

impl MembershipSyncer {
    /// Construct a fresh syncer. `actor_did` is the VTC's
    /// own DID — used as the `actor_did` on
    /// `RegistrySyncSucceeded` / `RegistrySyncFailed` audit
    /// envelopes. `policies_ks` + `active_policies_ks` are the
    /// `vtc_service::policy` storage keyspaces — the syncer
    /// re-resolves the active `registry.rego` on every dispatch
    /// so a freshly-uploaded policy takes effect on the next
    /// tick (no warm-up required, no stale cache). `members_ks` is
    /// read on every publish decision for the member's
    /// `publish_consent`, for the same reason.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        audit_ks: KeyspaceHandle,
        sync_queue_ks: KeyspaceHandle,
        sync_cursor_ks: KeyspaceHandle,
        registry_records_ks: KeyspaceHandle,
        policies_ks: KeyspaceHandle,
        active_policies_ks: KeyspaceHandle,
        members_ks: KeyspaceHandle,
        client: Arc<dyn TrustRegistryClient>,
        health: RegistryHealth,
        audit_writer: Option<AuditWriter>,
        actor_did: impl Into<String>,
    ) -> Self {
        Self {
            audit_ks,
            sync_queue_ks,
            sync_cursor_ks,
            registry_records_ks,
            policies_ks,
            active_policies_ks,
            members_ks,
            directory_ks: None,
            client,
            health,
            audit_writer,
            actor_did: actor_did.into(),
            tick_interval: Duration::from_secs(DEFAULT_TICK_INTERVAL_SECONDS),
            rtbf_batch_window_hours: 24,
        }
    }

    /// Read members' published external cards from this directory keyspace, so
    /// their recognition records point to them (`vtc/directory/card/publish`
    /// item 7).
    pub fn with_directory(mut self, directory_ks: KeyspaceHandle) -> Self {
        self.directory_ks = Some(directory_ks);
        self
    }

    /// The pointer to `did`'s external card, while one is published.
    async fn card_pointer(
        &self,
        did: &str,
    ) -> Result<Option<super::model::DirectoryCardPointer>, AppError> {
        let Some(ks) = self.directory_ks.as_ref() else {
            return Ok(None);
        };
        Ok(crate::directory::cards::by_did(ks, did)
            .await?
            .and_then(|card| {
                card.published_digest()
                    .map(|digest| super::model::DirectoryCardPointer {
                        entry_id: card.entry_id.clone(),
                        card_digest: digest.to_string(),
                    })
            }))
    }

    /// Override the tick interval (default 5s). Lower in tests
    /// so async-driven assertions resolve quickly.
    pub fn with_tick_interval(mut self, interval: Duration) -> Self {
        self.tick_interval = interval;
        self
    }

    /// Override the RTBF batch window (default 24h). Sourced
    /// from [`crate::config::RegistryConfig::rtbf_batch_window_hours`]
    /// at boot. Set to `0` in tests to disable batching so
    /// RTBF dispatches deterministically on the next tick.
    pub fn with_rtbf_batch_window_hours(mut self, hours: u64) -> Self {
        self.rtbf_batch_window_hours = hours;
        self
    }

    /// Run the syncer's tick loop. Returns when `shutdown`
    /// flips to `true`. Spawn via `tokio::spawn` in the
    /// daemon's boot path.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        info!(
            tick_interval_secs = self.tick_interval.as_secs(),
            "membership-syncer task starting"
        );
        // Boot recovery — flip any InFlight rows back to
        // Pending. The daemon may have died between "set
        // InFlight" and "record outcome"; we re-dispatch.
        if let Err(e) = self.recover_in_flight().await {
            warn!(error = %e, "in-flight recovery failed at syncer boot");
        }

        let mut timer = tokio::time::interval(self.tick_interval);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // First tick fires immediately — skip so we don't
        // overlap the recovery scan above.
        timer.tick().await;
        loop {
            tokio::select! {
                _ = timer.tick() => {
                    if let Err(e) = self.tick().await {
                        warn!(error = %e, "syncer tick failed");
                    }
                }
                _ = shutdown.changed() => {
                    debug!("membership-syncer task shutting down");
                    return;
                }
            }
        }
    }

    /// One tick: walk audit tail + dispatch every eligible
    /// pending job. Exposed for tests.
    pub async fn tick(&self) -> Result<(), AppError> {
        let cursor = get_sync_cursor(&self.sync_cursor_ks).await?;
        let outcome = walk(
            &self.audit_ks,
            &self.sync_queue_ks,
            &self.policies_ks,
            &self.active_policies_ks,
            self.rtbf_batch_window_hours,
            cursor,
        )
        .await?;
        // M3.6 / P1.3: emit `RegistryRecordPolicyOverride` envelopes for any
        // RTBF override the walker resolved — **awaited, before the cursor
        // advances**. The override is a privacy/compliance record; if its
        // write fails we propagate the error so the cursor stays put and the
        // next tick re-walks the same `MemberRemoved` envelope and re-emits
        // (at-least-once). A duplicate override envelope is a far better
        // failure mode than a silently-dropped one. (A re-walk may also
        // re-enqueue the window's SyncJobs; making that idempotent is P3.8,
        // separate from this audit guarantee.)
        for ov in &outcome.overrides {
            self.emit_override(ov).await?;
        }

        if let Some(new) = outcome.new_cursor
            && Some(new) != cursor
        {
            set_sync_cursor(&self.sync_cursor_ks, new).await?;
        }
        if outcome.jobs_enqueued > 0 {
            debug!(jobs = outcome.jobs_enqueued, "tail walk enqueued jobs");
        }

        let jobs = list_sync_jobs(&self.sync_queue_ks).await?;
        let now = vti_rooms::clock::now();
        for job in jobs.into_iter().filter(|j| j.is_dispatchable(now)) {
            self.dispatch_one(job).await;
        }
        Ok(())
    }

    /// Emit one RTBF `RegistryRecordPolicyOverride` envelope, **awaited**.
    ///
    /// Unlike the operational `emit_outcome`, this is a privacy/compliance
    /// record and must not be fire-and-forget: a failed write propagates so
    /// `tick` can leave the cursor un-advanced and re-emit on the next walk
    /// (at-least-once). With no `AuditWriter` configured the syncer runs
    /// audit-less, so this is a no-op `Ok`.
    async fn emit_override(&self, ov: &super::tail::OverrideEvent) -> Result<(), AppError> {
        let Some(writer) = self.audit_writer.as_ref() else {
            return Ok(());
        };
        let payload = RegistryRecordPolicyOverrideData {
            reason: ov.reason.clone(),
            attempted_disposition: ov.attempted_disposition.clone(),
            effective_disposition: ov.effective_disposition.clone(),
        };
        writer
            .write(
                &ov.actor_did,
                Some(&ov.target_did),
                AuditEvent::RegistryRecordPolicyOverride(payload),
            )
            .await
            .map(|_| ())
    }

    /// Boot-time recovery: flip any `InFlight` rows back to
    /// `Pending`. Exposed for tests.
    pub async fn recover_in_flight(&self) -> Result<usize, AppError> {
        let jobs = list_sync_jobs(&self.sync_queue_ks).await?;
        let mut recovered = 0_usize;
        for mut job in jobs {
            if job.state == SyncJobState::InFlight {
                job.state = SyncJobState::Pending;
                store_sync_job(&self.sync_queue_ks, &job).await?;
                recovered += 1;
                debug!(
                    job_id = %job.id,
                    did = %job.member_did,
                    "recovered InFlight job → Pending after restart"
                );
            }
        }
        if recovered > 0 {
            info!(
                recovered,
                "membership-syncer recovered InFlight jobs at boot"
            );
        }
        Ok(recovered)
    }

    /// Dispatch one job. All failure paths land here so the
    /// caller stays simple; the `Result` is `()` because we
    /// never propagate — every error is captured on the job
    /// row + the audit envelope.
    async fn dispatch_one(&self, mut job: SyncJob) {
        // Decide what this job does *at dispatch time*, from current state:
        // the member's consent and the active `registry.rego` may both have
        // changed since the job was enqueued, and a retried or replayed job
        // must not act on a stale answer. See [`Self::resolve`].
        let action = match self.resolve(&job).await {
            Ok(action) => action,
            Err(e) => {
                // A local read failed (member row / mirror). Not the
                // registry's fault, so health is untouched; the retry is
                // bounded by the job's own backoff + max attempts.
                warn!(error = %e, job_id = %job.id, "could not resolve sync job — will retry");
                job.record_failure(format!("{e}"));
                if let Err(s) = store_sync_job(&self.sync_queue_ks, &job).await {
                    warn!(error = %s, job_id = %job.id, "failed to persist retry state");
                }
                if job.state == SyncJobState::Failed {
                    self.emit_outcome(&job, false);
                }
                return;
            }
        };

        if let SyncAction::Skip(reason) = action {
            // Delete first, audit second. Emitting the success
            // envelope before the delete used to mean: if the
            // delete failed (transient fjall error, etc.), the job
            // sat in the queue and re-fired next tick, emitting a
            // *second* "succeeded" envelope for the same job_id —
            // the audit log no longer matched reality.
            //
            // Order matters: a delete failure now leaves the row
            // un-audited and queued for retry, which is the right
            // outcome. A successful delete emits exactly once.
            if let Err(e) = delete_sync_job(&self.sync_queue_ks, job.id).await {
                warn!(
                    error = %e,
                    job_id = %job.id,
                    "failed to delete skipped sync job — will retry next tick"
                );
                return;
            }
            job.record_success();
            self.emit_outcome(&job, true);
            debug!(
                job_id = %job.id,
                kind = job.kind.as_str(),
                did = %job.member_did,
                reason,
                "sync job skipped — nothing to publish"
            );
            return;
        }
        if action == SyncAction::Withdraw {
            info!(
                job_id = %job.id,
                did = %job.member_did,
                "member has not consented to publication but holds a registry record — removing it"
            );
        }

        // Flip to InFlight + persist before the network call
        // so a crash mid-flight leaves a row the recovery
        // path will see.
        job.state = SyncJobState::InFlight;
        if let Err(e) = store_sync_job(&self.sync_queue_ks, &job).await {
            warn!(error = %e, job_id = %job.id, "failed to persist InFlight transition");
            return;
        }

        let outcome = self.run_call(&job, &action).await;
        match outcome {
            Ok(()) => {
                job.record_success();
                // Mirror update: a publish lands the record it
                // wrote; a delete / withdrawal removes the row.
                self.update_mirror(&job, &action).await;
                self.health
                    .record_success(self.audit_writer.as_ref(), &self.actor_did)
                    .await;
                self.emit_outcome(&job, true);
                if let Err(e) = delete_sync_job(&self.sync_queue_ks, job.id).await {
                    warn!(error = %e, job_id = %job.id, "failed to delete completed job row");
                }
            }
            Err(e) => {
                if e.is_retriable() {
                    job.record_failure(format!("{e}"));
                    self.health
                        .record_failure(format!("{e}"), self.audit_writer.as_ref(), &self.actor_did)
                        .await;
                    if let Err(s) = store_sync_job(&self.sync_queue_ks, &job).await {
                        warn!(error = %s, job_id = %job.id, "failed to persist retry state");
                    }
                    if job.state == SyncJobState::Failed {
                        // record_failure flipped to Failed (hit
                        // max attempts).
                        self.emit_outcome(&job, false);
                    }
                } else {
                    // Permanent — flip to Failed immediately.
                    job.attempts += 1;
                    job.last_attempted_at = Some(vti_rooms::clock::now());
                    job.last_error = Some(format!("{e}"));
                    job.state = SyncJobState::Failed;
                    if let Err(s) = store_sync_job(&self.sync_queue_ks, &job).await {
                        warn!(error = %s, job_id = %job.id, "failed to persist Failed state");
                    }
                    self.emit_outcome(&job, false);
                    if e.is_incompatible() {
                        // The registry answered but does not route this task —
                        // a statement about the registry, not this job, so it
                        // belongs on the health signal. Without this the panel
                        // reads `active` with a failed job beside it and no
                        // `lastError`, because the permanent branch never
                        // touched health; the operator is left with a bare
                        // count. The probe would reach the same verdict on its
                        // next tick, and will flip it back to active on its own
                        // once the registry is upgraded — recording it here
                        // only makes it visible immediately.
                        self.health
                            .record_failure(
                                format!("{e}"),
                                self.audit_writer.as_ref(),
                                &self.actor_did,
                            )
                            .await;
                        warn!(
                            job_id = %job.id,
                            did = %job.member_did,
                            kind = job.kind.as_str(),
                            error = %e,
                            "the trust registry does not route this Trust Task — the deployed \
                             registry is out of step with this VTC; upgrade it and re-drive the \
                             job with `vtc sync-jobs retry`"
                        );
                    } else {
                        warn!(
                            job_id = %job.id,
                            did = %job.member_did,
                            kind = job.kind.as_str(),
                            error = %e,
                            "registry rejected sync job permanently — operator intervention \
                             required; inspect with `vtc sync-jobs list`"
                        );
                    }
                }
            }
        }
    }

    /// Decide what `job` does against the registry, from the state as it
    /// is **now**.
    ///
    /// Publication needs two answers, and they are not equal:
    ///
    /// 1. **The member's consent** — [`crate::members::Member::publish_consent`],
    ///    the applicant's `registryConsent` on `vtc/join-requests/submit`
    ///    (spec: *Consent/purpose*), which an administrator's
    ///    `members/update` may since have withdrawn but can never grant. A
    ///    hard floor enforced here, in code. Consent is the member's to
    ///    give, not the community's, so no policy can publish a member who
    ///    did not give it.
    /// 2. **The operator's policy** — `registry.rego`'s `publish_on_join`,
    ///    consulted only for a member who consented, and only on first
    ///    publication. It may narrow; it cannot widen.
    ///
    /// | job | member | mirror holds a record | action |
    /// |---|---|---|---|
    /// | `DeleteMember` | any | any | delete |
    /// | `MarkDeparted` | any | yes | publish `Departed` |
    /// | `MarkDeparted` | any | no | skip — never published, so nothing to depart |
    /// | `PublishMember` / `UpdateMember` | missing or removed | any | skip — the removal's own job owns the record |
    /// | `PublishMember` / `UpdateMember` | live, no consent | yes | **withdraw** (delete the record) |
    /// | `PublishMember` / `UpdateMember` | live, no consent | no | skip |
    /// | `PublishMember` | live, consented | any | policy → publish `Active` / skip |
    /// | `UpdateMember` | live, consented | no | policy → publish `Active` / skip (first publication) |
    /// | `UpdateMember` | live, consented | yes | publish `Active` |
    ///
    /// The "mirror holds a record" column is the `registry_records` row the
    /// syncer writes on every successful publish, i.e. what this community
    /// believes it published.
    async fn resolve(&self, job: &SyncJob) -> Result<SyncAction, AppError> {
        let did = job.member_did.as_str();
        match job.kind {
            SyncJobKind::DeleteMember => Ok(
                if get_record(&self.registry_records_ks, did).await?.is_some() {
                    SyncAction::Delete
                } else {
                    SyncAction::DeleteIfPresent
                },
            ),
            SyncJobKind::MarkDeparted => {
                // A departure re-publishes the record as `Departed`. For a
                // member who was never published — they did not consent, or
                // the policy said no — that would disclose a membership at
                // the moment it ends. Only transition what we published.
                if get_record(&self.registry_records_ks, did).await?.is_none() {
                    return Ok(SyncAction::Skip("departed member was never published"));
                }
                Ok(match RegistryRecord::for_job(job) {
                    Some(record) => SyncAction::Publish(record),
                    None => SyncAction::Delete,
                })
            }
            SyncJobKind::PublishMember | SyncJobKind::UpdateMember => {
                let Some(member) = get_member(&self.members_ks, did).await? else {
                    return Ok(SyncAction::Skip("member no longer exists"));
                };
                if member.is_removed() {
                    return Ok(SyncAction::Skip("member has departed"));
                }
                let published = get_record(&self.registry_records_ks, did).await?.is_some();
                if !member.publish_consent {
                    return Ok(if published {
                        SyncAction::Withdraw
                    } else {
                        SyncAction::Skip("member has not consented to publication")
                    });
                }
                let first_publication = job.kind == SyncJobKind::PublishMember || !published;
                if first_publication && self.policy_skips_publish(did, member.publish_consent).await
                {
                    return Ok(SyncAction::Skip("registry.rego publish_on_join is false"));
                }
                let mut record = RegistryRecord::fresh_active(did);
                record.directory_card = self.card_pointer(did).await?;
                Ok(SyncAction::Publish(record))
            }
        }
    }

    /// Resolve `data.vtc.registry.publish_on_join` against the
    /// currently-active `registry.rego`, for a member who consented.
    ///
    /// Three outcomes:
    /// - `Ok(SkipPublishOnJoin)` — operator policy explicitly
    ///   says "don't publish". Return `true` (skip).
    /// - `Ok(PublishOnJoin)` — policy emits `true` OR no active
    ///   policy is installed (fresh-install default). Return
    ///   `false` (publish).
    /// - `Err(_)` — active policy exists but the bytes don't
    ///   compile / evaluate. Return `true` (skip + warn). The
    ///   earlier "default to publish on any error" path silently
    ///   leaked members to the registry whenever an operator's
    ///   policy upload was malformed; the dispatch backs off
    ///   instead so the queue depth surfaces in
    ///   `/v1/health/diagnostics` and the operator can fix the
    ///   rego file before retrying.
    async fn policy_skips_publish(&self, member_did: &str, publish_consent: bool) -> bool {
        match evaluate_publish_on_join(
            &self.policies_ks,
            &self.active_policies_ks,
            publish_input(member_did, publish_consent),
        )
        .await
        {
            Ok(PublishOnJoinDecision::SkipPublishOnJoin) => true,
            Ok(PublishOnJoinDecision::PublishOnJoin) => false,
            Err(e) => {
                warn!(
                    error = %e,
                    "publish_on_join evaluation failed — skipping publish until policy is fixed"
                );
                true
            }
        }
    }

    async fn run_call(&self, job: &SyncJob, action: &SyncAction) -> Result<(), RegistryError> {
        match action {
            SyncAction::Publish(record) => self.client.publish_member(record).await,
            SyncAction::Delete | SyncAction::Withdraw => {
                self.client.delete_member(&job.member_did).await
            }
            SyncAction::DeleteIfPresent => match self.client.read_member(&job.member_did).await {
                Ok(None) => {
                    debug!(
                        job_id = %job.id,
                        did = %job.member_did,
                        "member was never published; nothing to delete from the registry"
                    );
                    Ok(())
                }
                Ok(Some(_)) => self.client.delete_member(&job.member_did).await,
                // A failure worth retrying is retried as the read, so the
                // decision is made again on the next attempt.
                Err(e) if e.is_retriable() => Err(e),
                // A registry that cannot answer the read at all: fall back to
                // the delete, which treats "not found" as done.
                Err(e) => {
                    debug!(error = %e, did = %job.member_did, "registry read refused; deleting instead");
                    self.client.delete_member(&job.member_did).await
                }
            },
            // `dispatch_one` returns before dispatching a skip.
            SyncAction::Skip(_) => Ok(()),
        }
    }

    async fn update_mirror(&self, job: &SyncJob, action: &SyncAction) {
        // Mirror the same disposition the registry call applied (P2.7): the
        // record a publish wrote, or a delete for a delete / withdrawal.
        match action {
            SyncAction::Publish(record) => {
                if let Err(e) = store_record(&self.registry_records_ks, record).await {
                    warn!(error = %e, did = %job.member_did, "failed to update registry_records mirror");
                }
            }
            SyncAction::Delete | SyncAction::Withdraw | SyncAction::DeleteIfPresent => {
                if let Err(e) =
                    super::storage::delete_record(&self.registry_records_ks, &job.member_did).await
                {
                    warn!(error = %e, did = %job.member_did, "failed to delete registry_records mirror row");
                }
            }
            SyncAction::Skip(_) => {}
        }
    }

    fn emit_outcome(&self, job: &SyncJob, succeeded: bool) {
        let Some(writer) = self.audit_writer.as_ref() else {
            return;
        };
        let payload = RegistrySyncOutcomeData {
            job_id: job.id.to_string(),
            kind: job.kind.as_str().to_string(),
            attempts: job.attempts,
            last_error: if succeeded {
                None
            } else {
                job.last_error.clone()
            },
        };
        let event = if succeeded {
            AuditEvent::RegistrySyncSucceeded(payload)
        } else {
            AuditEvent::RegistrySyncFailed(payload)
        };
        let actor_did = self.actor_did.clone();
        let target_did = job.member_did.clone();
        let writer = writer.clone();
        // Fire-and-forget — the audit emission failing
        // shouldn't surface back to the syncer's hot path,
        // and the audit writer's own logging covers the
        // failure mode.
        tokio::spawn(async move {
            if let Err(e) = writer.write(&actor_did, Some(&target_did), event).await {
                warn!(error = %e, "failed to emit RegistrySync outcome");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::client::MockRegistryClient;
    use crate::registry::model::{SyncJob, SyncJobKind};
    use crate::registry::storage::{get_record, store_sync_job};
    use vtc_audit::{AuditEvent, AuditKeyStore, AuditWriter, MemberAddedData};
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    async fn fixture() -> (MembershipSyncer, MockRegistryClient, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let audit_ks = store.keyspace("audit").unwrap();
        let audit_key_ks = store.keyspace("audit_key").unwrap();
        let sync_queue_ks = store.keyspace("sync_queue").unwrap();
        let sync_cursor_ks = store.keyspace("sync_cursor").unwrap();
        let registry_records_ks = store.keyspace("registry_records").unwrap();
        let policies_ks = store.keyspace("policies").unwrap();
        let active_policies_ks = store.keyspace("active_policies").unwrap();
        let members_ks = store.keyspace("members").unwrap();
        let key_store = AuditKeyStore::new(audit_key_ks);
        key_store.ensure_initial(&[0xAB; 32]).await.unwrap();
        let audit_writer = AuditWriter::new(audit_ks.clone(), key_store);
        let mock = MockRegistryClient::new();
        let client: Arc<dyn TrustRegistryClient> = Arc::new(mock.clone());
        let syncer = MembershipSyncer::new(
            audit_ks,
            sync_queue_ks,
            sync_cursor_ks,
            registry_records_ks,
            policies_ks,
            active_policies_ks,
            members_ks,
            client,
            RegistryHealth::new(),
            Some(audit_writer),
            "did:webvh:vtc.example",
        );
        (syncer, mock, dir)
    }

    async fn write_member_added(audit_ks: &KeyspaceHandle, target: &str) {
        let audit_key_ks_dir = tempfile::tempdir().unwrap();
        let key_store_for_test = Store::open(&StoreConfig {
            data_dir: audit_key_ks_dir.path().to_path_buf(),
        })
        .unwrap();
        let aks = AuditKeyStore::new(key_store_for_test.keyspace("audit_key").unwrap());
        aks.ensure_initial(&[0xAB; 32]).await.unwrap();
        let w = AuditWriter::new(audit_ks.clone(), aks);
        w.write(
            "did:webvh:vtc.example",
            Some(target),
            AuditEvent::MemberAdded(MemberAddedData {
                role: "member".into(),
                via_join_request_id: None,
            }),
        )
        .await
        .unwrap();
    }

    /// A live member row with the given publication consent — what the admit
    /// executor writes before the `MemberAdded` envelope.
    async fn seed_member(syncer: &MembershipSyncer, did: &str, publish_consent: bool) {
        let mut member = crate::members::Member::fresh(did);
        member.publish_consent = publish_consent;
        crate::members::store_member(&syncer.members_ks, &member)
            .await
            .unwrap();
    }

    /// A `members/update` of `publishConsent`: the row, then the
    /// `MemberUpdated` envelope naming the field — the route's order. (The
    /// route only lets an administrator lower it.)
    async fn update_consent(syncer: &MembershipSyncer, did: &str, publish_consent: bool) {
        seed_member(syncer, did, publish_consent).await;
        let w = test_writer(&syncer.audit_ks).await;
        w.write(
            "did:key:zAdmin",
            Some(did),
            AuditEvent::MemberUpdated(vtc_audit::MemberUpdatedData {
                fields_changed: vec!["publishConsent".into()],
                changes: vec![],
            }),
        )
        .await
        .unwrap();
    }

    async fn test_writer(audit_ks: &KeyspaceHandle) -> AuditWriter {
        // Leak the tempdir: the writer's key store must outlive this call.
        let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let aks = AuditKeyStore::new(store.keyspace("audit_key").unwrap());
        aks.ensure_initial(&[0xAB; 32]).await.unwrap();
        AuditWriter::new(audit_ks.clone(), aks)
    }

    async fn install_registry_policy(syncer: &MembershipSyncer, src: &str) {
        use crate::policy::{Policy, PolicyPurpose, set_active_policy_id, store_policy};
        use sha2::{Digest, Sha256};
        let sha: [u8; 32] = Sha256::digest(src.as_bytes()).into();
        let id = uuid::Uuid::new_v4();
        let policy = Policy {
            id,
            purpose: PolicyPurpose::Registry,
            rego_source: src.into(),
            sha256: sha,
            activated_at: Some(std::time::SystemTime::now()),
            author_did: "did:key:test".into(),
            created_at: std::time::SystemTime::now(),
            version: 1,
            name: None,
            description: None,
        };
        store_policy(&syncer.policies_ks, &policy).await.unwrap();
        set_active_policy_id(&syncer.active_policies_ks, PolicyPurpose::Registry, id)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn happy_path_drains_one_publish_job() {
        let (syncer, mock, _dir) = fixture().await;
        seed_member(&syncer, "did:key:zA", true).await;
        write_member_added(&syncer.audit_ks, "did:key:zA").await;

        syncer.tick().await.unwrap();

        assert_eq!(mock.call_counts().await.publish, 1);
        let snap = mock.snapshot().await;
        assert!(snap.contains_key("did:key:zA"));

        // Job row deleted; mirror updated.
        let jobs = list_sync_jobs(&syncer.sync_queue_ks).await.unwrap();
        assert!(jobs.is_empty(), "completed jobs should be deleted");
        let mirror = get_record(&syncer.registry_records_ks, "did:key:zA")
            .await
            .unwrap();
        assert!(
            mirror.is_some(),
            "registry_records mirror should reflect the publish"
        );

        // Health flipped to Active.
        assert_eq!(
            syncer.health.status().await,
            crate::registry::HealthStatus::Active
        );
    }

    #[tokio::test]
    async fn transient_failure_bumps_attempts_and_keeps_job_pending() {
        let (syncer, mock, _dir) = fixture().await;
        seed_member(&syncer, "did:key:zA", true).await;
        write_member_added(&syncer.audit_ks, "did:key:zA").await;
        mock.fail_next_publish(RegistryError::Transient("flaky".into()))
            .await;

        syncer.tick().await.unwrap();

        let jobs = list_sync_jobs(&syncer.sync_queue_ks).await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].state, SyncJobState::Pending);
        assert_eq!(jobs[0].attempts, 1);
        assert!(jobs[0].last_error.as_deref().unwrap().contains("flaky"));
    }

    #[tokio::test]
    async fn permanent_failure_flips_to_failed_immediately() {
        let (syncer, mock, _dir) = fixture().await;
        seed_member(&syncer, "did:key:zA", true).await;
        write_member_added(&syncer.audit_ks, "did:key:zA").await;
        mock.fail_next_publish(RegistryError::Permanent("bad input".into()))
            .await;

        syncer.tick().await.unwrap();

        let jobs = list_sync_jobs(&syncer.sync_queue_ks).await.unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].state, SyncJobState::Failed);
        assert_eq!(jobs[0].attempts, 1, "single attempt then Failed");
    }

    #[tokio::test]
    async fn in_flight_rows_recover_to_pending_on_boot() {
        let (syncer, _mock, _dir) = fixture().await;
        // Seed an InFlight row by hand (simulates a crash mid-
        // dispatch).
        let mut job = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:zStranded");
        job.state = SyncJobState::InFlight;
        store_sync_job(&syncer.sync_queue_ks, &job).await.unwrap();

        let recovered = syncer.recover_in_flight().await.unwrap();
        assert_eq!(recovered, 1);

        let jobs = list_sync_jobs(&syncer.sync_queue_ks).await.unwrap();
        assert_eq!(jobs[0].state, SyncJobState::Pending);
    }

    #[tokio::test]
    async fn publish_on_join_false_skips_dispatch() {
        use crate::policy::{Policy, PolicyPurpose, set_active_policy_id, store_policy};
        let (syncer, mock, _dir) = fixture().await;
        // Install a registry policy that disables publish-on-join.
        let src = "\
package vtc.registry
import rego.v1
default publish_on_join := false
";
        use sha2::{Digest, Sha256};
        let sha: [u8; 32] = Sha256::digest(src.as_bytes()).into();
        let id = uuid::Uuid::new_v4();
        let policy = Policy {
            id,
            purpose: PolicyPurpose::Registry,
            rego_source: src.into(),
            sha256: sha,
            activated_at: Some(std::time::SystemTime::now()),
            author_did: "did:key:test".into(),
            created_at: std::time::SystemTime::now(),
            version: 1,
            name: None,
            description: None,
        };
        store_policy(&syncer.policies_ks, &policy).await.unwrap();
        set_active_policy_id(&syncer.active_policies_ks, PolicyPurpose::Registry, id)
            .await
            .unwrap();

        // The member consented, so it is the policy — not the consent
        // floor — that skips here.
        seed_member(&syncer, "did:key:zSkip", true).await;
        write_member_added(&syncer.audit_ks, "did:key:zSkip").await;
        syncer.tick().await.unwrap();

        // Registry never got called.
        assert_eq!(mock.call_counts().await.publish, 0);
        // Job row deleted (policy-skip is a success state).
        let jobs = list_sync_jobs(&syncer.sync_queue_ks).await.unwrap();
        assert!(jobs.is_empty());
    }

    /// P1.3: a failed RTBF-override audit write must NOT advance the
    /// cursor, so the next tick re-walks the same `MemberRemoved`
    /// envelope and re-emits the compliance record (at-least-once)
    /// rather than dropping it.
    #[tokio::test]
    async fn rtbf_override_audit_failure_does_not_advance_cursor_and_re_emits() {
        use crate::policy::{Policy, PolicyPurpose, set_active_policy_id, store_policy};
        use sha2::{Digest, Sha256};
        use vtc_audit::{AuditEnvelope, MemberRemovedData};

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let audit_ks = store.keyspace("audit").unwrap();
        let sync_queue_ks = store.keyspace("sync_queue").unwrap();
        let sync_cursor_ks = store.keyspace("sync_cursor").unwrap();
        let registry_records_ks = store.keyspace("registry_records").unwrap();
        let policies_ks = store.keyspace("policies").unwrap();
        let active_policies_ks = store.keyspace("active_policies").unwrap();

        // A working key store seeds the tail — the walk must be able to
        // read the `MemberRemoved` envelope that produces the override.
        let seed_key_store = AuditKeyStore::new(store.keyspace("audit_key").unwrap());
        seed_key_store.ensure_initial(&[0xAB; 32]).await.unwrap();
        let seed_writer = AuditWriter::new(audit_ks.clone(), seed_key_store);

        // Active registry policy with a `tombstone` floor: an RTBF purge
        // clamps UP, so the walker emits an `OverrideEvent`.
        let src =
            "package vtc.registry\nimport rego.v1\ndefault min_disposition := \"tombstone\"\n";
        let sha: [u8; 32] = Sha256::digest(src.as_bytes()).into();
        let id = uuid::Uuid::new_v4();
        store_policy(
            &policies_ks,
            &Policy {
                id,
                purpose: PolicyPurpose::Registry,
                rego_source: src.into(),
                sha256: sha,
                activated_at: Some(std::time::SystemTime::now()),
                author_did: "did:key:test".into(),
                created_at: std::time::SystemTime::now(),
                version: 1,
                name: None,
                description: None,
            },
        )
        .await
        .unwrap();
        set_active_policy_id(&active_policies_ks, PolicyPurpose::Registry, id)
            .await
            .unwrap();

        // RTBF self-purge (actor == target).
        let member = "did:key:zRtbf";
        seed_writer
            .write(
                member,
                Some(member),
                AuditEvent::MemberRemoved(MemberRemovedData {
                    disposition: "purge".into(),
                    reason: String::new(),
                    prior_role: None,
                }),
            )
            .await
            .unwrap();

        let count_overrides = |ks: KeyspaceHandle| async move {
            let raw = ks.prefix_iter_raw(b"2".to_vec()).await.unwrap();
            raw.iter()
                .filter(|(_, v)| {
                    let e: AuditEnvelope = serde_json::from_slice(v).unwrap();
                    matches!(e.event, AuditEvent::RegistryRecordPolicyOverride(_))
                })
                .count()
        };

        let client: Arc<dyn TrustRegistryClient> = Arc::new(MockRegistryClient::new());

        // ── 1) Override audit write fails (key store never initialised). ──
        let broken_writer = AuditWriter::new(
            audit_ks.clone(),
            AuditKeyStore::new(store.keyspace("audit_key_broken").unwrap()),
        );
        let broken_syncer = MembershipSyncer::new(
            audit_ks.clone(),
            sync_queue_ks.clone(),
            sync_cursor_ks.clone(),
            registry_records_ks.clone(),
            policies_ks.clone(),
            active_policies_ks.clone(),
            store.keyspace("members").unwrap(),
            client.clone(),
            RegistryHealth::new(),
            Some(broken_writer),
            "did:webvh:vtc.example",
        );
        assert!(
            broken_syncer.tick().await.is_err(),
            "a failed override audit write must fail the tick"
        );
        assert!(
            get_sync_cursor(&sync_cursor_ks).await.unwrap().is_none(),
            "cursor must not advance when the override audit write fails"
        );
        assert_eq!(
            count_overrides(audit_ks.clone()).await,
            0,
            "no override envelope persisted on the failing tick"
        );

        // ── 2) Next tick (working writer) re-walks + re-emits. ──
        let good_writer = AuditWriter::new(
            audit_ks.clone(),
            AuditKeyStore::new(store.keyspace("audit_key").unwrap()),
        );
        let good_syncer = MembershipSyncer::new(
            audit_ks.clone(),
            sync_queue_ks.clone(),
            sync_cursor_ks.clone(),
            registry_records_ks.clone(),
            policies_ks.clone(),
            active_policies_ks.clone(),
            store.keyspace("members").unwrap(),
            client,
            RegistryHealth::new(),
            Some(good_writer),
            "did:webvh:vtc.example",
        );
        good_syncer.tick().await.unwrap();
        assert_eq!(
            count_overrides(audit_ks.clone()).await,
            1,
            "override re-emitted on the next tick after the earlier failure"
        );
        assert!(
            get_sync_cursor(&sync_cursor_ks).await.unwrap().is_some(),
            "cursor advances once the override is durably audited"
        );
    }

    // ─── publish_consent is a floor no policy lowers ─────────────────────
    //
    // `registryConsent` on `vtc/join-requests/submit` is the applicant's
    // consent to trust-registry publication (spec: Consent/purpose). The
    // syncer publishes only members who gave it; `publish_on_join` narrows.

    /// Registry state + mirror for one DID: (in the registry, in the mirror).
    async fn published(
        syncer: &MembershipSyncer,
        mock: &MockRegistryClient,
        did: &str,
    ) -> (bool, bool) {
        (
            mock.snapshot().await.contains_key(did),
            get_record(&syncer.registry_records_ks, did)
                .await
                .unwrap()
                .is_some(),
        )
    }

    #[tokio::test]
    async fn a_member_who_did_not_consent_is_not_published_on_join() {
        let (syncer, mock, _dir) = fixture().await;
        // An explicit `publish_on_join := true` — and one that says yes to
        // everyone regardless of the input. Neither publishes a refusal.
        install_registry_policy(
            &syncer,
            "package vtc.registry\nimport rego.v1\ndefault publish_on_join := true\n",
        )
        .await;
        seed_member(&syncer, "did:key:zYes", true).await;
        seed_member(&syncer, "did:key:zNo", false).await;
        write_member_added(&syncer.audit_ks, "did:key:zYes").await;
        write_member_added(&syncer.audit_ks, "did:key:zNo").await;

        syncer.tick().await.unwrap();

        assert_eq!(
            published(&syncer, &mock, "did:key:zYes").await,
            (true, true)
        );
        assert_eq!(
            published(&syncer, &mock, "did:key:zNo").await,
            (false, false)
        );
        assert_eq!(
            mock.call_counts().await.publish,
            1,
            "only the consenting member"
        );
        assert!(
            list_sync_jobs(&syncer.sync_queue_ks)
                .await
                .unwrap()
                .is_empty(),
            "a consent skip completes the job"
        );
    }

    #[tokio::test]
    async fn a_policy_reading_publish_consent_sees_it_in_the_input() {
        let (syncer, mock, _dir) = fixture().await;
        // A policy that states the rule itself: publish iff the member
        // consented. It sees `input.member.publishConsent`.
        install_registry_policy(
            &syncer,
            "package vtc.registry\nimport rego.v1\ndefault publish_on_join := false\n\
             publish_on_join if input.member.publishConsent == true\n",
        )
        .await;
        seed_member(&syncer, "did:key:zYes", true).await;
        write_member_added(&syncer.audit_ks, "did:key:zYes").await;

        syncer.tick().await.unwrap();

        assert_eq!(
            published(&syncer, &mock, "did:key:zYes").await,
            (true, true)
        );
    }

    #[tokio::test]
    async fn withdrawing_consent_removes_the_record() {
        let (syncer, mock, _dir) = fixture().await;
        seed_member(&syncer, "did:key:zA", true).await;
        write_member_added(&syncer.audit_ks, "did:key:zA").await;
        syncer.tick().await.unwrap();
        assert_eq!(published(&syncer, &mock, "did:key:zA").await, (true, true));

        update_consent(&syncer, "did:key:zA", false).await;
        syncer.tick().await.unwrap();

        assert_eq!(
            published(&syncer, &mock, "did:key:zA").await,
            (false, false)
        );
        assert_eq!(mock.call_counts().await.delete, 1);
        assert!(
            list_sync_jobs(&syncer.sync_queue_ks)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A member whose external card is published is recognised with a pointer
    /// to it; withdrawn, the record is re-published without one.
    #[tokio::test]
    async fn a_published_card_rides_the_recognition_record() {
        let (syncer, mock, _dir) = fixture().await;
        let directory = crate::directory::tests::scratch().await;
        let syncer = syncer.with_directory(directory.clone());
        seed_member(&syncer, "did:key:zA", true).await;
        let mut card =
            crate::directory::cards::ensure(&directory, "did:key:zA", &Default::default(), None)
                .await
                .unwrap();
        card.discoverability.external = true;
        card.external_card = Some(crate::directory::model::ExternalCard {
            state: crate::directory::model::ExternalState::Published,
            card_digest: Some("zQmExample".into()),
            published_at: Some(std::time::SystemTime::now()),
        });
        directory
            .insert(crate::directory::cards::card_key(&card.entry_id), &card)
            .await
            .unwrap();
        write_member_added(&syncer.audit_ks, "did:key:zA").await;
        syncer.tick().await.unwrap();
        let pointer = mock.snapshot().await["did:key:zA"].directory_card.clone();
        assert_eq!(
            pointer,
            Some(super::super::model::DirectoryCardPointer {
                entry_id: card.entry_id.clone(),
                card_digest: "zQmExample".into(),
            })
        );

        // Withdrawn to awaiting the member's signature: no pointer.
        card.external_card = Some(crate::directory::model::ExternalCard::awaiting_signature());
        directory
            .insert(crate::directory::cards::card_key(&card.entry_id), &card)
            .await
            .unwrap();
        update_consent(&syncer, "did:key:zA", true).await;
        syncer.tick().await.unwrap();
        assert_eq!(mock.snapshot().await["did:key:zA"].directory_card, None);
    }

    /// The syncer's half of a late grant. An administrator cannot make one
    /// (`members/update` refuses `false → true` with `consentGrantForbidden`),
    /// so no path reaches this today; it pins that a `MemberUpdated` naming
    /// `publishConsent` re-decides from the current value whichever way it
    /// moved, so a future member-driven grant needs nothing new here.
    #[tokio::test]
    async fn granting_consent_later_publishes_the_member() {
        let (syncer, mock, _dir) = fixture().await;
        seed_member(&syncer, "did:key:zA", false).await;
        write_member_added(&syncer.audit_ks, "did:key:zA").await;
        syncer.tick().await.unwrap();
        assert_eq!(
            published(&syncer, &mock, "did:key:zA").await,
            (false, false)
        );

        update_consent(&syncer, "did:key:zA", true).await;
        syncer.tick().await.unwrap();

        assert_eq!(published(&syncer, &mock, "did:key:zA").await, (true, true));
    }

    /// First publication is the policy's to narrow, whichever job asks: a
    /// late grant (or a role change) must not route around
    /// `publish_on_join := false`.
    #[tokio::test]
    async fn a_late_grant_still_answers_to_publish_on_join() {
        let (syncer, mock, _dir) = fixture().await;
        install_registry_policy(
            &syncer,
            "package vtc.registry\nimport rego.v1\ndefault publish_on_join := false\n",
        )
        .await;
        seed_member(&syncer, "did:key:zA", false).await;
        update_consent(&syncer, "did:key:zA", true).await;

        syncer.tick().await.unwrap();

        assert_eq!(
            published(&syncer, &mock, "did:key:zA").await,
            (false, false)
        );
        assert_eq!(mock.call_counts().await.publish, 0);
    }

    /// A role change for a member who never consented must not publish
    /// them — `UpdateMember` re-publishes an `Active` record.
    #[tokio::test]
    async fn a_role_change_does_not_publish_a_member_who_did_not_consent() {
        let (syncer, mock, _dir) = fixture().await;
        seed_member(&syncer, "did:key:zA", false).await;
        store_sync_job(
            &syncer.sync_queue_ks,
            &SyncJob::fresh(SyncJobKind::UpdateMember, "did:key:zA"),
        )
        .await
        .unwrap();

        syncer.tick().await.unwrap();

        assert_eq!(mock.call_counts().await.publish, 0);
        assert_eq!(
            published(&syncer, &mock, "did:key:zA").await,
            (false, false)
        );
    }

    /// A departure re-publishes the record as `Departed`; for a member who
    /// was never published that would disclose the membership as it ends.
    #[tokio::test]
    async fn a_departure_of_a_never_published_member_publishes_nothing() {
        let (syncer, mock, _dir) = fixture().await;
        let mut job = SyncJob::fresh(SyncJobKind::MarkDeparted, "did:key:zGone");
        job.disposition = Some("tombstone".into());
        store_sync_job(&syncer.sync_queue_ks, &job).await.unwrap();

        syncer.tick().await.unwrap();

        assert_eq!(mock.call_counts().await.publish, 0);
        assert!(
            list_sync_jobs(&syncer.sync_queue_ks)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A replay of the audit log (cursor reset) re-decides every member
    /// against current consent. The legacy member here was published while
    /// consent went unread — every member admitted before #1682 holds
    /// `publish_consent = false` — and nothing has touched them since, so
    /// the record survives until something re-decides it. A replay does:
    /// the consenting member stays, the legacy member is removed.
    #[tokio::test]
    async fn a_replay_honours_current_consent() {
        let (syncer, mock, _dir) = fixture().await;
        seed_member(&syncer, "did:key:zYes", true).await;
        seed_member(&syncer, "did:key:zLegacy", true).await;
        write_member_added(&syncer.audit_ks, "did:key:zYes").await;
        write_member_added(&syncer.audit_ks, "did:key:zLegacy").await;
        syncer.tick().await.unwrap();
        assert_eq!(
            published(&syncer, &mock, "did:key:zLegacy").await,
            (true, true)
        );

        // The row as a pre-#1682 admission left it — no audit event, so no
        // job: the published record is untouched by an ordinary tick.
        seed_member(&syncer, "did:key:zLegacy", false).await;
        syncer.tick().await.unwrap();
        assert_eq!(
            published(&syncer, &mock, "did:key:zLegacy").await,
            (true, true)
        );

        // Replay from the start of the audit log.
        super::super::storage::clear_sync_cursor(&syncer.sync_cursor_ks)
            .await
            .unwrap();
        syncer.tick().await.unwrap();

        assert_eq!(
            published(&syncer, &mock, "did:key:zYes").await,
            (true, true)
        );
        assert_eq!(
            published(&syncer, &mock, "did:key:zLegacy").await,
            (false, false)
        );
    }

    #[tokio::test]
    async fn delete_member_job_drops_mirror_row() {
        let (syncer, _mock, _dir) = fixture().await;
        // Seed the mirror so the delete path has something to
        // remove.
        store_record(
            &syncer.registry_records_ks,
            &RegistryRecord::fresh_active("did:key:zDrop"),
        )
        .await
        .unwrap();
        let job = SyncJob::fresh(SyncJobKind::DeleteMember, "did:key:zDrop");
        store_sync_job(&syncer.sync_queue_ks, &job).await.unwrap();

        syncer.tick().await.unwrap();

        let mirror = get_record(&syncer.registry_records_ks, "did:key:zDrop")
            .await
            .unwrap();
        assert!(mirror.is_none(), "mirror row should be deleted");
    }

    /// A member who never consented was never published, so their purge has
    /// nothing to remove. It used to send the delete anyway, and the
    /// registry's refusal failed the job outright, leaving a Failed row an
    /// operator had to clear by hand.
    #[tokio::test]
    async fn deleting_a_member_who_was_never_published_completes_without_a_delete() {
        let (syncer, mock, _dir) = fixture().await;
        let job = SyncJob::fresh(SyncJobKind::DeleteMember, "did:key:zNeverPublished");
        store_sync_job(&syncer.sync_queue_ks, &job).await.unwrap();

        syncer.tick().await.unwrap();

        let counts = mock.call_counts().await;
        assert_eq!(
            counts.read, 1,
            "the registry is asked whether it holds a record"
        );
        assert_eq!(counts.delete, 0, "and nothing is deleted when it does not");
        assert!(
            list_sync_jobs(&syncer.sync_queue_ks)
                .await
                .unwrap()
                .is_empty(),
            "the job completes rather than failing"
        );
    }

    /// The mirror is what this community believes it published; a purge is an
    /// erasure, so when the mirror has lost a record the registry still holds,
    /// the record is deleted all the same.
    #[tokio::test]
    async fn a_purge_deletes_a_record_the_mirror_lost() {
        let (syncer, mock, _dir) = fixture().await;
        mock.publish_member(&RegistryRecord::fresh_active("did:key:zLostMirror"))
            .await
            .unwrap();
        let job = SyncJob::fresh(SyncJobKind::DeleteMember, "did:key:zLostMirror");
        store_sync_job(&syncer.sync_queue_ks, &job).await.unwrap();

        syncer.tick().await.unwrap();

        assert_eq!(mock.call_counts().await.delete, 1);
        assert!(
            mock.read_member("did:key:zLostMirror")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            list_sync_jobs(&syncer.sync_queue_ks)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A registry that cannot answer the read is not taken as "absent": the
    /// delete is sent, which is what erasure needs.
    #[tokio::test]
    async fn a_refused_read_falls_back_to_the_delete() {
        let (syncer, mock, _dir) = fixture().await;
        mock.fail_next_read(RegistryError::Permanent("unsupported".into()))
            .await;
        let job = SyncJob::fresh(SyncJobKind::DeleteMember, "did:key:zNoRead");
        store_sync_job(&syncer.sync_queue_ks, &job).await.unwrap();

        syncer.tick().await.unwrap();

        assert_eq!(mock.call_counts().await.delete, 1);
        assert!(
            list_sync_jobs(&syncer.sync_queue_ks)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
