//! The store of preview plans (CONVENTIONS §6.1; key-roles plan, decision 5)
//! — the `dids_plans` keyspace, over the pure model in
//! [`vta_key_roles::plan`].
//!
//! Four record families:
//!
//! - `plan:<previewId>` — one [`Plan`];
//! - `open:<subject>\0<caller>\0<role>` — the `previewId` of the one
//!   outstanding plan of that subject, role and caller (§6.1: a VTA SHOULD
//!   hold at most one).
//! - `obs:<previewId>` — an [`Observation`] of a claimed identity plan's
//!   publication, for the reconciler and the operator escape
//!   (`operations::did_webvh::key_role_reconcile`).
//! - `quarantine:<previewId>` — a stalled plan an operator discarded, kept
//!   with its entry and keys until its identity has provably moved on
//!   ([`PlanStore::quarantine`]).
//! - `absent:<previewId>` — when a creation's host was first read serving
//!   nothing at its slot, and whether a second read at least the grace later
//!   confirmed it ([`PlanStore::record_absent`]): the only evidence on which a
//!   creation that may have been published loses its keys (#3387 review, M1,
//!   L2).
//! - `hbrk:<previewId>` — the acknowledged break of a DID's holder that
//!   applying the plan is, from its `pending` audit row to its outcome
//!   ([`PlanStore::keep_holder_break`]), so that the reconciler can record the
//!   outcome of an apply it finishes.
//! - `provision:<holder>\0<request id>` — the creation a key-role
//!   provisioning started, for a resubmission of the request to resume, and
//!   then its sealed answer until it expires
//!   (`did_webvh::key_roles::create_provisioned_identity`, which reads and
//!   writes it, and `sweep_sealed_provisions`; nothing here iterates it).
//! - `rollover:<holder>\0<request id>` — a key-role provisioning's admin
//!   rollover still owed once its answer is recorded: the claim rotation or the
//!   holder's retirement (`operations::provision_integration::rollover`, which
//!   reads and writes it; nothing here iterates it).
//!
//! Every change is one [`Batch`] whose preconditions are the rows as they were
//! read, so two requests racing on one plan cannot both win: one batch is
//! applied, the other is refused and re-read. That is what makes a plan spent
//! once (§6.1 item 3) and an approval mark exactly one plan (§6.2).
//!
//! A plan's pending keys are destroyed only by [`reap`](PlanStore::reap)'s
//! caller ([`sweep`], through `key_custody`), after which the row goes: never the other way round, so a crash
//! between the two leaves a plan to reap again rather than keys nobody holds a
//! record of. The sweep is [`sweep`].
//!
//! The first served caller is `vta/dids/create/1.2` (key-roles plan, step 7);
//! until then the store is reached by the bound step-up's answer
//! (`trust_tasks::step_up`) and the sweep.

#[cfg(feature = "webvh")]
use crate::operations::did_webvh::holder_guard::AcknowledgedBreak;
use crate::operations::dids::role_keys::is_compromise_plan;
use std::collections::BTreeMap;

use vta_key_roles::plan::{
    AbortReason, ApplyRefusal, ApplyRequest, ApproverRefusal, Plan, PlanDraft, PlanState,
    PlanSubject, StaleReason, new_preview_id,
};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

const PLAN_PREFIX: &str = "plan:";
const OPEN_PREFIX: &str = "open:";

/// How many times a change is re-read and retried after losing a race, before
/// it is reported as a conflict. Contention on one plan is two or three
/// requests at most; this is a bound, not a tuning knob.
const ATTEMPTS: usize = 4;

const OBS_PREFIX: &str = "obs:";
const QUARANTINE_PREFIX: &str = "quarantine:";

/// `aside:<previewId>` → the `previewId` of the revocation for compromise
/// that quarantined it, while that revocation's entry is not yet held
/// ([`PlanStore::quarantine_aside`]). A quarantined plan holding one is owed
/// an undo: its keys are never destroyed, and the reconciler puts it back
/// (#3242 re-review).
const ASIDE_PREFIX: &str = "aside:";

/// `hbrk:<previewId>` → [`AcknowledgedBreak`].
const HOLDER_BREAK_PREFIX: &str = "hbrk:";

fn holder_break_key(preview_id: &str) -> String {
    format!("{HOLDER_BREAK_PREFIX}{preview_id}")
}

/// `absent:<previewId>` → [`Absence`].
const ABSENT_PREFIX: &str = "absent:";

fn absent_key(preview_id: &str) -> String {
    format!("{ABSENT_PREFIX}{preview_id}")
}

/// What was read of a creation's host serving nothing at its slot
/// ([`PlanStore::record_absent`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Absence {
    /// Unix seconds of the first read finding nothing, since the last read
    /// that found anything else.
    first_at: i64,
    /// Unix seconds of a later read, at least the grace after `first_at`,
    /// finding nothing too: the creation is unpublished, and its keys may go.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed_at: Option<i64>,
}

fn quarantine_key(preview_id: &str) -> String {
    format!("{QUARANTINE_PREFIX}{preview_id}")
}

fn aside_key(preview_id: &str) -> String {
    format!("{ASIDE_PREFIX}{preview_id}")
}

fn obs_key(preview_id: &str) -> String {
    format!("{OBS_PREFIX}{preview_id}")
}

/// What was recorded of a claimed identity plan's publication: each attempt to
/// send its signed entry to the host, counted **before** it is sent, and the
/// last version the host was read serving. The evidence the operator escape
/// (`operations::did_webvh::key_role_reconcile::discardable`) reads; dropped
/// with the plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Observation {
    /// Publish attempts, in all — the applying request's and the reconciler's.
    pub publish_attempts: u32,
    /// Unix seconds of the last attempt.
    pub last_publish_at: Option<i64>,
    /// The version the host was last read serving.
    pub host_version_id: Option<String>,
    /// Unix seconds of that read.
    pub host_read_at: Option<i64>,
    /// Unix seconds of the last alert raised for the plan being stuck, so a
    /// stuck plan alerts once and then rarely, not on every pass.
    #[serde(default)]
    pub alerted_at: Option<i64>,
    /// Unix seconds the plan's bound step-up was first asked for: a
    /// revocation for compromise from then is pending, and no routine preview
    /// of its caller supersedes it ([`PreviewError::RevocationPending`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up_held_at: Option<i64>,
}

fn plan_key(preview_id: &str) -> String {
    format!("{PLAN_PREFIX}{preview_id}")
}

fn open_key(plan: &Plan, role: &str) -> String {
    format!(
        "{OPEN_PREFIX}{}\0{}\0{role}",
        plan.subject.index_key(),
        plan.caller
    )
}

/// What a preview could not do.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PreviewError {
    /// `vta/dids:rotationInProgress`: an earlier plan of this caller for the
    /// same subject and role is being applied (CONVENTIONS §6.4).
    #[error("a change to this role is being applied; wait for it to finish")]
    RotationInProgress,
    /// [`PlanStore::preview_beside`]: an outstanding plan of the same caller
    /// for the same subject and a role this one takes would be superseded,
    /// and the preview never supersedes one.
    #[error("another change to this role is outstanding")]
    Outstanding,
    /// A routine preview met an outstanding revocation for compromise of the
    /// same caller for the same subject and a role it takes: it never
    /// supersedes one, which would cancel the revocation while its step-up is
    /// awaited (VTI-KEY-182; #3279 review, L5).
    #[error("a revocation for compromise of a key of this identity awaits its step-up")]
    RevocationPending,
    /// The store.
    #[error(transparent)]
    Store(#[from] AppError),
}

/// What an apply request could not take.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClaimError {
    /// `vta/dids:previewStale`, or a declined step-up.
    #[error("{0:?}")]
    Refused(ApplyRefusal),
    /// The store.
    #[error(transparent)]
    Store(#[from] AppError),
}

/// What a step-up answer did to its plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkOutcome {
    /// The plan is marked; it is returned as stored.
    Marked(Box<Plan>),
    /// No live plan to mark: it lapsed, was replaced, applied or already
    /// answered. Nothing changed.
    Gone,
    /// The answer is not one that counts for this plan (CONVENTIONS §6.3).
    Refused(ApproverRefusal),
}

/// A plan an apply request has claimed: spent once [`PlanStore::complete`]
/// takes it, or handed back by [`PlanStore::release`]. Only
/// [`PlanStore::claim`] makes one, so a handler holding one has passed
/// [`Plan::check_apply`].
#[derive(Debug)]
pub struct ClaimedPlan {
    plan: Plan,
    raw: Vec<u8>,
}

impl ClaimedPlan {
    /// The plan, as claimed.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }
}

/// The plans of one VTA.
pub struct PlanStore<'a> {
    ks: &'a KeyspaceHandle,
}

impl<'a> PlanStore<'a> {
    pub fn new(ks: &'a KeyspaceHandle) -> Self {
        Self { ks }
    }

    /// The plan under `preview_id`, if there is one, whatever its state.
    pub async fn get(&self, preview_id: &str) -> Result<Option<Plan>, AppError> {
        Ok(self.get_raw(preview_id).await?.map(|(plan, _)| plan))
    }

    /// Whether `preview_id` is `caller`'s own plan for this very request, and
    /// its entry is signed already: the apply finishes what was checked, since
    /// that entry may be published.
    pub async fn holds_signed_entry_of(
        &self,
        preview_id: &str,
        type_uri: &str,
        caller: &str,
        request_digest: &str,
    ) -> Result<bool, AppError> {
        Ok(self.get(preview_id).await?.is_some_and(|p| {
            p.holds_signed_entry()
                && p.type_uri == type_uri
                && p.caller == caller
                && p.request_digest == request_digest
        }))
    }

    async fn get_raw(&self, preview_id: &str) -> Result<Option<(Plan, Vec<u8>)>, AppError> {
        let Some(raw) = self.ks.get_raw(plan_key(preview_id)).await? else {
            return Ok(None);
        };
        match serde_json::from_slice::<Plan>(&raw) {
            Ok(plan) => Ok(Some((plan, raw))),
            // A row this build cannot read is no plan anyone can spend; the
            // sweep reaps it.
            Err(_) => Ok(None),
        }
    }

    /// Hold a new plan computed from `draft` (CONVENTIONS §6.1), lapsing
    /// `ttl_secs` after `now`, and set aside any earlier plan of the same
    /// caller for the same subject and any of the same roles: it is aborted as
    /// superseded, and the sweep destroys its pending keys.
    ///
    /// Refused with [`PreviewError::RotationInProgress`] while such a plan is
    /// being applied.
    pub async fn preview(
        &self,
        draft: PlanDraft,
        now: i64,
        ttl_secs: i64,
    ) -> Result<Plan, PreviewError> {
        self.preview_with_id(draft, new_preview_id(), None, now, ttl_secs)
            .await
    }

    /// [`Self::preview`] under a `previewId` the caller drew with
    /// [`new_preview_id`] — a method that binds the `previewId` into what it
    /// prepares needs it first — holding `prepared`, the artefact the apply
    /// publishes ([`Plan::prepared`]).
    pub async fn preview_with_id(
        &self,
        draft: PlanDraft,
        preview_id: String,
        prepared: Option<serde_json::Value>,
        now: i64,
        ttl_secs: i64,
    ) -> Result<Plan, PreviewError> {
        self.preview_with_id_for(draft, preview_id, prepared, now, ttl_secs, false)
            .await
    }

    /// [`Self::preview_with_id`]; `past_in_flight` holds the new plan even
    /// while an earlier plan of the same caller and role is being applied,
    /// rather than refusing with [`PreviewError::RotationInProgress`]. Only a
    /// revocation for compromise asks for it: it is never blocked by a pending
    /// change, which it supersedes (VTI-KEY-182). The earlier plan is left as
    /// it is — a plan being applied is never aborted here — and is set aside
    /// when the revocation is applied
    /// (`key_role_reconcile::set_aside_for_compromise`).
    pub async fn preview_with_id_for(
        &self,
        draft: PlanDraft,
        preview_id: String,
        prepared: Option<serde_json::Value>,
        now: i64,
        ttl_secs: i64,
        past_in_flight: bool,
    ) -> Result<Plan, PreviewError> {
        self.hold(
            draft,
            preview_id,
            prepared,
            now,
            ttl_secs,
            past_in_flight,
            true,
        )
        .await
    }

    /// [`Self::preview_with_id`] for a change the VTA makes on schedule, on
    /// its initiator's authority (`key_roles_auto_retire`): it **never
    /// supersedes**. An outstanding plan of the same caller for the same
    /// subject and a role this one takes — one the initiator may have had
    /// approved — refuses the preview with [`PreviewError::Outstanding`],
    /// unless it is an earlier plan for this very request (the same Type URI
    /// and request digest), which is replaced as usual. The check and the
    /// write are one compare-and-set over the role index and that plan, so a
    /// preview of the initiator's landing in between is never aborted
    /// (#3275 review, S4).
    pub async fn preview_beside(
        &self,
        draft: PlanDraft,
        preview_id: String,
        now: i64,
        ttl_secs: i64,
    ) -> Result<Plan, PreviewError> {
        self.hold(draft, preview_id, None, now, ttl_secs, false, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn hold(
        &self,
        draft: PlanDraft,
        preview_id: String,
        prepared: Option<serde_json::Value>,
        now: i64,
        ttl_secs: i64,
        past_in_flight: bool,
        supersede: bool,
    ) -> Result<Plan, PreviewError> {
        let mut plan = Plan::new(draft, preview_id, now, ttl_secs);
        plan.prepared = prepared;
        let encoded = serde_json::to_vec(&plan).map_err(AppError::from)?;
        for _ in 0..ATTEMPTS {
            let mut batch = Batch::new();
            batch.require_absent(plan_key(&plan.preview_id));
            // Each earlier plan once, however many of its roles this one takes.
            let mut superseded: BTreeMap<String, (Plan, Vec<u8>)> = BTreeMap::new();
            for role in &plan.roles {
                let index = open_key(&plan, role);
                match self.ks.get_raw(index.clone()).await? {
                    None => {
                        batch.require_absent(index.clone());
                    }
                    Some(held) => {
                        batch.require_unchanged(index.clone(), held.clone());
                        let held_id = String::from_utf8_lossy(&held).into_owned();
                        if !superseded.contains_key(&held_id)
                            && let Some((old, raw)) = self.get_raw(&held_id).await?
                        {
                            if !past_in_flight
                                && matches!(old.state, PlanState::Applying { .. })
                                && !old.is_expired(now)
                            {
                                return Err(PreviewError::RotationInProgress);
                            }
                            // A routine preview never cancels a revocation
                            // for compromise awaiting its step-up (L5).
                            // Only one whose step-up was asked for, or given,
                            // and not declined: a dry run nobody sent for
                            // approval blocks nothing (#3279 re-review, R6).
                            if old.is_outstanding(now)
                                && old.state == PlanState::Pending
                                && is_compromise_plan(&old)
                                && !is_compromise_plan(&plan)
                                && (old.approval.is_some()
                                    || self
                                        .observation(&old.preview_id)
                                        .await?
                                        .step_up_held_at
                                        .is_some())
                            {
                                return Err(PreviewError::RevocationPending);
                            }
                            if !supersede
                                && old.is_outstanding(now)
                                && !(old.type_uri == plan.type_uri
                                    && old.request_digest == plan.request_digest)
                            {
                                return Err(PreviewError::Outstanding);
                            }
                            superseded.insert(held_id, (old, raw));
                        }
                    }
                }
                batch.insert_raw(index, plan.preview_id.as_bytes().to_vec());
            }
            for (id, (mut old, raw)) in superseded {
                batch.require_unchanged(plan_key(&id), raw);
                // A plan already set aside, lapsed or declined stays as it is
                // until the sweep takes it; only an outstanding one is aborted.
                if old.is_outstanding(now) && old.abort(AbortReason::Superseded, now).is_ok() {
                    batch.insert(plan_key(&id), &old)?;
                }
            }
            batch.insert_raw(plan_key(&plan.preview_id), encoded.clone());
            if self.ks.apply_batch(batch).await?.is_applied() {
                return Ok(plan);
            }
        }
        Err(
            AppError::Conflict("the plans of this identity are changing; preview again".into())
                .into(),
        )
    }

    /// Claim the plan `preview_id` for `request` (CONVENTIONS §6.1 items 1 –
    /// 3): refused unless `request` may spend it, and claimed so no second
    /// request can.
    pub async fn claim(
        &self,
        preview_id: &str,
        request: &ApplyRequest<'_>,
        now: i64,
    ) -> Result<ClaimedPlan, ClaimError> {
        self.claim_under(preview_id, request, None, now).await
    }

    /// [`Self::claim`], recording the entry whose grant it is claimed under
    /// ([`Plan::service_entry`]) in the same write.
    pub async fn claim_under(
        &self,
        preview_id: &str,
        request: &ApplyRequest<'_>,
        service_entry: Option<&str>,
        now: i64,
    ) -> Result<ClaimedPlan, ClaimError> {
        for _ in 0..ATTEMPTS {
            let Some((mut plan, raw)) = self.get_raw(preview_id).await? else {
                return Err(ClaimError::Refused(ApplyRefusal::Stale(
                    StaleReason::Unknown,
                )));
            };
            plan.check_apply(request, now)
                .map_err(ClaimError::Refused)?;
            plan.begin_apply(now)
                .map_err(|_| ClaimError::Refused(ApplyRefusal::Stale(StaleReason::Applied)))?;
            plan.service_entry = service_entry.map(str::to_string);
            let mut batch = Batch::new();
            batch.require_unchanged(plan_key(preview_id), raw);
            batch.insert(plan_key(preview_id), &plan)?;
            if self.ks.apply_batch(batch).await?.is_applied() {
                let raw = serde_json::to_vec(&plan).map_err(AppError::from)?;
                return Ok(ClaimedPlan { plan, raw });
            }
        }
        Err(AppError::Conflict("the plan is changing; send the request again".into()).into())
    }

    /// Re-claim a plan whose apply was interrupted after it published
    /// (R2.1): only the same caller's same request, and only once the claim is
    /// `lease_secs` old, so the request that claimed it has stopped. The
    /// re-claim is a compare-and-set, so of two resuming requests one wins.
    pub async fn resume(
        &self,
        preview_id: &str,
        request: &ApplyRequest<'_>,
        now: i64,
        lease_secs: i64,
    ) -> Result<ClaimedPlan, ClaimError> {
        let Some((mut plan, raw)) = self.get_raw(preview_id).await? else {
            return Err(ClaimError::Refused(ApplyRefusal::Stale(
                StaleReason::Unknown,
            )));
        };
        plan.check_resume(request, now, lease_secs)
            .map_err(ClaimError::Refused)?;
        plan.resume_apply(now)
            .map_err(|_| ClaimError::Refused(ApplyRefusal::Stale(StaleReason::Applied)))?;
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(preview_id), raw);
        batch.insert(plan_key(preview_id), &plan)?;
        if self.ks.apply_batch(batch).await?.is_applied() {
            let raw = serde_json::to_vec(&plan).map_err(AppError::from)?;
            return Ok(ClaimedPlan { plan, raw });
        }
        Err(ClaimError::Refused(ApplyRefusal::Stale(
            StaleReason::Applied,
        )))
    }

    /// The claimed plan was applied: drop it and its outstanding-plan rows.
    /// Its pending keys are now the identity's, so nothing is destroyed.
    pub async fn complete(&self, claimed: ClaimedPlan) -> Result<(), AppError> {
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&claimed.plan.preview_id), claimed.raw);
        batch.remove(plan_key(&claimed.plan.preview_id));
        self.unindex(&claimed.plan, &mut batch).await?;
        if self.ks.apply_batch(batch).await?.is_applied() {
            Ok(())
        } else {
            // Only the claiming request writes a claimed plan; a refusal here
            // means the store moved under it, and the plan must not be
            // reported spent when it is not.
            Err(AppError::Conflict(
                "the claimed plan changed while it was being applied".into(),
            ))
        }
    }

    /// The claimed plan was not applied — nothing was published — so hand it
    /// back, with any approval it had. A plan the model will not hand back —
    /// one [holding a signed entry](Plan::holds_signed_entry), which may be
    /// published — is left claimed, for the same request to resume.
    pub async fn release(&self, claimed: ClaimedPlan) -> Result<(), AppError> {
        let ClaimedPlan { mut plan, raw } = claimed;
        if plan.release().is_err() {
            return Ok(());
        }
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&plan.preview_id), raw);
        batch.insert(plan_key(&plan.preview_id), &plan)?;
        self.ks.apply_batch(batch).await?;
        Ok(())
    }

    /// Set a claimed plan aside unapplied — one that signed nothing, whose
    /// apply found it cannot be applied as previewed and must not be retried
    /// (a raise that did not match its preview: its key's one admission is
    /// spent). Aborted ([`AbortReason::Withdrawn`]), so no request spends it
    /// and the sweep destroys its pending keys. A plan [holding a signed
    /// entry](Plan::holds_signed_entry) is never set aside here: it may be
    /// published. `false` when it changed under the claimant.
    pub async fn set_aside(&self, claimed: ClaimedPlan, now: i64) -> Result<bool, AppError> {
        let ClaimedPlan { mut plan, raw } = claimed;
        if plan.release().is_err() || plan.abort(AbortReason::Withdrawn, now).is_err() {
            return Ok(false);
        }
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&plan.preview_id), raw);
        batch.insert(plan_key(&plan.preview_id), &plan)?;
        self.unindex(&plan, &mut batch).await?;
        Ok(self.ks.apply_batch(batch).await?.is_applied())
    }

    /// Record the answer to the step-up bound to `preview_id`: an approval
    /// when `approved`, otherwise a refusal that ends the hold
    /// (CONVENTIONS §6.2, §6.3; `vta/dids/create/1.2`, *A step-up hold is a
    /// next step*). `node_dids` are the VTA's own identities.
    pub async fn answer_step_up(
        &self,
        preview_id: &str,
        approver: &str,
        approved: bool,
        node_dids: &[&str],
        now: i64,
    ) -> Result<MarkOutcome, AppError> {
        for _ in 0..ATTEMPTS {
            let Some((mut plan, raw)) = self.get_raw(preview_id).await? else {
                return Ok(MarkOutcome::Gone);
            };
            if let Err(refusal) = plan.check_approver(approver, node_dids) {
                return Ok(MarkOutcome::Refused(refusal));
            }
            let changed = if approved {
                plan.approve(approver, now)
            } else {
                plan.decline(approver, now)
            };
            // Lapsed, or no longer waiting for an answer: an approval for it
            // authorizes nothing, and a refusal has nothing left to end.
            if changed.is_err() {
                return Ok(MarkOutcome::Gone);
            }
            let mut batch = Batch::new();
            batch.require_unchanged(plan_key(preview_id), raw);
            batch.insert(plan_key(preview_id), &plan)?;
            if self.ks.apply_batch(batch).await?.is_applied() {
                return Ok(MarkOutcome::Marked(Box::new(plan)));
            }
        }
        Err(AppError::Conflict(
            "the plan changed while the step-up was recorded".into(),
        ))
    }

    /// Every plan the sweep may reap at `now` ([`Plan::is_reapable`]), with
    /// the bytes it was read as, and every plan still being applied past its
    /// lapse, which is reported and never reaped.
    pub async fn due(&self, now: i64) -> Result<Due, AppError> {
        let mut due = Due::default();
        for (key, raw) in self.ks.prefix_iter_raw(PLAN_PREFIX).await? {
            match serde_json::from_slice::<Plan>(&raw) {
                Ok(plan) if plan.is_reapable(now) => due.reapable.push(Reapable { plan, raw }),
                Ok(plan) if plan.is_expired(now) => due.stuck_applying.push(plan.preview_id),
                Ok(_) => {}
                Err(_) => due.unreadable.push(key),
            }
        }
        Ok(due)
    }

    /// Drop a plan the sweep found reapable, once its caller has destroyed
    /// its pending keys, with the outstanding-plan rows still naming it.
    /// `false` when the plan changed since it was read (an apply claimed it,
    /// say): it is left for the next sweep to judge again.
    pub async fn reap(&self, reapable: Reapable) -> Result<bool, AppError> {
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&reapable.plan.preview_id), reapable.raw);
        batch.remove(plan_key(&reapable.plan.preview_id));
        self.unindex(&reapable.plan, &mut batch).await?;
        Ok(self.ks.apply_batch(batch).await?.is_applied())
    }

    /// Every plan for `subject` that is in flight ([`Plan::is_in_flight`]:
    /// claimed and not finished, or holding a signed entry), whoever's, lapsed
    /// or not. Such a plan may already have published its change: until it is
    /// resumed and completed, no other change to the subject may be built on
    /// the version it started from (CONVENTIONS §6.4, "a pending plan holds the
    /// role"; R2.1).
    ///
    /// A scan of every plan: the keyspace holds only live previews, which the
    /// sweep keeps few. An index by subject is a follow-up if that changes.
    pub async fn in_flight_for(&self, subject: &PlanSubject) -> Result<Vec<Plan>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(PLAN_PREFIX).await? {
            if let Ok(plan) = serde_json::from_slice::<Plan>(&raw)
                && &plan.subject == subject
                && plan.is_in_flight()
            {
                out.push(plan);
            }
        }
        Ok(out)
    }

    /// Drop the plan `preview_id`, whose approval is spent already on a change
    /// that no plan carries on (a rotation delivered to its holders): its apply
    /// died after starting the change. Its keys are that change's, so none is
    /// destroyed. Left where an apply may still be running (claimed within
    /// `lease_secs`) or a signed entry is held. `true` when it was dropped.
    pub async fn drop_spent(
        &self,
        preview_id: &str,
        now: i64,
        lease_secs: i64,
    ) -> Result<bool, AppError> {
        let Some((plan, raw)) = self.get_raw(preview_id).await? else {
            return Ok(false);
        };
        let running = matches!(plan.state, PlanState::Applying { since }
            if now.saturating_sub(since) < lease_secs);
        if running || plan.holds_signed_entry() {
            return Ok(false);
        }
        self.reap(Reapable { plan, raw }).await
    }

    /// Whether a plan `matches` accepts, live or quarantined, holds a signed
    /// entry. A plan that cannot be read may be one: an error.
    pub async fn any_signed(&self, matches: impl Fn(&Plan) -> bool) -> Result<bool, AppError> {
        for prefix in [PLAN_PREFIX, QUARANTINE_PREFIX] {
            for (_, raw) in self.ks.prefix_iter_raw(prefix).await? {
                let plan: Plan = serde_json::from_slice(&raw).map_err(|e| {
                    AppError::Internal(format!("a key-change plan cannot be read: {e}"))
                })?;
                if plan.holds_signed_entry() && matches(&plan) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Every readable plan of `subject`, in any state (`vta/dids/keys/list`'s
    /// pending keys and change records read this). A scan, as
    /// [`Self::in_flight_for`].
    pub async fn for_subject(&self, subject: &PlanSubject) -> Result<Vec<Plan>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(PLAN_PREFIX).await? {
            if let Ok(plan) = serde_json::from_slice::<Plan>(&raw)
                && &plan.subject == subject
            {
                out.push(plan);
            }
        }
        Ok(out)
    }

    /// Every plan claimed at least `lease_secs` before `now` — whose applying
    /// request has stopped, or should have (the reconciler,
    /// `operations::did_webvh::key_role_reconcile`): changes to an identity
    /// and, since the #3378 review (S2), creations, which a request that is
    /// never sent again would otherwise leave claimed for good with their
    /// pending keys held. Callers tell the two apart by
    /// [`Plan::subject`].
    pub async fn stalled(&self, now: i64, lease_secs: i64) -> Result<Vec<Plan>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(PLAN_PREFIX).await? {
            if let Ok(plan) = serde_json::from_slice::<Plan>(&raw)
                && matches!(plan.state, PlanState::Applying { since }
                    if now.saturating_sub(since) >= lease_secs)
            {
                out.push(plan);
            }
        }
        Ok(out)
    }

    /// Take over a stalled claim — one at least `lease_secs` old — for the
    /// reconciler, as [`Self::resume`] does for the same request: the claim is
    /// re-stamped by compare-and-set, so of a resuming request and the
    /// reconciler one wins. `None` when the plan is gone, not claimed, or
    /// claimed within the lease.
    pub async fn take_over(
        &self,
        preview_id: &str,
        now: i64,
        lease_secs: i64,
    ) -> Result<Option<ClaimedPlan>, AppError> {
        let Some((mut plan, raw)) = self.get_raw(preview_id).await? else {
            return Ok(None);
        };
        match plan.state {
            PlanState::Applying { since } if now.saturating_sub(since) >= lease_secs => {}
            _ => return Ok(None),
        }
        if plan.resume_apply(now).is_err() {
            return Ok(None);
        }
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(preview_id), raw);
        batch.insert(plan_key(preview_id), &plan)?;
        if !self.ks.apply_batch(batch).await?.is_applied() {
            return Ok(None);
        }
        let raw = serde_json::to_vec(&plan).map_err(AppError::from)?;
        Ok(Some(ClaimedPlan { plan, raw }))
    }

    /// Quarantine `plan`, as read: move it from `plan:` to `quarantine:` with
    /// its held entry and pending keys intact, and drop its outstanding-plan
    /// rows — the operator escape's one write. A quarantined plan holds the
    /// identity against nothing and is never signed with, published or
    /// activated, but its keys — the successor its entry commits to included —
    /// are kept until the identity has provably moved on
    /// ([`Self::quarantined`]; `key_role_reconcile`), so an entry that lands
    /// late can still be adopted (R1.1). `false` when the plan changed since
    /// it was read.
    pub async fn quarantine(&self, plan: &Plan) -> Result<bool, AppError> {
        self.quarantine_with(plan, None).await
    }

    /// [`Self::quarantine`] for the revocation for compromise `own`, whose
    /// entry is signed but not yet held: in the same compare-and-set, the plan
    /// is marked as set aside for it (`aside:`). The mark is dropped only by
    /// the revocation holding its entry ([`Self::set_prepared_past`]) or by the
    /// plan being put back ([`Self::unquarantine`]); while it stands the
    /// plan's keys are never destroyed and the reconciler puts the plan back,
    /// so a set-aside whose undo failed is not lost (#3242 re-review).
    pub async fn quarantine_aside(&self, plan: &Plan, own: &str) -> Result<bool, AppError> {
        self.quarantine_with(plan, Some(own)).await
    }

    async fn quarantine_with(&self, plan: &Plan, own: Option<&str>) -> Result<bool, AppError> {
        let Some((current, raw)) = self.get_raw(&plan.preview_id).await? else {
            return Ok(false);
        };
        if &current != plan {
            return Ok(false);
        }
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&plan.preview_id), raw.clone());
        batch.remove(plan_key(&plan.preview_id));
        batch.require_absent(quarantine_key(&plan.preview_id));
        batch.insert_raw(quarantine_key(&plan.preview_id), raw);
        if let Some(own) = own {
            batch.insert_raw(aside_key(&plan.preview_id), own.as_bytes().to_vec());
        }
        self.unindex(plan, &mut batch).await?;
        Ok(self.ks.apply_batch(batch).await?.is_applied())
    }

    /// Undo [`Self::quarantine`] when nothing changed since — a discard whose
    /// audit row could not be written, or a set-aside for a revocation that
    /// did not go ahead, does not happen — exactly: the plan back in `plan:`
    /// as it was, each outstanding-plan row the quarantine removed put back (a
    /// row now naming another plan, which superseded it, is left), and its
    /// `aside:` mark dropped. Called with the identity's update lock held, so
    /// a row absent now is one the quarantine removed. Its observation was
    /// never dropped ([`Self::drop_orphaned_observations`]).
    pub async fn unquarantine(&self, plan: &Plan) -> Result<(), AppError> {
        let raw = serde_json::to_vec(plan).map_err(AppError::from)?;
        let mut batch = Batch::new();
        batch.require_unchanged(quarantine_key(&plan.preview_id), raw.clone());
        batch.remove(quarantine_key(&plan.preview_id));
        batch.require_absent(plan_key(&plan.preview_id));
        batch.insert_raw(plan_key(&plan.preview_id), raw);
        batch.remove(aside_key(&plan.preview_id));
        for role in &plan.roles {
            let index = open_key(plan, role);
            if self.ks.get_raw(index.clone()).await?.is_none() {
                batch.require_absent(index.clone());
                batch.insert_raw(index, plan.preview_id.as_bytes().to_vec());
            }
        }
        if self.ks.apply_batch(batch).await?.is_applied() {
            Ok(())
        } else {
            Err(AppError::Conflict(
                "the quarantined plan changed before it could be put back".into(),
            ))
        }
    }

    /// The quarantined plan `preview_id`, as it is now.
    pub async fn get_quarantined(&self, preview_id: &str) -> Result<Option<Plan>, AppError> {
        Ok(self
            .ks
            .get_raw(quarantine_key(preview_id))
            .await?
            .and_then(|raw| serde_json::from_slice::<Plan>(&raw).ok()))
    }

    /// The revocation for compromise the quarantined plan `preview_id` was
    /// set aside for, while that revocation's entry is not held
    /// ([`Self::quarantine_aside`]).
    pub async fn set_aside_for(&self, preview_id: &str) -> Result<Option<String>, AppError> {
        Ok(self
            .ks
            .get_raw(aside_key(preview_id))
            .await?
            .map(|raw| String::from_utf8_lossy(&raw).into_owned()))
    }

    /// Drop the `aside:` marks of `set_aside`: the revocation they were set
    /// aside for holds its entry ([`Self::set_prepared_past`] does this for a
    /// revocation that has just signed). A mark left by a failure here only
    /// has the reconciler put its plan back, where it is judged as any plan
    /// in flight.
    pub async fn clear_set_aside(&self, set_aside: &[Plan]) -> Result<(), AppError> {
        if set_aside.is_empty() {
            return Ok(());
        }
        let mut batch = Batch::new();
        for aside in set_aside {
            batch.remove(aside_key(&aside.preview_id));
        }
        self.ks.apply_batch(batch).await?;
        Ok(())
    }

    /// Every quarantined plan.
    pub async fn quarantined(&self) -> Result<Vec<Plan>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(QUARANTINE_PREFIX).await? {
            if let Ok(plan) = serde_json::from_slice::<Plan>(&raw) {
                out.push(plan);
            }
        }
        Ok(out)
    }

    /// Adopt a quarantined plan whose entry its host serves after all: back
    /// to `plan:`, claimed as of `since`, holding its entry, for the
    /// reconciler to commit and activate. `false` when it changed.
    pub async fn adopt(&self, plan: &Plan, since: i64) -> Result<bool, AppError> {
        let raw = serde_json::to_vec(plan).map_err(AppError::from)?;
        let mut adopted = plan.clone();
        adopted.state = PlanState::Applying { since };
        let mut batch = Batch::new();
        batch.require_unchanged(quarantine_key(&plan.preview_id), raw);
        batch.remove(quarantine_key(&plan.preview_id));
        batch.require_absent(plan_key(&plan.preview_id));
        batch.insert(plan_key(&plan.preview_id), &adopted)?;
        batch.remove(aside_key(&plan.preview_id));
        Ok(self.ks.apply_batch(batch).await?.is_applied())
    }

    /// Drop a quarantined plan once its keys are destroyed. `false` when it
    /// changed.
    pub async fn drop_quarantined(&self, plan: &Plan) -> Result<bool, AppError> {
        let raw = serde_json::to_vec(plan).map_err(AppError::from)?;
        let mut batch = Batch::new();
        batch.require_unchanged(quarantine_key(&plan.preview_id), raw);
        batch.remove(quarantine_key(&plan.preview_id));
        batch.remove(aside_key(&plan.preview_id));
        Ok(self.ks.apply_batch(batch).await?.is_applied())
    }

    /// What the reconciler recorded of `preview_id`'s publication; empty when
    /// nothing was.
    pub async fn observation(&self, preview_id: &str) -> Result<Observation, AppError> {
        Ok(self.ks.get(obs_key(preview_id)).await?.unwrap_or_default())
    }

    /// Record, once, when `preview_id`'s bound step-up was first asked for
    /// ([`Observation::step_up_held_at`]), compare-and-set against the
    /// observation as read, so a concurrent writer's fields are never lost.
    pub async fn mark_step_up_held(&self, preview_id: &str, now: i64) -> Result<(), AppError> {
        for _ in 0..3 {
            let key = obs_key(preview_id);
            let raw = self.ks.get_raw(key.clone()).await?;
            let mut obs: Observation = match &raw {
                Some(r) => serde_json::from_slice(r).map_err(AppError::from)?,
                None => Observation::default(),
            };
            if obs.step_up_held_at.is_some() {
                return Ok(());
            }
            obs.step_up_held_at = Some(now);
            let mut batch = Batch::new();
            match raw {
                Some(r) => batch.require_unchanged(key.clone(), r.to_vec()),
                None => batch.require_absent(key.clone()),
            };
            batch.insert(key, &obs)?;
            if self.ks.apply_batch(batch).await?.is_applied() {
                return Ok(());
            }
        }
        Err(AppError::Conflict(
            "the plan's observation changed while its step-up was recorded; send the request \
             again"
                .into(),
        ))
    }

    /// Record `obs` for `preview_id`.
    pub async fn observe(&self, preview_id: &str, obs: &Observation) -> Result<(), AppError> {
        self.ks.insert(obs_key(preview_id), obs).await
    }

    /// Count one more publish attempt of `preview_id`'s entry, at `now`,
    /// **before** it is sent; the observation as recorded.
    pub async fn record_publish_attempt(
        &self,
        preview_id: &str,
        now: i64,
    ) -> Result<Observation, AppError> {
        let mut obs = self.observation(preview_id).await?;
        obs.publish_attempts = obs.publish_attempts.saturating_add(1);
        obs.last_publish_at = Some(now);
        self.observe(preview_id, &obs).await?;
        Ok(obs)
    }

    /// Forget what was recorded of `preview_id`'s publication, its reads of
    /// an empty slot included.
    pub async fn forget_observation(&self, preview_id: &str) -> Result<(), AppError> {
        self.ks.remove(absent_key(preview_id)).await?;
        self.ks.remove(obs_key(preview_id)).await
    }

    /// Keep the acknowledged break that applying `preview_id` is, before its
    /// `pending` audit row is written.
    #[cfg(feature = "webvh")]
    pub async fn keep_holder_break(
        &self,
        preview_id: &str,
        brk: &AcknowledgedBreak,
    ) -> Result<(), AppError> {
        self.ks.insert(holder_break_key(preview_id), brk).await
    }

    /// The break kept for `preview_id`, its outcome not yet recorded.
    #[cfg(feature = "webvh")]
    pub async fn holder_break(
        &self,
        preview_id: &str,
    ) -> Result<Option<AcknowledgedBreak>, AppError> {
        self.ks.get(holder_break_key(preview_id)).await
    }

    /// Forget the break kept for `preview_id`: its outcome is recorded.
    pub async fn forget_holder_break(&self, preview_id: &str) -> Result<(), AppError> {
        self.ks.remove(holder_break_key(preview_id)).await
    }

    /// Record that the creation `preview_id`'s host was read, at `now`,
    /// serving nothing at its slot — no head named, and its public log URL
    /// answering not-found — and say whether that is now **confirmed**: an
    /// earlier such read at least `grace_secs` before, with nothing else read
    /// in between ([`Self::forget_absence`]). One read is never enough: a
    /// host, or a cache in front of it, may answer not-found for a while for
    /// an entry it holds (#3387 review, M1). Once confirmed it stays so.
    pub async fn record_absent(
        &self,
        preview_id: &str,
        now: i64,
        grace_secs: i64,
    ) -> Result<bool, AppError> {
        let key = absent_key(preview_id);
        let held: Option<Absence> = self.ks.get(key.clone()).await?;
        let next = match held {
            Some(a) if a.confirmed_at.is_some() => return Ok(true),
            Some(a) if now.saturating_sub(a.first_at) >= grace_secs => Absence {
                confirmed_at: Some(now),
                ..a
            },
            Some(_) => return Ok(false),
            None => Absence {
                first_at: now,
                confirmed_at: None,
            },
        };
        self.ks.insert(key, &next).await?;
        Ok(next.confirmed_at.is_some())
    }

    /// Forget any read of `preview_id`'s slot as empty: a read found
    /// something else, or nothing could be read, so the next empty read
    /// starts the wait again.
    pub async fn forget_absence(&self, preview_id: &str) -> Result<(), AppError> {
        self.ks.remove(absent_key(preview_id)).await
    }

    /// Whether the creation `preview_id` was confirmed unpublished
    /// ([`Self::record_absent`]).
    pub async fn absence_confirmed(&self, preview_id: &str) -> Result<bool, AppError> {
        Ok(self
            .ks
            .get::<Absence>(absent_key(preview_id))
            .await?
            .is_some_and(|a| a.confirmed_at.is_some()))
    }

    /// Whether `plan` is a creation that may have been published — a publish
    /// of its entry to a hosting service was attempted (counted before it
    /// was sent, [`Self::record_publish_attempt`]) — and whose host has not
    /// been confirmed serving nothing at its slot ([`Self::record_absent`]).
    /// A failed send is no proof the entry was dropped (R1.1), so such a
    /// plan's keys, the `update` key its entry was signed with among them,
    /// are never destroyed on its lapse alone: the reconciler reads its host
    /// first (#3387 review, L2).
    pub async fn needs_host_evidence(&self, plan: &Plan) -> Result<bool, AppError> {
        if !matches!(plan.subject, PlanSubject::Creation { .. }) {
            return Ok(false);
        }
        if self.observation(&plan.preview_id).await?.publish_attempts == 0 {
            return Ok(false);
        }
        Ok(!self.absence_confirmed(&plan.preview_id).await?)
    }

    /// Every creation plan the sweep would reap at `now` but for
    /// [`Self::needs_host_evidence`]: lapsed, declined or set aside after a
    /// publish was attempted. The reconciler reads each one's host.
    pub async fn awaiting_host_evidence(&self, now: i64) -> Result<Vec<Plan>, AppError> {
        let mut out = Vec::new();
        for (_, raw) in self.ks.prefix_iter_raw(PLAN_PREFIX).await? {
            if let Ok(plan) = serde_json::from_slice::<Plan>(&raw)
                && plan.is_reapable(now)
                && self.needs_host_evidence(&plan).await?
            {
                out.push(plan);
            }
        }
        Ok(out)
    }

    /// Hold again a creation that was handed back or set aside after a
    /// publish was attempted, and whose host was then read serving its entry
    /// (#3387 review, L2): claimed as of `now`, as an apply that stopped
    /// would have left it, so its keys are kept, the same request sent again
    /// resumes and commits it once the apply lease has passed
    /// ([`Self::resume`]), and the reconciler judges it as any stalled
    /// creation. Compare-and-set on `plan` as read; `false` when it changed.
    pub async fn hold_published_creation(&self, plan: &Plan, now: i64) -> Result<bool, AppError> {
        if !matches!(plan.subject, PlanSubject::Creation { .. }) {
            return Ok(false);
        }
        let Some((current, raw)) = self.get_raw(&plan.preview_id).await? else {
            return Ok(false);
        };
        if &current != plan || matches!(current.state, PlanState::Applying { .. }) {
            return Ok(false);
        }
        let mut held = current;
        held.state = PlanState::Applying { since: now };
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&plan.preview_id), raw);
        batch.insert(plan_key(&plan.preview_id), &held)?;
        Ok(self.ks.apply_batch(batch).await?.is_applied())
    }

    /// Drop every observation, and every kept holder break, whose plan is gone: neither in `plan:` nor
    /// quarantined. This runs without the identity's update lock, so each is
    /// dropped in one compare-and-set on both rows being absent. A plan moving
    /// between them (set aside, put back) keeps what was recorded of it
    /// (#3242 re-review).
    pub(crate) async fn drop_orphaned_observations(&self) -> Result<usize, AppError> {
        let mut dropped = 0;
        for prefix in [OBS_PREFIX, ABSENT_PREFIX, HOLDER_BREAK_PREFIX] {
            for key in self.ks.prefix_keys(prefix.as_bytes().to_vec()).await? {
                let id = String::from_utf8_lossy(&key[prefix.len()..]).into_owned();
                let mut batch = Batch::new();
                batch.require_absent(plan_key(&id));
                batch.require_absent(quarantine_key(&id));
                batch.remove(key);
                if self.ks.apply_batch(batch).await?.is_applied() {
                    dropped += 1;
                }
            }
        }
        Ok(dropped)
    }

    /// Hold `prepared` — the artefact a claimed plan's apply is about to
    /// publish — in the claimed plan, so an apply interrupted after it
    /// publishes resumes with the same artefact rather than computing a second
    /// one (R2.1). A compare-and-set on the plan as claimed: refused if the
    /// plan changed under the claimant.
    pub async fn set_prepared(
        &self,
        claimed: ClaimedPlan,
        prepared: serde_json::Value,
    ) -> Result<ClaimedPlan, AppError> {
        self.set_prepared_past(claimed, prepared, &[]).await
    }

    /// [`Self::set_prepared`] for a revocation for compromise that set
    /// `set_aside` aside ([`Self::quarantine_aside`]). In the same
    /// compare-and-set, their `aside:` marks are dropped: the revocation's
    /// entry is held, so they stay set aside for the quarantine rules to
    /// judge.
    pub async fn set_prepared_past(
        &self,
        claimed: ClaimedPlan,
        prepared: serde_json::Value,
        set_aside: &[Plan],
    ) -> Result<ClaimedPlan, AppError> {
        let ClaimedPlan { mut plan, raw } = claimed;
        plan.prepared = Some(prepared);
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&plan.preview_id), raw);
        batch.insert(plan_key(&plan.preview_id), &plan)?;
        for aside in set_aside {
            batch.remove(aside_key(&aside.preview_id));
        }
        if !self.ks.apply_batch(batch).await?.is_applied() {
            return Err(AppError::Conflict(
                "the claimed plan changed while it was being applied".into(),
            ));
        }
        let raw = serde_json::to_vec(&plan).map_err(AppError::from)?;
        Ok(ClaimedPlan { plan, raw })
    }

    /// Drop a row no build of this VTA can read as a plan.
    pub async fn remove_unreadable(&self, key: Vec<u8>) -> Result<(), AppError> {
        self.ks.remove(key).await
    }

    /// Remove the outstanding-plan rows that still name `plan`, each only if
    /// it still does.
    async fn unindex(&self, plan: &Plan, batch: &mut Batch) -> Result<(), AppError> {
        for role in &plan.roles {
            let index = open_key(plan, role);
            if let Some(held) = self.ks.get_raw(index.clone()).await?
                && held == plan.preview_id.as_bytes()
            {
                batch.require_unchanged(index.clone(), held);
                batch.remove(index);
            }
        }
        Ok(())
    }
}

/// A plan the sweep may reap, as it was read.
#[derive(Debug)]
pub struct Reapable {
    pub plan: Plan,
    raw: Vec<u8>,
}

/// What [`PlanStore::due`] found.
#[derive(Debug, Default)]
pub struct Due {
    pub reapable: Vec<Reapable>,
    /// Plans still claimed by an apply past their lapse: whether their keys
    /// were published is the applying request's to say, so they are reported,
    /// never reaped.
    pub stuck_applying: Vec<String>,
    /// Rows that do not parse as a plan.
    pub unreadable: Vec<Vec<u8>>,
}

/// What one pass of [`sweep`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Plans reaped, with whether each had lapsed (`true`) or was set aside.
    pub reaped: Vec<(String, bool)>,
    /// Plans left because their pending keys could not be destroyed, or
    /// because they are creations whose host must be read first
    /// ([`PlanStore::needs_host_evidence`]).
    pub kept: Vec<String>,
    /// Plans still claimed by an apply past their lapse.
    pub stuck_applying: Vec<String>,
}

/// One pass of the plan sweep: reap every plan that lapsed or was set aside,
/// destroying its pending keys first (CONVENTIONS §6.1), through
/// [`key_custody::destroy_pending_role_keys`](crate::operations::key_custody::destroy_pending_role_keys).
///
/// A plan whose keys cannot be destroyed — one whose keys a custodian record
/// already binds, or one holding a key this build has no destruction for — is
/// **kept**, with a security alert, rather than dropped with its keys
/// unaccounted for.
pub async fn sweep(
    ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    now: i64,
) -> Result<SweepReport, AppError> {
    let store = PlanStore::new(ks);
    let due = store.due(now).await?;
    let mut report = SweepReport {
        stuck_applying: due.stuck_applying,
        ..SweepReport::default()
    };
    for key in due.unreadable {
        store.remove_unreadable(key).await?;
    }
    store.drop_orphaned_observations().await?;
    for reapable in due.reapable {
        let id = reapable.plan.preview_id.clone();
        // A creation whose publish was attempted may be published whatever
        // the attempt answered (R1.1): its lapse is not evidence, and its keys
        // wait for the reconciler to read its host (#3387 review, L2).
        if store.needs_host_evidence(&reapable.plan).await? {
            tracing::warn!(
                preview_id = %id,
                "a lapsed creation whose publish was attempted is kept with its keys until its \
                 host is read serving nothing at its slot"
            );
            report.kept.push(id);
            continue;
        }
        if let Err(e) = crate::operations::key_custody::destroy_pending_role_keys(
            keys_ks,
            audit_sink,
            &reapable.plan,
        )
        .await
        {
            tracing::error!(
                security_alert = true,
                preview_id = %id,
                pending_keys = reapable.plan.pending_keys.len(),
                error = %e,
                "a plan's pending keys could not be destroyed; it is kept"
            );
            report.kept.push(id);
            continue;
        }
        // A reapable plan holds no signed entry, so nothing it would remove
        // was published: a routine change's pending retirements are lifted
        // before it goes, so none outlives it (a crash between the two leaves
        // the plan, and the next sweep lifts them again). A revocation for
        // compromise's are never lifted (#3283 review, S1): from its approval
        // the key is used for nothing (*Conformance* item 1). They outlive
        // it as orphans, which the orphan resolver keeps while the identity
        // lists the key and revokes once it does not; only the owner-aware
        // `vta key-roles marks lift` lifts them.
        if let Err(e) = super::role_keys::lift_unless_compromise(keys_ks, &reapable.plan).await {
            tracing::warn!(preview_id = %id, error = %e,
                "a reapable plan's pending retirements could not be lifted; it is kept");
            report.kept.push(id);
            continue;
        }
        let lapsed = !matches!(reapable.plan.state, PlanState::Aborted { .. });
        if store.reap(reapable).await? {
            report.reaped.push((id, lapsed));
        }
    }
    // Decryption holds past their `holdUntil` (or whose key record went with
    // its context), and holder snapshots whose plan is gone (VTI-KEY-236):
    // kept until the instant has passed, as item 1 asks, and no longer.
    if let Err(e) = super::role_keys::sweep_holds(keys_ks, &store, now).await {
        tracing::warn!(error = %e, "the decryption holds could not be swept; the next pass retries");
    }
    Ok(report)
}

#[cfg(test)]
#[path = "plans_tests.rs"]
mod tests;
