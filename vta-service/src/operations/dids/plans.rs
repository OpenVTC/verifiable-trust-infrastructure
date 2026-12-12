//! The store of preview plans (CONVENTIONS §6.1; key-roles plan, decision 5)
//! — the `dids_plans` keyspace, over the pure model in
//! [`vta_key_roles::plan`].
//!
//! Two record families:
//!
//! - `plan:<previewId>` — one [`Plan`];
//! - `open:<subject>\0<caller>\0<role>` — the `previewId` of the one
//!   outstanding plan of that subject, role and caller (§6.1: a VTA SHOULD
//!   hold at most one).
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
                            if matches!(old.state, PlanState::Applying { .. })
                                && !old.is_expired(now)
                            {
                                return Err(PreviewError::RotationInProgress);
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
        let ClaimedPlan { mut plan, raw } = claimed;
        plan.prepared = Some(prepared);
        let mut batch = Batch::new();
        batch.require_unchanged(plan_key(&plan.preview_id), raw);
        batch.insert(plan_key(&plan.preview_id), &plan)?;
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
    /// Plans left because their pending keys could not be destroyed.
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
    for reapable in due.reapable {
        let id = reapable.plan.preview_id.clone();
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
        let lapsed = !matches!(reapable.plan.state, PlanState::Aborted { .. });
        if store.reap(reapable).await? {
            report.reaped.push((id, lapsed));
        }
    }
    Ok(report)
}

#[cfg(test)]
#[path = "plans_tests.rs"]
mod tests;
