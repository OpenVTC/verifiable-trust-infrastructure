//! Finishing a stalled key-role change (key-roles plan, step 8c; R2.1, R1.1;
//! CONVENTIONS §6.4; VTI-KEY-180, VTI-KEY-182).
//!
//! A change to a key-role identity holds its plan `Applying` from the claim
//! until the entry is committed ([`super::key_role_append`]). If the request
//! applying it stops — the process dies, the host refuses or does not answer —
//! the plan stays claimed and, once it holds a signed entry, holds the
//! identity against every other change: the entry reveals the update key and
//! commits the plan's successor, and it may already be published. Until 8c
//! only the same request, resent after the lease, could move it on. That is
//! not enough: the caller may never resend, and a revocation for compromise
//! must not wait on a pending change (VTI-KEY-182). Two ways out are added, and
//! neither signs anything — the entry, if there is one, was signed under the
//! approval the plan holds, and is the only entry either will ever publish.
//!
//! ## The reconciler (in the service, no caller)
//!
//! [`spawn`] runs [`reconcile_stalled`] shortly after start and every
//! [`PASS_EVERY`]. It takes over each identity plan claimed longer ago than
//! the apply lease ([`PlanStore::take_over`], a compare-and-set, under the
//! identity's update lock, so a live apply is never overtaken) and settles it
//! against the identity's local head and, for a hosted identity, the host's:
//!
//! | held entry | local head | host head | what it does |
//! |---|---|---|---|
//! | none | — | — | release: nothing was signed or published; the plan, with its approval, waits for its request again |
//! | yes | the entry | — | commit (idempotent) and activate: the apply died after committing |
//! | yes | the base | — (self-published) | commit and activate: nothing left the VTA, and the change was approved |
//! | yes | the base | the entry | commit and activate |
//! | yes | the base | the base, or another | republish the same full log, at most [`REPUBLISH_ATTEMPTS`] times in all; confirmed → commit and activate |
//! | yes | the base | no answer | wait; nothing known |
//! | yes | neither | — | refuse, `security_alert`: an operator reconciles the log |
//!
//! Each host read and each publish attempt is recorded beside the plan
//! ([`Observation`], `obs:<previewId>` in `dids_plans`) **before** the publish
//! is sent, so a crash after the send still counts it.
//!
//! ## The operator escape (offline, `vta key-roles plans discard`)
//!
//! When the reconciler cannot finish a change — the host keeps serving the
//! base version and refusing the entry, so the attempts are spent — the plan is
//! set aside only by an operator, with the VTA stopped, through
//! [`discard`] (`key_roles_cli`). It never discards a plan whose entry the
//! identity's history holds. For a plan holding a signed entry it requires, in
//! [`discardable`]:
//!
//! - the local head is the plan's base (the entry is not committed here);
//! - self-published: nothing more — a self-published entry leaves the VTA only
//!   in the reply to the request that committed it;
//! - hosted: a recorded read of the host serving the **base**, taken at least
//!   [`DISCARD_QUIESCENCE_SECS`] after the last publish attempt. A send that
//!   failed may still land later (R1.1); the quiescence window is how long this
//!   VTA waits for one to, and the residual risk — a publish delivered later
//!   still — is that of any hosted did:webvh entry and is recorded in the
//!   design note.
//!
//! The discard sets the plan aside (`Aborted`, `discarded`, its entry
//! forgotten) in one compare-and-set, audits it `did.keys.discard` with a
//! `security_alert`, then destroys the pending keys — the successor the entry
//! committed included — and drops the plan, through the same steps as the
//! sweep, so a crash between them leaves an aborted plan the sweep finishes.

use std::time::Duration;

use tracing::{error, info, warn};
use vta_key_roles::plan::{Plan, PlanState, PlanSubject};

use super::concurrency::DID_UPDATE_LOCKS;
use super::key_role_append::{
    AppendDeps, IdentityHead, PreparedEntry, commit_local, host_head, publish, read_head,
    with_newline,
};
use super::key_roles::APPLY_LEASE_SECS;
use crate::error::AppError;
use crate::operations::dids::plans::{ClaimedPlan, PlanStore};
use crate::operations::dids::role_keys::{ActivateError, activate_and_complete};
use crate::store::KeyspaceHandle;

pub use crate::operations::dids::plans::Observation;

/// How long after start the first pass runs.
const FIRST_PASS_DELAY: Duration = Duration::from_secs(30);

/// How often the reconciler looks for stalled changes.
pub const PASS_EVERY: Duration = Duration::from_secs(60);

/// How many times, in all — the applying request's own attempts included —
/// a held entry is sent to its host before only an operator can move it on.
pub const REPUBLISH_ATTEMPTS: u32 = 5;

/// How long after the last publish attempt a read of the host serving the
/// base version counts as evidence the entry did not land (R1.1).
pub const DISCARD_QUIESCENCE_SECS: i64 = 600;

/// The audit action of a reconciled change.
pub const RECONCILE_ACTION: &str = "did.keys.reconcile";

/// The audit action of a discarded change (CONVENTIONS §12).
pub const DISCARD_ACTION: &str = "did.keys.discard";

const ACTOR: &str = "system:dids-plan-reconciler";

/// What the reconciler did with one stalled plan.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reconciled {
    /// It held no signed entry: handed back, with its approval, for its
    /// request to apply again.
    Released,
    /// Its entry is committed and its keys active; the plan is spent.
    Completed { version_id: String },
    /// Its entry may or may not be published, and the host has not said so
    /// yet: the plan stays claimed with its entry.
    Waiting {
        /// What the host last served, when it answered.
        host_version_id: Option<String>,
        /// Publish attempts so far, in all.
        attempts: u32,
    },
    /// The identity's local or hosted head is neither the plan's base nor its
    /// entry: left for an operator, with a `security_alert`.
    Diverged { head: String },
}

impl Reconciled {
    fn audit_result(&self) -> &'static str {
        match self {
            Self::Released | Self::Completed { .. } => "success",
            Self::Waiting { .. } => "pending",
            Self::Diverged { .. } => "failure",
        }
    }

    fn detail(&self) -> String {
        match self {
            Self::Released => "outcome=released".into(),
            Self::Completed { version_id } => format!("outcome=completed versionId={version_id}"),
            Self::Waiting {
                host_version_id,
                attempts,
            } => format!(
                "outcome=waiting hostVersionId={} publishAttempts={attempts}",
                host_version_id.as_deref().unwrap_or("unknown")
            ),
            Self::Diverged { head } => format!("outcome=diverged head={head}"),
        }
    }
}

/// Run the reconciler shortly after start and every [`PASS_EVERY`], until
/// shutdown.
pub fn spawn(
    state: crate::server::AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut wait = FIRST_PASS_DELAY;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                () = tokio::time::sleep(wait) => {}
            }
            wait = PASS_EVERY;
            let Some(resolver) = state.did_resolver.as_ref() else {
                return;
            };
            // A snapshot: the pass may publish over the network, and the
            // configuration lock is not held across that.
            let config = state.config.read().await.clone();
            let deps = AppendDeps::from_app_state(&state, &config, resolver);
            if let Err(e) = reconcile_stalled(&deps, chrono::Utc::now().timestamp()).await {
                warn!(error = %e, "the key-role change reconciler could not read the plans");
            }
        }
    })
}

/// One pass: settle every identity plan claimed longer ago than the apply
/// lease.
pub async fn reconcile_stalled(
    deps: &AppendDeps<'_>,
    now: i64,
) -> Result<Vec<(String, Reconciled)>, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let mut out = Vec::new();
    for plan in plans.stalled(now, APPLY_LEASE_SECS).await? {
        match reconcile_one(deps, &plan.preview_id, now).await {
            Ok(Some(r)) => out.push((plan.preview_id, r)),
            Ok(None) => {}
            Err(e) => warn!(
                preview_id = %plan.preview_id,
                error = %e,
                "a stalled key-role change could not be reconciled this pass"
            ),
        }
    }
    Ok(out)
}

/// Settle the plan `preview_id`, if it is still stalled once the identity's
/// update lock is held. `None` when there was nothing to take over.
pub async fn reconcile_one(
    deps: &AppendDeps<'_>,
    preview_id: &str,
    now: i64,
) -> Result<Option<Reconciled>, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let Some(plan) = plans.get(preview_id).await? else {
        return Ok(None);
    };
    let PlanSubject::Identity { did } = &plan.subject else {
        return Ok(None);
    };
    let did = did.clone();
    // The lock every append of this identity holds through publish and
    // commit: a live apply finishes before this reads anything.
    let _guard = DID_UPDATE_LOCKS.acquire(&did).await;
    let Some(claimed) = plans.take_over(preview_id, now, APPLY_LEASE_SECS).await? else {
        return Ok(None);
    };
    let outcome = settle(deps, &plans, claimed, &did, now).await?;
    if let Reconciled::Diverged { head } = &outcome {
        error!(
            security_alert = true,
            did = %did,
            preview_id,
            head = %head,
            "a stalled key-role change's identity is at neither its base nor its entry; \
             it is left for an operator"
        );
    }
    if let Reconciled::Waiting { attempts, .. } = &outcome
        && *attempts >= REPUBLISH_ATTEMPTS
    {
        error!(
            security_alert = true,
            did = %did,
            preview_id,
            "a key-role change's entry was not taken by its host after every attempt; it \
             holds the identity until an operator discards it (`vta key-roles plans discard`)"
        );
    }
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        RECONCILE_ACTION,
        ACTOR,
        Some(&did),
        outcome.audit_result(),
        None,
        None,
        Some(&format!("previewId={preview_id} {}", outcome.detail())),
    )
    .await;
    info!(did = %did, preview_id, outcome = %outcome.detail(), "a stalled key-role change");
    Ok(Some(outcome))
}

async fn settle(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    claimed: ClaimedPlan,
    did: &str,
    now: i64,
) -> Result<Reconciled, AppError> {
    let preview_id = claimed.plan().preview_id.clone();
    let Some(prepared) = claimed.plan().prepared.clone() else {
        // Nothing was signed, so nothing was published: hand it back. A
        // release the store refuses leaves it claimed for the next pass.
        plans.release(claimed).await?;
        return Ok(Reconciled::Released);
    };
    let entry: PreparedEntry = serde_json::from_value(prepared).map_err(|e| {
        AppError::Internal(format!("the plan's prepared entry cannot be read: {e}"))
    })?;
    let Some(head) = read_head(deps.webvh_ks, did).await? else {
        return Ok(Reconciled::Diverged {
            head: "absent".into(),
        });
    };
    if head.version_id == entry.version_id {
        // The apply died after committing the log: finish the local half.
        let log = head.log.clone();
        return complete(deps, plans, claimed, &head, &entry, &log).await;
    }
    if head.version_id != entry.base_version_id {
        return Ok(Reconciled::Diverged {
            head: head.version_id,
        });
    }
    let full_log = format!("{}{}\n", with_newline(&head.log), entry.log_entry);
    if head.record.server_id == "serverless" {
        // Nothing left the VTA: a self-published entry leaves only in the
        // reply to the request that committed it. The change was approved;
        // commit it.
        return complete(deps, plans, claimed, &head, &entry, &full_log).await;
    }
    let mut obs = plans.observation(&preview_id).await?;
    match host_head(deps, &head.record).await {
        Ok(Some(v)) if v == entry.version_id => {
            return complete(deps, plans, claimed, &head, &entry, &full_log).await;
        }
        Ok(Some(v)) => {
            obs.host_version_id = Some(v.clone());
            obs.host_read_at = Some(now);
            plans.observe(&preview_id, &obs).await?;
            if v != entry.base_version_id {
                return Ok(Reconciled::Diverged {
                    head: format!("host:{v}"),
                });
            }
        }
        // No answer, or nothing served: nothing is known, nothing is sent.
        _ => {
            return Ok(Reconciled::Waiting {
                host_version_id: None,
                attempts: obs.publish_attempts,
            });
        }
    }
    if obs.publish_attempts >= REPUBLISH_ATTEMPTS {
        return Ok(Reconciled::Waiting {
            host_version_id: obs.host_version_id,
            attempts: obs.publish_attempts,
        });
    }
    // Counted before it is sent: a crash after the send still counts it.
    let obs = plans.record_publish_attempt(&preview_id, now).await?;
    let landed = match publish(deps, &head.record, &full_log).await {
        Ok(()) => true,
        // A failed send is no proof the entry was dropped (R1.1): only a
        // read-back serving it confirms.
        Err(_) => matches!(
            host_head(deps, &head.record).await,
            Ok(Some(v)) if v == entry.version_id
        ),
    };
    if landed {
        return complete(deps, plans, claimed, &head, &entry, &full_log).await;
    }
    Ok(Reconciled::Waiting {
        host_version_id: obs.host_version_id,
        attempts: obs.publish_attempts,
    })
}

/// Commit the entry locally, activate the plan's keys and spend it.
async fn complete(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    claimed: ClaimedPlan,
    head: &IdentityHead,
    entry: &PreparedEntry,
    full_log: &str,
) -> Result<Reconciled, AppError> {
    let hosted = head.record.server_id != "serverless";
    let did = head.record.did.clone();
    let preview_id = claimed.plan().preview_id.clone();
    commit_local(deps, head, entry, full_log, hosted).await?;
    match activate_and_complete(plans, deps.keys_ks, claimed, &did).await {
        Ok(_) => {}
        Err(ActivateError::Store(e)) => return Err(e),
        Err(e) => return Err(AppError::Internal(e.to_string())),
    }
    plans.forget_observation(&preview_id).await?;
    super::refresh_resolver_doc_from_log(deps.did_resolver, &did, full_log, "reconciler").await;
    Ok(Reconciled::Completed {
        version_id: entry.version_id.clone(),
    })
}

/// Why a plan may not be discarded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DiscardRefusal {
    #[error("no plan `{0}` is held")]
    NotFound(String),
    #[error(
        "plan `{0}` is not a change being applied to an existing identity; the plan sweep \
         sets aside every other plan when it lapses"
    )]
    NotStalled(String),
    #[error(
        "plan `{0}` was claimed {1} seconds ago and an apply may still be running; wait for \
         the apply lease ({APPLY_LEASE_SECS} seconds) to pass"
    )]
    WithinLease(String, i64),
    #[error(
        "the plan's entry {0} is in the identity's history; start the VTA and the reconciler \
         completes it. It is never discarded"
    )]
    EntryCommitted(String),
    #[error(
        "the identity is at {0}, neither the plan's base nor its entry; reconcile its log \
         before anything else"
    )]
    Diverged(String),
    #[error("the identity is no longer held here")]
    IdentityMissing,
    #[error(
        "there is no evidence the host does not serve the entry: {0}. Start the VTA and let \
         the reconciler read the host; discard once it has recorded the host serving the base \
         version at least {DISCARD_QUIESCENCE_SECS} seconds after the last publish attempt"
    )]
    NoHostEvidence(String),
}

/// Whether `plan` may be discarded at `now`, given the identity's local head
/// and what the reconciler recorded of its host (see the module docs). Pure.
pub fn discardable(
    plan: &Plan,
    head: Option<&IdentityHead>,
    obs: &Observation,
    now: i64,
) -> Result<(), DiscardRefusal> {
    let id = plan.preview_id.clone();
    let PlanState::Applying { since } = plan.state else {
        return Err(DiscardRefusal::NotStalled(id));
    };
    if !matches!(plan.subject, PlanSubject::Identity { .. }) {
        return Err(DiscardRefusal::NotStalled(id));
    }
    let age = now.saturating_sub(since);
    if age < APPLY_LEASE_SECS {
        return Err(DiscardRefusal::WithinLease(id, age));
    }
    let Some(prepared) = &plan.prepared else {
        // Nothing was signed: nothing can have been published.
        return Ok(());
    };
    let entry: PreparedEntry = serde_json::from_value(prepared.clone()).map_err(|e| {
        DiscardRefusal::NoHostEvidence(format!("the held entry is unreadable: {e}"))
    })?;
    let head = head.ok_or(DiscardRefusal::IdentityMissing)?;
    if head.version_id == entry.version_id {
        return Err(DiscardRefusal::EntryCommitted(entry.version_id));
    }
    if head.version_id != entry.base_version_id {
        return Err(DiscardRefusal::Diverged(head.version_id.clone()));
    }
    if head.record.server_id == "serverless" {
        return Ok(());
    }
    let (Some(served), Some(read_at)) = (&obs.host_version_id, obs.host_read_at) else {
        return Err(DiscardRefusal::NoHostEvidence(
            "no read of the host is recorded".into(),
        ));
    };
    if served == &entry.version_id {
        return Err(DiscardRefusal::EntryCommitted(entry.version_id));
    }
    if served != &entry.base_version_id {
        return Err(DiscardRefusal::Diverged(format!("host:{served}")));
    }
    let after = obs.last_publish_at.unwrap_or(i64::MIN);
    if read_at < after.saturating_add(DISCARD_QUIESCENCE_SECS) {
        return Err(DiscardRefusal::NoHostEvidence(format!(
            "the last read of the host serving the base version was {}s after the last \
             publish attempt",
            read_at.saturating_sub(after)
        )));
    }
    Ok(())
}

/// What [`discard`] could not do.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiscardError {
    #[error(transparent)]
    Refused(#[from] DiscardRefusal),
    #[error(transparent)]
    App(#[from] AppError),
}

/// The keyspaces [`discard`] reaches.
pub struct DiscardStores<'a> {
    pub plans_ks: &'a KeyspaceHandle,
    pub webvh_ks: &'a KeyspaceHandle,
    pub keys_ks: &'a KeyspaceHandle,
    pub audit: &'a vta_audit::SharedAuditSink,
}

/// Discard the stalled plan `preview_id` — the operator escape (see the
/// module docs). `actor` and `reason` are recorded. Returns the plan as
/// discarded.
pub async fn discard(
    stores: &DiscardStores<'_>,
    preview_id: &str,
    actor: &str,
    reason: &str,
    now: i64,
) -> Result<Plan, DiscardError> {
    let plans = PlanStore::new(stores.plans_ks);
    let plan = plans
        .get(preview_id)
        .await?
        .ok_or_else(|| DiscardRefusal::NotFound(preview_id.to_string()))?;
    let PlanSubject::Identity { did } = &plan.subject else {
        return Err(DiscardRefusal::NotStalled(preview_id.to_string()).into());
    };
    let did = did.clone();
    let head = read_head(stores.webvh_ks, &did).await?;
    let obs = plans.observation(preview_id).await?;
    if let Err(refusal) = discardable(&plan, head.as_ref(), &obs, now) {
        vta_audit::record_with_detail_best_effort(
            stores.audit,
            DISCARD_ACTION,
            actor,
            Some(&did),
            "denied",
            Some("cli"),
            None,
            Some(&format!("previewId={preview_id} refused: {refusal}")),
        )
        .await;
        return Err(refusal.into());
    }
    let entry_version = plan
        .prepared
        .as_ref()
        .and_then(|p| p.get("versionId"))
        .and_then(|v| v.as_str())
        .unwrap_or("none")
        .to_string();
    // One compare-and-set: aborted, its entry forgotten. From here it is an
    // ordinary set-aside plan, which the sweep reaps if this stops.
    let (discarded, before) = plans
        .discard(&plan, now)
        .await?
        .ok_or_else(|| DiscardRefusal::NotStalled(preview_id.to_string()))?;
    if let Err(e) = vta_audit::record_with_detail(
        stores.audit,
        DISCARD_ACTION,
        actor,
        Some(&did),
        "success",
        Some("cli"),
        None,
        Some(&format!(
            "previewId={preview_id} entry={entry_version} base={} caller={} \
             publishAttempts={} hostVersionId={} reason={reason}",
            plan.base_version_id.as_deref().unwrap_or(""),
            plan.caller,
            obs.publish_attempts,
            obs.host_version_id.as_deref().unwrap_or("none"),
        )),
    )
    .await
    {
        // Unaudited, it does not happen: put the plan back as it was.
        plans.restore(&discarded, &before).await?;
        return Err(AppError::Internal(format!(
            "the discard of {preview_id} was undone: its audit row could not be written ({e})"
        ))
        .into());
    }
    error!(
        security_alert = true,
        did = %did,
        preview_id,
        entry = %entry_version,
        actor,
        "a stalled key-role change was discarded by an operator"
    );
    crate::operations::key_custody::destroy_pending_role_keys(
        stores.keys_ks,
        stores.audit,
        &discarded,
    )
    .await?;
    plans.reap_aborted(preview_id).await?;
    plans.forget_observation(preview_id).await?;
    Ok(discarded)
}
