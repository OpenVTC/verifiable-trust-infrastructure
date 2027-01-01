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
//! [`PASS_EVERY`] — and, after it, retires the predecessors whose rotation
//! asked for `autoRetire` and whose overlap has ended
//! (`super::key_roles_auto_retire`). It takes over each identity plan claimed longer ago than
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
//! | yes | the base | the base | publish the same full log again while fewer than [`REPUBLISH_ATTEMPTS`] attempts are recorded; confirmed → commit and activate |
//! | yes | the base | no answer, and the identity's public log is the base with the entry on top | commit and activate |
//! | yes | the base | no answer otherwise | wait; nothing known |
//! | yes | past the base, onto another entry | — | superseded once the host is read serving exactly the local log; otherwise left |
//! | yes | neither (behind the base, or the base missing) | — | the host is read and recorded; left, `security_alert` |
//! | unreadable | — | — | the host is read and recorded; left, `security_alert` |
//!
//! One entry is never published here: one an offline command signed for the
//! mediator this VTA connects through (`super::offline_key_change`). It is kept
//! and warned of, at each start and daily, until the command is run again. If
//! the host serves it after all, it is committed as any other.
//!
//! Each host read and each publish attempt is recorded beside the plan
//! ([`Observation`], `obs:<previewId>` in `dids_plans`), the attempt
//! **before** it is sent, so a crash after the send still counts it. Every
//! time is read from the clock when it is stamped, never once per pass: a
//! pass may wait on several hosts. The cap bounds only the reconciler's own
//! sends: the caller's resend publishes too, and records its attempt, which
//! moves the evidence window on. A plan stuck past its attempts, or diverged,
//! alerts and is audited once, then at most every [`REALERT_SECS`].
//!
//! ## The operator escape (offline, `vta key-roles plans discard`)
//!
//! When the reconciler cannot finish a change — the host keeps serving the
//! base version and refusing the entry, or one of the stuck states below — an
//! operator, with the VTA stopped, may set the plan aside through [`discard`]
//! (`key_roles_cli`). It never discards a plan whose entry the identity's
//! history holds. For a plan holding a signed entry, [`discardable`] requires:
//!
//! - the entry is not committed here (not the local head, nor anywhere in the
//!   local log);
//! - self-published: nothing more — a self-published entry leaves the VTA only
//!   in the reply to the request that committed it;
//! - hosted: a recorded publish attempt, and a recorded read of the host
//!   serving a version other than the entry — the **base**, or any other —
//!   taken at least [`DISCARD_QUIESCENCE_SECS`] after it. An entry signed
//!   before attempts were recorded has none, and is refused.
//!
//! A plan whose identity this VTA no longer holds is discarded only with an
//! explicit `--identity-missing`, audited: there is no identity to fork.
//!
//! Each stuck state has this exit, on this evidence (#3240):
//!
//! | state | what [`discardable`] needs, hosted |
//! |---|---|
//! | the host serves a version that is neither the base nor the entry | a read of the host serving anything but the entry, [`DISCARD_QUIESCENCE_SECS`] after the last attempt |
//! | the local head is behind the base, or the base is missing | the same; the reconciler records the read |
//! | the held entry is unreadable | a read of the host serving exactly the local head's version, [`DISCARD_QUIESCENCE_SECS`] after the last attempt; the reconciler records it |
//!
//! Self-published, none of them needs more than the plan being out of its
//! lease. A plan whose entry the local log holds is never discarded.
//!
//! ## A revocation for compromise (VTI-KEY-182)
//!
//! A revocation for compromise is never blocked by a pending change, which it
//! supersedes. Every other plan in flight for the identity is set aside,
//! whatever role it changes: the identity has one linear log, so any of them
//! holds the version the revocation needs. That is broader than VTI-KEY-182's
//! "a change to the same role", which it implies; it is this implementation's
//! choice, not the requirement's.
//!
//! The revocation's apply, once approved and under the identity's update
//! lock, works in two halves (#3242 review):
//!
//! 1. **Before it signs**, after its own head checks,
//!    [`prepare_for_compromise`] runs every check that can refuse it past the
//!    plans, changing nothing: a plan whose entry is in the local log but not
//!    at its head refuses it (that entry is committed here, and is never set
//!    aside); a plan whose base the local log no longer holds (a restore,
//!    say) refuses it unless the host is read serving exactly the local log,
//!    since the log may be behind its published history. A plan whose entry
//!    is the local head is completed, as the reconciler would complete it.
//! 2. **Once its entry is signed** and matches what was approved,
//!    [`set_aside_for_compromise`] quarantines every other plan in flight as a
//!    discard would — entry and keys kept, audited `did.keys.discard` with
//!    `reason=compromiseRevocation`, `security_alert` — all or nothing. Its
//!    checks are made again, locally: the host is read only in the first half
//!    ([`CompromiseClearance`]), so a transient host failure never refuses a
//!    revocation whose signature is spent. If any plan cannot be set aside,
//!    or the entry is then not held, [`undo_set_aside`] puts every plan back,
//!    exactly and audited.
//!
//! A revocation refused before its entry is held therefore sets nothing aside.
//! One refused after (the host refusing the published entry) leaves the plans
//! set aside, by design: its entry is held and resumed (R2.1).
//!
//! Each plan is marked as set aside for the revocation (`aside:`,
//! [`PlanStore::quarantine_aside`]) until its entry is held, the mark dropped
//! in the same write ([`PlanStore::set_prepared_past`]). A plan the undo
//! cannot put back (a storage error) keeps its mark, so it is never judged by
//! the quarantine rules: its keys are never destroyed, and each pass of the
//! reconciler tries to put it back ([`Reconciled::Restored`]), alerting
//! while it cannot. A crash between the set-aside and holding the entry leaves
//! the same marks, with the same result.
//!
//! The quarantine rules below then decide the keys of the plans a held
//! revocation set aside. No evidence of the host is needed: nothing is
//! destroyed, and nothing the identity's history holds is set aside.
//!
//! This does not make a second signed entry impossible: a stuck plan whose
//! base is the head holds an entry at the version the revocation signs, with
//! the same revealed update key. This VTA commits locally only what the host
//! takes, but if the stuck entry was ever served, only the host's refusal of a
//! log that does not extend its own keeps both from being published.
//!
//! ## Quarantine, not destruction (R1.1)
//!
//! A send that failed may still land later. So a discard does not destroy the
//! plan's keys: it moves the plan, entry and keys intact, to `quarantine:`
//! ([`PlanStore::quarantine`]) in one compare-and-set, audits it
//! `did.keys.discard` with each pending key's derivation path (never key
//! material), and raises a `security_alert`. A quarantined plan holds the
//! identity against nothing — the identity can change again — and its keys are
//! never signed with or activated while quarantined. Each pass then judges
//! every quarantined plan ([`settle_quarantined`]) as it is under the
//! identity's update lock, read again there (never the copy listed before
//! it), and, unless it is marked `aside:` (above):
//!
//! - the host serves its entry after all — it landed late — and the local head
//!   is still the base: **adopted**, back to a claimed plan holding its entry,
//!   which the same pass commits and activates. The identity is never left
//!   committed to a successor nobody holds;
//! - the identity's local head moved past the base to a different entry —
//!   which, hosted, is committed only once the host confirmed it, so the host
//!   took another entry at that version and the quarantined one can never be
//!   served — and, hosted, the host is read serving exactly the local log:
//!   **superseded**, its keys destroyed through `key_custody` and the row
//!   dropped. Keys a log the host serves commits to are never destroyed: a
//!   host serving any other log, or none, keeps them (#3240);
//! - the identity is no longer held: its keys destroyed;
//! - otherwise: kept.

use std::time::Duration;

use serde_json::Value;
use tracing::{error, info, warn};
use vta_key_roles::plan::{Plan, PlanState, PlanSubject};
use vta_key_roles::role_keys::PendingMaterial;

use super::concurrency::DID_UPDATE_LOCKS;
use super::key_role_append::{
    AppendDeps, IdentityHead, PreparedEntry, commit_local, host_head, publish, read_head,
    served_log, with_newline,
};
use super::key_roles::APPLY_LEASE_SECS;
use crate::error::AppError;
use crate::operations::dids::plans::{ClaimedPlan, PlanStore};
use crate::operations::dids::role_keys::ActivateError;
use crate::store::KeyspaceHandle;

pub use crate::operations::dids::plans::Observation;

/// How long after start the first pass runs.
const FIRST_PASS_DELAY: Duration = Duration::from_secs(30);

/// How often the reconciler looks for stalled changes.
pub const PASS_EVERY: Duration = Duration::from_secs(60);

/// How many publish attempts may be recorded — the applying request's
/// included — before the reconciler stops sending a held entry. A caller's
/// resend still publishes (and records its attempt).
pub const REPUBLISH_ATTEMPTS: u32 = 5;

/// How long after the last publish attempt a read of the host serving a
/// version other than the entry counts as evidence the entry did not land
/// (R1.1).
pub const DISCARD_QUIESCENCE_SECS: i64 = 600;

/// How long past the apply lease a claimed creation is left before the
/// reconciler judges it abandoned: as long as the discard's quiescence, so a
/// publish its request sent has long since landed or not (R1.1).
pub const CREATION_GRACE_SECS: i64 = DISCARD_QUIESCENCE_SECS;

/// How long a stuck or diverged plan stays quiet after an alert.
pub const REALERT_SECS: i64 = 86_400;

/// The audit action of a reconciled change.
pub const RECONCILE_ACTION: &str = "did.keys.reconcile";

/// The audit action of a discarded change (CONVENTIONS §12).
pub const DISCARD_ACTION: &str = "did.keys.discard";

const ACTOR: &str = "system:dids-plan-reconciler";

/// The clock every stamp is read from: Unix seconds.
pub type Clock<'a> = &'a (dyn Fn() -> i64 + Send + Sync);

fn system_clock() -> i64 {
    crate::clock::now_secs()
}

/// What the reconciler did with one stalled or quarantined plan.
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
    /// An offline command signed its entry, and only that command publishes it
    /// (`offline_key_change`): kept, its keys as the plan holds them.
    ForOperator {
        /// What the host last served, when it answered.
        host_version_id: Option<String>,
    },
    /// The identity's local or hosted head is neither the plan's base nor its
    /// entry: left for an operator, with a `security_alert`.
    Diverged { head: String },
    /// The plan's held entry cannot be read by this build: left with its keys
    /// for an operator, with a `security_alert` — and, hosted, what the host
    /// serves recorded, the evidence [`discardable`] needs (#3240).
    Unreadable {
        /// What the host served, when it answered.
        host_version_id: Option<String>,
    },
    /// A quarantined plan whose entry its host serves after all: adopted and
    /// completed.
    Adopted { version_id: String },
    /// A quarantined plan the identity has moved past, or a claimed one whose
    /// identity moved past its base onto another entry: its keys destroyed.
    Superseded {
        /// The version the plan's entry followed (`none` if it signed none).
        base: String,
        /// The plan's own entry (`none` if it signed none).
        entry: String,
        /// The identity's local head when it was superseded (`absent` when
        /// the identity is no longer held).
        head: String,
    },
    /// An upgrade that stopped after signing its entry, before holding it:
    /// the level-1 update key's one admission is spent (its `raised:` marker
    /// names the plan), so its request could only be refused again. Set
    /// aside, as a raise whose signature is spent is (#3241). The marks of a
    /// `previousKeys: revoke` raise are kept, and outlive the plan: nothing
    /// lifts a compromise plan's marks automatically (#3283 review, S1).
    SetAside,
    /// A plan set aside for a revocation for compromise that did not go
    /// ahead, which could not be put back then: put back now, as it was
    /// (#3242 re-review).
    Restored {
        /// The revocation it was set aside for.
        superseded_by: String,
    },
    /// A creation whose request stopped and was never sent again, found
    /// unpublished past the lease and [`CREATION_GRACE_SECS`]: set aside, so
    /// the sweep destroys its pending keys (#3378 review, S2).
    Abandoned,
    /// A creation whose entry its host serves and whose DID was never
    /// committed here: left claimed with its keys, reported for an operator,
    /// never dropped. The same request sent again commits it.
    Published { version_id: String },
}

impl Reconciled {
    fn audit_result(&self) -> &'static str {
        match self {
            Self::Released
            | Self::Completed { .. }
            | Self::Adopted { .. }
            | Self::Superseded { .. }
            | Self::Restored { .. }
            | Self::Abandoned => "success",
            Self::Waiting { .. } | Self::ForOperator { .. } => "pending",
            Self::Diverged { .. }
            | Self::Unreadable { .. }
            | Self::SetAside
            | Self::Published { .. } => "failure",
        }
    }

    fn detail(&self) -> String {
        match self {
            Self::Released => "outcome=released".into(),
            Self::Abandoned => "outcome=abandoned reason=creationUnpublished".into(),
            Self::Published { version_id } => {
                format!("outcome=published reason=creationUncommitted versionId={version_id}")
            }
            Self::SetAside => "outcome=setAside reason=raiseSignatureSpent".into(),
            Self::Completed { version_id } => format!("outcome=completed versionId={version_id}"),
            Self::Waiting {
                host_version_id,
                attempts,
            } => format!(
                "outcome=waiting hostVersionId={} publishAttempts={attempts}",
                host_version_id.as_deref().unwrap_or("unknown")
            ),
            Self::ForOperator { host_version_id } => format!(
                "outcome=waiting reason=offlineCommand hostVersionId={}",
                host_version_id.as_deref().unwrap_or("unknown")
            ),
            Self::Diverged { head } => format!("outcome=diverged head={head}"),
            Self::Unreadable { host_version_id } => format!(
                "outcome=unreadable hostVersionId={}",
                host_version_id.as_deref().unwrap_or("unknown")
            ),
            Self::Adopted { version_id } => format!("outcome=adopted versionId={version_id}"),
            Self::Superseded { base, entry, head } => {
                format!("outcome=superseded base={base} entry={entry} head={head}")
            }
            Self::Restored { superseded_by } => {
                format!("outcome=restored reason=compromiseRevocation supersededBy={superseded_by}")
            }
        }
    }

    /// Whether the plan is stuck where only an operator moves it on.
    fn is_stuck(&self) -> bool {
        match self {
            Self::Diverged { .. }
            | Self::Unreadable { .. }
            | Self::Published { .. }
            | Self::ForOperator { .. } => true,
            Self::Waiting { attempts, .. } => *attempts >= REPUBLISH_ATTEMPTS,
            _ => false,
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
        if let Some(resolver) = state.did_resolver.as_ref() {
            let config = state.config.read().await.clone();
            let deps = AppendDeps::from_app_state(&state, &config, resolver);
            super::offline_key_change::warn_of_waiting(deps.plans_ks).await;
        }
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
            pass(&state, resolver).await;
        }
    })
}

/// One pass: every step the store says is owed, each whatever became of the one
/// before.
pub(crate) async fn pass(
    state: &crate::server::AppState,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
) {
    // A snapshot: the pass may publish over the network, and the
    // configuration lock is not held across that.
    let config = state.config.read().await.clone();
    let deps = AppendDeps::from_app_state(state, &config, resolver);
    // Key-role provisionings' admin rollovers owed after their answer
    // was recorded: a failed one retried, one nobody attempted
    // performed after its grace (#3387 review, S1, L1).
    let provisioning =
        crate::operations::provision_integration::ProvisionIntegrationDeps::from(state);
    if let Err(e) = crate::operations::provision_integration::rollover::settle_pending(
        &provisioning,
        system_clock(),
    )
    .await
    {
        warn!(error = %e, "the owed admin rollovers could not be read this pass");
    }
    match reconcile_stalled(&deps, &system_clock).await {
        Ok(done) => {
            // A completed change may have revoked or retired a key a
            // collected session holds (#3279 review, L7).
            if done.iter().any(|(_, r)| {
                matches!(r, Reconciled::Completed { .. } | Reconciled::Adopted { .. })
            }) {
                state.collection.kick();
            }
        }
        Err(e) => {
            warn!(error = %e, "the key-role change reconciler could not read the plans")
        }
    }
    // Then the services that hold a key revoked for compromise are told,
    // where the request that revoked it, or an earlier pass, did not
    // get to it. Before the rotations: a revocation ends those of its
    // key.
    crate::trust_tasks::held_changes::tell_revoked(state).await;
    // Then the rotations delivered to the services that hold the keys
    // (CONVENTIONS §22.3): what their answers and the clock allow.
    match super::key_roles_held::run(state, &deps).await {
        Ok(done) => {
            use super::key_roles_held::Step;
            if done
                .iter()
                .any(|(_, s)| matches!(s, Step::Published { .. }))
            {
                state.collection.kick();
            }
            if done.iter().any(|(_, s)| matches!(s, Step::Asked(_))) {
                crate::trust_tasks::held_changes::send_due(state).await;
            }
        }
        Err(e) => {
            warn!(error = %e, "the key changes services were told of could not be read")
        }
    }
    // Then the predecessors whose overlap has ended (CONVENTIONS
    // §10.2 phase 4): after the stalled plans are settled, so one an
    // earlier pass left half-applied is finished before another is
    // planned (`key_roles_auto_retire`).
    match super::key_roles_auto_retire::auto_retire_due(state, &deps).await {
        Ok(done) => {
            if done.iter().any(|(_, r)| {
                matches!(r, super::key_roles_auto_retire::AutoRetired::Applied { .. })
            }) {
                // A collected session of the identity drops the key.
                state.collection.kick();
            }
        }
        Err(e) => warn!(error = %e, "the scheduled retirements could not be read"),
    }
}

/// The audit action of a pending retirement resolved without its plan.
pub const MARK_RESOLVED_ACTION: &str = "did.keys.retirementResolved";

/// The audit action of a key a release withholds because of a pending
/// retirement whose plan is gone.
pub const MARK_KEPT_ACTION: &str = "did.keys.retirementKept";

/// What became of a pending retirement whose plan is gone
/// ([`resolve_orphaned_marks`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkResolution {
    /// The identity's document no longer lists the key: its record is
    /// retired.
    Retired,
    /// The identity's local document still lists the key: the mark stays,
    /// refusing the key, and is alerted. Nothing the VTA can read tells
    /// whether the entry removing it is out — a restored head may predate
    /// it, and a host (or wherever a self-published log was put) may hold it
    /// and serve the older log — so only an operator lifts it, audited (`vta
    /// key-roles marks lift`).
    Kept,
}

/// Whether the kept orphan `key_id` of `preview_id` has not been alerted yet
/// in this process; records that it now has.
fn first_kept_alert(key_id: &str, preview_id: &str) -> bool {
    static ALERTED: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashSet<(String, String)>>,
    > = std::sync::LazyLock::new(Default::default);
    ALERTED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert((key_id.to_string(), preview_id.to_string()))
}

/// Resolve every pending retirement (`role_keys::RETIRE_PENDING_PREFIX`)
/// whose plan no longer exists — brought back by a restore without its plan
/// (`keys` is backed up, `dids_plans` is not), or left by a crash between two
/// writes. Under the identity's update lock, the plan is read again, and:
///
/// - if the identity's document no longer lists the key, or the identity is
///   gone, its record is retired — the key was removed, and a removed key is
///   used for nothing (VTI-KEY-125);
/// - if the document lists it, the mark is **never lifted automatically**,
///   hosted or self-published: the plan that marked it may have published an
///   entry removing the key that a restored head predates, and a host can
///   hold that entry while serving exactly the older log, then publish it
///   later, validly signed (#3252 review). The mark is kept and alerted
///   ([`MarkResolution::Kept`]); the decision is the operator's, through the
///   audited `vta key-roles marks lift`.
///
/// "Lists" means a verification method with the key's own id, or one of the
/// same material whose own record no role binding holds (a level-1 method
/// beside its named record). After a `keep` raise the material is listed
/// under the role's id, held by its binding: the named record is then a
/// second record of the role's key, and is retired (VTI-KEY-071).
///
/// A record outside the identity — another context's, an import, another
/// identity's role key — is marked only by a revocation for compromise of its
/// material, and is never listed in the identity's document: its orphaned
/// mark revokes it, as the revocation's activation would have, audited
/// `did.keys.revoke` naming its context and the identity it serves (#3279
/// re-review, R2, R5).
///
/// A mark several plans hold is resolved one claim at a time (R7): the first
/// whose plan is gone, the others left standing. A claim is spent
/// compare-and-set against the plan it names, so a claim a later plan wrote
/// meanwhile is never spent for this one. A retirement is
/// audited [`MARK_RESOLVED_ACTION`]; every resolution is logged with
/// `security_alert`. A mark this build cannot read is left, refusing its key,
/// and alerted.
pub async fn resolve_orphaned_marks(
    deps: &AppendDeps<'_>,
    actor: &str,
) -> Result<Vec<(String, MarkResolution)>, AppError> {
    use crate::operations::dids::role_keys::{
        binding, material, pending_retirements, resolve_mark,
    };
    let keys_ks = deps.keys_ks;
    let plans = PlanStore::new(deps.plans_ks);
    let mut out = Vec::new();
    for (key_id, mark) in pending_retirements(keys_ks).await? {
        let Some(mark) = mark else {
            error!(security_alert = true, key_id = %key_id,
                "a pending retirement cannot be read; its key stays refused until an operator \
                 lifts it (vta key-roles marks lift)");
            continue;
        };
        // A mark several plans hold (#3279 re-review, R7) is resolved one
        // claim at a time: the first whose plan is gone; the others stand.
        let mut orphan = None;
        for owner in mark.owners() {
            // A did:webs role-key rotation's claim is resolved by its staged
            // rotation (committed or discarded), never here: this reconciler
            // reads only did:webvh heads, and would retire a key whose
            // rotation the host refused (VTI-KEY-125).
            if owner
                .preview_id
                .starts_with(crate::operations::dids::role_keys::WEBS_ROLE_ROTATION_PREFIX)
            {
                continue;
            }
            if !plan_exists(&plans, &owner.preview_id).await? {
                orphan = Some(owner);
                break;
            }
        }
        let Some(mark) = orphan else {
            continue;
        };
        let _guard = DID_UPDATE_LOCKS.acquire(&mark.did).await;
        // Read again under the lock: an apply that held it may have brought
        // the plan back. The mark itself is checked by `resolve_mark`.
        if plan_exists(&plans, &mark.preview_id).await? {
            continue;
        }
        let record: Option<vta_sdk::keys::KeyRecord> =
            keys_ks.get(crate::keys::store_key(&key_id)).await?;
        let own_material = record.as_ref().and_then(|r| material(&r.public_key));
        let head = read_head(deps.webvh_ks, &mark.did).await?;
        let mut listed = false;
        if let Some(head) = &head {
            for vm in head.document["verificationMethod"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let id = vm["id"].as_str().unwrap_or_default();
                let full = if id.starts_with('#') {
                    format!("{}{id}", mark.did)
                } else {
                    id.to_string()
                };
                if full == key_id {
                    listed = true;
                    break;
                }
                let same_material = own_material.is_some()
                    && vm["publicKeyMultibase"].as_str().and_then(material) == own_material;
                if same_material && binding(keys_ks, &full).await?.is_none() {
                    listed = true;
                    break;
                }
            }
        }
        if listed {
            // Alerted once per mark and process, then a warning each pass: a
            // lapsed revocation for compromise leaves such a mark as its
            // expected state until an operator acts (#3283 re-review, N1).
            if first_kept_alert(&key_id, &mark.preview_id) {
                error!(
                    security_alert = true,
                    key_id = %key_id,
                    did = %mark.did,
                    preview_id = %mark.preview_id,
                    "a pending retirement whose plan is gone is kept: the identity still lists \
                     the key locally, but the entry removing it may already be out, so the key \
                     stays refused until an operator lifts it (vta key-roles marks lift)"
                );
            } else {
                warn!(
                    key_id = %key_id,
                    did = %mark.did,
                    preview_id = %mark.preview_id,
                    "a pending retirement whose plan is gone is still kept (alerted earlier)"
                );
            }
            out.push((key_id, MarkResolution::Kept));
            continue;
        }
        if !resolve_mark(keys_ks, &key_id, &mark.preview_id, true).await? {
            continue;
        }
        let detail = format!(
            "previewId={} did={} resolution=retired (the document no longer lists the key)",
            mark.preview_id, mark.did,
        );
        warn!(security_alert = true, key_id = %key_id, detail = %detail,
            "a pending retirement whose plan is gone was resolved");
        vta_audit::record_with_detail_best_effort(
            deps.audit,
            MARK_RESOLVED_ACTION,
            actor,
            Some(&key_id),
            "success",
            None,
            None,
            Some(&detail),
        )
        .await;
        // A record outside the identity is marked only by a revocation for
        // compromise of its material (`vta/dids/keys/revoke`; a routine change
        // is refused by it), so it is revoked here as that revocation would
        // have revoked it, and audited as such (#3279 re-review, R2, R5).
        if let Some(record) = record.filter(|r| r.status == vta_sdk::keys::KeyStatus::Active)
            && !binding(keys_ks, &key_id)
                .await?
                .is_some_and(|b| b.did == mark.did)
        {
            crate::operations::dids::role_keys::audit_compromised_revoked(
                keys_ks,
                deps.audit,
                actor,
                None,
                &mark.did,
                &mark.preview_id,
                &[record],
            )
            .await;
        }
        out.push((key_id, MarkResolution::Retired));
    }
    Ok(out)
}

async fn plan_exists(plans: &PlanStore<'_>, preview_id: &str) -> Result<bool, AppError> {
    Ok(
        plans.get(preview_id).await?.is_some()
            || plans.get_quarantined(preview_id).await?.is_some(),
    )
}

/// One pass: resolve the pending retirements whose plans are gone, settle
/// every quarantined plan, then every identity plan claimed longer ago than
/// the apply lease.
pub async fn reconcile_stalled(
    deps: &AppendDeps<'_>,
    clock: Clock<'_>,
) -> Result<Vec<(String, Reconciled)>, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let mut out = Vec::new();
    if let Err(e) = resolve_orphaned_marks(deps, ACTOR).await {
        warn!(error = %e, "pending retirements without a plan could not be resolved this pass");
    }
    for plan in plans.quarantined().await? {
        match settle_quarantined(deps, &plan, clock).await {
            Ok(Some(r)) => out.push((plan.preview_id.clone(), r)),
            Ok(None) => {}
            Err(e) => warn!(
                preview_id = %plan.preview_id,
                error = %e,
                "a quarantined key-role change could not be judged this pass"
            ),
        }
    }
    // Creations handed back or set aside after a publish was attempted: the
    // plan sweep keeps their keys until their host is read (#3387 review, L2).
    for plan in plans.awaiting_host_evidence(clock()).await? {
        match reconcile_released_creation(deps, &plan, clock).await {
            Ok(Some(r)) => out.push((plan.preview_id.clone(), r)),
            Ok(None) => {}
            Err(e) => warn!(
                preview_id = %plan.preview_id,
                error = %e,
                "a lapsed key-role creation could not be reconciled this pass"
            ),
        }
    }
    for plan in plans.stalled(clock(), APPLY_LEASE_SECS).await? {
        if matches!(plan.subject, PlanSubject::Creation { .. }) {
            match reconcile_creation(deps, &plan.preview_id, clock).await {
                Ok(Some(r)) => out.push((plan.preview_id, r)),
                Ok(None) => {}
                Err(e) => warn!(
                    preview_id = %plan.preview_id,
                    error = %e,
                    "a stalled key-role creation could not be reconciled this pass"
                ),
            }
            continue;
        }
        // A held raise of this VTA's own identity is settled by `own_raise`,
        // which switches the running VTA to its keys as it commits: a commit
        // here would leave it signing with the retired level-1 keys.
        if super::own_raise::is_held_own_raise(deps, &plan).await {
            continue;
        }
        match reconcile_one(deps, &plan.preview_id, clock).await {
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
    clock: Clock<'_>,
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
    let Some(claimed) = plans
        .take_over(preview_id, clock(), APPLY_LEASE_SECS)
        .await?
    else {
        return Ok(None);
    };
    let outcome = settle(deps, &plans, claimed, &did, clock).await?;
    report(deps, &plans, preview_id, &did, &outcome, clock).await;
    Ok(Some(outcome))
}

/// Settle the stalled creation plan `preview_id` (#3378 review, S2), once it
/// has been claimed for [`APPLY_LEASE_SECS`] + [`CREATION_GRACE_SECS`] — long
/// past any publish its request sent, so a host read is evidence (R1.1).
/// `None` when it is not (yet) stalled that long, or someone else holds it.
///
/// | DID record here | published | what it does |
/// |---|---|---|
/// | yes | (it committed only after publishing) | finish the commit: keys activated, plan spent |
/// | no | self-published: the entry leaves only in the answer to the request that commits it | set aside; the sweep destroys its keys |
/// | no | the host names no head and its public log URL answers not-found, on two reads at least [`CREATION_GRACE_SECS`] apart | set aside; the sweep destroys its keys |
/// | no | the host serves its entry (its head, or its public log) | left claimed with its keys, alerted and audited; the request sent again commits it |
/// | no | the host serves something else | left, alerted |
/// | no | no answer, no head and nothing readable, or one empty read so far | wait |
///
/// A host's missing head is never read as nothing published: `logSummary`
/// and `latestVersionId` are optional in `did/info/0.1`, and a host may omit
/// them while it serves the log (#3387 review, M1). Keys go only on positive
/// evidence of absence ([`judge_creation`]).
///
/// A creation never holds an identity against anything (no identity exists
/// until it commits), so nothing here signs or publishes.
pub async fn reconcile_creation(
    deps: &AppendDeps<'_>,
    preview_id: &str,
    clock: Clock<'_>,
) -> Result<Option<Reconciled>, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let Some(plan) = plans.get(preview_id).await? else {
        return Ok(None);
    };
    match plan.state {
        PlanState::Applying { since }
            if clock().saturating_sub(since) >= APPLY_LEASE_SECS + CREATION_GRACE_SECS => {}
        _ => return Ok(None),
    }
    let target = super::key_roles::creation_target(&plan);
    let Some(claimed) = plans
        .take_over(preview_id, clock(), APPLY_LEASE_SECS)
        .await?
    else {
        return Ok(None);
    };
    let Some(target) = target else {
        warn!(preview_id, "a stalled creation plan's entry cannot be read");
        let outcome = Reconciled::Unreadable {
            host_version_id: None,
        };
        report(deps, &plans, preview_id, "unknown", &outcome, clock).await;
        return Ok(Some(outcome));
    };
    let outcome = if crate::webvh_store::get_did(deps.webvh_ks, &target.did)
        .await?
        .is_some()
    {
        // The commit stopped after writing the record: published, finish it.
        let log_entry = super::key_roles::finish_creation(
            deps.webvh_ks,
            deps.contexts_ks,
            deps.audit,
            deps.keys_ks,
            &plans,
            claimed,
        )
        .await?;
        plans.forget_observation(preview_id).await?;
        super::refresh_resolver_doc_from_log(
            deps.did_resolver,
            &target.did,
            &log_entry,
            "reconciler",
        )
        .await;
        Reconciled::Completed {
            version_id: target.version_id.clone(),
        }
    } else {
        let verdict = match &target.host {
            // Self-published: the entry leaves the VTA only in the answer to
            // the request that commits it, and nothing committed it.
            None => CreationVerdict::Unpublished,
            Some(h) => {
                let read = super::key_role_append::slot_reading_at(
                    deps,
                    &h.server_id,
                    &h.path_label,
                    h.domain.as_deref(),
                    &target.did,
                )
                .await;
                judge_creation(&plans, preview_id, read, &target.version_id, clock()).await?
            }
        };
        match verdict {
            CreationVerdict::Unpublished => {
                if !plans.set_aside(claimed, clock()).await? {
                    return Err(AppError::Conflict(format!(
                        "the stalled creation {preview_id} changed before it was set aside"
                    )));
                }
                plans.forget_observation(preview_id).await?;
                warn!(
                    did = %target.did,
                    preview_id,
                    "an abandoned key-role creation was never published; it is set aside and \
                     its pending keys go with the next plan sweep"
                );
                Reconciled::Abandoned
            }
            CreationVerdict::Published(v) => Reconciled::Published { version_id: v },
            CreationVerdict::Diverged(v) => Reconciled::Diverged {
                head: format!("host:{v}"),
            },
            // Nothing is known yet: the claim, and the keys, stay.
            CreationVerdict::Waiting => Reconciled::Waiting {
                host_version_id: None,
                attempts: plans.observation(preview_id).await?.publish_attempts,
            },
        }
    };
    report(deps, &plans, preview_id, &target.did, &outcome, clock).await;
    Ok(Some(outcome))
}

/// What a creation's slot was read as ([`slot_evidence`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SlotEvidence {
    /// No head named, and both the public log URL the host names and the
    /// DID's own resolution URL answered not-found.
    Absent,
    /// Nothing can be told: no answer, or no head and no log to read.
    Unknown,
    /// The host serves the creation's entry: its head, or its public log
    /// holding the entry's `versionId`.
    Serves(String),
    /// The host serves another version.
    Other(String),
}

/// Judge one read of a creation's slot by the evidence rule (#3387 review,
/// M1). Only a host naming **no** head **and** both the public log URL its
/// record names and the DID's own resolution URL answering not-found is
/// [`SlotEvidence::Absent`] — the record's URL is the host's word, the
/// resolution URL is where resolvers read the DID (#3388 review, L1). A head
/// is the host's word that it holds a log; any log served at either URL is
/// read for the entry; an error, a missing URL, or a log that cannot be read
/// tell nothing. Pure.
pub fn slot_evidence(
    read: &Result<crate::webvh_host::SlotReading, AppError>,
    target_version: &str,
) -> SlotEvidence {
    let Ok(reading) = read else {
        return SlotEvidence::Unknown;
    };
    if let Some(head) = &reading.head {
        return if head == target_version {
            SlotEvidence::Serves(head.clone())
        } else {
            SlotEvidence::Other(head.clone())
        };
    }
    let served = served_evidence(&reading.served, target_version);
    let resolved = served_evidence(&reading.resolved, target_version);
    match (served, resolved) {
        (SlotEvidence::Absent, SlotEvidence::Absent) => SlotEvidence::Absent,
        // The entry served at either URL is served.
        (e @ SlotEvidence::Serves(_), _) | (_, e @ SlotEvidence::Serves(_)) => e,
        (e @ SlotEvidence::Other(_), _) | (_, e @ SlotEvidence::Other(_)) => e,
        _ => SlotEvidence::Unknown,
    }
}

/// What one URL's answer says of a slot: [`SlotEvidence::Absent`] for
/// not-found, else as [`slot_evidence`] reads a log. Pure.
fn served_evidence(served: &crate::webvh_host::ServedLog, target_version: &str) -> SlotEvidence {
    use crate::webvh_host::ServedLog;
    match served {
        ServedLog::NotFound => SlotEvidence::Absent,
        ServedLog::NoUrl => SlotEvidence::Unknown,
        ServedLog::Log(log) => match version_ids(log) {
            Some(ids) if ids.iter().any(|id| id == target_version) => {
                SlotEvidence::Serves(target_version.to_string())
            }
            Some(ids) => match ids.last() {
                Some(last) => SlotEvidence::Other(last.clone()),
                None => SlotEvidence::Unknown,
            },
            None => SlotEvidence::Unknown,
        },
    }
}

/// What [`judge_creation`] concluded of a creation's publication.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CreationVerdict {
    /// Confirmed unpublished: two empty reads at least
    /// [`CREATION_GRACE_SECS`] apart, nothing else read between them.
    Unpublished,
    /// Not known yet.
    Waiting,
    /// Its host serves its entry.
    Published(String),
    /// Its host serves another version.
    Diverged(String),
}

/// Judge `read`, one read of the creation `preview_id`'s slot at `now`, and
/// record it: an empty read through [`PlanStore::record_absent`] (confirmed
/// only by an earlier one at least [`CREATION_GRACE_SECS`] before), anything
/// else forgetting the empty reads, a served version recorded beside the plan
/// for the operator discard. Never [`CreationVerdict::Unpublished`] on one
/// read, on a missing head alone, or on an error (#3387 review, M1, L2).
pub async fn judge_creation(
    plans: &PlanStore<'_>,
    preview_id: &str,
    read: Result<crate::webvh_host::SlotReading, AppError>,
    target_version: &str,
    now: i64,
) -> Result<CreationVerdict, AppError> {
    if let Err(e) = &read {
        warn!(preview_id, error = %e, "a creation's host could not be read; nothing is concluded");
    }
    match slot_evidence(&read, target_version) {
        SlotEvidence::Absent => Ok(
            if plans
                .record_absent(preview_id, now, CREATION_GRACE_SECS)
                .await?
            {
                CreationVerdict::Unpublished
            } else {
                CreationVerdict::Waiting
            },
        ),
        SlotEvidence::Unknown => {
            plans.forget_absence(preview_id).await?;
            Ok(CreationVerdict::Waiting)
        }
        SlotEvidence::Serves(v) | SlotEvidence::Other(v) => {
            plans.forget_absence(preview_id).await?;
            let mut obs = plans.observation(preview_id).await?;
            obs.host_version_id = Some(v.clone());
            obs.host_read_at = Some(now);
            plans.observe(preview_id, &obs).await?;
            Ok(if v == target_version {
                CreationVerdict::Published(v)
            } else {
                CreationVerdict::Diverged(v)
            })
        }
    }
}

/// Settle a creation that lapsed, was declined or was set aside after a
/// publish of its entry was attempted (#3387 review, L2): the plan sweep
/// keeps it with its keys ([`PlanStore::needs_host_evidence`]) until its host
/// is read here. Confirmed unpublished, the sweep then reaps it; served, it is
/// held again as a stalled claim ([`PlanStore::hold_published_creation`]),
/// so its keys stay and the same request sent again commits it. `None` when
/// it no longer awaits evidence.
pub async fn reconcile_released_creation(
    deps: &AppendDeps<'_>,
    listed: &Plan,
    clock: Clock<'_>,
) -> Result<Option<Reconciled>, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let Some(plan) = plans.get(&listed.preview_id).await? else {
        return Ok(None);
    };
    let now = clock();
    if !plan.is_reapable(now) || !plans.needs_host_evidence(&plan).await? {
        return Ok(None);
    }
    let preview_id = plan.preview_id.clone();
    let Some(target) = super::key_roles::creation_target(&plan) else {
        let outcome = Reconciled::Unreadable {
            host_version_id: None,
        };
        report(deps, &plans, &preview_id, "unknown", &outcome, clock).await;
        return Ok(Some(outcome));
    };
    let verdict = match &target.host {
        // A creation's commit completes its plan, so a record here means the
        // entry was published: held again for the request to finish.
        _ if crate::webvh_store::get_did(deps.webvh_ks, &target.did)
            .await?
            .is_some() =>
        {
            CreationVerdict::Published(target.version_id.clone())
        }
        // Only a hosted publish is counted, so this is not expected; nothing
        // left the VTA.
        None => CreationVerdict::Waiting,
        Some(h) => {
            let read = super::key_role_append::slot_reading_at(
                deps,
                &h.server_id,
                &h.path_label,
                h.domain.as_deref(),
                &target.did,
            )
            .await;
            judge_creation(&plans, &preview_id, read, &target.version_id, now).await?
        }
    };
    let outcome = match verdict {
        CreationVerdict::Unpublished => {
            warn!(
                did = %target.did,
                preview_id = %preview_id,
                "a lapsed key-role creation whose publish was attempted is confirmed unpublished; \
                 its pending keys go with the next plan sweep"
            );
            Reconciled::Abandoned
        }
        CreationVerdict::Waiting => Reconciled::Waiting {
            host_version_id: None,
            attempts: plans.observation(&preview_id).await?.publish_attempts,
        },
        CreationVerdict::Published(v) => {
            if !plans.hold_published_creation(&plan, now).await? {
                return Ok(None);
            }
            Reconciled::Published { version_id: v }
        }
        CreationVerdict::Diverged(v) => Reconciled::Diverged {
            head: format!("host:{v}"),
        },
    };
    report(deps, &plans, &preview_id, &target.did, &outcome, clock).await;
    Ok(Some(outcome))
}

/// Log, alert and audit one outcome; a stuck plan once, then at most every
/// [`REALERT_SECS`].
async fn report(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    preview_id: &str,
    did: &str,
    outcome: &Reconciled,
    clock: Clock<'_>,
) {
    if outcome.is_stuck() {
        let now = clock();
        let mut obs = plans.observation(preview_id).await.unwrap_or_default();
        if obs
            .alerted_at
            .is_some_and(|at| now.saturating_sub(at) < REALERT_SECS)
        {
            return;
        }
        obs.alerted_at = Some(now);
        if let Err(e) = plans.observe(preview_id, &obs).await {
            warn!(preview_id, error = %e, "a stuck plan's alert time was not recorded");
        }
        if matches!(outcome, Reconciled::Published { .. }) {
            error!(
                security_alert = true,
                did,
                preview_id,
                outcome = %outcome.detail(),
                "a key-role creation is published at its host and was never committed here: \
                 its request stopped after the publish. Its plan and pending keys are kept, never \
                 dropped; the same request sent again commits it. `vta key-roles plans discard` \
                 refuses it while the host serves it"
            );
        } else if matches!(outcome, Reconciled::ForOperator { .. }) {
            super::offline_key_change::warn_of_waiting(deps.plans_ks).await;
        } else {
            error!(
            security_alert = true,
            did,
            preview_id,
            outcome = %outcome.detail(),
            "a key-role change is stuck: its identity is at neither its base nor its entry, \
             its held entry cannot be read, or its host did not take its entry after every \
             attempt; it holds the identity against routine changes until an operator \
             discards it (`vta key-roles plans discard`). A revocation for compromise is not \
             held by it (VTI-KEY-182)"
            );
        }
    }
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        RECONCILE_ACTION,
        ACTOR,
        Some(did),
        outcome.audit_result(),
        None,
        None,
        Some(&format!("previewId={preview_id} {}", outcome.detail())),
    )
    .await;
    info!(did, preview_id, outcome = %outcome.detail(), "a key-role change was reconciled");
}

/// The channel of the holder-break outcomes recorded here.
const BREAK_CHANNEL: &str = "reconciler";
const STOPPED: &str = "the apply stopped before its entry was held";
const SUPERSEDED: &str = "the identity moved past it onto another entry";

/// The acknowledged break `preview_id` was, if any, did not happen.
async fn break_not_applied(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    preview_id: &str,
    why: &str,
) {
    super::holder_guard::planned_break_not_applied(
        plans,
        deps.audit,
        preview_id,
        why,
        BREAK_CHANNEL,
    )
    .await;
}

async fn settle(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    claimed: ClaimedPlan,
    did: &str,
    clock: Clock<'_>,
) -> Result<Reconciled, AppError> {
    let preview_id = claimed.plan().preview_id.clone();
    let Some(prepared) = claimed.plan().prepared.clone() else {
        // No entry is held, so nothing was published.
        //
        // A routine change's pending retirements (an apply that marked and
        // then stopped before holding its entry) are lifted first: the keys
        // are still the identity's. A crash between the two leaves the plan
        // claimed, and the next pass lifts them again. A revocation for
        // compromise's never are — `vta/dids/keys/revoke` or an upgrade's
        // `previousKeys: revoke`, keyed on the change (#3279 review, L1;
        // third review, L1): it was authorized, and from then the key is used
        // for nothing (*Conformance* item 1). Nothing lifts them
        // automatically afterwards either: not the sweep that reaps the plan
        // (`plans::sweep`), and not the orphan resolver while the identity
        // lists the key (#3283 review, S1). Only the owner-aware
        // `vta key-roles marks lift` does, once every plan holding them is
        // gone.
        let compromise = crate::operations::dids::role_keys::is_compromise_plan(claimed.plan());
        if !compromise {
            crate::operations::dids::role_keys::clear_pending_retirements(
                deps.keys_ks,
                &preview_id,
            )
            .await?;
        }
        // A raise that signed spent the level-1 update key's one admission
        // (its `raised:` marker names this preview): its request could only
        // be refused at the door. Set aside, as a raise whose signature is
        // spent is (#3241), with the way on named (#3283 review, L1). A
        // set-aside the store refuses leaves it claimed for the next pass.
        // The marker is keyed on the identity's log DID (the raise door's
        // `head.record.did`), which the plan's subject may name in another
        // form: both are read, and only theirs (#3283 re-review, L3).
        let mut marker_dids = vec![did.to_string()];
        if crate::operations::dids::role_keys::is_raise_plan(claimed.plan())
            && let Some(head) = read_head(deps.webvh_ks, did).await?
            && head.record.did != did
        {
            marker_dids.push(head.record.did.clone());
        }
        if crate::operations::dids::role_keys::is_raise_plan(claimed.plan())
            && crate::operations::key_custody::raise_admitted_for(
                deps.plans_ks,
                &marker_dids,
                &preview_id,
            )
            .await?
        {
            if !plans.set_aside(claimed, clock()).await? {
                return Err(AppError::Conflict(format!(
                    "the stopped upgrade {preview_id} changed before it was set aside"
                )));
            }
            break_not_applied(deps, plans, &preview_id, STOPPED).await;
            error!(
                security_alert = true,
                did,
                preview_id = %preview_id,
                compromise,
                "an approved upgrade stopped after signing, before its entry was held; nothing \
                 was published, and the plan is set aside. Any level-1 key it revokes for \
                 compromise stays out of force. The level-1 update key was admitted for it, and \
                 is admitted once: rotate the identity's level-1 update key with \
                 vta/webvh/dids/rotate-keys (which revokes the replaced keys and releases their \
                 retirement marks), then preview the upgrade again"
            );
            return Ok(Reconciled::SetAside);
        }
        if compromise {
            error!(
                security_alert = true,
                did,
                preview_id = %preview_id,
                "an approved revocation for compromise stopped before its entry was held; its \
                 keys stay out of force. Send the same request again to finish it — or, once the \
                 plan has lapsed, preview the revocation again"
            );
        }
        plans.release(claimed).await?;
        break_not_applied(deps, plans, &preview_id, STOPPED).await;
        return Ok(Reconciled::Released);
    };
    let entry: PreparedEntry = match serde_json::from_value(prepared) {
        Ok(e) => e,
        Err(e) => {
            // Not an error on every pass: the plan is stuck, and what the host
            // serves is recorded for the operator's exit (#3240).
            warn!(did, preview_id = %preview_id, error = %e, "a claimed plan's held entry cannot be read");
            let host_version_id = match read_head(deps.webvh_ks, did).await? {
                Some(head) => observe_host(deps, plans, &preview_id, &head, clock).await?,
                None => None,
            };
            return Ok(Reconciled::Unreadable { host_version_id });
        }
    };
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
        if moved_past(&head, &entry) {
            return supersede_claimed(deps, plans, claimed, &head, &entry).await;
        }
        // Behind the base, or the base missing: recorded, for the
        // operator's exit (#3240).
        observe_host(deps, plans, &preview_id, &head, clock).await?;
        return Ok(Reconciled::Diverged {
            head: head.version_id,
        });
    }
    let full_log = format!("{}{}\n", with_newline(&head.log), entry.log_entry);
    let for_operator = super::offline_key_change::finished_by_operator(claimed.plan());
    if head.record.server_id == "serverless" {
        if for_operator {
            return Ok(Reconciled::ForOperator {
                host_version_id: None,
            });
        }
        // Nothing left the VTA: a self-published entry leaves only in the
        // reply to the request that committed it. The change was approved;
        // commit it.
        return complete(deps, plans, claimed, &head, &entry, &full_log).await;
    }
    let mut obs = plans.observation(&preview_id).await?;
    match host_head(deps, &head.record).await {
        Ok(Some(v)) if v == entry.version_id => {
            // Its word for its head is not enough: the log it serves must be
            // this one, the base with this entry on top.
            if host_serves(deps, &head, &full_log).await {
                return complete(deps, plans, claimed, &head, &entry, &full_log).await;
            }
            obs.host_version_id = Some(v);
            obs.host_read_at = Some(clock());
            plans.observe(&preview_id, &obs).await?;
            return Ok(Reconciled::Waiting {
                host_version_id: obs.host_version_id,
                attempts: obs.publish_attempts,
            });
        }
        Ok(Some(v)) => {
            // Stamped when it answered, not when the pass began.
            obs.host_version_id = Some(v.clone());
            obs.host_read_at = Some(clock());
            plans.observe(&preview_id, &obs).await?;
            if v != entry.base_version_id {
                return Ok(Reconciled::Diverged {
                    head: format!("host:{v}"),
                });
            }
        }
        // No answer the VTA can take. The log resolvers read still shows
        // whether the entry was taken: a hosting service whose own DID the
        // entry changes may serve it and yet sign no answer with a key it
        // lists. Only the exact log, the base with this entry on top, says
        // so; anything else leaves the change unknown, and nothing is sent.
        _ => {
            if super::own_raise::host_serves_log(&head.record.did, &head.log, &full_log).await {
                return complete(deps, plans, claimed, &head, &entry, &full_log).await;
            }
            if for_operator {
                return Ok(Reconciled::ForOperator {
                    host_version_id: None,
                });
            }
            return Ok(Reconciled::Waiting {
                host_version_id: None,
                attempts: obs.publish_attempts,
            });
        }
    }
    // The host serves the base: the entry is not out, and this VTA does not
    // send it.
    if for_operator {
        return Ok(Reconciled::ForOperator {
            host_version_id: obs.host_version_id,
        });
    }
    if obs.publish_attempts >= REPUBLISH_ATTEMPTS {
        return Ok(Reconciled::Waiting {
            host_version_id: obs.host_version_id,
            attempts: obs.publish_attempts,
        });
    }
    // Counted, and stamped, immediately before it is sent: a crash after the
    // send still counts it.
    let obs = plans.record_publish_attempt(&preview_id, clock()).await?;
    let landed = match publish(deps, &head.record, &full_log).await {
        Ok(()) => true,
        // A failed send is no proof the entry was dropped (R1.1): only a
        // read-back serving it confirms.
        Err(_) => {
            matches!(
                host_head(deps, &head.record).await,
                Ok(Some(v)) if v == entry.version_id
            ) && host_serves(deps, &head, &full_log).await
        }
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
pub(super) async fn complete(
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
    let posture = super::key_roles_posture::is_posture_plan(claimed.plan());
    commit_local(deps, head, entry, full_log, hosted).await?;
    super::holder_guard::planned_break_applied(
        plans,
        deps.audit,
        &preview_id,
        &entry.version_id,
        BREAK_CHANNEL,
    )
    .await;
    match crate::operations::dids::role_keys::activate_and_complete_reporting(
        plans,
        deps.keys_ks,
        claimed,
        &did,
    )
    .await
    {
        // A resumed revocation for compromise: the records outside the
        // identity it revoked are audited here too (#3279 re-review, R5).
        Ok(activated) => {
            crate::operations::dids::role_keys::audit_compromised_revoked(
                deps.keys_ks,
                deps.audit,
                ACTOR,
                Some("reconciler"),
                &did,
                &preview_id,
                &activated.revoked_foreign,
            )
            .await;
        }
        Err(ActivateError::Store(e)) => return Err(e),
        Err(e) => return Err(AppError::Internal(e.to_string())),
    }
    plans.forget_observation(&preview_id).await?;
    super::refresh_resolver_doc_from_log(deps.did_resolver, &did, full_log, "reconciler").await;
    // A posture change of this VTA's own identity whose publish stalled: the
    // running VTA takes it up as the apply would have, so its replies carry
    // the ML-DSA proof the document now requires. Only a posture change:
    // what any other completion (a revocation for compromise, a rotation)
    // retires and installs is its own, and is not touched here.
    if !posture {
        return Ok(Reconciled::Completed {
            version_id: entry.version_id.clone(),
        });
    }
    match super::key_roles_rotate::is_own_identity(deps, &did, &did).await {
        Ok(true) => super::key_roles_posture::after_own_document_change(deps).await,
        Ok(false) => {}
        Err(e) => warn!(
            did = %did,
            error = %e,
            "whether a completed key-role change was to this VTA's own identity cannot be read; \
             the periodic own-key pass takes up its keys"
        ),
    }
    Ok(Reconciled::Completed {
        version_id: entry.version_id.clone(),
    })
}

/// Read the head `head`'s host names and record it beside the plan, stamped
/// when it answered: the evidence [`discardable`] reads. Self-published, or
/// no answer: nothing is recorded.
async fn observe_host(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    preview_id: &str,
    head: &IdentityHead,
    clock: Clock<'_>,
) -> Result<Option<String>, AppError> {
    if head.record.server_id == "serverless" {
        return Ok(None);
    }
    let Ok(Some(v)) = host_head(deps, &head.record).await else {
        return Ok(None);
    };
    let mut obs = plans.observation(preview_id).await?;
    obs.host_version_id = Some(v.clone());
    obs.host_read_at = Some(clock());
    plans.observe(preview_id, &obs).await?;
    Ok(Some(v))
}

/// The `versionId` of each entry of `log`, in order; `None` when a line
/// cannot be read.
fn version_ids(log: &str) -> Option<Vec<String>> {
    let mut ids = Vec::new();
    for line in log.lines().filter(|l| !l.trim().is_empty()) {
        let v = serde_json::from_str::<Value>(line).ok()?;
        ids.push(v.get("versionId")?.as_str()?.to_string());
    }
    Some(ids)
}

/// The `versionId` of a held entry, read as far as it can be: from the entry,
/// or, from one this build cannot parse, its `versionId` member alone.
fn held_version(prepared: &Value) -> Option<String> {
    serde_json::from_value::<PreparedEntry>(prepared.clone())
        .map(|e| e.version_id)
        .ok()
        .or_else(|| {
            prepared
                .get("versionId")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
}

/// Whether the plan's pending keys may be destroyed now that `head` has moved
/// past its base: never while a log `head`'s host serves may commit to them.
/// Hosted, only when the host is read serving exactly the local log, which
/// does not hold the plan's entry ([`host_serves`]); self-published, the local
/// log is the record.
async fn host_released(deps: &AppendDeps<'_>, head: &IdentityHead) -> bool {
    head.record.server_id == "serverless" || host_serves(deps, head, &head.log).await
}

/// Whether the identity's local head has moved past `entry`'s base onto a
/// different entry: the base is an entry of the head's own verified log, a
/// later entry follows it, and `entry` is not among them. Hosted entries are
/// committed locally only once the host confirmed them, so the host can then
/// never serve `entry` (#3237). Anything else — the base absent from the log,
/// the head behind it, a line that cannot be read, or `entry` itself in the
/// log — is not "moved past", and the plan is left as it was.
fn moved_past(head: &IdentityHead, entry: &PreparedEntry) -> bool {
    let Some(ids) = version_ids(&head.log) else {
        return false;
    };
    if ids.contains(&entry.version_id) {
        return false;
    }
    ids.iter()
        .position(|id| *id == entry.base_version_id)
        .is_some_and(|i| i + 1 < ids.len())
}

/// A claimed plan the identity has moved past ([`moved_past`]): provably
/// dead, so it is superseded as a quarantined one would be — moved to
/// quarantine in one compare-and-set, its pending keys destroyed through
/// `key_custody`, the quarantine row dropped — and alerted. Without this it
/// would be `Diverged` for ever, holding the identity against every change,
/// a compromise revocation included (VTI-KEY-182; #3237).
async fn supersede_claimed(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    claimed: ClaimedPlan,
    head: &IdentityHead,
    entry: &PreparedEntry,
) -> Result<Reconciled, AppError> {
    let plan = claimed.plan().clone();
    // Never destroy keys a log the host serves commits to (#3240): a host
    // serving any log but the local one keeps them, and leaves the plan for an
    // operator.
    if !host_released(deps, head).await {
        return Ok(Reconciled::Diverged {
            head: head.version_id.clone(),
        });
    }
    if !plans.quarantine(&plan).await? {
        // Changed under us: the next pass judges it again.
        return Ok(Reconciled::Diverged {
            head: head.version_id.clone(),
        });
    }
    crate::operations::key_custody::destroy_pending_role_keys(deps.keys_ks, deps.audit, &plan)
        .await?;
    // The entry was never taken: the keys it would have removed stay — but
    // not a revocation for compromise's, whose marks outlive it (#3283
    // re-review, L1).
    crate::operations::dids::role_keys::lift_unless_compromise(deps.keys_ks, &plan).await?;
    break_not_applied(deps, plans, &plan.preview_id, SUPERSEDED).await;
    plans.drop_quarantined(&plan).await?;
    plans.forget_observation(&plan.preview_id).await?;
    error!(
        security_alert = true,
        did = %head.record.did,
        preview_id = %plan.preview_id,
        base = %entry.base_version_id,
        entry = %entry.version_id,
        head = %head.version_id,
        "a key-role change was superseded: its identity moved past its base onto another \
         entry, so its own entry can never be served; its pending keys were destroyed"
    );
    Ok(Reconciled::Superseded {
        base: entry.base_version_id.clone(),
        entry: entry.version_id.clone(),
        head: head.version_id.clone(),
    })
}

/// Whether `head`'s host serves exactly `expected` — the base log with the
/// plan's entry on top — at the URL resolvers read, not only names its
/// `versionId` (`did/info`). Before a host's answer is acted on by adopting
/// or completing an entry, which can end in another plan's keys being
/// destroyed, its log is read. A failed or oversized read, a missing log, or
/// any other log is "no".
async fn host_serves(deps: &AppendDeps<'_>, head: &IdentityHead, expected: &str) -> bool {
    fn lines(log: &str) -> Vec<&str> {
        log.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect()
    }
    match served_log(deps, &head.record).await {
        Ok(Some(log)) => lines(&log) == lines(expected),
        Ok(None) => false,
        Err(e) => {
            warn!(
                did = %head.record.did,
                error = %e,
                "the hosting service's log could not be read; its entry is not taken as served"
            );
            false
        }
    }
}

/// Judge one quarantined plan (see the module docs). `None` when it is kept.
///
/// `listed` is the plan as listed, before the identity's update lock was
/// taken: only its id is trusted. The row is read again under the lock, and
/// judged as it is then — a plan put back in the meantime (an undone
/// set-aside, an undone discard) is not quarantined, and nothing of it is
/// destroyed (#3242 re-review).
pub(crate) async fn settle_quarantined(
    deps: &AppendDeps<'_>,
    listed: &Plan,
    clock: Clock<'_>,
) -> Result<Option<Reconciled>, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let PlanSubject::Identity { did } = &listed.subject else {
        return Ok(None);
    };
    let did = did.clone();
    let _guard = DID_UPDATE_LOCKS.acquire(&did).await;
    let Some(plan) = plans.get_quarantined(&listed.preview_id).await? else {
        return Ok(None);
    };
    let plan = &plan;
    // Set aside for a revocation for compromise whose entry was never held,
    // and not put back then: owed an undo, never a destruction.
    if let Some(own) = plans.set_aside_for(&plan.preview_id).await? {
        return restore_set_aside(deps, &plans, plan, &did, &own, clock).await;
    }
    // Nothing signed is not the same as a held entry this build cannot read:
    // that one may still land, so its keys are kept and an operator told.
    let entry: Option<PreparedEntry> = match plan.prepared.clone() {
        None => None,
        Some(p) => match serde_json::from_value(p) {
            Ok(e) => Some(e),
            Err(e) => {
                // Alerted and audited once, then at most every REALERT_SECS.
                let now = clock();
                let mut obs = plans.observation(&plan.preview_id).await?;
                if obs
                    .alerted_at
                    .is_none_or(|at| now.saturating_sub(at) >= REALERT_SECS)
                {
                    obs.alerted_at = Some(now);
                    plans.observe(&plan.preview_id, &obs).await?;
                    error!(
                        security_alert = true,
                        did = %did,
                        preview_id = %plan.preview_id,
                        error = %e,
                        "a quarantined key-role change holds an entry this build cannot read; it \
                         is kept with its keys, since the entry may still land"
                    );
                    vta_audit::record_with_detail_best_effort(
                        deps.audit,
                        RECONCILE_ACTION,
                        ACTOR,
                        Some(&did),
                        "failure",
                        None,
                        None,
                        Some(&format!(
                            "previewId={} outcome=kept reason=unreadableEntry base={}",
                            plan.preview_id,
                            plan.base_version_id.as_deref().unwrap_or("none")
                        )),
                    )
                    .await;
                }
                return Ok(None);
            }
        },
    };
    let head = read_head(deps.webvh_ks, &did).await?;
    // A discarded raise of this VTA's own identity that lands late is adopted
    // by `own_raise`, which takes the keys out of use first and switches the
    // running VTA to the level-2 keys after: adopted here, the level-1 keys
    // would stay in use until the switch (#3342 review, S2).
    let own_raise = super::own_raise::is_held_own_raise(deps, plan).await;
    let superseded = match (&head, &entry) {
        // Nothing to fork, or nothing signed.
        (None, _) | (_, None) => true,
        (Some(head), Some(entry)) => {
            if head.version_id == entry.version_id {
                false
            } else if head.version_id != entry.base_version_id {
                // A different entry is committed past the base: the host can
                // never serve this one — once it is read serving the local
                // log, which does not hold it (#3240). Behind the base, or
                // off it, is kept.
                moved_past(head, entry) && host_released(deps, head).await
            } else if head.record.server_id == "serverless" {
                false
            } else {
                // Landed late? Adopt it rather than leave the identity
                // committed to a successor nobody holds.
                if !own_raise
                    && let Ok(Some(served)) = host_head(deps, &head.record).await
                    && served == entry.version_id
                    && host_serves(
                        deps,
                        head,
                        &format!("{}{}\n", with_newline(&head.log), entry.log_entry),
                    )
                    .await
                {
                    return adopt(deps, &plans, plan, &did, clock).await;
                }
                false
            }
        }
    };
    if !own_raise
        && head
            .as_ref()
            .zip(entry.as_ref())
            .is_some_and(|(h, e)| h.version_id == e.version_id)
    {
        // Committed here after all: adopt it so its keys are activated.
        return adopt(deps, &plans, plan, &did, clock).await;
    }
    if !superseded {
        return Ok(None);
    }
    crate::operations::key_custody::destroy_pending_role_keys(deps.keys_ks, deps.audit, plan)
        .await?;
    // Superseded, never committed: the keys it would have removed stay — but
    // not a revocation for compromise's, whose marks outlive it (#3283
    // re-review, L1).
    crate::operations::dids::role_keys::lift_unless_compromise(deps.keys_ks, plan).await?;
    // Of an identity no longer held here, what became of the entry is not
    // known: the `pending` row stands.
    if head.is_some() {
        break_not_applied(deps, &plans, &plan.preview_id, SUPERSEDED).await;
    }
    if !plans.drop_quarantined(plan).await? {
        return Ok(None);
    }
    let outcome = Reconciled::Superseded {
        base: entry
            .as_ref()
            .map(|e| e.base_version_id.clone())
            .or_else(|| plan.base_version_id.clone())
            .unwrap_or_else(|| "none".into()),
        entry: entry
            .as_ref()
            .map(|e| e.version_id.clone())
            .unwrap_or_else(|| "none".into()),
        head: head
            .map(|h| h.version_id)
            .unwrap_or_else(|| "absent".into()),
    };
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        RECONCILE_ACTION,
        ACTOR,
        Some(&did),
        outcome.audit_result(),
        None,
        None,
        Some(&format!(
            "previewId={} {}",
            plan.preview_id,
            outcome.detail()
        )),
    )
    .await;
    error!(
        security_alert = true,
        did = %did,
        preview_id = %plan.preview_id,
        outcome = %outcome.detail(),
        "a quarantined key-role change was superseded; its pending keys were destroyed"
    );
    Ok(Some(outcome))
}

/// Put back a plan set aside for the revocation for compromise `own`, whose
/// entry was never held, and which the revocation's own undo could not put
/// back ([`undo_set_aside`]). Held under the identity's update lock. If it
/// still cannot be put back it is kept, with its keys, and alerted at most
/// every [`REALERT_SECS`]: the next pass tries again.
async fn restore_set_aside(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    plan: &Plan,
    did: &str,
    own: &str,
    clock: Clock<'_>,
) -> Result<Option<Reconciled>, AppError> {
    match plans.unquarantine(plan).await {
        Ok(()) => {
            let outcome = Reconciled::Restored {
                superseded_by: own.to_string(),
            };
            vta_audit::record_with_detail_best_effort(
                deps.audit,
                RECONCILE_ACTION,
                ACTOR,
                Some(did),
                outcome.audit_result(),
                None,
                None,
                Some(&format!(
                    "previewId={} {}",
                    plan.preview_id,
                    outcome.detail()
                )),
            )
            .await;
            warn!(
                did,
                preview_id = %plan.preview_id,
                superseded_by = own,
                "a change set aside for a revocation for compromise that did not go ahead was \
                 put back"
            );
            Ok(Some(outcome))
        }
        Err(e) => {
            let now = clock();
            let mut obs = plans.observation(&plan.preview_id).await?;
            if obs
                .alerted_at
                .is_none_or(|at| now.saturating_sub(at) >= REALERT_SECS)
            {
                obs.alerted_at = Some(now);
                plans.observe(&plan.preview_id, &obs).await?;
                error!(
                    security_alert = true,
                    did,
                    preview_id = %plan.preview_id,
                    superseded_by = own,
                    error = %e,
                    "a change set aside for a revocation for compromise that did not go ahead \
                     still cannot be put back; it is kept with its keys"
                );
            }
            Ok(None)
        }
    }
}

/// Take the quarantined raise `listed` of this VTA's own identity, whose
/// entry its host serves after all, back into the held plans, claimed as of
/// long ago so `own_raise::settle` takes it over at once and commits it
/// (`own_raise`, which has taken the keys out of use and switches after).
/// Under the identity's update lock, judged as the row reads then. `false`
/// when it is no longer quarantined as listed.
pub(super) async fn unquarantine_own_raise(
    deps: &AppendDeps<'_>,
    listed: &Plan,
) -> Result<bool, AppError> {
    let PlanSubject::Identity { did } = &listed.subject else {
        return Ok(false);
    };
    let _guard = DID_UPDATE_LOCKS.acquire(did).await;
    let plans = PlanStore::new(deps.plans_ks);
    let Some(plan) = plans.get_quarantined(&listed.preview_id).await? else {
        return Ok(false);
    };
    plans.adopt(&plan, 0).await
}

/// Bring a quarantined plan back and complete it: its entry is served.
async fn adopt(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    plan: &Plan,
    did: &str,
    clock: Clock<'_>,
) -> Result<Option<Reconciled>, AppError> {
    error!(
        security_alert = true,
        did,
        preview_id = %plan.preview_id,
        "a discarded key-role change's entry is served after all; it is adopted"
    );
    // Claimed as of long ago, so `take_over` takes it at once.
    if !plans.adopt(plan, 0).await? {
        return Ok(None);
    }
    let Some(claimed) = plans
        .take_over(&plan.preview_id, clock(), APPLY_LEASE_SECS)
        .await?
    else {
        return Ok(None);
    };
    let outcome = match settle(deps, plans, claimed, did, clock).await? {
        Reconciled::Completed { version_id } => Reconciled::Adopted { version_id },
        other => other,
    };
    report(deps, plans, &plan.preview_id, did, &outcome, clock).await;
    Ok(Some(outcome))
}

/// Why a plan may not be discarded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DiscardRefusal {
    #[error("no plan `{0}` is held")]
    NotFound(String),
    #[error(
        "plan `{0}` is not a change or creation being applied; the plan sweep sets aside \
         every other plan when it lapses"
    )]
    NotStalled(String),
    #[error(
        "the creation's entry {0} was read served by its host: the identity is published and \
         never discarded. Send the request that created it again to commit it"
    )]
    CreationPublished(String),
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
    #[error("the identity is no longer held here; if that is so, discard with --identity-missing")]
    IdentityMissing,
    #[error(
        "there is no evidence the host does not serve the entry: {0}. Start the VTA and let \
         the reconciler read the host; discard once it has recorded the host serving a version \
         other than the entry (exactly this VTA's head, for an entry it cannot read) at least \
         {DISCARD_QUIESCENCE_SECS} seconds after the last publish attempt. A revocation for \
         compromise does not wait for this (VTI-KEY-182)"
    )]
    NoHostEvidence(String),
    #[error(
        "this is a raise of the VTA's own identity, withdrawn only on a recorded read of its \
         host's public log serving exactly the raise's base version: {0}. Start the VTA and let \
         it read the host; the level-1 keys stay out of force until then"
    )]
    OwnRaiseServed(String),
}

/// Whether `plan` may be discarded at `now`, given the identity's local head
/// and what was recorded of its host (see the module docs). Pure.
/// `identity_missing` is the operator's statement that the identity is gone;
/// it is honoured only when it is.
pub fn discardable(
    plan: &Plan,
    head: Option<&IdentityHead>,
    obs: &Observation,
    now: i64,
    identity_missing: bool,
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
    // An entry this build cannot read is judged by what can be read of it —
    // its `versionId`, if that — and by the host serving the local head
    // (#3240).
    let readable = serde_json::from_value::<PreparedEntry>(prepared.clone()).is_ok();
    let entry_version = held_version(prepared);
    let Some(head) = head else {
        return if identity_missing {
            Ok(())
        } else {
            Err(DiscardRefusal::IdentityMissing)
        };
    };
    // Never one whose entry the local history holds, at its head or anywhere.
    if let Some(v) = &entry_version
        && (head.version_id == *v || version_ids(&head.log).is_some_and(|ids| ids.contains(v)))
    {
        return Err(DiscardRefusal::EntryCommitted(v.clone()));
    }
    if head.record.server_id == "serverless" {
        // A self-published entry leaves the VTA only in the reply to the
        // request that committed it, and it is not committed here.
        return Ok(());
    }
    let (Some(served), Some(read_at)) = (&obs.host_version_id, obs.host_read_at) else {
        return Err(DiscardRefusal::NoHostEvidence(
            "no read of the host is recorded".into(),
        ));
    };
    if entry_version.as_ref() == Some(served) {
        return Err(DiscardRefusal::EntryCommitted(served.clone()));
    }
    // A host serving the base, or any version but the entry — a hostile or
    // broken one included — is evidence the entry did not land, once read
    // long enough after the last attempt: the plan is quarantined, its keys
    // kept, and adopted if the host serves its entry after all. Of an entry
    // that cannot be read, only the host serving exactly the local head is.
    if !readable && served != &head.version_id {
        return Err(DiscardRefusal::NoHostEvidence(format!(
            "the held entry cannot be read, and the host was last read serving {served}, not \
             this VTA's head {}: it may be serving that entry",
            head.version_id
        )));
    }
    // An entry signed before attempts were recorded may have been sent at any
    // time: no window can be measured from an attempt nobody recorded.
    let Some(after) = obs.last_publish_at else {
        return Err(DiscardRefusal::NoHostEvidence(
            "no publish attempt of the held entry is recorded".into(),
        ));
    };
    if read_at < after.saturating_add(DISCARD_QUIESCENCE_SECS) {
        return Err(DiscardRefusal::NoHostEvidence(format!(
            "the last read of the host serving the base version was {}s after the last \
             publish attempt",
            read_at.saturating_sub(after)
        )));
    }
    Ok(())
}

/// Each pending key's handle — its path, never its material — so the audit
/// row says what would derive it again.
fn pending_key_paths(plan: &Plan) -> String {
    plan.pending_keys
        .iter()
        .map(|k| match &k.material {
            PendingMaterial::Derived {
                context_id,
                derivation_path,
                seed_id,
            } => format!(
                "{}:{}={context_id}/{derivation_path}@seed{seed_id}",
                k.role, k.public_key_multibase
            ),
            other => format!("{}:{}={other:?}", k.role, k.public_key_multibase),
        })
        .collect::<Vec<_>>()
        .join(",")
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

/// What [`discard`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Discarded {
    /// Quarantined with its keys, until the identity moves on.
    Quarantined(Box<Plan>),
    /// The identity is gone: its keys destroyed and the plan dropped.
    Destroyed(Box<Plan>),
    /// A raise of this VTA's own identity, withdrawn on a recorded read of
    /// its host serving the pre-raise log: quarantined with its keys, and the
    /// level-1 records' retirement marks lifted (#3342 review, S2).
    OwnRaiseWithdrawn(Box<Plan>),
    /// A stalled creation nothing published: set aside, its pending keys
    /// destroyed by the next plan sweep (#3378 review, S2).
    CreationSetAside(Box<Plan>),
}

/// Discard the stalled plan `preview_id` — the operator escape (see the
/// module docs). `actor` and `reason` are recorded.
pub async fn discard(
    stores: &DiscardStores<'_>,
    preview_id: &str,
    actor: &str,
    reason: &str,
    now: i64,
    identity_missing: bool,
) -> Result<Discarded, DiscardError> {
    let plans = PlanStore::new(stores.plans_ks);
    let plan = plans
        .get(preview_id)
        .await?
        .ok_or_else(|| DiscardRefusal::NotFound(preview_id.to_string()))?;
    if matches!(plan.subject, PlanSubject::Creation { .. }) {
        return discard_creation(stores, &plans, plan, actor, reason, now).await;
    }
    let PlanSubject::Identity { did } = &plan.subject else {
        return Err(DiscardRefusal::NotStalled(preview_id.to_string()).into());
    };
    let did = did.clone();
    // Held through the undo below, so the reconciler never judges a plan
    // quarantined here that is about to be put back (#3242 re-review). Offline
    // there is no reconciler, but the discard does not rely on that. The
    // quarantine's compare-and-set refuses a plan that changed since it was
    // read.
    let _guard = DID_UPDATE_LOCKS.acquire(&did).await;
    let head = read_head(stores.webvh_ks, &did).await?;
    let obs = plans.observation(preview_id).await?;
    // A raise of this VTA's own identity is withdrawn only on a recorded read
    // of the host serving the pre-raise log (#3342 review, S2; #3337 L-F):
    // otherwise its plan, its marks and the level-1 keys' refusal all stay.
    let own_raise = head.is_some() && is_own_raise_plan(stores.webvh_ks, &plan, &did).await?;
    let gate = discardable(&plan, head.as_ref(), &obs, now, identity_missing).and_then(|()| {
        if own_raise {
            own_raise_withdrawable(&plan, &obs)
        } else {
            Ok(())
        }
    });
    if let Err(refusal) = gate {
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
        .and_then(held_version)
        .unwrap_or_else(|| "none".into());
    let paths = pending_key_paths(&plan);
    // One compare-and-set: the plan, its entry and its keys move to
    // quarantine. From here it holds the identity against nothing.
    if !plans.quarantine(&plan).await? {
        return Err(DiscardRefusal::NotStalled(preview_id.to_string()).into());
    }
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
             publishAttempts={} hostVersionId={} identityMissing={} pendingKeys=[{paths}] \
             reason={reason}",
            plan.base_version_id.as_deref().unwrap_or(""),
            plan.caller,
            obs.publish_attempts,
            obs.host_version_id.as_deref().unwrap_or("none"),
            head.is_none(),
        )),
    )
    .await
    {
        // Unaudited, it does not happen: put the plan back as it was.
        if let Err(ue) = plans.unquarantine(&plan).await {
            // It passed the evidence a discard needs: left quarantined, it
            // is judged by the quarantine rules as a discarded plan would be.
            error!(
                security_alert = true,
                did = %did,
                preview_id,
                error = %ue,
                "a discard whose audit row could not be written could not be undone; the plan \
                 stays quarantined, unaudited"
            );
            return Err(AppError::Internal(format!(
                "the discard of {preview_id} could not be audited ({e}), nor undone ({ue})"
            ))
            .into());
        }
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
        "a stalled key-role change was discarded by an operator and quarantined"
    );
    if head.is_none() {
        // No identity to fork: nothing can ever adopt the entry.
        crate::operations::key_custody::destroy_pending_role_keys(
            stores.keys_ks,
            stores.audit,
            &plan,
        )
        .await?;
        crate::operations::dids::role_keys::clear_pending_retirements(stores.keys_ks, preview_id)
            .await?;
        plans.drop_quarantined(&plan).await?;
        plans.forget_observation(preview_id).await?;
        return Ok(Discarded::Destroyed(Box::new(plan)));
    }
    if own_raise {
        // Withdrawn on the evidence the gate above required: the level-1
        // records are the identity's again.
        crate::operations::dids::role_keys::clear_pending_retirements(stores.keys_ks, preview_id)
            .await?;
        warn!(
            security_alert = true,
            did = %did,
            preview_id,
            "a raise of this VTA's own identity was withdrawn: its host was read serving the \
             pre-raise log, so its level-1 keys are in force again; if the host serves the \
             raise after all, the VTA adopts it through its switch, which retires them"
        );
        plans.forget_observation(preview_id).await?;
        return Ok(Discarded::OwnRaiseWithdrawn(Box::new(plan)));
    }
    plans.forget_observation(preview_id).await?;
    Ok(Discarded::Quarantined(Box::new(plan)))
}

/// Whether the stalled creation `plan` may be discarded at `now`, given
/// whether its DID is committed here and what was recorded of its host. Pure.
///
/// Only a creation nothing can have published: past the apply lease, its DID
/// not committed here, and self-published (its entry leaves the VTA only in
/// the answer to the request that commits it). A hosted creation is judged by
/// the running VTA's reconciler, which reads the host and sets an unpublished
/// one aside itself ([`reconcile_creation`]); one whose entry the host was
/// read serving is never discarded (#3378 review, S2).
pub fn creation_discardable(
    plan: &Plan,
    committed_here: bool,
    obs: &Observation,
    now: i64,
) -> Result<(), DiscardRefusal> {
    let id = plan.preview_id.clone();
    let PlanState::Applying { since } = plan.state else {
        return Err(DiscardRefusal::NotStalled(id));
    };
    let age = now.saturating_sub(since);
    if age < APPLY_LEASE_SECS {
        return Err(DiscardRefusal::WithinLease(id, age));
    }
    let Some(target) = super::key_roles::creation_target(plan) else {
        return Err(DiscardRefusal::NoHostEvidence(
            "the creation's entry cannot be read by this build, so where it was published \
             cannot be told"
                .into(),
        ));
    };
    if committed_here {
        return Err(DiscardRefusal::EntryCommitted(target.version_id));
    }
    if target.host.is_none() {
        return Ok(());
    }
    if obs.host_version_id.as_deref() == Some(target.version_id.as_str()) {
        return Err(DiscardRefusal::CreationPublished(target.version_id));
    }
    Err(DiscardRefusal::NoHostEvidence(format!(
        "the creation is published through a hosting service, and only the running VTA reads \
         it: start the VTA, and its reconciler sets the creation aside once it is \
         {}s past its claim and the host serves nothing at its slot",
        APPLY_LEASE_SECS + CREATION_GRACE_SECS
    )))
}

/// [`discard`] for a creation plan: set aside on the evidence
/// [`creation_discardable`] requires, audited, so the plan sweep destroys its
/// pending keys.
async fn discard_creation(
    stores: &DiscardStores<'_>,
    plans: &PlanStore<'_>,
    plan: Plan,
    actor: &str,
    reason: &str,
    now: i64,
) -> Result<Discarded, DiscardError> {
    let preview_id = plan.preview_id.clone();
    let did = super::key_roles::creation_target(&plan)
        .map(|t| t.did)
        .unwrap_or_else(|| "unknown".into());
    let committed_here = crate::webvh_store::get_did(stores.webvh_ks, &did)
        .await?
        .is_some();
    let obs = plans.observation(&preview_id).await?;
    if let Err(refusal) = creation_discardable(&plan, committed_here, &obs, now) {
        vta_audit::record_with_detail_best_effort(
            stores.audit,
            DISCARD_ACTION,
            actor,
            Some(&did),
            "denied",
            Some("cli"),
            None,
            Some(&format!(
                "previewId={preview_id} creation refused: {refusal}"
            )),
        )
        .await;
        return Err(refusal.into());
    }
    // Audited before it happens: unaudited, it does not.
    vta_audit::record_with_detail(
        stores.audit,
        DISCARD_ACTION,
        actor,
        Some(&did),
        "success",
        Some("cli"),
        None,
        Some(&format!(
            "previewId={preview_id} creation caller={} pendingKeys=[{}] reason={reason}",
            plan.caller,
            pending_key_paths(&plan),
        )),
    )
    .await
    .map_err(|e| {
        AppError::Internal(format!(
            "the discard of {preview_id} was not made: its audit row could not be written ({e})"
        ))
    })?;
    let set_aside = match plans.take_over(&preview_id, now, APPLY_LEASE_SECS).await? {
        Some(claimed) => plans.set_aside(claimed, now).await?,
        None => false,
    };
    if !set_aside {
        // It changed since it was read: what the audit row above announced
        // did not happen, and this row says so.
        vta_audit::record_with_detail_best_effort(
            stores.audit,
            DISCARD_ACTION,
            actor,
            Some(&did),
            "failure",
            Some("cli"),
            None,
            Some(&format!(
                "previewId={preview_id} creation not set aside: it changed"
            )),
        )
        .await;
        return Err(DiscardRefusal::NotStalled(preview_id).into());
    }
    plans.forget_observation(&preview_id).await?;
    warn!(
        security_alert = true,
        did = %did,
        preview_id = %preview_id,
        actor,
        "a stalled key-role creation was discarded by an operator; its pending keys go with \
         the next plan sweep"
    );
    Ok(Discarded::CreationSetAside(Box::new(plan)))
}

/// Whether `plan` raises this VTA's own identity `did`: the raise marker names
/// it (`webvh_store::own_raise_plan`).
async fn is_own_raise_plan(
    webvh_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
) -> Result<bool, AppError> {
    Ok(crate::operations::dids::role_keys::is_raise_plan(plan)
        && crate::webvh_store::own_raise_plan(webvh_ks, did)
            .await?
            .as_deref()
            == Some(plan.preview_id.as_str()))
}

/// Whether what was recorded of the host shows it serving the log the raise
/// `plan` would have extended, and not the raise: the head it serves publicly
/// is exactly the entry's base version (`own_raise::settle` records the read).
/// A plan that signed nothing published nothing. Pure.
pub fn own_raise_withdrawable(plan: &Plan, obs: &Observation) -> Result<(), DiscardRefusal> {
    let Some(prepared) = &plan.prepared else {
        return Ok(());
    };
    let Ok(entry) = serde_json::from_value::<PreparedEntry>(prepared.clone()) else {
        return Err(DiscardRefusal::OwnRaiseServed(
            "its held entry cannot be read".into(),
        ));
    };
    match &obs.host_version_id {
        Some(served) if *served == entry.base_version_id && *served != entry.version_id => Ok(()),
        Some(served) => Err(DiscardRefusal::OwnRaiseServed(format!(
            "the host was last read serving {served}, not the raise's base {}",
            entry.base_version_id
        ))),
        None => Err(DiscardRefusal::OwnRaiseServed(
            "no read of the host's public log is recorded".into(),
        )),
    }
}

/// What [`prepare_for_compromise`] established of the host, before the
/// revocation signed: carried to [`set_aside_for_compromise`] so that, after
/// signing, nothing is read from the host again (#3242 re-review). The
/// identity's update lock is held throughout, so the local log it was read
/// against has not changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompromiseClearance {
    /// The host was read serving exactly the local log.
    host_serves_log: bool,
}

/// The other plans in flight for `head`'s identity, and whether a revocation
/// for compromise may go ahead past them — every check that can refuse it,
/// and nothing that changes them (see the module docs).
///
/// Refused when a plan's entry is in the local log but not at its head (it
/// is committed here, and the reconciler completes it; it is never set aside),
/// and when a plan's base is missing from the local log and the host is not
/// read serving exactly that log: an entry built on it could fork the
/// identity's published history.
///
/// `cleared` is `None` before signing: the host is read if the fork guard
/// needs it. After signing it is what that read established, and the host is
/// not read again — the checks are local, so a transient host failure never
/// refuses a revocation whose signature is already spent.
async fn compromise_blockers(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
    own: &str,
    cleared: Option<CompromiseClearance>,
) -> Result<(Vec<Plan>, CompromiseClearance), AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let did = head.record.did.clone();
    let mut clearance = cleared.unwrap_or_default();
    let found: Vec<Plan> = plans
        .in_flight_for(&PlanSubject::Identity { did: did.clone() })
        .await?
        .into_iter()
        .filter(|p| p.preview_id != own)
        .collect();
    if found.is_empty() {
        return Ok((found, clearance));
    }
    let ids = version_ids(&head.log).unwrap_or_default();
    // An entry the local history holds is never set aside: at the head it is
    // completed (by [`prepare_for_compromise`]), anywhere else it is refused.
    if let Some((p, v)) = found.iter().find_map(|p| {
        p.prepared
            .as_ref()
            .and_then(held_version)
            .filter(|v| *v != head.version_id && ids.contains(v))
            .map(|v| (p, v))
    }) {
        return Err(AppError::Conflict(format!(
            "a change in flight for {did} ({}) has its entry {v} in this VTA's log already; it \
             is never set aside. Let the VTA's reconciler complete it, then send the revocation \
             again",
            p.preview_id
        )));
    }
    // A base this VTA built on and no longer holds: its log may be behind
    // what it published (a restore). Building on it is safe only if the host
    // serves exactly this log.
    if let Some(stale) = found
        .iter()
        .find(|p| p.base_version_id.as_ref().is_some_and(|b| !ids.contains(b)))
    {
        let hosted = head.record.server_id != "serverless";
        if cleared.is_none() && hosted {
            clearance.host_serves_log = host_serves(deps, head, &head.log).await;
        }
        if !(hosted && clearance.host_serves_log) {
            error!(
                security_alert = true,
                did = %did,
                in_flight = %stale.preview_id,
                base = stale.base_version_id.as_deref().unwrap_or(""),
                head = %head.version_id,
                "a revocation for compromise was refused: a change in flight was built on a \
                 version this VTA's log no longer holds, so the log may be behind what was \
                 published, and an entry built on it could fork the identity"
            );
            return Err(AppError::Conflict(format!(
                "{did}'s log here is at {}, and a change in flight was built on {}, which it no \
                 longer holds: this VTA's log may be behind the identity's published history \
                 (a restore?), and an entry built on it could fork that history. {}",
                head.version_id,
                stale.base_version_id.as_deref().unwrap_or("?"),
                if hosted {
                    "Its host does not serve exactly this log; bring the log here up to the \
                     host's before revoking"
                } else {
                    "It is self-published, so the published log cannot be read here; bring \
                     the log here up to the published one before revoking"
                }
            )));
        }
    }
    Ok((found, clearance))
}

/// The first half of a revocation for compromise's passage past the plans in
/// flight (#3242 review): run, with the identity's update lock held, after the
/// revocation's own head checks and **before it signs**. Refuses as
/// [`compromise_blockers`] does, changing nothing; otherwise completes each
/// plan whose entry is the local head (the apply died before activating), as
/// the reconciler would — that sets nothing aside and loses nothing. Nothing
/// is quarantined here: that waits for [`set_aside_for_compromise`], once the
/// revocation's entry is signed, which is handed the clearance returned.
pub async fn prepare_for_compromise(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
    own: &str,
) -> Result<CompromiseClearance, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let (found, clearance) = compromise_blockers(deps, head, own, None).await?;
    for plan in found {
        if let Some(prepared) = &plan.prepared
            && let Ok(entry) = serde_json::from_value::<PreparedEntry>(prepared.clone())
            && entry.version_id == head.version_id
            && let Some(claimed) = plans.take_over(&plan.preview_id, system_clock(), 0).await?
        {
            complete(deps, &plans, claimed, head, &entry, &head.log).await?;
        }
    }
    Ok(clearance)
}

/// Set aside every plan in flight for `head`'s identity but `own` — the
/// revocation for compromise being applied — so it is not blocked by them
/// (see the module docs). Called by the revocation's apply with the
/// identity's update lock held — the same hold as [`prepare_for_compromise`],
/// whose `clearance` it takes — once its approval is given and its entry is
/// signed: nothing but holding and publishing that entry remains. `caller` is
/// the revocation's, and is recorded.
///
/// Every plan is set aside, whatever role it changes: the identity has one
/// linear log, so any plan in flight holds the next version. That is broader
/// than VTI-KEY-182's "a change to the same role", which it implies.
///
/// Each plan is quarantined with its entry and keys, as an operator's discard
/// would, and audited `did.keys.discard` (`reason=compromiseRevocation`,
/// `supersededBy=<own>`), `security_alert`. The checks of
/// [`compromise_blockers`] are made again first, locally: the host is not
/// read again. Each plan is marked as set aside for `own`
/// ([`PlanStore::quarantine_aside`]) until its entry is held
/// ([`PlanStore::set_prepared_past`]; for a resumed revocation, whose entry
/// is held already, [`PlanStore::clear_set_aside`]).
///
/// All or nothing: if any plan cannot be quarantined or audited — refused or
/// a storage error alike — every plan this call may have quarantined is put
/// back ([`undo_set_aside`]), and the revocation is refused.
pub async fn set_aside_for_compromise(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
    own: &str,
    caller: &str,
    channel: &str,
    clearance: CompromiseClearance,
) -> Result<Vec<Plan>, AppError> {
    let plans = PlanStore::new(deps.plans_ks);
    let did = head.record.did.clone();
    let (found, _) = compromise_blockers(deps, head, own, Some(clearance)).await?;
    // Every plan that may be quarantined: one whose quarantine failed with a
    // storage error may have been written, so it is put back too.
    let mut done: Vec<Plan> = Vec::new();
    let mut failure = None;
    for plan in found {
        match plans.quarantine_aside(&plan, own).await {
            Ok(true) => {}
            Ok(false) => {
                failure = Some(format!(
                    "a change in flight for {did} changed while it was being set aside; send \
                     the revocation again"
                ));
                break;
            }
            Err(e) => {
                done.push(plan);
                failure = Some(format!(
                    "a change in flight for {did} could not be set aside ({e})"
                ));
                break;
            }
        }
        let entry_version = plan
            .prepared
            .as_ref()
            .and_then(held_version)
            .unwrap_or_else(|| "none".into());
        let audited = vta_audit::record_with_detail(
            deps.audit,
            DISCARD_ACTION,
            caller,
            Some(&did),
            "success",
            Some(channel),
            None,
            Some(&format!(
                "previewId={} reason=compromiseRevocation supersededBy={own} entry={entry_version} \
                 base={} caller={} pendingKeys=[{}]",
                plan.preview_id,
                plan.base_version_id.as_deref().unwrap_or(""),
                plan.caller,
                pending_key_paths(&plan),
            )),
        )
        .await;
        done.push(plan);
        if let Err(e) = audited {
            // Unaudited, it does not happen.
            failure = Some(format!(
                "a change in flight for {did} was not set aside: its audit row could not be \
                 written ({e})"
            ));
            break;
        }
    }
    if let Some(why) = failure {
        return Err(
            match undo_set_aside(deps, &plans, &done, &did, own, caller, channel).await {
                Ok(()) => AppError::Conflict(why),
                Err(e) => AppError::Internal(format!("{why}; {e}")),
            },
        );
    }
    // Observations stay while a plan is quarantined: an undo puts it back as
    // it was.
    for plan in &done {
        error!(
            security_alert = true,
            did = %did,
            preview_id = %plan.preview_id,
            superseded_by = own,
            actor = caller,
            "a key-role change in flight was set aside for a revocation for compromise; \
             quarantined with its keys"
        );
    }
    Ok(done)
}

/// Put back the plans [`set_aside_for_compromise`] quarantined for `own`,
/// which is not going ahead — each audited, every one attempted whatever
/// becomes of the others: a revocation refused before its entry is held sets
/// nothing aside (#3242 review). A plan that was never quarantined (its
/// quarantine failed unwritten) is left as it is.
///
/// A plan that cannot be put back stays quarantined, alerted
/// (`security_alert`), and — still marked as set aside for `own`
/// ([`PlanStore::quarantine_aside`]) — is never destroyed: the reconciler
/// puts it back on a later pass ([`settle_quarantined`]). The error names
/// every such plan.
pub async fn undo_set_aside(
    deps: &AppendDeps<'_>,
    plans: &PlanStore<'_>,
    set_aside: &[Plan],
    did: &str,
    own: &str,
    caller: &str,
    channel: &str,
) -> Result<(), AppError> {
    let mut kept = Vec::new();
    for plan in set_aside {
        let put_back = match plans.unquarantine(plan).await {
            Ok(()) => Ok(true),
            // Never quarantined: still in `plan:` as it was.
            Err(e) => match (
                plans.get_quarantined(&plan.preview_id).await,
                plans.get(&plan.preview_id).await,
            ) {
                (Ok(None), Ok(Some(p))) if p == *plan => Ok(false),
                _ => Err(e),
            },
        };
        match put_back {
            Ok(false) => {}
            Ok(true) => {
                vta_audit::record_with_detail_best_effort(
                    deps.audit,
                    DISCARD_ACTION,
                    caller,
                    Some(did),
                    "failure",
                    Some(channel),
                    None,
                    Some(&format!(
                        "previewId={} reason=compromiseRevocation supersededBy={own} undone: the \
                         revocation did not go ahead",
                        plan.preview_id
                    )),
                )
                .await;
                warn!(
                    did,
                    preview_id = %plan.preview_id,
                    "a change set aside for a revocation for compromise was put back: the \
                     revocation did not go ahead"
                );
            }
            Err(e) => {
                error!(
                    security_alert = true,
                    did,
                    preview_id = %plan.preview_id,
                    superseded_by = own,
                    error = %e,
                    "a change set aside for a revocation for compromise that did not go ahead \
                     could not be put back; it is kept with its keys, and the reconciler puts it \
                     back"
                );
                kept.push(format!("{} ({e})", plan.preview_id));
            }
        }
    }
    if kept.is_empty() {
        Ok(())
    } else {
        Err(AppError::Internal(format!(
            "changes set aside for a revocation for compromise that did not go ahead could not be \
             put back, and are kept with their keys until the reconciler puts them back: {}",
            kept.join(", ")
        )))
    }
}
