//! Raising this VTA's own identity to key assurance level 2 in place, with no
//! restart (`vta/dids/upgrade/1.3`; VTI-KEY-147, VTI-KEY-125, VTI-KEY-150,
//! VTI-KEY-196; post-quantum design note, step 9 slice 7).
//!
//! The raise is the ordinary key-role append (`key_role_append::apply_for`,
//! `key_roles_upgrade`); what this module adds is what the raise does to the
//! running VTA, which signs, decrypts and authenticates as the identity it
//! raises.
//!
//! # Order
//!
//! 1. **Before the entry is held**: the raise marker
//!    (`webvh_store::mark_own_raised`, never removed) and the retirement marks
//!    of every level-1 record the raise takes out (`#key-0` unless kept,
//!    `#key-1`, `#sealed-transfer-0`: `role_keys::mark_pending_retirements`).
//!    From the marker on, the VTA reads its own document strictly — at boot it
//!    refuses to start on one it cannot read ([`refuse_boot_if_unreadable`]) —
//!    and never falls back to the level-1 convention, which after a raise names
//!    retired keys (`self_keys::own_identity_raised`).
//! 2. **From the publish**: the raise is in flight
//!    (`own_identity::begin_own_raise`). The host may serve the level-2
//!    document from then on, which no longer lists the level-1 keys, so every
//!    key held for the identity is refused at every door — `own_secret`, the
//!    messaging SDK's resolver (DIDComm unpack and pack, mediator
//!    authentication), the connect — and the live session is ended. The
//!    publish itself, and its read-back, are the one ask a refusal allows
//!    (`own_identity::asking_the_host`): the host checks them against the
//!    document it serves, which then still lists the level-1 key.
//! 3. **Once the host serves the entry**: the entry is committed and, in the
//!    batch that activates the level-2 keys and binds them to their roles,
//!    every level-1 record the raise takes out is revoked
//!    (`role_keys::activation_batch`).
//! 4. **Then the switch** (#3340): the running VTA loads the keys its stored
//!    document lists and retires the level-1 material for good
//!    (`own_key_switch::switch_to_own_document`, forced: [`switch_in`]). Only
//!    then is the raise out of flight. A switch that fails leaves the switch
//!    owed, with every key held under an id the document does not list taken
//!    out — retired where the strict read proves its material unlisted,
//!    withdrawn where the document lists it under a new id (the carried
//!    ML-KEM-1024 key) — and its retry owner (`retry_owed_switch`) installs
//!    the level-2 keys.
//!
//! # A raise the request did not see through
//!
//! A publish the host did not confirm, a crash between the publish and the
//! commit, or a commit whose switch never ran: the raise stays in flight (a
//! boot finding one held enters it again, [`held_at_boot`]) and
//! [`spawn`]'s supervisor settles it — at once, then every
//! [`PASS_EVERY`] — by the log the host serves publicly at the URL the DID
//! names, read unsigned as a resolver reads it, never by the host's word for
//! its head: the host answers `did/info` only to a request signed with a key
//! its served document lists, which the level-1 key no longer is once the
//! raise lands, and the level-2 key is not loaded until the switch (the
//! apply's own read-back is the same unsigned read, #3342 review L1). Served,
//! the raise is completed and switched. Still the base, each read is recorded
//! beside the plan (the evidence a withdrawal needs) and the held entry is
//! published again — the same entry, never a second one — with capped
//! backoff, stopping on a declared refusal or after
//! [`REPUBLISH_MAX_FAILURES`], with a `security_alert` naming the way out.
//! A self-published raise held at a boot is committed and switched without
//! knowing whether its operator published it: the VTA may then sign with keys
//! its served document does not list yet, but never with a level-1 key.
//!
//! A held own raise is never withdrawn automatically: a publish the host did
//! not acknowledge may land at any time (R1.1). Until it is served the VTA's
//! keys stay refused and `/readyz` answers `503`. The way out of one the host
//! will never take is the operator's: `vta key-roles plans discard`, which
//! for an own raise requires a recorded read of the host serving exactly the
//! pre-raise log, [`DISCARD_QUIESCENCE_SECS`](super::key_role_reconcile::DISCARD_QUIESCENCE_SECS)
//! after the last publish attempt, and only then lifts the level-1 records'
//! retirement marks (#3342 review S2, after #3337's L-F rule). A withdrawn
//! raise stays quarantined with its keys: a boot holds the keys refused until
//! a read shows the base, and a raise that lands after all is taken back into
//! flight, adopted and switched in, which retires the level-1 keys
//! ([`settle_withdrawn`]).
//!
//! The generic reconciler leaves a held or withdrawn own raise alone
//! (`key_role_reconcile::reconcile_stalled`, `settle_quarantined`): it would
//! commit without the switch.

use std::time::Duration;

use serde_json::{Value, json};
use tracing::{error, info, warn};
use vta_key_roles::plan::{Plan, PlanSubject};

use super::concurrency::DID_UPDATE_LOCKS;
use super::key_role_append::{AppendDeps, PreparedEntry, publish, read_head, with_newline};
use crate::error::AppError;
use crate::operations::dids::plans::PlanStore;
use crate::operations::own_identity;
use crate::store::KeyspaceHandle;
use crate::webvh_store;

/// How often the supervisor settles a raise in flight.
pub const PASS_EVERY: Duration = Duration::from_secs(30);

/// The `ext` member of an upgrade preview of this VTA's own identity.
pub(crate) const PREVIEW_EXT: &str = "org.openvtc.own-identity-raise";

/// What raising this VTA's own identity changes beyond the identity, which an
/// operator reads before approving it (decision D: VTAs at level 2 sign what
/// they issue with a proof set, which only a consumer with the SDK of #3328
/// verifies). The spec's `PreviewWarning` names none of these. `revoke`: the
/// previous keys are revoked, so the ML-KEM-1024 key is replaced, not carried.
pub(crate) fn preview_notes(revoke: bool) -> Value {
    let ml_kem = if revoke {
        "any ML-KEM-1024 key it has is revoked and replaced by a new one, so a message sealed \
            to the old key and not yet read may become unreadable"
    } else {
        "its ML-KEM-1024 key is carried into messaging unchanged"
    };
    json!({
        "consumerSdk": "this VTA will sign the credentials it issues with a proof set from its \
            attestation keys (Ed25519 and ML-DSA-44): every party verifying them needs a \
            release of the VTI SDK that verifies proof sets (#3328) before you raise",
        "provisioning": "at level 2 a provisioning credential is signed through \
            vta/dids/attest as the caller, who must hold sign-attestation for this VTA's own \
            identity: in practice a super-admin (pnm acl update <did> --capabilities-all)",
        "document": format!("the document drops #key-0, #key-1 and #sealed-transfer-0 and lists \
            attestation, operational and messaging keys of the vta-key-roles layout, under \
            key-derived ids; {ml_kem}; the update authority moves to a level-2 key"),
        "inPlace": "the VTA switches to the new keys without a restart; from the publish \
            until the switch its keys sign and decrypt nothing and /readyz answers 503",
    })
}

/// Whether `did` (a log DID) is this VTA's own identity `vta_did`, under any
/// of its forms (`key_roles_rotate::is_own_identity`, without its deps).
async fn is_own_log(webvh_ks: &KeyspaceHandle, vta_did: &str, did: &str) -> bool {
    let own = vta_sdk::did_scid::identity(vta_did);
    if vta_sdk::did_scid::identity(did) == own {
        return true;
    }
    match webvh_store::get_scid_identity(webvh_ks, did).await {
        Ok(Some(scid)) => {
            vta_sdk::did_scid::identity(&scid.scid_did) == own
                || vta_sdk::did_scid::identity(scid.identity()) == own
        }
        _ => false,
    }
}

/// The raise of this VTA's own identity that holds a signed entry and is not
/// spent, if any.
async fn held_raise(
    plans_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    vta_did: &str,
) -> Result<Option<Plan>, AppError> {
    let plans = PlanStore::new(plans_ks);
    for plan in plans.stalled(crate::clock::now_secs(), 0).await? {
        if plan.prepared.is_none() || !crate::operations::dids::role_keys::is_raise_plan(&plan) {
            continue;
        }
        let PlanSubject::Identity { did } = &plan.subject else {
            continue;
        };
        if is_own_log(webvh_ks, vta_did, did).await {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// The withdrawn (quarantined) raise of this VTA's own identity that holds a
/// signed entry, if any.
async fn withdrawn_raise(
    plans_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    vta_did: &str,
) -> Result<Option<Plan>, AppError> {
    for plan in PlanStore::new(plans_ks).quarantined().await? {
        if plan.prepared.is_none() || !crate::operations::dids::role_keys::is_raise_plan(&plan) {
            continue;
        }
        let PlanSubject::Identity { did } = &plan.subject else {
            continue;
        };
        if is_own_log(webvh_ks, vta_did, did).await {
            return Ok(Some(plan));
        }
    }
    Ok(None)
}

/// Whether `plan` raises this VTA's own identity and holds a signed entry:
/// the reconciler leaves it to [`settle`] (held) or [`settle_withdrawn`]
/// (quarantined).
pub(crate) async fn is_held_own_raise(deps: &AppendDeps<'_>, plan: &Plan) -> bool {
    let Some(vta_did) = deps.config.vta_did.as_deref() else {
        return false;
    };
    let PlanSubject::Identity { did } = &plan.subject else {
        return false;
    };
    plan.prepared.is_some()
        && crate::operations::dids::role_keys::is_raise_plan(plan)
        && is_own_log(deps.webvh_ks, vta_did, did).await
}

/// At boot, before the VTA loads its own keys: a raise of its own identity
/// that holds a signed entry is in flight again — its keys refused at every
/// door until the supervisor settles it — and so is a withdrawn one, until a
/// read of the host's public log shows the base ([`settle_withdrawn`]). A
/// plan store that cannot be read is taken as holding one (fail closed).
pub async fn held_at_boot(plans_ks: &KeyspaceHandle, webvh_ks: &KeyspaceHandle, vta_did: &str) {
    match withdrawn_raise(plans_ks, webvh_ks, vta_did).await {
        Ok(None) => {}
        Ok(Some(plan)) => {
            warn!(
                did = %vta_did,
                preview_id = %plan.preview_id,
                "a raise of this VTA's own identity was withdrawn; its keys are refused until a \
                 read of the host shows it serves the pre-raise log"
            );
            own_identity::begin_own_raise(vta_did);
        }
        Err(e) => {
            error!(
                security_alert = true,
                did = %vta_did,
                error = %e,
                "whether a raise of this VTA's own identity was withdrawn cannot be read; its \
                 keys are refused until it is settled"
            );
            own_identity::begin_own_raise(vta_did);
        }
    }
    match held_raise(plans_ks, webvh_ks, vta_did).await {
        Ok(None) => {}
        Ok(Some(plan)) => {
            warn!(
                security_alert = true,
                did = %vta_did,
                preview_id = %plan.preview_id,
                "a raise of this VTA's own identity was published or held and not completed; \
                 its keys are refused until it is settled"
            );
            own_identity::begin_own_raise(vta_did);
        }
        Err(e) => {
            error!(
                security_alert = true,
                did = %vta_did,
                error = %e,
                "whether a raise of this VTA's own identity is held cannot be read; its keys are \
                 refused until it is settled"
            );
            own_identity::begin_own_raise(vta_did);
        }
    }
}

/// At boot, before the VTA loads its own keys: once its identity is raised
/// (the marker), a document it cannot read strictly refuses the start —
/// whatever `allow_degraded` says. The level-1 convention is never the
/// answer: after a raise `#key-0` and `#key-1` are retired keys (VTI-KEY-125).
pub async fn refuse_boot_if_unreadable(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Result<(), AppError> {
    let key_record_did = crate::self_keys::key_record_did_for(vta_did, webvh_ks).await;
    if !crate::self_keys::own_identity_raised(&key_record_did, webvh_ks).await {
        // No marker. A key-role document here means the marker was deleted:
        // every key-role own did:webvh is marked before it is committed, and
        // the marker is never removed. Never read that as level 1 (#3364
        // review, S1).
        if crate::self_keys::unmarked_key_role_document(&key_record_did, webvh_ks, webs_ks).await {
            error!(
                security_alert = true,
                did = %vta_did,
                "this VTA's own did:webvh document is a key-role identity but the raise marker \
                 is missing; refusing to start"
            );
            return Err(AppError::Internal(format!(
                "this VTA's own identity {vta_did} is a key-role identity (key assurance level \
                 2), and the raise marker every such identity carries is missing from the store: \
                 the store has been altered. The VTA does not start on it; recover by restoring \
                 a backup (`vta/backup/*`), which carries the log and the marker"
            )));
        }
        return Ok(());
    }
    match crate::self_keys::self_keys_strict(vta_did, webvh_ks, webs_ks).await {
        Ok(_) => Ok(()),
        Err(e) => {
            error!(
                security_alert = true,
                did = %vta_did,
                error = %e,
                "this VTA's own identity was raised to key roles and its document cannot be read; \
                 refusing to start rather than sign with the retired level-1 keys"
            );
            Err(AppError::Internal(format!(
                "this VTA's own identity {vta_did} was raised to key assurance level 2, and its \
                 document cannot be read: {e}. The VTA does not start on the level-1 keys, \
                 which the raise retired; restore the identity's log (a backup restore, or \
                 the log the host serves) and start again"
            )))
        }
    }
}

/// Wrap `ask`, a request to the identity's host, as the one ask a refusal of
/// this VTA's own keys allows, when the identity is its own (`vta_did`).
pub(crate) async fn as_own_ask<F: std::future::Future>(vta_did: Option<&str>, ask: F) -> F::Output {
    match vta_did {
        Some(did) => own_identity::asking_the_host(did, ask).await,
        None => ask.await,
    }
}

/// What [`settle`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Settled {
    /// No raise of the VTA's own identity holds a signed entry.
    NothingHeld,
    /// The held raise is committed and its keys activated: switch now.
    Completed { version_id: String },
    /// Not served yet, or not decidable now; tried again next pass.
    Waiting(String),
}

/// What the identity's host serves publicly, against a raise: read from the
/// log at the URL the DID names, unsigned, as a resolver reads it — never the
/// host's word for its head, and never a request signed with a level-1 key
/// the served document may no longer list (#3342 review, L1).
#[derive(Debug, Clone, PartialEq, Eq)]
enum HostLog {
    /// Exactly the base log with the raise's entry after it.
    ServesEntry,
    /// Exactly the base log: the raise is not served.
    ServesBase,
    /// Something else: neither the base nor the raise.
    ServesOther(String),
    /// Nothing could be read.
    Unread(String),
}

fn log_lines(log: &str) -> Vec<&str> {
    log.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// Classify `served` against the base log and the base log with the entry
/// (`full_log`): whole lines compared, so the entry's version id and its
/// signed bytes both count. Pure.
fn classify(served: Option<&str>, base_log: &str, full_log: &str) -> HostLog {
    let Some(served) = served else {
        return HostLog::Unread("nothing is served at the identity's log URL".into());
    };
    let served = log_lines(served);
    if served == log_lines(full_log) {
        HostLog::ServesEntry
    } else if served == log_lines(base_log) {
        HostLog::ServesBase
    } else {
        HostLog::ServesOther(format!("a log of {} entries", served.len()))
    }
}

/// Where the log of `did` (a did:webvh log DID) is served: the URL a
/// resolver fetches.
fn log_url(did: &str) -> Result<String, String> {
    crate::webvh_host::did_log_url(did)
}

/// The log `did` serves publicly, read as a resolver reads it, unsigned.
#[cfg(not(test))]
async fn public_log(did: &str) -> Result<Option<String>, String> {
    let url = log_url(did)?;
    crate::webvh_host::fetch_public_log(&url)
        .await
        .map_err(|e| e.to_string())
}

/// The log `did` serves publicly; in tests, what [`public_log_hook`] answers
/// (nothing, when no answer is set).
#[cfg(test)]
async fn public_log(did: &str) -> Result<Option<String>, String> {
    let _ = log_url(did);
    public_log_hook::get(did).unwrap_or_else(|| Err("no public log is set in this test".into()))
}

/// What a test's host serves publicly for a DID.
#[cfg(test)]
pub(crate) mod public_log_hook {
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};

    type Source = Arc<dyn Fn() -> Result<Option<String>, String> + Send + Sync>;

    static LOGS: LazyLock<Mutex<HashMap<String, Source>>> = LazyLock::new(Default::default);

    /// Answer whatever `source` returns when asked, e.g. the log a stub host
    /// serves at that moment.
    pub(crate) fn set_with(
        did: &str,
        source: impl Fn() -> Result<Option<String>, String> + Send + Sync + 'static,
    ) {
        LOGS.lock()
            .unwrap()
            .insert(did.to_string(), Arc::new(source));
    }

    pub(super) fn get(did: &str) -> Option<Result<Option<String>, String>> {
        let source = LOGS.lock().unwrap().get(did).cloned()?;
        Some(source())
    }
}

async fn read_host_log(did: &str, base_log: &str, full_log: &str) -> HostLog {
    match public_log(did).await {
        Ok(served) => classify(served.as_deref(), base_log, full_log),
        Err(e) => HostLog::Unread(e),
    }
}

/// Whether the host serves `full_log` — the base log with the raise's entry —
/// read from its public log, unsigned: the read-back of a publish whose reply
/// did not come (#3342 review, L1), for the VTA's own identity and for one
/// whose host gives no answer the VTA can take.
pub(super) async fn host_serves_log(did: &str, base_log: &str, full_log: &str) -> bool {
    read_host_log(did, base_log, full_log).await == HostLog::ServesEntry
}

/// Record a read of the host, or forget the last one: the evidence a withdrawal
/// of the raise needs (`key_role_reconcile::own_raise_withdrawable`) is a read
/// of the host serving the base log, and a later read that shows anything
/// else, or nothing, takes it away.
async fn note_host_read(
    plans: &PlanStore<'_>,
    preview_id: &str,
    served_base: Option<&str>,
) -> Result<(), AppError> {
    let mut obs = plans.observation(preview_id).await?;
    match served_base {
        Some(version) => {
            obs.host_version_id = Some(version.to_string());
            obs.host_read_at = Some(crate::clock::now_secs());
        }
        None => {
            obs.host_version_id = None;
            obs.host_read_at = None;
        }
    }
    plans.observe(preview_id, &obs).await
}

/// The first wait before publishing a held raise again, in seconds; doubled
/// after each failure up to [`REPUBLISH_CAP_SECS`].
const REPUBLISH_FIRST_SECS: i64 = 30;
/// The longest wait between republishes.
const REPUBLISH_CAP_SECS: i64 = 1800;
/// Failed republishes after which the supervisor stops publishing the held
/// raise and tells the operator to discard it (#3342 review, L3).
const REPUBLISH_MAX_FAILURES: u32 = 12;

/// The supervisor's republishing of one held raise. Process state: a restart
/// tries again from the first wait.
#[derive(Debug, Clone, Copy, Default)]
struct Republish {
    failures: u32,
    next_at: i64,
    stopped: bool,
}

static REPUBLISH: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Republish>>,
> = std::sync::LazyLock::new(Default::default);

fn republish_state(preview_id: &str) -> Republish {
    REPUBLISH
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(preview_id)
        .copied()
        .unwrap_or_default()
}

fn set_republish_state(preview_id: &str, state: Option<Republish>) {
    let mut map = REPUBLISH.lock().unwrap_or_else(|p| p.into_inner());
    match state {
        Some(s) => map.insert(preview_id.to_string(), s),
        None => map.remove(preview_id),
    };
}

/// Whether the host declared it refuses the publish (a request it answered
/// and will refuse again), as opposed to failing to answer.
fn declared_refusal(e: &AppError) -> bool {
    matches!(
        e,
        AppError::Validation(_)
            | AppError::Forbidden(_)
            | AppError::Conflict(_)
            | AppError::NotFound(_)
    )
}

/// The operator's way out of a raise the host will not take.
fn discard_hint(preview_id: &str) -> String {
    format!(
        "stop the VTA and run `vta key-roles plans discard {preview_id}` once this VTA has read \
         the host serving the pre-raise log for {} seconds after the last publish attempt: the \
         level-1 keys come back into force only on that evidence",
        super::key_role_reconcile::DISCARD_QUIESCENCE_SECS
    )
}

/// Settle the held raise of this VTA's own identity, if there is one: commit
/// it once the host's public log serves it, record each read of the host
/// serving the base (the evidence a withdrawal needs), and publish the same
/// entry again while the base is served — with capped backoff, stopping on a
/// declared refusal or after [`REPUBLISH_MAX_FAILURES`]. Never withdraws it
/// (module docs).
pub async fn settle(deps: &AppendDeps<'_>) -> Result<Settled, AppError> {
    let Some(vta_did) = deps.config.vta_did.clone() else {
        return Ok(Settled::NothingHeld);
    };
    let Some(plan) = held_raise(deps.plans_ks, deps.webvh_ks, &vta_did).await? else {
        return Ok(Settled::NothingHeld);
    };
    let PlanSubject::Identity { did } = &plan.subject else {
        return Ok(Settled::NothingHeld);
    };
    // Every append of the identity holds this through publish and commit: a
    // live apply finishes first.
    let _guard = DID_UPDATE_LOCKS.acquire(did).await;
    let plans = PlanStore::new(deps.plans_ks);
    let Some(claimed) = plans
        .take_over(&plan.preview_id, crate::clock::now_secs(), 0)
        .await?
    else {
        return Ok(Settled::Waiting("the raise is no longer claimed".into()));
    };
    let Some(prepared) = claimed.plan().prepared.clone() else {
        return Ok(Settled::Waiting("the raise holds no entry".into()));
    };
    let entry: PreparedEntry = serde_json::from_value(prepared)
        .map_err(|e| AppError::Internal(format!("the raise's held entry cannot be read: {e}")))?;
    let Some(head) = read_head(deps.webvh_ks, did).await? else {
        return Ok(Settled::Waiting(format!("{did} is no longer held here")));
    };
    let completed = |version_id: String| Settled::Completed { version_id };
    if head.version_id == entry.version_id {
        // Committed before the process stopped: finish the local half.
        let log = head.log.clone();
        super::key_role_reconcile::complete(deps, &plans, claimed, &head, &entry, &log).await?;
        set_republish_state(&plan.preview_id, None);
        return Ok(completed(entry.version_id));
    }
    if head.version_id != entry.base_version_id {
        error!(
            security_alert = true,
            did = %did,
            head = %head.version_id,
            base = %entry.base_version_id,
            "the held raise of this VTA's own identity is at neither its base nor its entry; \
             its keys stay refused until an operator settles it"
        );
        return Ok(Settled::Waiting(format!(
            "the log is at {}, the raise's base is {}",
            head.version_id, entry.base_version_id
        )));
    }
    let full_log = format!("{}{}\n", with_newline(&head.log), entry.log_entry);
    if head.record.server_id == "serverless" {
        // Nothing left the VTA but in the reply to the request, and nothing
        // tells this VTA whether its operator published that reply: it is
        // committed and switched, and the VTA may sign with keys its served
        // document does not list until the operator publishes the entry. The
        // level-1 keys are retired either way.
        super::key_role_reconcile::complete(deps, &plans, claimed, &head, &entry, &full_log)
            .await?;
        return Ok(completed(entry.version_id));
    }
    match read_host_log(&head.record.did, &head.log, &full_log).await {
        HostLog::ServesEntry => {
            super::key_role_reconcile::complete(deps, &plans, claimed, &head, &entry, &full_log)
                .await?;
            set_republish_state(&plan.preview_id, None);
            return Ok(completed(entry.version_id));
        }
        HostLog::ServesBase => {
            note_host_read(&plans, &plan.preview_id, Some(&head.version_id)).await?;
        }
        HostLog::ServesOther(what) => {
            note_host_read(&plans, &plan.preview_id, None).await?;
            error!(
                security_alert = true,
                did = %did,
                served = %what,
                "the host serves neither the base nor the raise of this VTA's own identity; its \
                 keys stay refused until an operator settles it"
            );
            return Ok(Settled::Waiting(format!(
                "the host serves {what}, neither the base nor the raise"
            )));
        }
        HostLog::Unread(e) => {
            note_host_read(&plans, &plan.preview_id, None).await?;
            return Ok(Settled::Waiting(format!(
                "the host's log of {} could not be read: {e}",
                head.record.did
            )));
        }
    }
    // The base is served: the same entry again, signed by the level-1 key the
    // served document still lists — when due.
    let now = crate::clock::now_secs();
    let mut republish = republish_state(&plan.preview_id);
    if republish.stopped {
        return Ok(Settled::Waiting(format!(
            "the raise is no longer published again; {}",
            discard_hint(&plan.preview_id)
        )));
    }
    if now < republish.next_at {
        return Ok(Settled::Waiting(format!(
            "the raise is published again in {}s",
            republish.next_at - now
        )));
    }
    plans
        .record_publish_attempt(&plan.preview_id, crate::clock::now_secs())
        .await?;
    match as_own_ask(Some(&vta_did), publish(deps, &head.record, &full_log)).await {
        Ok(()) => {
            super::key_role_reconcile::complete(deps, &plans, claimed, &head, &entry, &full_log)
                .await?;
            set_republish_state(&plan.preview_id, None);
            Ok(completed(entry.version_id))
        }
        Err(e) if declared_refusal(&e) => {
            republish.stopped = true;
            set_republish_state(&plan.preview_id, Some(republish));
            error!(
                security_alert = true,
                did = %did,
                preview_id = %plan.preview_id,
                error = %e,
                "the host refused the raise of this VTA's own identity; it is not published \
                 again, and the VTA's keys stay refused: {}",
                discard_hint(&plan.preview_id)
            );
            Ok(Settled::Waiting(format!("the host refused the raise: {e}")))
        }
        Err(e) => {
            republish.failures = republish.failures.saturating_add(1);
            let wait = REPUBLISH_FIRST_SECS
                .saturating_mul(1i64 << republish.failures.saturating_sub(1).min(16))
                .min(REPUBLISH_CAP_SECS);
            republish.next_at = now.saturating_add(wait);
            if republish.failures >= REPUBLISH_MAX_FAILURES {
                republish.stopped = true;
                error!(
                    security_alert = true,
                    did = %did,
                    preview_id = %plan.preview_id,
                    error = %e,
                    failures = republish.failures,
                    "the raise of this VTA's own identity could not be published again and is \
                     no longer retried; the VTA's keys stay refused: {}",
                    discard_hint(&plan.preview_id)
                );
            }
            set_republish_state(&plan.preview_id, Some(republish));
            Ok(Settled::Waiting(format!(
                "the hosting service did not take the raise: {e}"
            )))
        }
    }
}

/// Switch the running VTA to the keys its stored document lists, forced (the
/// level-1 material is retired even where an id would read the same), and
/// take the raise out of flight. Run only once the raise is committed: the
/// stored document then lists the level-2 keys, so a switch that fails
/// leaves the switch owed to its retry owner, with every key the document
/// does not list taken out (and retired, where the read proves it unlisted).
pub async fn switch_in(state: &crate::server::AppState, vta_did: &str, channel: &str) {
    crate::operations::own_key_switch::mark_owed(vta_did);
    match crate::operations::own_key_switch::switch_to_own_document(
        vta_did,
        &crate::server::own_key_stores(state),
        state,
        channel,
    )
    .await
    {
        Ok(_) => info!(
            did = %vta_did,
            "this VTA switched to the keys of its raised identity in process"
        ),
        Err(e) => error!(
            security_alert = true,
            did = %vta_did,
            error = %e,
            "this VTA's own identity was raised and it could not switch to the level-2 keys; \
             the level-1 keys are out of use, and it is not ready until a retry of the switch \
             succeeds"
        ),
    }
    own_identity::end_own_raise(vta_did);
    state.collection.kick();
}

/// A withdrawn raise of this VTA's own identity (`vta key-roles plans
/// discard`, quarantined with its keys), judged by the host's public log: a
/// raise that landed late is taken back into flight, adopted and switched in
/// (`switch_in` retires the level-1 keys); one whose host serves the base
/// takes a boot's raise out of flight. `true` when it switched.
async fn settle_withdrawn(
    state: &crate::server::AppState,
    deps: &AppendDeps<'_>,
    vta_did: &str,
    plan: &Plan,
    channel: &str,
) -> bool {
    let PlanSubject::Identity { did } = &plan.subject else {
        return false;
    };
    let Some(entry) = plan
        .prepared
        .clone()
        .and_then(|p| serde_json::from_value::<PreparedEntry>(p).ok())
    else {
        return false;
    };
    let Ok(Some(head)) = read_head(deps.webvh_ks, did).await else {
        return false;
    };
    let in_flight = own_identity::own_raise_in_flight(vta_did);
    let landed = if head.version_id == entry.version_id {
        true
    } else if head.version_id != entry.base_version_id || head.record.server_id == "serverless" {
        // Moved on (the generic reconciler supersedes it), or nothing to land.
        false
    } else {
        let full_log = format!("{}{}\n", with_newline(&head.log), entry.log_entry);
        match read_host_log(&head.record.did, &head.log, &full_log).await {
            HostLog::ServesEntry => true,
            HostLog::ServesBase => false,
            other => {
                if in_flight {
                    warn!(did = %vta_did, host = ?other, "this VTA's withdrawn raise cannot be judged yet; its keys stay refused");
                }
                return false;
            }
        }
    };
    if !landed {
        if in_flight {
            // A boot held it in flight until it was known not to land: the
            // host serves the base, the identity moved on, or nothing was
            // published. The keys the stored document lists are used again.
            release_withdrawn(state, vta_did, channel).await;
        }
        return false;
    }
    error!(
        security_alert = true,
        did = %vta_did,
        preview_id = %plan.preview_id,
        "a withdrawn raise of this VTA's own identity is served after all; its keys are taken \
         out of use, and it is adopted and switched in"
    );
    own_identity::begin_own_raise(vta_did);
    own_identity::end_own_sessions(state).await;
    match super::key_role_reconcile::unquarantine_own_raise(deps, plan).await {
        Ok(true) => {}
        other => {
            warn!(did = %vta_did, outcome = ?other, "a withdrawn raise of this VTA's own identity, served after all, could not be taken back; its keys stay refused");
            return false;
        }
    }
    // Held again and in flight: settled as any held raise is, now and on
    // every pass until it is.
    match settle(deps).await {
        Ok(Settled::Completed { .. }) => {
            switch_in(state, vta_did, channel).await;
            true
        }
        other => {
            warn!(did = %vta_did, outcome = ?other, "a withdrawn raise of this VTA's own identity, served after all, is not committed yet; its keys stay refused");
            false
        }
    }
}

/// Take a boot's withdrawn raise out of flight and load the keys the stored
/// document lists (forced: the boot loaded none while it was in flight).
async fn release_withdrawn(state: &crate::server::AppState, vta_did: &str, channel: &str) {
    own_identity::end_own_raise(vta_did);
    crate::operations::own_key_switch::mark_owed(vta_did);
    if let Err(e) = crate::operations::own_key_switch::switch_to_own_document(
        vta_did,
        &crate::server::own_key_stores(state),
        state,
        channel,
    )
    .await
    {
        error!(security_alert = true, did = %vta_did, error = %e, "this VTA could not load the keys its document lists after its withdrawn raise was settled");
    } else {
        info!(did = %vta_did, "this VTA's withdrawn raise is not served; it uses the keys its document lists");
    }
}

/// One pass: settle a raise in flight and switch once it is committed; judge
/// a withdrawn raise by the host's public log; and, once the identity is
/// raised, switch to whatever its stored document lists when its ids changed
/// (`own_key_switch::switch_if_listed_ids_changed`: a read that fails while
/// nothing is owed changes nothing).
pub async fn pass(state: &crate::server::AppState, channel: &str) {
    let config = state.config.read().await.clone();
    let Some(vta_did) = config.vta_did.clone() else {
        return;
    };
    let Some(resolver) = state.did_resolver.as_ref() else {
        if own_identity::own_raise_in_flight(&vta_did) {
            error!(
                security_alert = true,
                did = %vta_did,
                "a raise of this VTA's own identity is in flight and this VTA has no DID \
                 resolver: it cannot be settled, and the VTA's keys stay refused"
            );
        }
        return;
    };
    let deps = AppendDeps::from_app_state(state, &config, resolver);
    let withdrawn = match withdrawn_raise(deps.plans_ks, deps.webvh_ks, &vta_did).await {
        Ok(plan) => plan,
        Err(e) => {
            warn!(did = %vta_did, error = %e, "whether a raise of this VTA's own identity was withdrawn cannot be read this pass");
            None
        }
    };
    if own_identity::own_raise_in_flight(&vta_did) {
        match settle(&deps).await {
            Ok(Settled::Completed { version_id }) => {
                info!(did = %vta_did, version = %version_id, "the held raise of this VTA's own identity is committed");
                switch_in(state, &vta_did, channel).await;
            }
            Ok(Settled::NothingHeld) => {
                // Committed by the request that raised it, whose switch did
                // not run (or has not yet): the stored document decides.
                let key_record_did =
                    crate::self_keys::key_record_did_for(&vta_did, Some(&state.webvh_ks)).await;
                match crate::self_keys::own_document(&key_record_did, Some(&state.webvh_ks), None)
                    .await
                {
                    Some(doc) if !vta_key_roles::is_single_key_identity(&doc) => {
                        switch_in(state, &vta_did, channel).await;
                    }
                    _ => match &withdrawn {
                        Some(plan) => {
                            settle_withdrawn(state, &deps, &vta_did, plan, channel).await;
                        }
                        None => warn!(
                            security_alert = true,
                            did = %vta_did,
                            "a raise of this VTA's own identity is in flight but holds no entry \
                             and its document is not raised; its keys stay refused until a restart"
                        ),
                    },
                }
            }
            Ok(Settled::Waiting(why)) => {
                warn!(did = %vta_did, why = %why, "the raise of this VTA's own identity is not settled yet; its keys stay refused")
            }
            Err(e) => {
                warn!(did = %vta_did, error = %e, "the raise of this VTA's own identity could not be settled this pass")
            }
        }
        return;
    }
    if let Some(plan) = &withdrawn
        && settle_withdrawn(state, &deps, &vta_did, plan, channel).await
    {
        return;
    }
    let key_record_did =
        crate::self_keys::key_record_did_for(&vta_did, Some(&state.webvh_ks)).await;
    if crate::self_keys::own_identity_raised(&key_record_did, Some(&state.webvh_ks)).await
        && let Err(e) = crate::operations::own_key_switch::switch_if_listed_ids_changed(
            &vta_did,
            &crate::server::own_key_stores(state),
            state,
            channel,
        )
        .await
    {
        error!(security_alert = true, did = %vta_did, error = %e, "this VTA could not switch to the keys its raised document lists");
    }
}

static KICK: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

/// Ask the supervisor for a pass now (a raise left unconfirmed).
pub fn kick() {
    KICK.notify_one();
}

/// The supervisor: a pass at once, then every [`PASS_EVERY`] or when kicked.
pub fn spawn(
    state: crate::server::AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            pass(&state, "own-raise").await;
            tokio::select! {
                _ = shutdown.changed() => return,
                () = tokio::time::sleep(PASS_EVERY) => {}
                () = KICK.notified() => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "{\"versionId\":\"1-a\"}\n";
    const FULL: &str = "{\"versionId\":\"1-a\"}\n{\"versionId\":\"2-b\"}\n";

    /// #3342 review, L1 and S2: the host's public log is compared whole, line
    /// by line, with the base log and with the base log and the raise's entry.
    #[test]
    fn the_host_log_is_judged_whole() {
        assert_eq!(classify(Some(FULL), BASE, FULL), HostLog::ServesEntry);
        assert_eq!(
            classify(Some("{\"versionId\":\"1-a\"}\n\n"), BASE, FULL),
            HostLog::ServesBase
        );
        assert!(matches!(
            classify(Some("{\"versionId\":\"2-x\"}\n"), BASE, FULL),
            HostLog::ServesOther(_)
        ));
        assert!(matches!(classify(None, BASE, FULL), HostLog::Unread(_)));
    }

    /// The URL the unsigned read fetches is the DID's own log URL.
    #[test]
    fn the_log_url_is_the_did_s_own() {
        let url = log_url("did:webvh:QmScid:vta.example").expect("a log URL");
        assert!(url.starts_with("https://vta.example/"), "{url}");
        assert!(url.ends_with("did.jsonl"), "{url}");
        assert!(log_url("did:key:z6Mk").is_err());
    }

    /// #3342 review, L3: a declared refusal is told from a failure to answer.
    #[test]
    fn a_declared_refusal_is_told_from_an_outage() {
        assert!(declared_refusal(&AppError::Validation("invalidLog".into())));
        assert!(declared_refusal(&AppError::Forbidden("notOwner".into())));
        assert!(!declared_refusal(&AppError::Internal("timeout".into())));
    }
}
