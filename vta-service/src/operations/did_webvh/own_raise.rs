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
//!    owed, with every key the document does not list retired, and its retry
//!    owner (`retry_owed_switch`) installs the level-2 keys.
//!
//! # A raise the request did not see through
//!
//! A publish the host did not confirm, a crash between the publish and the
//! commit, or a commit whose switch never ran: the raise stays in flight (a
//! boot finding one held enters it again, [`held_at_boot`]) and
//! [`spawn`]'s supervisor settles it — at once, then every
//! [`PASS_EVERY`] — by what a resolver reads of the identity, never by the
//! host's word for its head: the host answers `did/info` only to a request
//! signed with a key its served document lists, which the level-1 key no
//! longer is once the raise lands, and the level-2 key is not loaded until the
//! switch. Served, the raise is completed and switched. Still the base, the
//! held entry is published again (the same entry, never a second one). A
//! held own raise is never withdrawn automatically: a publish the host did not
//! acknowledge may land at any time (R1.1), and a withdrawn raise the host
//! later serves would leave the VTA signing with keys its document does not
//! list. Until it is served the VTA's keys stay refused and `/readyz`
//! answers `503`; the operator escape (`vta key-roles plans discard`) is the
//! way out of one the host will never take.
//!
//! The generic reconciler leaves a held own raise alone
//! (`key_role_reconcile::reconcile_stalled`): it would commit without the
//! switch.

use std::time::Duration;

use chrono::Utc;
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
/// verifies). The spec's `PreviewWarning` names none of these.
pub(crate) fn preview_notes() -> Value {
    json!({
        "consumerSdk": "this VTA will sign the credentials it issues with a proof set from its \
            attestation keys (Ed25519 and ML-DSA-44): every party verifying them needs a \
            release of the VTI SDK that verifies proof sets (#3328) before you raise",
        "provisioning": "at level 2 a provisioning credential is signed through \
            vta/dids/attest as the caller, who must hold sign-attestation for this VTA's own \
            identity: in practice a super-admin (pnm acl update <did> --capabilities-all)",
        "document": "the document drops #key-0, #key-1 and #sealed-transfer-0 and lists \
            attestation, operational and messaging keys of the vta-key-roles layout, under \
            key-derived ids; its ML-KEM-1024 key is carried into messaging unchanged; the \
            update authority moves to a level-2 key",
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
    for plan in plans.stalled(Utc::now().timestamp(), 0).await? {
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
/// the reconciler leaves it to [`settle`].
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
/// door until the supervisor settles it. A plan store that cannot be read is
/// taken as holding one (fail closed).
pub async fn held_at_boot(plans_ks: &KeyspaceHandle, webvh_ks: &KeyspaceHandle, vta_did: &str) {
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
pub enum Settled {
    /// No raise of the VTA's own identity holds a signed entry.
    NothingHeld,
    /// The held raise is committed and its keys activated: switch now.
    Completed { version_id: String },
    /// Not served yet, or not decidable now; tried again next pass.
    Waiting(String),
}

/// Whether `served` lists every verification method of the document the
/// raise publishes, with its key: the host serves the raise.
fn serves_raise(served: &Value, raised: &Value) -> bool {
    let keys = |doc: &Value| -> Vec<String> {
        doc.get("verificationMethod")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|vm| vm.get("publicKeyMultibase").and_then(Value::as_str))
            .map(str::to_string)
            .collect()
    };
    let want = keys(raised);
    let have = keys(served);
    !want.is_empty() && want.iter().all(|k| have.contains(k))
}

/// Settle the held raise of this VTA's own identity, if there is one: commit
/// it once a resolver reads it served, publish the same entry again while the
/// base is served. Never withdraws it (module docs).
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
        .take_over(&plan.preview_id, Utc::now().timestamp(), 0)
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
        // Nothing left the VTA but in the reply to the request: commit it.
        super::key_role_reconcile::complete(deps, &plans, claimed, &head, &entry, &full_log)
            .await?;
        return Ok(completed(entry.version_id));
    }
    let raised = plan.preview.get("document").cloned().unwrap_or(Value::Null);
    match super::published_own_document(deps.did_resolver, &head.record.did).await {
        Ok(served) if serves_raise(&served, &raised) => {
            super::key_role_reconcile::complete(deps, &plans, claimed, &head, &entry, &full_log)
                .await?;
            return Ok(completed(entry.version_id));
        }
        Ok(_) => {}
        Err(e) => {
            return Ok(Settled::Waiting(format!(
                "{} does not resolve: {e}",
                head.record.did
            )));
        }
    }
    // The base is served: the same entry again, signed by the level-1 key the
    // served document still lists.
    plans
        .record_publish_attempt(&plan.preview_id, Utc::now().timestamp())
        .await?;
    match as_own_ask(Some(&vta_did), publish(deps, &head.record, &full_log)).await {
        Ok(()) => {
            super::key_role_reconcile::complete(deps, &plans, claimed, &head, &entry, &full_log)
                .await?;
            Ok(completed(entry.version_id))
        }
        Err(e) => Ok(Settled::Waiting(format!(
            "the hosting service did not take the raise: {e}"
        ))),
    }
}

/// Switch the running VTA to the keys its stored document lists, forced (the
/// level-1 material is retired even where an id would read the same), and
/// take the raise out of flight. Run only once the raise is committed: the
/// stored document then lists the level-2 keys, so a switch that fails still
/// retires every level-1 key and leaves the switch owed to its retry owner.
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
             the level-1 keys are retired, and it is not ready until a retry of the switch \
             succeeds"
        ),
    }
    own_identity::end_own_raise(vta_did);
    state.collection.kick();
}

/// One pass: settle a raise in flight and switch once it is committed; and,
/// once the identity is raised, switch to whatever its stored document lists
/// (a no-op while the ids are those held).
pub async fn pass(state: &crate::server::AppState, channel: &str) {
    let Some(resolver) = state.did_resolver.as_ref() else {
        return;
    };
    let config = state.config.read().await.clone();
    let Some(vta_did) = config.vta_did.clone() else {
        return;
    };
    if own_identity::own_raise_in_flight(&vta_did) {
        let deps = AppendDeps::from_app_state(state, &config, resolver);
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
                    _ => warn!(
                        security_alert = true,
                        did = %vta_did,
                        "a raise of this VTA's own identity is in flight but holds no entry and \
                         its document is not raised; its keys stay refused"
                    ),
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
    let key_record_did =
        crate::self_keys::key_record_did_for(&vta_did, Some(&state.webvh_ks)).await;
    if crate::self_keys::own_identity_raised(&key_record_did, Some(&state.webvh_ks)).await
        && let Err(e) = crate::operations::own_key_switch::switch_to_own_document(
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

    #[test]
    fn a_raise_is_served_only_when_every_raised_key_is_listed() {
        let raised = json!({"verificationMethod": [
            {"id": "#a", "publicKeyMultibase": "zA"},
            {"id": "#b", "publicKeyMultibase": "zB"},
        ]});
        let base = json!({"verificationMethod": [{"id": "#key-0", "publicKeyMultibase": "zK"}]});
        assert!(!serves_raise(&base, &raised));
        assert!(serves_raise(&raised, &raised));
        assert!(!serves_raise(&raised, &json!({})));
    }
}
