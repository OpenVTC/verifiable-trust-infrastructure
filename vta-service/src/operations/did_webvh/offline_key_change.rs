//! Key changes of the mediator this VTA connects through, made offline (`vta
//! did-mgmt dids upgrade`; VTI-KEY-231). The running VTA refuses them: the
//! mediator could not fetch its new keys over the connection the change cuts
//! (`holder_guard`).
//!
//! They are the online changes, by the same code and through the same plan,
//! with two checks left to the operator, who can open the stopped VTA's store
//! and is shown the preview: that the holder gets its keys, and the step-up
//! (VTI-KEY-180). Everything that can be known to fail is refused before
//! anything is signed, a host that does not answer among it ([`ready`]).
//!
//! An entry that is signed and not confirmed by its host is finished by the
//! same command, never by the running VTA ([`finished_by_operator`]), which
//! would publish it while nobody is there to deliver the keys.

use serde_json::{Value, json};
use vta_key_roles::plan::{Plan, PlanState, PlanSubject, request_digest};

use super::key_role_append::{AppendDeps, IdentityHead, host_head, read_head};
use super::key_roles_upgrade::{
    KeyRoleUpgrade, KeyRoleUpgradeError, OFFLINE_CHANNEL, upgrade_from,
};
use super::{key_roles_held, key_roles_rotate};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::DidStores;
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::role_keys::is_raise_plan;

const UPGRADE: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5;

/// Whether `plan` holds an entry an offline command signed, which only that
/// command publishes: the running VTA keeps it and says so.
pub(crate) fn finished_by_operator(plan: &Plan) -> bool {
    // No caller on the wire has a `cli:` name (`is_local_cli_principal`).
    plan.holds_signed_entry() && plan.caller.starts_with("cli:") && is_raise_plan(plan)
}

/// The plans [`finished_by_operator`], each with its DID.
pub async fn waiting(plans_ks: &crate::store::KeyspaceHandle) -> Result<Vec<Waiting>, AppError> {
    Ok(PlanStore::new(plans_ks)
        .stalled(i64::MAX, 0)
        .await?
        .into_iter()
        .filter(finished_by_operator)
        .filter_map(|plan| match &plan.subject {
            PlanSubject::Identity { did } => Some(Waiting {
                did: did.clone(),
                preview_id: plan.preview_id.clone(),
            }),
            _ => None,
        })
        .collect())
}

/// A signed entry that waits for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Waiting {
    pub did: String,
    pub preview_id: String,
}

impl Waiting {
    /// What to do about it, for the log and `vta status`.
    pub fn advice(&self) -> String {
        format!(
            "a key change of {did}, made offline, is signed but not confirmed as published. This \
             VTA does not publish it, and hands out none of the keys it removes, so the mediator \
             and this VTA may not connect. Stop the VTA and finish it: {command}",
            did = self.did,
            command = self.command(),
        )
    }

    /// The command that finishes it.
    pub fn command(&self) -> String {
        format!("vta did-mgmt dids upgrade --did {}", self.did)
    }
}

/// Warn of every entry that waits for the operator; at each start.
pub(crate) async fn warn_of_waiting(plans_ks: &crate::store::KeyspaceHandle) {
    match waiting(plans_ks).await {
        Ok(all) => {
            for w in all {
                tracing::warn!(did = %w.did, preview_id = %w.preview_id, "{}", w.advice());
            }
        }
        Err(e) => tracing::warn!(error = %e, "the offline key changes that wait cannot be read"),
    }
}

/// A raise to level 2 of the mediator this VTA connects through, previewed or
/// found waiting.
#[derive(Debug)]
pub struct OfflineRaise {
    raw: Value,
    /// `IdentityChangePreview`, for the operator.
    pub preview: Value,
    /// Its entry is signed already: applying it publishes that entry.
    pub resumes: bool,
}

impl OfflineRaise {
    /// The raise of `did` that waits, or a new preview of one. Nothing is
    /// signed or published.
    pub async fn preview(
        deps: &AppendDeps<'_>,
        stores: DidStores<'_>,
        auth: &AuthClaims,
        did: &str,
        keep_single_key: bool,
    ) -> Result<Self, KeyRoleUpgradeError> {
        let head = admitted(deps, auth, did).await?;
        if let Some(plan) = waiting_plan(deps, &head.record.did).await? {
            return resume(plan, auth, did);
        }
        ready(deps, &head).await?;
        let mut raw = request(did, &head.version_id, keep_single_key);
        let asked = upgrade_from(deps, stores, auth, UPGRADE, None, &raw, OFFLINE_CHANNEL).await?;
        let KeyRoleUpgrade::Previewed { mut response, .. } = asked else {
            return Err(AppError::Internal("a preview was applied".into()).into());
        };
        let preview = response["preview"].take();
        raw["previewId"] = preview["previewId"].clone();
        Ok(Self {
            raw,
            preview,
            resumes: false,
        })
    }

    /// How long until this signed entry may be taken up again, in seconds: an
    /// earlier command's hold on it has to lapse first.
    pub async fn held_for(&self, deps: &AppendDeps<'_>) -> Result<u64, AppError> {
        let plan = PlanStore::new(deps.plans_ks).get(self.preview_id()).await?;
        let Some(PlanState::Applying { since }) = plan.map(|p| p.state) else {
            return Ok(0);
        };
        let until = since.saturating_add(super::key_roles::APPLY_LEASE_SECS);
        Ok(u64::try_from(until.saturating_sub(crate::clock::now_secs())).unwrap_or(0))
    }

    /// Apply it; the applied response. Nothing is signed without the `pending`
    /// row of the break (`holder_guard::answered_offline`).
    pub async fn apply(
        &self,
        deps: &AppendDeps<'_>,
        stores: DidStores<'_>,
        auth: &AuthClaims,
    ) -> Result<Value, KeyRoleUpgradeError> {
        let did = self.raw["did"].as_str().unwrap_or_default();
        let head = admitted(deps, auth, did).await?;
        // The operator may have taken a while to confirm.
        if !self.resumes {
            ready(deps, &head).await?;
        }
        let raw = &self.raw;
        match upgrade_from(deps, stores, auth, UPGRADE, None, raw, OFFLINE_CHANNEL).await? {
            KeyRoleUpgrade::Applied(response) => Ok(response),
            other => Err(AppError::Internal(format!("not applied: {other:?}")).into()),
        }
    }

    /// Whether its entry is signed and not confirmed as published.
    pub async fn waits(&self, deps: &AppendDeps<'_>) -> Result<bool, AppError> {
        Ok(PlanStore::new(deps.plans_ks)
            .get(self.preview_id())
            .await?
            .is_some_and(|p| finished_by_operator(&p)))
    }

    fn preview_id(&self) -> &str {
        self.raw["previewId"].as_str().unwrap_or_default()
    }
}

fn request(did: &str, base: &str, keep_single_key: bool) -> Value {
    json!({
        "did": did,
        "toLevel": 2,
        "previousKeys": if keep_single_key { "keep" } else { "retire" },
        "expectedVersionId": base,
    })
}

/// The request `plan` was made by, whatever the operator asks for now: a
/// signed entry is finished, never changed.
fn resume(plan: Plan, auth: &AuthClaims, did: &str) -> Result<OfflineRaise, KeyRoleUpgradeError> {
    let PlanSubject::Identity { did: log_did } = &plan.subject else {
        return Err(AppError::Internal("a raise that names no identity".into()).into());
    };
    let base = plan.base_version_id.clone().unwrap_or_default();
    for named in [did, log_did.as_str()] {
        for keep in [true, false] {
            let mut raw = request(named, &base, keep);
            let digest = request_digest(UPGRADE, &raw)
                .map_err(|e| AppError::Internal(format!("request digest: {e}")))?;
            if digest == plan.request_digest && plan.caller == auth.did {
                raw["previewId"] = json!(plan.preview_id);
                return Ok(OfflineRaise {
                    raw,
                    preview: plan.preview,
                    resumes: true,
                });
            }
        }
    }
    Err(AppError::Conflict(format!(
        "the raise {} of {did} that waits was not made by this version of the command; finish it \
         with the version that made it",
        plan.preview_id
    ))
    .into())
}

async fn waiting_plan(deps: &AppendDeps<'_>, log_did: &str) -> Result<Option<Plan>, AppError> {
    Ok(PlanStore::new(deps.plans_ks)
        .stalled(i64::MAX, 0)
        .await?
        .into_iter()
        .filter(finished_by_operator)
        .find(|p| matches!(&p.subject, PlanSubject::Identity { did } if did == log_did)))
}

/// Only the local operator, and only for the mediator this VTA connects
/// through: every other DID has its online task. Its head.
async fn admitted(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    did: &str,
) -> Result<IdentityHead, KeyRoleUpgradeError> {
    if !auth.is_local_cli_principal() {
        return Err(KeyRoleUpgradeError::Denied(
            "only the offline command changes a DID this way".into(),
        ));
    }
    let not_held = || AppError::NotFound(format!("DID `{did}` is not held on this VTA"));
    let log_did = crate::webvh_store::log_did_for(deps.webvh_ks, did)
        .await?
        .ok_or_else(not_held)?;
    if key_roles_rotate::is_own_identity(deps, did, &log_did).await?
        || !key_roles_held::is_transport(deps, &log_did).await?
    {
        return Err(AppError::Validation(format!(
            "{did} is not the mediator this VTA connects through. Start the VTA and use `pnm \
             did-mgmt dids upgrade --did {did}`"
        ))
        .into());
    }
    Ok(read_head(deps.webvh_ks, &log_did)
        .await?
        .ok_or_else(not_held)?)
}

/// What would stop the change after its entry is signed, asked before: a log
/// that needs witness proofs, and a host that does not answer or is not at
/// our version.
async fn ready(deps: &AppendDeps<'_>, head: &IdentityHead) -> Result<(), AppError> {
    let did = &head.record.did;
    let state = super::update::state_from_jsonl_pub(&head.log)
        .map_err(|e| AppError::Internal(format!("read the log of {did}: {e}")))?;
    // Its text says that nothing was changed.
    super::update::refuse_witnessed_log(did, &state)
        .map_err(|e| AppError::Conflict(e.to_string()))?;
    if head.record.server_id == "serverless" {
        return Ok(());
    }
    let why = match host_head(deps, &head.record).await {
        Ok(Some(v)) if v == head.version_id => return Ok(()),
        Ok(Some(v)) => format!(
            "its hosting server is at version {v}, and this VTA at {}",
            head.version_id
        ),
        Ok(None) => "its hosting server does not say which version it has".into(),
        // A VTA's DID document is often served by the VTA itself, which is
        // stopped now: the host then refuses, unable to check the signature.
        Err(e) => format!(
            "its hosting server did not answer, or refused ({e}). This command reaches one over \
             HTTPS only, and the server must be able to fetch this VTA's own DID document while \
             the VTA is stopped. If the VTA serves that document itself, serve its `did.jsonl` \
             at the same address with another web server until the change is made (`vta did-mgmt \
             dids get-log {}`)",
            deps.config.vta_did.as_deref().unwrap_or("<this VTA's DID>")
        ),
    };
    Err(AppError::Conflict(format!(
        "{did} cannot be changed now: {why}. Nothing was changed"
    )))
}
