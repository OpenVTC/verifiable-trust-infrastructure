//! `vta key-roles plans …` — the offline escape for a key-role change that
//! stalled while it was being applied (key-roles plan, step 8c; R2.1, R1.1;
//! VTI-KEY-182).
//!
//! Reads and writes the `dids_plans`, `webvh` and `keys` keyspaces directly,
//! with no running VTA and no operator authentication: the same security
//! model as every other `vta` offline surface — whoever holds the filesystem
//! holds this. fjall's file lock refuses it while the VTA is up.
//!
//! - `list` shows every change to an existing identity that is being applied,
//!   with what the reconciler recorded of its host.
//! - `discard <previewId>` sets one aside and destroys its pending keys — the
//!   committed update successor included — only on the evidence
//!   `operations::did_webvh::key_role_reconcile::discardable` requires: the
//!   identity's local head is the change's base, and (hosted) the host was
//!   recorded serving that base long enough after the last publish attempt.
//!   Never one whose entry the identity's history holds. Audited
//!   `did.keys.discard`, logged `security_alert`.
//!
//! There is no command that completes a change: starting the VTA does, the
//! reconciler publishing the change's own signed entry (nothing is signed
//! here).
//!
//! Not for TEE deployments, as every offline surface.

use std::path::PathBuf;

use vta_key_roles::plan::{PlanState, PlanSubject};

use crate::cli_store::{BREAK_GLASS_ACTOR, CliStore};
use crate::config::AppConfig;
use crate::operations::did_webvh::key_role_reconcile::{DiscardStores, discard};
use crate::operations::dids::plans::PlanStore;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// `vta key-roles plans list`.
pub async fn run_list(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    let plans = PlanStore::new(&plans_ks);
    let mut any = false;
    for plan in plans.stalled(i64::MAX, 0).await? {
        any = true;
        let PlanSubject::Identity { did } = &plan.subject else {
            continue;
        };
        let since = match plan.state {
            PlanState::Applying { since } => chrono::DateTime::from_timestamp(since, 0)
                .map(|t| t.to_rfc3339())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let entry = plan
            .prepared
            .as_ref()
            .and_then(|p| p.get("versionId"))
            .and_then(|v| v.as_str())
            .unwrap_or("none (nothing signed)");
        let obs = plans.observation(&plan.preview_id).await?;
        println!(
            "{}\n  identity:   {did}\n  task:       {}\n  caller:     {}\n  claimed:    {since}\n  \
             base:       {}\n  entry:      {entry}\n  attempts:   {}\n  host serves: {}",
            plan.preview_id,
            plan.type_uri,
            plan.caller,
            plan.base_version_id.as_deref().unwrap_or("?"),
            obs.publish_attempts,
            obs.host_version_id.as_deref().unwrap_or("unknown"),
        );
    }
    if !any {
        println!("No change to a key-role identity is being applied.");
    }
    Ok(())
}

/// `vta key-roles plans discard <previewId> --reason <text>`.
pub async fn run_discard(
    config_path: Option<PathBuf>,
    preview_id: String,
    reason: String,
) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let audit = cs.audit_sink()?;
    let stores = DiscardStores {
        plans_ks: &plans_ks,
        webvh_ks: &webvh_ks,
        keys_ks: &keys_ks,
        audit: &audit,
    };
    let result = discard(
        &stores,
        &preview_id,
        BREAK_GLASS_ACTOR,
        &reason,
        chrono::Utc::now().timestamp(),
    )
    .await;
    cs.persist().await?;
    let plan = result?;
    println!(
        "Discarded {preview_id}: its {} pending key(s) are destroyed and the identity can \
         change again.",
        plan.pending_keys.len()
    );
    Ok(())
}
