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
//! - `discard <previewId>` sets one aside — only on the evidence
//!   `operations::did_webvh::key_role_reconcile::discardable` requires
//!   (hosted: a publish attempt is recorded, and the host was read long
//!   enough after it serving anything but the change's entry — exactly the
//!   local head, for an entry this build cannot read; the running VTA's
//!   reconciler records the read for each stuck state, #3240). Never one
//!   whose entry the identity's history holds. The plan is
//!   **quarantined**, not destroyed: its entry and keys — the committed update
//!   successor included — are kept, unusable, so the running VTA adopts the
//!   entry if it lands late after all, and destroys the keys only once the
//!   identity has moved past that version. Audited `did.keys.discard` with the
//!   keys' derivation paths (never their material), logged `security_alert`.
//!   `--identity-missing` discards one whose identity is no longer held, and
//!   destroys its keys at once: there is no identity to fork.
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
use crate::operations::did_webvh::key_role_reconcile::{DiscardStores, Discarded, discard};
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
        let entry = match plan.prepared.as_ref() {
            None => "none (nothing signed)",
            Some(p) => p
                .get("versionId")
                .and_then(|v| v.as_str())
                .unwrap_or("signed, but unreadable by this build"),
        };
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
    for plan in plans.quarantined().await? {
        let PlanSubject::Identity { did } = &plan.subject else {
            continue;
        };
        let why = match plans.set_aside_for(&plan.preview_id).await? {
            Some(own) => format!(
                "set aside for revocation {own}, which did not go ahead: the VTA puts it back, \
                 its keys kept"
            ),
            None => "discarded, keys kept until the identity moves on".into(),
        };
        println!(
            "{} (quarantined: {why})\n  identity:   {did}\n  base:       {}",
            plan.preview_id,
            plan.base_version_id.as_deref().unwrap_or("?"),
        );
    }
    Ok(())
}

/// `vta key-roles plans discard <previewId> --reason <text>`.
pub async fn run_discard(
    config_path: Option<PathBuf>,
    preview_id: String,
    reason: String,
    identity_missing: bool,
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
        identity_missing,
    )
    .await;
    cs.persist().await?;
    match result? {
        Discarded::Destroyed(plan) => println!(
            "Discarded {preview_id}: its identity is gone, and its {} pending key(s) are \
             destroyed.",
            plan.pending_keys.len()
        ),
        Discarded::Quarantined(plan) => println!(
            "Discarded {preview_id}: the identity can change again. Its {} pending key(s) are \
             quarantined, unusable: if its entry is served after all, the VTA adopts it; once \
             the identity has moved past that version, they are destroyed.",
            plan.pending_keys.len()
        ),
        _ => {}
    }
    Ok(())
}

/// Whether the plan `preview_id` still exists, live or quarantined.
async fn plan_exists(
    plans: &PlanStore<'_>,
    preview_id: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(
        plans.get(preview_id).await?.is_some()
            || plans.get_quarantined(preview_id).await?.is_some(),
    )
}

/// `vta key-roles marks list`: every pending retirement
/// (`role_keys::RETIRE_PENDING_PREFIX`) — a key a change being published
/// removes, refused until its plan retires it — with whether its plan still
/// exists.
pub async fn run_marks_list(config_path: Option<PathBuf>) -> CliResult {
    use crate::operations::dids::role_keys::pending_retirements;
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let plans = PlanStore::new(&plans_ks);
    let marks = pending_retirements(&keys_ks).await?;
    if marks.is_empty() {
        println!("No key is held by a pending retirement.");
    }
    for (key_id, mark) in marks {
        match mark {
            Some(m) => {
                let plan = if plan_exists(&plans, &m.preview_id).await? {
                    "exists"
                } else {
                    "gone: the running VTA resolves it, or `vta key-roles marks lift` lifts it"
                };
                println!(
                    "{key_id}\n  identity:   {}\n  plan:       {} ({plan})",
                    m.did, m.preview_id
                );
            }
            None => println!("{key_id}\n  unreadable by this build"),
        }
    }
    Ok(())
}

/// `vta key-roles marks lift <keyId> --reason <text>`: lift the pending
/// retirement of `key_id`, whose key is then usable again. Refused while its
/// plan exists — the plan's own apply, the reconciler or a discard settles
/// it. Audited `did.keys.retirementResolved` and logged `security_alert`:
/// lifting one whose entry was published makes a removed key usable, so read
/// the identity's document first.
pub async fn run_marks_lift(
    config_path: Option<PathBuf>,
    key_id: String,
    reason: String,
) -> CliResult {
    use crate::operations::dids::role_keys::{lift_pending_retirement, pending_retirements};
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let plans = PlanStore::new(&plans_ks);
    let Some((_, mark)) = pending_retirements(&keys_ks)
        .await?
        .into_iter()
        .find(|(id, _)| *id == key_id)
    else {
        return Err(
            format!("no pending retirement holds `{key_id}` (vta key-roles marks list)").into(),
        );
    };
    if let Some(m) = &mark
        && plan_exists(&plans, &m.preview_id).await?
    {
        return Err(format!(
            "the plan {} of `{key_id}`'s pending retirement still exists, and settles it: use \
             vta key-roles plans list / discard",
            m.preview_id
        )
        .into());
    }
    let detail = format!(
        "lifted offline: {reason}; previewId={} did={}",
        mark.as_ref().map_or("?", |m| m.preview_id.as_str()),
        mark.as_ref().map_or("?", |m| m.did.as_str()),
    );
    // Audited first: a lift that cannot be audited does not happen (#3244
    // fourth review).
    vta_audit::record_with_detail(
        &cs.audit_sink()?,
        crate::operations::did_webvh::key_role_reconcile::MARK_RESOLVED_ACTION,
        BREAK_GLASS_ACTOR,
        Some(&key_id),
        "success",
        Some(crate::cli_store::BREAK_GLASS_CHANNEL),
        None,
        Some(&detail),
    )
    .await?;
    lift_pending_retirement(&keys_ks, &key_id).await?;
    tracing::warn!(security_alert = true, key_id = %key_id, detail = %detail,
        "a pending retirement was lifted offline");
    cs.persist().await?;
    println!("Lifted the pending retirement of {key_id}: the key is usable again.");
    Ok(())
}
