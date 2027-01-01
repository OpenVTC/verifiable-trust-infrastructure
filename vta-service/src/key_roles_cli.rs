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
//! No command here completes a change: starting the VTA does, the reconciler
//! publishing the change's own signed entry (nothing is signed here). A change
//! the offline `vta did-mgmt dids upgrade` signed is completed by that command;
//! `list` names it.
//!
//! Not for TEE deployments, as every offline surface.

use std::path::PathBuf;
use vti_common::terminal::shown;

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
    let waiting = crate::operations::did_webvh::offline_key_change::waiting(&plans_ks).await?;
    let mut any = false;
    for plan in plans.stalled(i64::MAX, 0).await? {
        any = true;
        let since = match plan.state {
            PlanState::Applying { since } => affinidi_time::from_unix_seconds(since)
                .and_then(|t| vta_sdk::tt_time::rfc3339_offset(t).ok())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let did = match &plan.subject {
            PlanSubject::Identity { did } => did,
            PlanSubject::Creation { context_id } => {
                let target = crate::operations::did_webvh::key_roles::creation_target(&plan);
                let obs = plans.observation(&plan.preview_id).await?;
                println!(
                    "{} (creation)\n  context:    {context_id}\n  did:        {}\n  task:       \
                     {}\n  caller:     {}\n  claimed:    {since}\n  published:  {}\n  host \
                     serves: {}",
                    shown(&plan.preview_id),
                    shown(target.as_ref().map_or("unreadable", |t| t.did.as_str())),
                    shown(&plan.type_uri),
                    shown(&plan.caller),
                    match target.as_ref().map(|t| t.host.as_ref()) {
                        None => "unknown",
                        Some(None) => "by the caller (selfPublish)",
                        Some(Some(_)) => "through a hosting service",
                    },
                    shown(obs.host_version_id.as_deref().unwrap_or("unknown")),
                    context_id = shown(context_id)
                );
                continue;
            }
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
            shown(&plan.preview_id),
            shown(&plan.type_uri),
            shown(&plan.caller),
            shown(plan.base_version_id.as_deref().unwrap_or("?")),
            obs.publish_attempts,
            shown(obs.host_version_id.as_deref().unwrap_or("unknown")),
            did = shown(did)
        );
        if let Some(w) = waiting.iter().find(|w| w.preview_id == plan.preview_id) {
            println!("  finish with: {}", shown(&w.command()));
        }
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
            shown(&plan.preview_id),
            shown(plan.base_version_id.as_deref().unwrap_or("?")),
            did = shown(did)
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
        affinidi_time::unix_seconds(affinidi_time::now()),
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
        Discarded::OwnRaiseWithdrawn(plan) => println!(
            "Discarded {preview_id}, a raise of this VTA's own identity: its host was read \
             serving the pre-raise log, so the level-1 keys are in force again and the VTA \
             starts on them. Its {} pending key(s) are quarantined: if the host serves the raise \
             after all, the VTA adopts it and switches to the level-2 keys, retiring the level-1 \
             keys.",
            plan.pending_keys.len()
        ),
        Discarded::CreationSetAside(plan) => println!(
            "Discarded {preview_id}, a creation nothing published: it is set aside, and its {} \
             pending key(s) are destroyed by the plan sweep when the VTA starts.",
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
                // Every plan that holds the key (#3279 third review, S1).
                println!("{key_id}", key_id = shown(&key_id));
                let mut live = false;
                for owner in m.owners() {
                    let exists = plan_exists(&plans, &owner.preview_id).await?;
                    live |= exists;
                    println!(
                        "  identity:   {}\n  plan:       {} ({})",
                        shown(&owner.did),
                        shown(&owner.preview_id),
                        if exists { "exists" } else { "gone" }
                    );
                }
                if !live {
                    println!(
                        "  every plan is gone: the running VTA resolves it, or `vta key-roles \
                         marks lift` lifts it"
                    );
                }
            }
            None => println!(
                "{key_id}\n  unreadable by this build",
                key_id = shown(&key_id)
            ),
        }
    }
    Ok(())
}

/// `vta key-roles marks lift <keyId> --reason <text>`: lift the pending
/// retirement of `key_id`, whose key is then usable again. Refused while any
/// plan holding it exists — the plan's own apply, the reconciler or a discard
/// settles its claim — and lifted compare-and-set against the row as read,
/// so a claim added meanwhile is never lifted with it (#3279 third review,
/// S1). Audited `did.keys.retirementResolved` and logged `security_alert`:
/// lifting one whose entry was published makes a removed key usable, so read
/// the identity's document first.
pub async fn run_marks_lift(
    config_path: Option<PathBuf>,
    key_id: String,
    reason: String,
) -> CliResult {
    use crate::operations::dids::role_keys::{
        OfflineLiftRefusal, lift_orphaned_mark, orphaned_mark,
    };
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let plans = PlanStore::new(&plans_ks);
    let orphan = match orphaned_mark(&keys_ks, &plans, &key_id).await? {
        Ok(o) => o,
        Err(OfflineLiftRefusal::PlanExists(preview_id)) => {
            return Err(format!(
                "the plan {preview_id}, which holds `{key_id}`'s pending retirement, still \
                 exists, and settles its claim: use vta key-roles plans list / discard"
            )
            .into());
        }
        Err(_) => {
            return Err(format!(
                "no pending retirement holds `{key_id}` (vta key-roles marks list)"
            )
            .into());
        }
    };
    let owners = orphan.mark.as_ref().map_or_else(
        || "?".to_string(),
        |m| {
            m.owners()
                .iter()
                .map(|o| format!("{}@{}", o.preview_id, o.did))
                .collect::<Vec<_>>()
                .join(",")
        },
    );
    let detail = format!("lifted offline: {reason}; owners={owners}");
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
    if !lift_orphaned_mark(&keys_ks, &key_id, &orphan).await? {
        return Err(format!(
            "`{key_id}`'s pending retirement changed while it was being lifted; nothing was \
             lifted. Run vta key-roles marks list and try again"
        )
        .into());
    }
    tracing::warn!(security_alert = true, key_id = %key_id, detail = %detail,
        "a pending retirement was lifted offline");
    cs.persist().await?;
    println!(
        "Lifted the pending retirement of {key_id}: the key is usable again.",
        key_id = shown(&key_id)
    );
    Ok(())
}
