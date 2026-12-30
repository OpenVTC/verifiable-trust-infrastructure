//! `vta proof-sets …`: which identities this VTA knows accept a proof set
//! (`operations::proof_set_peers`), offline.
//!
//! The VTA learns it from a set the identity signed, and forgets it by itself
//! only when the identity's posture drops below `hybrid`. `forget` is for a
//! service that was moved back to a release from before proof sets: it refuses
//! what this VTA sends until its record is gone. The VTA learns it again from
//! the next set the service signs.
//!
//! Reads and writes the store directly, as every `vta` offline surface does;
//! fjall's file lock refuses it while the VTA runs. Not for TEE deployments.

use std::path::PathBuf;

use vta_sdk::untrusted_text::sanitize_display;

use crate::cli_store::{BREAK_GLASS_ACTOR, BREAK_GLASS_CHANNEL, CliStore};
use crate::config::AppConfig;
use crate::operations::proof_set_peers;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The audit row of `vta proof-sets forget`.
const FORGET_ACTION: &str = "proofSets.forget";

/// `vta proof-sets list`.
pub async fn run_list(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let (peers, unreadable) =
        proof_set_peers::list(&cs.keyspace(crate::keyspaces::SERVICE_STATE)?).await?;
    if peers.is_empty() && unreadable.is_empty() {
        println!("No identity is known to accept proof sets.");
    }
    for peer in peers {
        println!(
            "{}\n  learned: {}",
            sanitize_display(&peer.did),
            vta_sdk::tt_time::rfc3339_offset(peer.learned_at).unwrap_or_default()
        );
    }
    for id in unreadable {
        println!(
            "{}\n  cannot be read, so it counts as not known: remove it with `vta proof-sets forget`",
            sanitize_display(&id)
        );
    }
    Ok(())
}

/// `vta proof-sets forget <did> --reason <text>`.
pub async fn run_forget(config_path: Option<PathBuf>, did: String, reason: String) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let ks = cs.keyspace(crate::keyspaces::SERVICE_STATE)?;
    if !proof_set_peers::is_recorded(&ks, &did).await? {
        return Err(
            format!("`{did}` is not known to accept proof sets (vta proof-sets list)").into(),
        );
    }
    // Audited first: a change that cannot be audited does not happen.
    vta_audit::record_with_detail(
        &cs.audit_sink()?,
        FORGET_ACTION,
        BREAK_GLASS_ACTOR,
        Some(&did),
        "success",
        Some(BREAK_GLASS_CHANNEL),
        None,
        Some(&format!("forgotten offline: {reason}")),
    )
    .await?;
    proof_set_peers::forget(&ks, &did).await?;
    cs.persist().await?;
    println!(
        "Forgot that {} accepts proof sets: a hybrid identity is sent one classical proof until \
         it signs a set again.",
        sanitize_display(&did)
    );
    Ok(())
}
