//! `vta witnesses …`: the offline list of the did:webvh witness services this VTA
//! may use (`operations::did_webvh::witnesses`).
//!
//! With no running VTA and no operator authentication, as every `vta` offline
//! surface: whoever holds the filesystem holds this, and fjall's file lock refuses
//! it while the VTA is up. Not for TEE deployments.
//!
//! - `list`: the witnesses, by name.
//! - `add <name> --service <did> --key <key>`: add one, once its service has shown
//!   that it lets this VTA ask that witness.
//! - `remove <name>`.

use std::path::PathBuf;
use std::sync::Arc;

use vti_common::own_text;
use vti_common::terminal::{OwnText, print_own, shown};

use crate::cli_store::{BREAK_GLASS_CHANNEL, CliStore};
use crate::config::AppConfig;
use crate::error::AppError;
use crate::operations::did_webvh::witnesses::{add_witness, list_witnesses, remove_witness};
use crate::webvh_cli::{cli_super_admin, offline_signing_bridge};
use crate::webvh_host::WebvhHostClient;
use crate::witness_store::{self, WitnessService};

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The audit actions of [`run_add`] and [`run_remove`].
const ADDED_ACTION: &str = "webvh.witness.added";
const REMOVED_ACTION: &str = "webvh.witness.removed";

fn describe(w: &WitnessService) -> OwnText {
    own_text!(
        "{}\n  service: {}\n  key:     {}\n  added:   {}",
        shown(&w.name),
        shown(&w.service_did),
        shown(&w.witness_did),
        crate::holders_cli::when(w.added_at)
    )
}

/// `vta witnesses list`.
pub async fn run_list(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let listed = list_witnesses(
        &cs.keyspace(crate::keyspaces::WEBVH)?,
        &cli_super_admin(),
        BREAK_GLASS_CHANNEL,
    )
    .await?;
    if listed.is_empty() {
        println!("No witness is on the list.");
    }
    for w in &listed {
        print_own(&describe(w));
    }
    Ok(())
}

/// `vta witnesses add <name> --service <did> --key <key>`.
pub async fn run_add(
    config_path: Option<PathBuf>,
    name: String,
    service: String,
    key: String,
) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let vta_did = config
        .vta_did
        .clone()
        .ok_or("this VTA has no DID yet, so no witness can know it; run `vta setup` first")?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let seed_store: Arc<dyn crate::keys::seed_store::SeedStore> =
        Arc::from(crate::keys::seed_store::create_seed_store(&config)?);
    let bridge = offline_signing_bridge(
        &config,
        &cs.keyspace(crate::keyspaces::KEYS)?,
        &cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?,
        &cs.keyspace(crate::keyspaces::CONTEXTS)?,
        &webvh_ks,
        cs.keyspace(crate::keyspaces::WEBS).ok().as_ref(),
        cs.keyspace(crate::keyspaces::SERVICE_STATE)?,
        &seed_store,
        &cs.audit_sink()?,
    )
    .await;
    let client =
        WebvhHostClient::for_server_offline(&service, &vta_did, &resolver, &bridge).await?;
    let added = add_witness(
        &webvh_ks,
        &cli_super_admin(),
        &name,
        &service,
        &key,
        &client,
        BREAK_GLASS_CHANNEL,
    )
    .await;
    let added = match added {
        Err(AppError::Forbidden(why)) => {
            return Err(format!(
                "{why}\nAsk the witness's operator to give this VTA's DID the service role, then \
                 run this again. This VTA's DID: {vta_did}"
            )
            .into());
        }
        other => other?,
    };
    cs.audit_or_undo(ADDED_ACTION, &added.name, None, || {
        witness_store::delete_service(&webvh_ks, &added.name)
    })
    .await?;
    cs.persist().await?;
    println!("Added. The service lets this VTA ask that witness.");
    print_own(&describe(&added));
    Ok(())
}

/// `vta witnesses remove <name>`.
pub async fn run_remove(config_path: Option<PathBuf>, name: String) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let removed = remove_witness(&webvh_ks, &cli_super_admin(), &name, BREAK_GLASS_CHANNEL).await?;
    cs.audit_or_undo(REMOVED_ACTION, &removed.name, None, || {
        witness_store::store_service(&webvh_ks, &removed)
    })
    .await?;
    cs.persist().await?;
    println!("Removed.");
    print_own(&describe(&removed));
    Ok(())
}
