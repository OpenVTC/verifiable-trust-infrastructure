//! `vti-oidc-provider keys {request,import}`: take over the DID's keys after a
//! rotation in the VTA (note §3.8).
//!
//! The provider keeps no VTA credential, so the new keys reach it by the sealed
//! hand-off every other secret between these tools uses:
//!
//! 1. `keys request` writes a bootstrap request and keeps its secret in the
//!    `[secrets]` store.
//! 2. At the VTA: `pnm keys bundle <context> --recipient <request> > bundle.armor`.
//!    The digest is printed there; carry it here separately from the bundle.
//! 3. `keys import --bundle bundle.armor --digest <hex>` opens the bundle and
//!    replaces the keys, keeping the old ID-token public keys until the longest
//!    token signed with them has expired (`--drop-old-keys` drops them at once,
//!    also when run again after an import without it).
//!
//! Run `import` on a stopped provider: it loads its keys at start.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::ProviderConfig;
use crate::keys::{ImportReport, ProviderKeyring, RetirePolicy};

async fn open_keyring(
    config: &ProviderConfig,
) -> anyhow::Result<(Box<dyn vti_common::seed_store::SeedStore>, ProviderKeyring)> {
    let store = vti_secrets::create_seed_store(&config.secrets, &config.store.data_dir)
        .map_err(|e| anyhow::anyhow!("open the secret store: {e}"))?;
    let ring = ProviderKeyring::load(&*store).await?.ok_or_else(|| {
        anyhow::anyhow!("the secret store holds no provider keys; run `setup` first")
    })?;
    if ring.did() != config.identity.service_did {
        anyhow::bail!(
            "the stored keys are for {}, not identity.service_did {}",
            ring.did(),
            config.identity.service_did
        );
    }
    Ok((store, ring))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `keys request [--out <file>]`.
pub async fn run_request(config_path: &Path, out: Option<PathBuf>) -> anyhow::Result<()> {
    let config = ProviderConfig::load(config_path)?;
    let (store, mut ring) = open_keyring(&config).await?;
    let request = ring.begin_request();
    // The secret half first: a request that was handed out but not kept could
    // never be opened.
    ring.save(&*store).await?;

    let json = serde_json::to_string_pretty(&request)?;
    match &out {
        Some(path) => {
            std::fs::write(path, &json)
                .map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))?;
        }
        None => println!("{json}"),
    }
    let did = ring.did();
    eprintln!();
    eprintln!(
        "Request for the keys of {did} written{}.",
        out.as_ref()
            .map(|p| format!(" to {}", p.display()))
            .unwrap_or_default()
    );
    eprintln!("Its secret half stays in the secret store.");
    eprintln!();
    eprintln!("At the VTA, seal this provider's current keys to it:");
    eprintln!("  pnm keys bundle <context> --recipient <this request file> > bundle.armor");
    eprintln!();
    eprintln!("Then, with the provider stopped:");
    eprintln!(
        "  vti-oidc-provider keys import --config {} --bundle bundle.armor --digest <digest pnm printed>",
        config_path.display()
    );
    Ok(())
}

/// `keys import --bundle <file> --digest <hex> [--drop-old-keys]`.
pub async fn run_import(
    config_path: &Path,
    bundle_path: &Path,
    digest: &str,
    drop_old_keys: bool,
) -> anyhow::Result<()> {
    let config = ProviderConfig::load(config_path)?;
    let (store, mut ring) = open_keyring(&config).await?;
    // Run again after a plain import: the request is spent, so no bundle can
    // be opened, but the replaced keys can still be taken out of publication.
    if drop_old_keys && !ring.has_pending_request() && !ring.retired().is_empty() {
        let dropped = ring.drop_retired();
        ring.save(&*store).await?;
        println!(
            "{}: no `keys request` is pending, so the bundle was not read. Dropped the retired \
             public keys:",
            ring.did()
        );
        for id in &dropped {
            println!("  {id}");
        }
        println!("Start the provider to stop publishing them.");
        return Ok(());
    }
    let armored = std::fs::read_to_string(bundle_path)
        .map_err(|e| anyhow::anyhow!("read {}: {e}", bundle_path.display()))?;
    let secrets = ring.open_sealed(&armored, digest)?;

    let policy = if drop_old_keys {
        RetirePolicy::DropNow
    } else {
        // The longest-lived token signed with an old key is an ID token.
        RetirePolicy::KeepFor(config.tokens.id_token_ttl_secs)
    };
    let report = ring.import(secrets, now(), policy)?;
    ring.save(&*store).await?;

    let did = ring.did();
    match report {
        ImportReport::Unchanged => {
            println!("{did}: the stored keys are the ones in the bundle; nothing to do.");
        }
        ImportReport::RetiredDropped(dropped) => {
            println!("{did}: the stored keys are the ones in the bundle.");
            for id in &dropped {
                println!("  dropped the retired public key of {id}");
            }
            println!("Start the provider to stop publishing them.");
        }
        ImportReport::Replaced {
            retired,
            replaced_unpublished,
        } => {
            println!("Took over the keys of {did}.");
            for id in &replaced_unpublished {
                println!("  replaced {id}");
            }
            if drop_old_keys {
                println!("  the old ID-token public keys were dropped at once");
            }
            for id in &retired {
                println!(
                    "  kept the old public key of {id} for {} s, for tokens signed with it",
                    config.tokens.id_token_ttl_secs
                );
            }
            println!(
                "Where the DID log is self-hosted, republish it. Start the provider to load the new keys."
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
