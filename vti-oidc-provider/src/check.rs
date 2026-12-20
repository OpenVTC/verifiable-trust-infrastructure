//! `check --config`: every rule, in one pass (plan §1.2).
//!
//! [`ProviderConfig::load`](crate::config::ProviderConfig::load) holds the rules
//! of the file itself. This adds the ones that need what the file points at: the
//! allow file must parse and list each DID once, the secret store must open and
//! hold the DID's keys (the service identity key and both ID-token keys of note
//! §3.8) and the subject secret, and those keys must belong to the DID the file
//! names.

use std::path::Path;

use crate::admission::AllowList;
use crate::config::ProviderConfig;
use crate::keys::ProviderKeyring;

/// What a successful check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// The provider's DID.
    pub service_did: String,
    /// The issuer: `server.public_url`.
    pub issuer: String,
    /// Registered clients.
    pub clients: usize,
    /// People on the allow list (zero admits nobody).
    pub allowed: usize,
    /// Retired ID-token public keys still held.
    pub retired_keys: usize,
}

/// Run every check on the configuration at `path`.
pub async fn run(path: &Path) -> anyhow::Result<CheckReport> {
    let config = ProviderConfig::load(path)?;
    check_config(&config)
        .await
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

/// The checks that need the files and the secret store, on a configuration that
/// already passed [`ProviderConfig::load`].
pub async fn check_config(config: &ProviderConfig) -> anyhow::Result<CheckReport> {
    let mut errors: Vec<String> = Vec::new();

    let allow = AllowList::new(config.admission.allow_file.clone());
    if let Some(reason) = allow.load_error() {
        errors.push(format!("the allow list: {reason}"));
    }

    let mut retired_keys = 0;
    match vti_secrets::create_seed_store(&config.secrets, &config.store.data_dir) {
        Err(e) => errors.push(format!("open the secret store: {e}")),
        Ok(store) => match ProviderKeyring::load(&*store).await {
            Err(e) => errors.push(format!("{e:#}")),
            Ok(None) => errors.push(
                "the secret store holds no provider keys; run `vti-oidc-provider setup` first"
                    .to_string(),
            ),
            Ok(Some(ring)) => {
                if ring.did() != config.identity.service_did {
                    errors.push(format!(
                        "the stored keys are for {}, not identity.service_did {}",
                        ring.did(),
                        config.identity.service_did
                    ));
                }
                errors.extend(
                    ring.problems()
                        .into_iter()
                        .map(|p| format!("the stored keys: {p}")),
                );
                retired_keys = ring.retired().len();
            }
        },
    }

    if !errors.is_empty() {
        anyhow::bail!(
            "{} problem(s):\n  - {}",
            errors.len(),
            errors.join("\n  - ")
        );
    }
    Ok(CheckReport {
        service_did: config.identity.service_did.clone(),
        issuer: config.server.public_url.clone(),
        clients: config.clients.len(),
        allowed: allow.len(),
        retired_keys,
    })
}

#[cfg(test)]
mod tests;
