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
use crate::config::{AdmissionSource, ProviderConfig};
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
    /// People on the allow list (zero admits nobody). Zero too when admission
    /// comes from a VTC ([`CheckReport::source`]).
    pub allowed: usize,
    /// Where admission comes from.
    pub source: AdmissionSource,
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

    // With the VTC as the source the allow file is not read at all.
    let allow = AllowList::new(match config.admission.source {
        AdmissionSource::AllowList => config.admission.allow_file.clone(),
        AdmissionSource::Vtc => None,
    });
    if let Some(reason) = allow.load_error() {
        errors.push(format!("the allow list: {reason}"));
    }

    // The continuity file is read at start-up and must parse (note §5).
    if let (AdmissionSource::Vtc, Some(vtc)) = (config.admission.source, &config.vtc)
        && let Some(path) = &vtc.continuity_file
        && let Err(reason) = crate::vtc::load_continuity_file(path)
    {
        errors.push(format!("the continuity file: {reason}"));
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
        source: config.admission.source,
        retired_keys,
    })
}

/// What `check --online` found, after the offline checks passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineReport {
    /// Members the VTC listed to the provider's entry.
    pub members: usize,
}

/// `check --online` (note §10, task 6e): [`run`], then resolve the VTC's DID and
/// make one `members/list` and one forbidden verb (`audit/verify`, which must
/// be refused `permissionDenied`). Only with `source = "vtc"`.
pub async fn run_online(path: &Path) -> anyhow::Result<(CheckReport, OnlineReport)> {
    let config = ProviderConfig::load(path)?;
    let report = check_config(&config)
        .await
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    let Some(vtc) = config
        .vtc
        .as_ref()
        .filter(|_| config.admission.source == AdmissionSource::Vtc)
    else {
        anyhow::bail!("--online needs `[admission] source = \"vtc\"` and a [vtc] table");
    };
    let seeds = vti_secrets::create_seed_store(&config.secrets, &config.store.data_dir)
        .map_err(|e| anyhow::anyhow!("open the secret store: {e}"))?;
    let ring = ProviderKeyring::load(&*seeds)
        .await?
        .ok_or_else(|| anyhow::anyhow!("the secret store holds no provider keys"))?;
    let resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        vta_sdk::resolver::build_did_cache_config(
            config
                .identity
                .did_resolver
                .as_ref()
                .map(|r| r.url.as_str()),
        ),
    )
    .await
    .map_err(|e| anyhow::anyhow!("build the DID resolver: {e}"))?;
    resolver
        .resolve(&vtc.did)
        .await
        .map_err(|e| anyhow::anyhow!("the VTC's DID does not resolve: {e}"))?;
    let source = crate::vtc::ClientSource::new(vtc, ring.bundle().clone());
    let found = tokio::time::timeout(
        std::time::Duration::from_secs(vtc.refresh_timeout_secs),
        source.check_online(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("the VTC did not answer in time"))?
    .map_err(|e| anyhow::anyhow!("the VTC: {e}"))?;
    Ok((
        report,
        OnlineReport {
            members: found.members,
        },
    ))
}

#[cfg(test)]
mod tests;
