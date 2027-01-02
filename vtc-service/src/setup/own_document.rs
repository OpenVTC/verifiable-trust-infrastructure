//! This VTC's own DID document, read now and verified.
//!
//! The resolver verifies what the host serves. A community that serves its own
//! `did:webvh` log is that host, and while it starts, or is stopped, nobody
//! answers: then its log on disk is read, and verified as a resolver would.

use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use serde_json::Value;

use crate::config::AppConfig;

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

/// The current document of `did`, this VTC's DID.
///
/// # Errors
/// Why there is none that could be read and verified.
pub(crate) async fn read(
    config: &AppConfig,
    resolver: &DIDCacheClient,
    did: &str,
) -> Result<Value, String> {
    let why = match tokio::time::timeout(RESOLVE_TIMEOUT, resolver.resolve(did)).await {
        Ok(Ok(resolved)) => {
            return serde_json::to_value(&resolved.doc).map_err(|e| e.to_string());
        }
        Ok(Err(e)) => format!("could not resolve {did} ({e})"),
        Err(_) => format!("resolving {did} took too long"),
    };
    if !serves_own_log(config, did) {
        return Err(why);
    }
    own_log(config, did)
        .await
        .map_err(|e| format!("{why}, and the log this VTC serves for it cannot be used: {e}"))
}

/// Whether `did` is a `did:webvh` at the root of this VTC's own public host,
/// which is where the VTC serves its log.
fn serves_own_log(config: &AppConfig, did: &str) -> bool {
    let Some(host) = did
        .strip_prefix("did:webvh:")
        .and_then(|rest| rest.split_once(':'))
        .map(|(_, host)| host.to_ascii_lowercase().replace("%3a", ":"))
    else {
        return false;
    };
    config
        .public_url
        .as_deref()
        .and_then(|url| url.parse::<axum::http::Uri>().ok())
        .is_some_and(|url| {
            url.host().is_some_and(|name| match url.port_u16() {
                Some(port) => host == format!("{name}:{port}"),
                None => host == name,
            })
        })
}

/// The log of `did` on disk, unverified, if this VTC is the host that serves it.
pub(crate) async fn served_log(config: &AppConfig, did: &str) -> Option<Result<String, String>> {
    if !serves_own_log(config, did) {
        return None;
    }
    Some(log_on_disk(config, did).await.map(|(_, log)| log))
}

async fn log_on_disk(
    config: &AppConfig,
    did: &str,
) -> Result<(std::path::PathBuf, String), String> {
    let label = crate::routes::did_log::did_log_label(did).ok_or("the DID names no log")?;
    let path = config
        .store
        .data_dir
        .join("did")
        .join(format!("{label}.jsonl"));
    let log = tokio::fs::read_to_string(&path)
        .await
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((path, log))
}

/// The document of the last entry of the log on disk, once the whole log
/// verifies as this DID's. None for a deactivated DID, as from a resolver.
pub(crate) async fn own_log(config: &AppConfig, did: &str) -> Result<Value, String> {
    let (path, log) = log_on_disk(config, did).await?;
    let accepted = crate::did_log_install::check(did, &log, &log)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if accepted.deactivated {
        return Err(format!("{}: {did} has been deactivated", path.display()));
    }
    crate::transport_capability::local_did_document(config)
        .await
        .ok_or_else(|| format!("{}: no document in its last entry", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_did_at_the_root_of_the_public_host_is_served_here() {
        let mut config: AppConfig = toml::from_str("").unwrap();
        let serves = |config: &AppConfig, did| serves_own_log(config, did);
        assert!(!serves(&config, "did:webvh:Qm:vtc.example"));
        config.public_url = Some("https://vtc.example/".into());
        assert!(serves(&config, "did:webvh:Qm:vtc.example"));
        assert!(!serves(&config, "did:webvh:Qm:vtc.example:communities"));
        assert!(!serves(&config, "did:webvh:Qm:host.example"));
        assert!(!serves(&config, "did:webs:vtc.example:EAbc"));
        config.public_url = Some("http://localhost:8200".into());
        assert!(serves(&config, "did:webvh:Qm:localhost%3A8200"));
        assert!(!serves(&config, "did:webvh:Qm:localhost"));
    }
}
