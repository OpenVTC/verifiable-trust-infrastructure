//! Attestation trust for the VTA and VTC: the configuration they share, the
//! trust store built from it, and the background refresh of the FIDO
//! Metadata Service BLOB.
//!
//! What a registration records, and the two kinds of failure, are
//! [`vti_webauthn::rp`]'s (see its "Attestation" section). This module only
//! keeps the store's roots current:
//!
//! - [`AttestationTrustConfig::build_store`] turns `[…attestation.mds]` and
//!   `[[…attestation.trust_roots]]` into an
//!   [`AttestationTrustStore`]. A configured root that cannot be read fails
//!   startup — an operator who named a root meant it.
//! - [`spawn_mds_refresh`] loads the BLOB cached in the host's store (so a
//!   restart without network still verifies), then fetches the configured URL
//!   on an interval. Every fetch failure **fails open**: the held BLOB stays
//!   in use until its `nextUpdate`, after which attestations are recorded
//!   unverified (`metadataUnavailable`) — registrations never wait on, or
//!   fail because of, the metadata service.
//!
//! ## Network behaviour (vti-stack-development-guide R1.x)
//!
//! One URL, fetched with the workspace's hardened foreign-fetch client
//! (`vta_sdk::http`: no proxy, guarded DNS, public addresses only), a whole-
//! request timeout ([`MdsConfig::timeout_secs`]), a body cap
//! ([`MdsConfig::max_bytes`], read chunk by chunk), at most
//! [`MAX_REDIRECTS`] redirects each re-checked by `guard_public_url` (the
//! official endpoint, `mds3.fidoalliance.org`, answers with one), and
//! retries after a failure on a bounded, jittered exponential backoff
//! ([`RETRY_MIN`] doubling to [`RETRY_MAX`], never past the regular
//! interval). No lock is held across an await; the loop survives every
//! error and stops on the host's shutdown signal.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use vti_common::store::KeyspaceHandle;
use vti_webauthn::rp::mds::{DEFAULT_MDS_URL, MAX_BLOB_LEN};
use vti_webauthn::rp::{AttestationConveyance, AttestationTrustStore, ConfiguredRoot};

/// The key the last accepted BLOB is cached under, in the host's passkey
/// keyspace (excluded from backups on both hosts: it is re-fetched).
pub const MDS_CACHE_KEY: &str = "fido_mds:blob";

/// The largest BLOB cached in the store. The VTA's enclave store carries a
/// value in one 16 MiB message; a larger BLOB is used but not cached.
pub const MAX_CACHED_BLOB: usize = 15 * 1024 * 1024;

/// Redirects followed per fetch.
pub const MAX_REDIRECTS: usize = 3;

/// The first retry after a failed refresh.
pub const RETRY_MIN: Duration = Duration::from_secs(60);

/// The longest wait between retries.
pub const RETRY_MAX: Duration = Duration::from_secs(6 * 3600);

/// `[…attestation.mds]`: the FIDO Metadata Service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct MdsConfig {
    /// Use FIDO metadata. Off, only `trust_roots` are trusted and nothing
    /// is fetched.
    pub enabled: bool,
    /// The BLOB's URL. Must be `https` on a public host.
    pub url: String,
    /// Hours between refreshes (the BLOB is published about monthly).
    pub refresh_hours: u64,
    /// Seconds one fetch may take, start to end of body.
    pub timeout_secs: u64,
    /// The largest BLOB accepted, bytes (at most
    /// [`vti_webauthn::rp::mds::MAX_BLOB_LEN`]).
    pub max_bytes: usize,
}

impl Default for MdsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: DEFAULT_MDS_URL.to_string(),
            refresh_hours: 24,
            timeout_secs: 120,
            max_bytes: MAX_BLOB_LEN,
        }
    }
}

/// `[[…attestation.trust_roots]]`: a root an operator trusts for
/// attestation chains (a private or enterprise authenticator's CA). Exactly
/// one of `pem` and `pem_file`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct TrustRootConfig {
    /// PEM text (one or more `CERTIFICATE` blocks).
    pub pem: Option<String>,
    /// A file of PEM text.
    pub pem_file: Option<PathBuf>,
    /// What to record as the authenticator's description when a chain ends
    /// here and FIDO metadata has none.
    pub description: Option<String>,
    /// Restrict the root to these AAGUIDs; empty, it applies to any.
    pub aaguids: Vec<String>,
}

/// The attestation settings a host shares: metadata and configured roots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct AttestationTrustConfig {
    /// The FIDO Metadata Service.
    pub mds: MdsConfig,
    /// Operator-trusted roots.
    pub trust_roots: Vec<TrustRootConfig>,
}

/// A configuration that cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("webauthn attestation config: {0}")]
pub struct AttestationConfigError(pub String);

impl AttestationTrustConfig {
    /// A configuration from its parts (for a host whose config section
    /// holds them beside its own settings).
    pub fn new(mds: MdsConfig, trust_roots: Vec<TrustRootConfig>) -> Self {
        Self { mds, trust_roots }
    }

    /// The trust store this configuration describes (no BLOB loaded yet).
    pub fn build_store(&self) -> Result<AttestationTrustStore, AttestationConfigError> {
        let mut roots = Vec::new();
        for (i, r) in self.trust_roots.iter().enumerate() {
            let pem = match (&r.pem, &r.pem_file) {
                (Some(p), None) => p.clone(),
                (None, Some(f)) => std::fs::read_to_string(f).map_err(|e| {
                    AttestationConfigError(format!(
                        "trust_roots[{i}]: reading {}: {e}",
                        f.display()
                    ))
                })?,
                _ => {
                    return Err(AttestationConfigError(format!(
                        "trust_roots[{i}]: give exactly one of pem and pem_file"
                    )));
                }
            };
            let got = ConfiguredRoot::from_pem(&pem, r.description.clone(), &r.aaguids)
                .map_err(|e| AttestationConfigError(format!("trust_roots[{i}]: {e}")))?;
            roots.extend(got);
        }
        if self.mds.enabled {
            vta_sdk::http::guard_public_url(&self.mds.url)
                .map_err(|e| AttestationConfigError(format!("mds.url: {e}")))?;
            if self.mds.max_bytes == 0 || self.mds.max_bytes > MAX_BLOB_LEN {
                return Err(AttestationConfigError(format!(
                    "mds.max_bytes must be 1..={MAX_BLOB_LEN}"
                )));
            }
            if self.mds.refresh_hours == 0 || self.mds.timeout_secs == 0 {
                return Err(AttestationConfigError(
                    "mds.refresh_hours and mds.timeout_secs must be positive".into(),
                ));
            }
        }
        Ok(AttestationTrustStore::new(self.mds.enabled, roots))
    }
}

/// Deserialise an [`AttestationConveyance`] setting (`"none"`, `"indirect"`,
/// `"direct"`); re-exported for hosts' config structs.
pub type Conveyance = AttestationConveyance;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Load the BLOB cached in `cache` into `store`, if there is one and it is
/// still current. Returns whether one was loaded.
pub async fn load_cached_blob(store: &AttestationTrustStore, cache: &KeyspaceHandle) -> bool {
    match cache.get_raw(MDS_CACHE_KEY).await {
        Ok(Some(blob)) => match store.load_blob(&blob, now()) {
            Ok(serial) => {
                tracing::info!(serial, "FIDO metadata loaded from the store's cache");
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "cached FIDO metadata not usable");
                false
            }
        },
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(error = %e, "reading cached FIDO metadata failed");
            false
        }
    }
}

/// Fetch the BLOB once: the configured URL, redirects re-guarded, the body
/// capped.
pub async fn fetch_blob(cfg: &MdsConfig) -> Result<Vec<u8>, String> {
    let client = vta_sdk::http::foreign_fetch_client();
    let timeout = Duration::from_secs(cfg.timeout_secs);
    let max = cfg.max_bytes.min(MAX_BLOB_LEN);
    let mut url = cfg.url.clone();
    for _ in 0..=MAX_REDIRECTS {
        vta_sdk::http::guard_public_url(&url).map_err(|e| e.to_string())?;
        let resp = client
            .get(&url)
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format!("fetching {url}: {e}"))?;
        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| format!("{url} redirected without a Location"))?;
            let next = url::Url::parse(&url)
                .and_then(|base| base.join(loc))
                .map_err(|e| format!("{url} redirected to an invalid Location: {e}"))?;
            url = next.to_string();
            continue;
        }
        if !status.is_success() {
            return Err(format!("{url} answered {status}"));
        }
        if resp.content_length().is_some_and(|n| n > max as u64) {
            return Err(format!("{url} offers a BLOB over the {max}-byte cap"));
        }
        return vta_sdk::http::read_body_capped(resp, max)
            .await
            .map_err(|e| format!("reading {url}: {e}"));
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
}

/// One refresh: fetch, verify and hold, and cache what was accepted. Every
/// failure is recorded in the store's status and returned.
pub async fn refresh_once(
    store: &AttestationTrustStore,
    cfg: &MdsConfig,
    cache: Option<&KeyspaceHandle>,
) -> Result<u64, String> {
    let before = store.serial();
    let result = match fetch_blob(cfg).await {
        Ok(blob) => match store.load_blob(&blob, now()) {
            Ok(serial) => {
                if before != Some(serial)
                    && let Some(ks) = cache
                {
                    if blob.len() > MAX_CACHED_BLOB {
                        tracing::warn!(
                            bytes = blob.len(),
                            "FIDO metadata BLOB too large to cache; used but not cached"
                        );
                    } else if let Err(e) = ks.insert_raw(MDS_CACHE_KEY, blob).await {
                        tracing::warn!(error = %e, "caching FIDO metadata failed");
                    }
                }
                Ok(serial)
            }
            Err(e) => Err(e.to_string()),
        },
        Err(e) => Err(e),
    };
    match &result {
        Ok(serial) if before != Some(*serial) => {
            tracing::info!(serial, "FIDO metadata refreshed");
        }
        Ok(_) => tracing::debug!("FIDO metadata unchanged"),
        Err(e) => {
            store.record_failure(e.clone(), now());
            tracing::warn!(error = %e, "FIDO metadata refresh failed; attestation trust continues on what is held");
        }
    }
    result
}

/// The wait before retry `failures` (1-based): [`RETRY_MIN`] doubling, capped
/// at [`RETRY_MAX`] and `interval`, with up to 20% jitter.
pub fn backoff(failures: u32, interval: Duration) -> Duration {
    let exp = RETRY_MIN.saturating_mul(1u32 << failures.saturating_sub(1).min(16));
    let base = exp.min(RETRY_MAX).min(interval);
    let jitter_ms = (base.as_millis() as u64) / 5;
    let j = if jitter_ms == 0 {
        0
    } else {
        rand::random_range(0..=jitter_ms)
    };
    base + Duration::from_millis(j)
}

/// Load the cached BLOB, then refresh on `cfg`'s interval until `shutdown`
/// turns true. Returns `None` (spawning nothing) when metadata is disabled.
pub fn spawn_mds_refresh(
    store: Arc<AttestationTrustStore>,
    cfg: MdsConfig,
    cache: Option<KeyspaceHandle>,
    mut shutdown: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !cfg.enabled || !store.mds_enabled() {
        return None;
    }
    Some(tokio::spawn(async move {
        if let Some(ks) = &cache {
            load_cached_blob(&store, ks).await;
        }
        let interval = Duration::from_secs(cfg.refresh_hours.saturating_mul(3600));
        let mut failures = 0u32;
        loop {
            let wait = match refresh_once(&store, &cfg, cache.as_ref()).await {
                Ok(_) => {
                    failures = 0;
                    interval
                }
                Err(_) => {
                    failures = failures.saturating_add(1);
                    backoff(failures, interval)
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                r = shutdown.changed() => {
                    if r.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = AttestationTrustConfig::default();
        assert!(c.mds.enabled);
        assert_eq!(c.mds.url, "https://mds3.fidoalliance.org/");
        assert!(c.trust_roots.is_empty());
        let s = c.build_store().unwrap();
        assert!(s.mds_enabled());
    }

    #[test]
    fn refuses_bad_settings() {
        let mut c = AttestationTrustConfig::default();
        c.mds.url = "http://mds.example.com/".into();
        assert!(c.build_store().is_err());
        c.mds.url = "https://127.0.0.1/".into();
        assert!(c.build_store().is_err());
        // Disabled, the URL is not used and not checked.
        c.mds.enabled = false;
        assert!(c.build_store().is_ok());

        let mut c = AttestationTrustConfig::default();
        c.mds.max_bytes = MAX_BLOB_LEN + 1;
        assert!(c.build_store().is_err());

        let c = AttestationTrustConfig {
            trust_roots: vec![TrustRootConfig {
                pem: Some("not pem".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(c.build_store().is_err());
        let c = AttestationTrustConfig {
            trust_roots: vec![TrustRootConfig::default()],
            ..Default::default()
        };
        assert!(c.build_store().is_err());
    }

    #[test]
    fn toml_shape() {
        let c: AttestationTrustConfig = serde_json::from_value(serde_json::json!({
            "mds": { "enabled": false },
            "trust_roots": [{ "pem_file": "/etc/roots.pem", "aaguids": ["x"] }],
        }))
        .unwrap();
        assert!(!c.mds.enabled);
        assert_eq!(c.mds.refresh_hours, 24);
        assert!(
            serde_json::from_value::<AttestationTrustConfig>(serde_json::json!({"mdss": {}}))
                .is_err()
        );
    }

    #[test]
    fn backoff_is_bounded() {
        let day = Duration::from_secs(86_400);
        let b1 = backoff(1, day);
        assert!(b1 >= RETRY_MIN && b1 <= RETRY_MIN * 6 / 5);
        let big = backoff(40, day);
        assert!(big >= RETRY_MAX && big <= RETRY_MAX * 6 / 5);
        // Never past the regular interval (plus jitter).
        let hour = Duration::from_secs(3600);
        assert!(backoff(40, hour) <= hour * 6 / 5);
    }

    #[tokio::test]
    async fn a_refused_url_fails_open_and_is_recorded() {
        let store = AttestationTrustStore::new(true, vec![]);
        let cfg = MdsConfig {
            url: "https://localhost/blob".into(),
            ..Default::default()
        };
        assert!(refresh_once(&store, &cfg, None).await.is_err());
        let st = store.status(now());
        assert_eq!(st.consecutive_failures, 1);
        assert!(st.last_error.is_some());
        assert_eq!(st.serial, None);
    }
}
