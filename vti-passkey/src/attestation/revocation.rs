//! The revocation check of a BLOB's signing chain, before the store takes
//! it: where the CRLs come from, and what an answer means.
//!
//! - **Fetched** (the BLOB fetched or cached): each certificate's CRL from
//!   its distribution points' `http` URLs ([`SigningChain::crl_urls`]),
//!   through the hardened foreign-fetch client ([`guard_crl_url`]), held in a
//!   [`CrlCache`] until its `nextUpdate`.
//! - **Files** ([`MdsConfig::crl_files`](super::MdsConfig::crl_files)): read
//!   on every refresh. A file that cannot be read leaves the status
//!   undetermined.
//! - **Unchecked**: file mode without `crl_files` (warned once by the
//!   caller).
//!
//! Only a BLOB that has fully verified is checked (a chain that merely
//! reaches the MDS root, a public WebPKI root, says nothing about the
//! bytes). A revoked certificate refuses the BLOB; the BLOB held is dropped
//! only if its **own** signing chain, re-checked, is revoked too. An
//! undetermined status — a CRL that cannot be fetched, read or verified, or
//! none for some certificate — refuses the BLOB and keeps the one held, as
//! a fetch failure does. Neither
//! ever fails a registration or startup: attestations are recorded
//! unverified (`metadataUnavailable`) while no current BLOB is held.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use vti_webauthn::rp::crl::{self, MAX_CRL_LEN, RevocationError, SigningChain};

use super::{MdsConfig, fetch_capped, now, read_file_capped};

/// The longest one CRL fetch may take (or `mds.timeout_secs`, if shorter).
pub const CRL_TIMEOUT: Duration = Duration::from_secs(30);

/// The most CRLs a [`CrlCache`] holds (a chain of five certificates, each
/// with a few distribution points).
const MAX_CACHED_CRLS: usize = 32;

/// The largest CRL file read: a [`MAX_CRL_LEN`] CRL as PEM, with room.
const MAX_CRL_FILE_LEN: usize = MAX_CRL_LEN * 2;

/// A CRL held: its DER, `thisUpdate` and `nextUpdate`.
#[derive(Clone)]
struct Cached {
    der: Arc<Vec<u8>>,
    this_update: u64,
    next_update: u64,
}

/// CRLs fetched for the signing chain, by URL, each kept until its
/// `nextUpdate` (and re-verified against the chain whenever used).
#[derive(Default)]
pub struct CrlCache {
    by_url: Mutex<HashMap<String, Cached>>,
}

impl std::fmt::Debug for CrlCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self
            .by_url
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("CrlCache").field("crls", &n).finish()
    }
}

impl CrlCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    fn get(&self, url: &str, now: u64) -> Option<Arc<Vec<u8>>> {
        let map = self.by_url.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(url)
            .filter(|c| now < c.next_update)
            .map(|c| Arc::clone(&c.der))
    }

    /// Hold `der` for `url`, unless a current CRL with a later
    /// `thisUpdate` is held for it already: a newer CRL always replaces an
    /// older one, never the reverse.
    fn put(&self, url: &str, der: Arc<Vec<u8>>, this_update: u64, next_update: u64, now: u64) {
        let mut map = self.by_url.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, c| now < c.next_update);
        match map.get(url) {
            Some(c) if c.this_update > this_update => return,
            None if map.len() >= MAX_CACHED_CRLS => return,
            _ => {}
        }
        map.insert(
            url.to_string(),
            Cached {
                der,
                this_update,
                next_update,
            },
        );
    }

    /// How many CRLs it holds.
    pub fn len(&self) -> usize {
        self.by_url
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Where the CRLs for a check come from.
#[derive(Clone, Copy)]
pub(super) enum Crls<'a> {
    /// Fetched (timeouts from the config), held in the cache.
    Fetch(&'a MdsConfig, &'a CrlCache),
    /// Read from these files.
    Files(&'a [PathBuf]),
    /// Not checked.
    Unchecked,
}

/// Refuse a CRL URL that is not plain `http` (or `https`, after a redirect)
/// to a public host: no userinfo, no IP literal outside the public ranges,
/// no local-only name. The client's resolver vets the name's addresses at
/// connect time, as for every foreign fetch.
pub(crate) fn guard_crl_url(url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url).map_err(|e| format!("invalid CRL url {url}: {e}"))?;
    match parsed.scheme() {
        "https" => vta_sdk::http::guard_public_url(url).map_err(|e| e.to_string()),
        "http" => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err("CRL url must not contain userinfo".into());
            }
            let host = parsed
                .host()
                .ok_or_else(|| format!("CRL url {url} has no host"))?;
            use vta_sdk::http::{HostClass, IpClass, classify_host};
            match classify_host(&host) {
                HostClass::Domain | HostClass::Ip(IpClass::Public) => Ok(()),
                _ => Err(format!("CRL url {url} points at a non-public host")),
            }
        }
        other => Err(format!("CRL url scheme {other} is not http")),
    }
}

/// Fetch one CRL.
async fn fetch_crl(url: &str, cfg: &MdsConfig) -> Result<Vec<u8>, String> {
    let timeout = CRL_TIMEOUT.min(Duration::from_secs(cfg.timeout_secs.max(1)));
    fetch_capped(url, timeout, MAX_CRL_LEN, guard_crl_url).await
}

/// The CRLs of `chain`, fetched (or from `cache`). Returns them and, for a
/// certificate none could be had for, why.
async fn gather_online(
    chain: &SigningChain,
    cfg: &MdsConfig,
    cache: &CrlCache,
    now: u64,
) -> (Vec<Vec<u8>>, Option<String>) {
    let mut crls = Vec::new();
    let mut missing = None;
    for i in 0..chain.len() {
        let urls = chain.crl_urls(i);
        let mut why = "it names no http CRL distribution point".to_string();
        let mut got = false;
        for url in &urls {
            if let Some(der) = cache.get(url, now)
                && chain.verify_crl(i, &der, now).is_ok()
            {
                crls.push(der.as_ref().clone());
                got = true;
                break;
            }
            match fetch_crl(url, cfg).await {
                Ok(der) => match chain.verify_crl(i, &der, now) {
                    Ok(v) => {
                        let der = Arc::new(der);
                        cache.put(url, Arc::clone(&der), v.this_update(), v.next_update(), now);
                        crls.push(der.as_ref().clone());
                        got = true;
                        break;
                    }
                    Err(e) => why = format!("the CRL from {url}: {e}"),
                },
                Err(e) => why = e,
            }
        }
        if !got && missing.is_none() {
            missing = Some(format!(
                "the revocation status of signing certificate {i} could not be determined: {why}"
            ));
        }
    }
    (crls, missing)
}

/// Every CRL in `files`, or why one could not be read.
async fn read_files(files: &[PathBuf]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for f in files.iter().take(crl::MAX_CRLS) {
        let bytes = read_file_capped(f, MAX_CRL_FILE_LEN).await?;
        out.extend(
            crl::crls_from_bytes(&bytes)
                .map_err(|e| format!("mds.crl_files {}: {e}", f.display()))?,
        );
    }
    Ok(out)
}

/// What a revocation check found, when it did not pass.
pub(super) enum Finding {
    /// A certificate of the chain is revoked.
    Revoked(String),
    /// The status could not be determined.
    Undetermined(String),
}

/// Check `chain` — the signing chain of a BLOB that has already verified
/// ([`AttestationTrustStore::verify_blob`]), or of the BLOB held — for
/// revocation, with CRLs from `crls`.
pub(super) async fn check(chain: &SigningChain, crls: Crls<'_>) -> Result<(), Finding> {
    let t = now();
    let (got, missing) = match crls {
        Crls::Unchecked => return Ok(()),
        Crls::Fetch(cfg, cache) => gather_online(chain, cfg, cache, t).await,
        Crls::Files(files) => match read_files(files).await {
            Ok(got) => (got, None),
            Err(e) => {
                return Err(Finding::Undetermined(format!(
                    "revocation of the metadata BLOB's signing chain not determined: {e}"
                )));
            }
        },
    };
    match chain.check_revocation(&got, t) {
        Ok(()) => Ok(()),
        Err(e @ RevocationError::Revoked { .. }) => Err(Finding::Revoked(e.to_string())),
        // A fetch failure says more than "no CRL".
        Err(e) => Err(Finding::Undetermined(
            missing.unwrap_or_else(|| e.to_string()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_urls_are_guarded() {
        for ok in [
            "http://crl.globalsign.com/root-r3.crl",
            "https://crl.example.com/a.crl",
            "http://8.8.8.8/a.crl",
        ] {
            assert!(guard_crl_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://localhost/a.crl",
            "http://127.0.0.1/a.crl",
            "http://10.0.0.1/a.crl",
            "http://169.254.169.254/latest",
            "http://user:pw@crl.example.com/a.crl",
            "http://crl.internal/a.crl",
            "https://127.0.0.1/a.crl",
            "ldap://crl.example.com/a.crl",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert!(guard_crl_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_cache_honours_next_update_and_its_bound() {
        let c = CrlCache::new();
        c.put("http://a/", Arc::new(vec![1]), 5, 100, 10);
        assert_eq!(c.get("http://a/", 99).as_deref(), Some(&vec![1]));
        assert!(c.get("http://a/", 100).is_none());
        for i in 0..MAX_CACHED_CRLS + 5 {
            c.put(&format!("http://{i}/"), Arc::new(vec![]), 5, 1_000, 10);
        }
        assert_eq!(c.len(), MAX_CACHED_CRLS);
        // Expired ones make room.
        c.put("http://late/", Arc::new(vec![]), 5, 5_000, 2_000);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn a_newer_crl_replaces_an_older_one_and_never_the_reverse() {
        let c = CrlCache::new();
        c.put("http://a/", Arc::new(vec![1]), 100, 1_000, 150);
        c.put("http://a/", Arc::new(vec![2]), 200, 1_000, 250);
        assert_eq!(c.get("http://a/", 300).as_deref(), Some(&vec![2]));
        c.put("http://a/", Arc::new(vec![3]), 150, 2_000, 300);
        assert_eq!(c.get("http://a/", 300).as_deref(), Some(&vec![2]));
    }
}
