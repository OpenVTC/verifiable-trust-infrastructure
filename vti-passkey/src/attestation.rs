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
//! - [`spawn_mds_refresh`] loads the BLOB cached in the host's store, then
//!   fetches the configured URL on an interval — or, with
//!   [`MdsConfig::blob_file`], re-reads a file the operator keeps current
//!   instead, and touches no network. Every failure **fails open**: the held
//!   BLOB stays in use until its `nextUpdate`, after which attestations are
//!   recorded unverified (`metadataUnavailable`) — registrations never wait
//!   on, or fail because of, the metadata service.
//! - Before a BLOB is used, the revocation of its signing chain is checked by
//!   CRL ([`vti_webauthn::rp::crl`]; MDS3 §3.1.7 step 4): fetched from the
//!   certificates' distribution points, or read from
//!   [`MdsConfig::crl_files`] in file mode — only once the BLOB has fully
//!   verified. A BLOB whose status cannot be determined is not used; one
//!   whose chain is revoked is not used, and the BLOB held is dropped only if
//!   its own chain is revoked too (the serial floor survives the drop).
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
//!
//! The CRLs are fetched the same way — the same client, timeouts
//! ([`CRL_TIMEOUT`] at most), a cap of
//! [`MAX_CRL_LEN`](vti_webauthn::rp::crl::MAX_CRL_LEN), redirects re-checked —
//! except that the URL is `http`, as CRLs are published (the issuer's
//! signature is what makes one trustworthy): a public host only, no
//! userinfo, guarded DNS.

mod revocation;

pub use revocation::{CRL_TIMEOUT, CrlCache};

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use vti_common::store::KeyspaceHandle;
use vti_webauthn::rp::mds::{DEFAULT_MDS_SIGNER, DEFAULT_MDS_URL, MAX_BLOB_LEN, MdsError};
use vti_webauthn::rp::{
    AttestationConveyance, AttestationTrustStore, ConfiguredRoot, VerifiedMdsBlob,
};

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
    /// is fetched. Unset, it is on only when [`Self::blob_file`] is set:
    /// **no host fetches anything from the network by default**. `true`
    /// without a `blob_file` fetches the BLOB from [`Self::url`] and its
    /// CRLs from their distribution points. An explicit setting always wins
    /// (`false` with a `blob_file` reads nothing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// The BLOB's URL. Must be `https` on a public host. Not used, and must
    /// be left at its default, with [`Self::blob_file`].
    pub url: String,
    /// Read the BLOB from this file instead of fetching it, for a host
    /// without egress (air-gapped, or an enclave). The operator downloads
    /// the BLOB (from `url`'s default) and keeps the file current; it is
    /// re-read every `refresh_hours` and verified exactly as a fetched BLOB
    /// (signature, root, `signer_name`, `nextUpdate`, serial floor), at
    /// most `max_bytes`. Nothing is fetched in this mode — not the BLOB, not
    /// CRLs — and the store's BLOB cache is neither read nor written. A file
    /// that is missing, unreadable or does not verify is logged and
    /// recorded; attestations are then recorded unverified, as with an
    /// unreachable metadata service. Startup never fails because of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob_file: Option<PathBuf>,
    /// With [`Self::blob_file`] only: CRLs (DER, or PEM `X509 CRL` blocks)
    /// covering the BLOB's signing chain, the leaf's and every
    /// intermediate's, re-read with the BLOB and verified as fetched CRLs
    /// are (issuer signature, `thisUpdate`/`nextUpdate`). When given, a
    /// certificate none of them covers (or a CRL past its `nextUpdate`)
    /// makes the BLOB unusable. When empty, revocation is **not checked**
    /// in file mode: a warning is logged once and the BLOB is used.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub crl_files: Vec<PathBuf>,
    /// The DNS name the BLOB's signing certificate must carry (its subject
    /// alternative name `dNSName`, or CN when it has none), compared
    /// exactly. The official BLOB is fetched from `mds3.fidoalliance.org`
    /// but signed as `mds.fidoalliance.org`; set this with `url` for a
    /// mirror or a private metadata service that signs as itself.
    pub signer_name: String,
    /// Ignore the BLOB cached in the store at startup, so the next
    /// successful fetch replaces it whatever its serial number. The reset
    /// for a cached BLOB that should not be trusted (see the operator
    /// docs); set it for one start, then unset it.
    pub discard_cache: bool,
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
            enabled: None,
            url: DEFAULT_MDS_URL.to_string(),
            blob_file: None,
            crl_files: Vec::new(),
            signer_name: DEFAULT_MDS_SIGNER.to_string(),
            discard_cache: false,
            refresh_hours: 24,
            timeout_secs: 120,
            max_bytes: MAX_BLOB_LEN,
        }
    }
}

impl MdsConfig {
    /// Whether metadata is used: [`Self::enabled`]; when it is unset, on
    /// only if [`Self::blob_file`] is set (naming a BLOB file is asking for
    /// it). Off by default, so nothing is fetched unless an operator sets
    /// `enabled = true`.
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(self.blob_file.is_some())
    }

    /// Whether the BLOB (and its CRLs) are fetched over the network: metadata
    /// is on and no [`Self::blob_file`] is set.
    pub fn fetches_online(&self) -> bool {
        self.is_enabled() && self.blob_file.is_none()
    }

    /// Where the BLOB comes from, for logs: the URL, or `file <path>`.
    pub fn source(&self) -> String {
        match &self.blob_file {
            Some(f) => format!("file {}", f.display()),
            None => self.url.clone(),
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
    ///
    /// The AAGUID is the one the registration claims. For `android-key` and
    /// `tpm` it is chosen by software on the device, not bound by the
    /// certified key, so a device under the same vendor root can claim a
    /// sibling model's: this narrows the root to a vendor's claimed models,
    /// it does not prove the exact model.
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

    /// The trust store this configuration describes (no BLOB loaded yet),
    /// metadata on only as [`MdsConfig::is_enabled`] says: off unless a
    /// `blob_file` or `enabled = true` is set.
    pub fn build_store(&self) -> Result<AttestationTrustStore, AttestationConfigError> {
        let mds_enabled = self.mds.is_enabled();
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
        if !self.mds.crl_files.is_empty() && self.mds.blob_file.is_none() {
            return Err(AttestationConfigError(
                "mds.crl_files applies only with mds.blob_file; remove it, or set mds.blob_file"
                    .into(),
            ));
        }
        if mds_enabled {
            if self.mds.blob_file.is_some() {
                // The file is not opened here: one that cannot be read must
                // not fail startup (see `MdsConfig::blob_file`).
                if self.mds.url != DEFAULT_MDS_URL {
                    return Err(AttestationConfigError(
                        "mds.url and mds.blob_file are exclusive: the BLOB is either fetched \
                         or read from a file. Remove one of them"
                            .into(),
                    ));
                }
            } else {
                vta_sdk::http::guard_public_url(&self.mds.url)
                    .map_err(|e| AttestationConfigError(format!("mds.url: {e}")))?;
            }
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
        AttestationTrustStore::new(mds_enabled, roots)
            .with_mds_signer(self.mds.signer_name.clone())
            .map_err(|e| AttestationConfigError(format!("mds.signer_name: {e}")))
    }
}

/// The conveyance a registration ceremony asks for, given what the
/// operator configured for it (`None`: not set), the ceremony's default, and
/// the attestation requirement of the role it registers for.
///
/// A requirement above `any` can only be met by an attestation the
/// authenticator sends as made, so the ceremony asks for `direct` whatever
/// the default (and `indirect`, which lets the client substitute an
/// anonymised statement that would not verify, becomes `direct` too).
/// An explicit `none` beside a requirement is a configuration that can never
/// register a qualifying passkey: refused, so it fails at load, not at the
/// first registration.
pub fn effective_conveyance(
    setting: &str,
    configured: Option<AttestationConveyance>,
    default: AttestationConveyance,
    requirement: vti_webauthn::rp::AttestationRequirement,
) -> Result<AttestationConveyance, AttestationConfigError> {
    if !requirement.is_required() {
        return Ok(configured.unwrap_or(default));
    }
    match configured {
        Some(AttestationConveyance::None) => Err(AttestationConfigError(format!(
            "{setting} = \"none\" cannot be combined with require.{setting} = \"{requirement}\": \
             no passkey registered without attestation can meet it. Remove the {setting} \
             setting (a requirement asks for \"direct\") or set require.{setting} = \"any\""
        ))),
        _ => Ok(AttestationConveyance::Direct),
    }
}

/// Why no passkey registered from now on can meet `requirement` under
/// `trust`, or `None` when one can. `setting` names the requirement in the
/// host's config (`"[webauthn.require] admin"`), for the message.
///
/// FIDO metadata is off unless the operator turns it on, so a `certified`
/// requirement (or `attested` with no configured root) left over from a
/// configuration that relied on it would otherwise go unnoticed: existing
/// passkeys keep qualifying on their stored records, and only the next
/// registration finds that nothing can. Hosts log this at startup; it never
/// refuses a boot, since passkeys already held may still qualify.
pub fn requirement_unmeetable(
    setting: &str,
    requirement: vti_webauthn::rp::AttestationRequirement,
    trust: &AttestationTrustConfig,
) -> Option<String> {
    use vti_webauthn::rp::AttestationRequirement as R;
    let mds = trust.mds.is_enabled();
    let roots = !trust.trust_roots.is_empty();
    const TURN_ON: &str = "set `blob_file` (a BLOB you supply, no network) or `enabled = true` \
                           (fetched online) under [webauthn.attestation.mds]";
    match requirement {
        R::Certified if !mds => Some(format!(
            "{setting} = \"certified\" needs FIDO metadata, which is off: no passkey \
             registered now can meet it. To meet it, {TURN_ON}"
        )),
        R::Attested if !mds && !roots => Some(format!(
            "{setting} = \"attested\" needs FIDO metadata or a configured trust root, and \
             neither is set: no passkey registered now can meet it. To meet it, {TURN_ON}, \
             or add [[webauthn.attestation.trust_roots]]"
        )),
        R::Configured if !roots => Some(format!(
            "{setting} = \"configured\" needs a configured trust root, and none is set: no \
             passkey registered now can meet it. Add [[webauthn.attestation.trust_roots]]"
        )),
        _ => None,
    }
}

/// Whether `passkey` meets `requirement` now: its stored attestation
/// record, re-checked against the metadata `trust` holds
/// ([`vti_webauthn::rp::check_requirement`]). A passkey with no record
/// (registered before attestation was recorded) meets nothing above `any`.
pub fn passkey_meets(
    requirement: vti_webauthn::rp::AttestationRequirement,
    floor: vti_webauthn::rp::CertificationFloor,
    passkey: &vti_webauthn::rp::Passkey,
    trust: Option<&AttestationTrustStore>,
) -> Result<(), vti_webauthn::rp::Unmet> {
    if !requirement.is_required() {
        return Ok(());
    }
    vti_webauthn::rp::check_requirement(
        requirement,
        floor.level(),
        passkey.attestation_info().as_ref(),
        trust,
        now(),
    )
}

/// What a caller is told when a passkey does not meet `requirement` for
/// `role`: the requirement, never which check failed (that goes to the
/// host's log).
pub fn requirement_refusal(
    role: &str,
    requirement: vti_webauthn::rp::AttestationRequirement,
) -> String {
    format!(
        "this passkey does not meet the attestation requirement for {role} passkeys \
         ({requirement})"
    )
}

/// Deserialise an [`AttestationConveyance`] setting (`"none"`, `"indirect"`,
/// `"direct"`); re-exported for hosts' config structs.
pub type Conveyance = AttestationConveyance;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// [`AttestationTrustStore::verify_blob`] off the async workers: verifying
/// and parsing a BLOB of about 11 MB is CPU work of tens of milliseconds.
async fn verify_blocking(
    store: &Arc<AttestationTrustStore>,
    blob: Vec<u8>,
) -> (Vec<u8>, Result<VerifiedMdsBlob, String>) {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || {
        let r = store
            .verify_blob(&blob, now())
            .map_err(|e: MdsError| e.to_string());
        (blob, r)
    })
    .await
    .unwrap_or_else(|e| (Vec::new(), Err(format!("verifying the BLOB panicked: {e}"))))
}

/// Why a BLOB was not taken: the BLOB held was found revoked too (and is
/// dropped), or anything else (the BLOB held stays).
enum Refusal {
    Revoked(String),
    Other(String),
}

impl Refusal {
    fn message(&self) -> &str {
        match self {
            Self::Revoked(m) | Self::Other(m) => m,
        }
    }

    /// Record the refusal in `store` (dropping its BLOB on a revocation).
    fn record(&self, store: &AttestationTrustStore) {
        match self {
            Self::Revoked(m) => store.discard_blob(m.clone(), now()),
            Self::Other(m) => store.record_failure(m.clone(), now()),
        }
    }
}

/// Verify `blob` fully (signature, signer, `nextUpdate`, serial floor),
/// then check its signing chain for revocation as `crls` says, then hold
/// it. Returns the bytes (for the cache) and the serial held.
///
/// A revoked BLOB is refused. The BLOB held is dropped only when its own
/// signing chain, re-checked, is revoked — a revoked certificate on a new
/// BLOB says nothing about one signed under another leaf, and junk bytes
/// never get this far.
async fn take_blob(
    store: &Arc<AttestationTrustStore>,
    blob: Vec<u8>,
    crls: revocation::Crls<'_>,
) -> Result<(Vec<u8>, u64), Refusal> {
    let (blob, verified) = verify_blocking(store, blob).await;
    let verified = verified.map_err(Refusal::Other)?;
    match revocation::check(verified.signing_chain(), crls).await {
        Ok(()) => {}
        Err(revocation::Finding::Undetermined(e)) => return Err(Refusal::Other(e)),
        Err(revocation::Finding::Revoked(e)) => {
            let held = store.held_signing_chain();
            let held_revoked = match &held {
                Some(chain) => matches!(
                    revocation::check(chain, crls).await,
                    Err(revocation::Finding::Revoked(_))
                ),
                None => false,
            };
            return Err(if held_revoked {
                Refusal::Revoked(format!(
                    "{e}; the BLOB held is signed under a revoked chain too, and is dropped"
                ))
            } else {
                Refusal::Other(e)
            });
        }
    }
    let serial = store
        .hold_blob(verified, now())
        .map_err(|e| Refusal::Other(e.to_string()))?;
    Ok((blob, serial))
}

/// The line logged when a BLOB with a new serial is taken.
fn log_loaded(store: &AttestationTrustStore, serial: u64, source: &str) {
    let next_update = store.status(now()).next_update.unwrap_or_default();
    tracing::info!(
        serial,
        next_update = %next_update,
        source = %source,
        "FIDO metadata (MDS) loaded: serial {serial}, nextUpdate {next_update}"
    );
}

/// Load the BLOB cached in `cache` into `store`, if there is one, it is
/// still current and its signing chain is not revoked (its CRLs fetched as
/// `cfg` says, through `crls`). Returns whether one was loaded.
pub async fn load_cached_blob(
    store: &Arc<AttestationTrustStore>,
    cfg: &MdsConfig,
    cache: &KeyspaceHandle,
    crls: &CrlCache,
) -> bool {
    match cache.get_raw(MDS_CACHE_KEY).await {
        Ok(Some(blob)) => match take_blob(store, blob, revocation::Crls::Fetch(cfg, crls)).await {
            Ok((_, serial)) => {
                log_loaded(store, serial, "the store's cache");
                true
            }
            Err(e) => {
                tracing::warn!(error = %e.message(), "cached FIDO metadata not usable");
                if let Refusal::Revoked(_) = e {
                    e.record(store);
                }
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

/// Fetch `url` with the hardened foreign-fetch client: every URL (the
/// first and each redirect's) passes `guard` first, at most
/// [`MAX_REDIRECTS`] redirects, the whole request within `timeout`, the body
/// at most `max` bytes, read chunk by chunk.
pub(crate) async fn fetch_capped(
    url: &str,
    timeout: Duration,
    max: usize,
    guard: fn(&str) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let client = vta_sdk::http::foreign_fetch_client();
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        guard(&url)?;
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
            return Err(format!("{url} offers a body over the {max}-byte cap"));
        }
        return vta_sdk::http::read_body_capped(resp, max)
            .await
            .map_err(|e| format!("reading {url}: {e}"));
    }
    Err(format!("more than {MAX_REDIRECTS} redirects"))
}

/// Fetch the BLOB once: the configured URL, redirects re-guarded, the body
/// capped.
pub async fn fetch_blob(cfg: &MdsConfig) -> Result<Vec<u8>, String> {
    fetch_capped(
        &cfg.url,
        Duration::from_secs(cfg.timeout_secs),
        cfg.max_bytes.min(MAX_BLOB_LEN),
        |u| vta_sdk::http::guard_public_url(u).map_err(|e| e.to_string()),
    )
    .await
}

/// Read `path`, a regular file of at most `max` bytes.
pub(crate) async fn read_file_capped(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let shown = path.display();
        // Refuse anything but a regular file before opening it: opening a
        // FIFO for reading blocks until a writer appears, which would hang
        // the refresh task. The open itself is non-blocking too (Unix), in
        // case the path is swapped between the check and the open; the file
        // is checked again once open.
        match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(format!("{shown} is not a regular file")),
            Err(e) => return Err(format!("opening {shown}: {e}")),
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NONBLOCK);
        }
        let f = opts
            .open(&path)
            .map_err(|e| format!("opening {shown}: {e}"))?;
        let meta = f.metadata().map_err(|e| format!("reading {shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{shown} is not a regular file"));
        }
        if meta.len() > max as u64 {
            return Err(format!("{shown} is over the {max}-byte cap"));
        }
        let mut buf = Vec::new();
        f.take(max as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading {shown}: {e}"))?;
        if buf.len() > max {
            return Err(format!("{shown} is over the {max}-byte cap"));
        }
        Ok(buf)
    })
    .await
    .unwrap_or_else(|e| Err(format!("reading the file panicked: {e}")))
}

/// What one refresh did, logged and recorded.
fn finish_refresh(
    store: &AttestationTrustStore,
    before: Option<u64>,
    source: &str,
    result: Result<u64, Refusal>,
) -> Result<u64, String> {
    match result {
        Ok(serial) if before != Some(serial) => {
            log_loaded(store, serial, source);
            Ok(serial)
        }
        Ok(serial) => {
            tracing::debug!("FIDO metadata unchanged");
            Ok(serial)
        }
        Err(e) => {
            e.record(store);
            tracing::warn!(
                error = %e.message(),
                source = %source,
                "FIDO metadata refresh failed; attestation trust continues on what is held"
            );
            Err(e.message().to_string())
        }
    }
}

/// One refresh: fetch, check the signing chain's revocation, verify and
/// hold, and cache what was accepted. Every failure is recorded in the
/// store's status and returned. CRLs are fetched afresh; the refresh task
/// uses [`refresh_once_with`] to keep them until their `nextUpdate`.
pub async fn refresh_once(
    store: &Arc<AttestationTrustStore>,
    cfg: &MdsConfig,
    cache: Option<&KeyspaceHandle>,
) -> Result<u64, String> {
    refresh_once_with(store, cfg, cache, &CrlCache::new()).await
}

/// [`refresh_once`], with the CRLs held in `crls`.
pub async fn refresh_once_with(
    store: &Arc<AttestationTrustStore>,
    cfg: &MdsConfig,
    cache: Option<&KeyspaceHandle>,
    crls: &CrlCache,
) -> Result<u64, String> {
    let before = store.serial();
    let result = match fetch_blob(cfg).await {
        Ok(blob) => match take_blob(store, blob, revocation::Crls::Fetch(cfg, crls)).await {
            Ok((blob, serial)) => {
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
            Err(e) => Err(e),
        },
        Err(e) => Err(Refusal::Other(e)),
    };
    finish_refresh(store, before, &cfg.url, result)
}

/// One refresh from [`MdsConfig::blob_file`]: read it (at most `max_bytes`)
/// and its [`MdsConfig::crl_files`], check, verify and hold. Every failure
/// is recorded in the store's status and returned; nothing is fetched.
/// `warned` keeps the warning that revocation is unchecked (no
/// `crl_files`) to once.
pub async fn refresh_from_file(
    store: &Arc<AttestationTrustStore>,
    cfg: &MdsConfig,
    warned: &mut bool,
) -> Result<u64, String> {
    let Some(path) = &cfg.blob_file else {
        return Err("mds.blob_file is not set".into());
    };
    let before = store.serial();
    let result = match read_file_capped(path, cfg.max_bytes.min(MAX_BLOB_LEN)).await {
        Ok(blob) => {
            let crls = if cfg.crl_files.is_empty() {
                if !*warned {
                    let urls: Vec<String> = store
                        .mds_signing_chain(&blob, now())
                        .map(|c| (0..c.len()).flat_map(|i| c.crl_urls(i)).collect())
                        .unwrap_or_default();
                    tracing::warn!(
                        blob_file = %path.display(),
                        crl_urls = ?urls,
                        "mds.crl_files is not set: the revocation of the FIDO metadata BLOB's \
                         signing chain is not checked in file mode. Supply the chain's CRLs \
                         (from crl_urls) as mds.crl_files to check it"
                    );
                    *warned = true;
                }
                revocation::Crls::Unchecked
            } else {
                revocation::Crls::Files(&cfg.crl_files)
            };
            take_blob(store, blob, crls).await.map(|(_, s)| s)
        }
        Err(e) => Err(Refusal::Other(e)),
    };
    finish_refresh(store, before, &cfg.source(), result)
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

/// Log, once at startup, whether metadata is used and where it comes from.
fn log_startup(enabled: bool, cfg: &MdsConfig) {
    if enabled {
        tracing::info!(
            source = %cfg.source(),
            refresh_hours = cfg.refresh_hours,
            "FIDO metadata (MDS) on: BLOB from {}; its serial and nextUpdate are logged once loaded",
            cfg.source()
        );
    } else {
        tracing::info!(
            "FIDO metadata (MDS) off: attestation chains are checked against configured \
             trust_roots only (set [webauthn.attestation.mds] enabled = true to use it)"
        );
    }
}

/// Load the cached BLOB, then refresh on `cfg`'s interval until `shutdown`
/// turns true. With [`MdsConfig::blob_file`] the file is read instead, on
/// the same interval, and `cache` is not used. Logs one line saying whether
/// metadata is on and its source, and returns `None` (spawning nothing) when
/// it is off — as the store says: build it with
/// [`AttestationTrustConfig::build_store`].
pub fn spawn_mds_refresh(
    store: Arc<AttestationTrustStore>,
    cfg: MdsConfig,
    cache: Option<KeyspaceHandle>,
    mut shutdown: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    let enabled = store.mds_enabled() && cfg.enabled != Some(false);
    log_startup(enabled, &cfg);
    if !enabled {
        return None;
    }
    Some(tokio::spawn(async move {
        let crls = CrlCache::new();
        let from_file = cfg.blob_file.is_some();
        if let Some(ks) = cache.as_ref().filter(|_| !from_file) {
            if cfg.discard_cache {
                tracing::info!(
                    "mds.discard_cache is set: the cached FIDO metadata is ignored; \
                     the next successful fetch replaces it"
                );
            } else {
                load_cached_blob(&store, &cfg, ks, &crls).await;
            }
        }
        let interval = Duration::from_secs(cfg.refresh_hours.saturating_mul(3600));
        let mut failures = 0u32;
        let mut warned = false;
        loop {
            let r = if from_file {
                refresh_from_file(&store, &cfg, &mut warned).await
            } else {
                refresh_once_with(&store, &cfg, cache.as_ref(), &crls).await
            };
            let wait = match r {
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
mod source_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = AttestationTrustConfig::default();
        assert_eq!(c.mds.enabled, None);
        assert_eq!(c.mds.url, "https://mds3.fidoalliance.org/");
        assert!(c.trust_roots.is_empty());
        let s = c.build_store().unwrap();
        assert!(!s.mds_enabled(), "off by default: nothing is fetched");
    }

    #[test]
    fn refuses_bad_settings() {
        let mut c = AttestationTrustConfig::default();
        c.mds.enabled = Some(true);
        c.mds.url = "http://mds.example.com/".into();
        assert!(c.build_store().is_err());
        c.mds.url = "https://127.0.0.1/".into();
        assert!(c.build_store().is_err());
        // Disabled, the URL is not used and not checked.
        c.mds.enabled = Some(false);
        assert!(c.build_store().is_ok());

        let mut c = AttestationTrustConfig::default();
        c.mds.enabled = Some(true);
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
    fn a_requirement_nothing_can_meet_is_named() {
        use vti_webauthn::rp::AttestationRequirement as R;
        let off = AttestationTrustConfig::default();
        for r in [R::Attested, R::Configured, R::Certified] {
            assert!(requirement_unmeetable("x", r, &off).is_some(), "{r}");
        }
        assert!(requirement_unmeetable("x", R::Any, &off).is_none());

        let mut file = AttestationTrustConfig::default();
        file.mds.blob_file = Some("/b.jwt".into());
        assert!(requirement_unmeetable("x", R::Certified, &file).is_none());
        assert!(requirement_unmeetable("x", R::Attested, &file).is_none());
        assert!(requirement_unmeetable("x", R::Configured, &file).is_some());

        let roots = AttestationTrustConfig {
            trust_roots: vec![TrustRootConfig::default()],
            ..Default::default()
        };
        assert!(requirement_unmeetable("x", R::Attested, &roots).is_none());
        assert!(requirement_unmeetable("x", R::Configured, &roots).is_none());
        assert!(requirement_unmeetable("x", R::Certified, &roots).is_some());
    }

    #[test]
    fn toml_shape() {
        let c: AttestationTrustConfig = serde_json::from_value(serde_json::json!({
            "mds": { "enabled": false },
            "trust_roots": [{ "pem_file": "/etc/roots.pem", "aaguids": ["x"] }],
        }))
        .unwrap();
        assert_eq!(c.mds.enabled, Some(false));
        assert_eq!(c.mds.refresh_hours, 24);
        assert!(
            serde_json::from_value::<AttestationTrustConfig>(serde_json::json!({"mdss": {}}))
                .is_err()
        );
    }

    #[test]
    fn signer_name_is_checked_and_defaults_to_the_official_one() {
        let c = AttestationTrustConfig::default();
        assert_eq!(c.mds.signer_name, "mds.fidoalliance.org");
        assert!(!c.mds.discard_cache);
        assert!(c.build_store().is_ok());
        let mut bad = AttestationTrustConfig::default();
        bad.mds.signer_name = "not a name".into();
        assert!(bad.build_store().is_err());
        let mirror: AttestationTrustConfig = serde_json::from_value(serde_json::json!({
            "mds": { "url": "https://mds.example.com/blob", "signer_name": "mds.example.com",
                     "discard_cache": true }
        }))
        .unwrap();
        assert!(mirror.build_store().is_ok());
    }

    #[test]
    fn a_requirement_asks_for_direct_and_refuses_an_explicit_none() {
        use AttestationConveyance as C;
        use vti_webauthn::rp::AttestationRequirement as R;
        let f = |c, r| effective_conveyance("member", c, C::None, r);
        assert_eq!(f(None, R::Any).unwrap(), C::None);
        assert_eq!(f(Some(C::Indirect), R::Any).unwrap(), C::Indirect);
        for r in [R::Attested, R::Configured, R::Certified] {
            assert_eq!(f(None, r).unwrap(), C::Direct, "{r}");
            assert_eq!(f(Some(C::Indirect), r).unwrap(), C::Direct, "{r}");
            assert_eq!(f(Some(C::Direct), r).unwrap(), C::Direct, "{r}");
            let e = f(Some(C::None), r).unwrap_err().to_string();
            assert!(e.contains("member = \"none\""), "{e}");
        }
    }

    #[test]
    fn the_refusal_names_the_requirement_only() {
        let m = requirement_refusal(
            "administrator",
            vti_webauthn::rp::AttestationRequirement::Certified,
        );
        assert_eq!(
            m,
            "this passkey does not meet the attestation requirement for administrator \
             passkeys (certified)"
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
        let store = Arc::new(AttestationTrustStore::new(true, vec![]));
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
