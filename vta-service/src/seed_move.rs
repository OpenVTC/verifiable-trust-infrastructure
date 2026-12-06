//! Move a cleartext master seed to a protected backend at boot (D7,
//! VTI-OPR-011).
//!
//! A VTA's store is always encrypted, under a key derived from the master seed.
//! A seed kept in the clear — the `plaintext` seed file beside the store, or
//! `[secrets] seed` inlined in `config.toml` — hands that key to anyone who can
//! read one file, so [`check_seed_backend`] refuses it. An install that was set
//! up on one of those backends before encryption became mandatory is not left
//! unbootable: its first boot moves the seed, unattended, to the first of these
//! that is present and works:
//!
//! 1. `encrypted_file` sealed to the **TPM 2.0** (feature `tpm`, Linux, with
//!    `/dev/tpmrm0` present);
//! 2. `encrypted_file` keyed by a **systemd credential** named
//!    [`SYSTEMD_KEK_CREDENTIAL`], when systemd delivers one in
//!    `$CREDENTIALS_DIRECTORY`;
//! 3. the **platform keyring** (feature `keyring`), when it accepts a write
//!    without a person present.
//!
//! Never a passphrase file: a server has nobody to type it. Where none of them
//! is available the move fails and the VTA refuses to boot, naming the backends
//! an operator can configure.
//!
//! # Crash safety (R2.1)
//!
//! The steps run in an order where a process killed at any point still boots,
//! from the old backend or the new one:
//!
//! 1. write the seed to the new backend, read it back and compare it in
//!    constant time (a backend already holding the *same* seed — an interrupted
//!    earlier move — is accepted; one holding a *different* seed is never
//!    overwritten);
//! 2. record the new backend in `config.toml`, written to a temporary file,
//!    synced and renamed over the old one;
//! 3. only then overwrite and delete the plaintext seed file.
//!
//! A plaintext seed file left behind by a move interrupted between 2 and 3 is
//! removed by [`remove_stale_plaintext_seed`] on the next boot, once the
//! configured backend is shown to hold the same seed.
//!
//! [`check_seed_backend`]: crate::hardened_bootstrap::check_seed_backend

use std::path::{Path, PathBuf};
use std::time::Duration;

use subtle::ConstantTimeEq;
use vti_secrets::config::{EncryptedFileConfig, KekSource};
use vti_secrets::{SecretBackend, SecretsConfig};
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::hardened_bootstrap::{ALLOW_INSECURE_SEED_BACKEND_ENV, insecure_seed_backend};

/// The systemd credential that, when delivered, keys an `encrypted_file` seed
/// (`LoadCredentialEncrypted=vta-seed-kek:…` in the unit).
pub const SYSTEMD_KEK_CREDENTIAL: &str = "vta-seed-kek";

/// The plaintext seed file's name under the data directory
/// (`vti_secrets::seed_store::PlaintextSeedStore::new`).
const PLAINTEXT_SEED_FILENAME: &str = "seed.plaintext";

/// The device the TPM target needs: the kernel's resource manager.
#[cfg(all(feature = "tpm", target_os = "linux"))]
const TPM_DEVICE: &str = "/dev/tpmrm0";

/// How long one backend may take to accept, or refuse, the seed. A keyring
/// that waits for an unlock prompt nobody will answer is refused, not waited on.
const TARGET_TIMEOUT: Duration = Duration::from_secs(20);

/// A backend the seed may move to.
pub struct Target {
    /// How the operator reads it in a log line.
    pub label: &'static str,
    /// The `[secrets]` table that selects it.
    pub secrets: SecretsConfig,
}

/// What a completed move did.
#[derive(Debug)]
pub struct Moved {
    /// Where the seed was.
    pub from: &'static str,
    /// Where it is now.
    pub to: &'static str,
}

/// The unattended backends present on this host, in the order they are tried.
pub fn unattended_targets(current: &SecretsConfig) -> Vec<Target> {
    let mut targets = Vec::new();

    #[cfg(all(feature = "tpm", target_os = "linux"))]
    if Path::new(TPM_DEVICE).exists() {
        targets.push(Target {
            label: "an encrypted seed file sealed to the TPM",
            secrets: encrypted_file(
                current,
                KekSource::Tpm {
                    pcrs: Vec::new(),
                    tcti: None,
                },
            ),
        });
    }

    if std::env::var_os("CREDENTIALS_DIRECTORY")
        .is_some_and(|dir| Path::new(&dir).join(SYSTEMD_KEK_CREDENTIAL).is_file())
    {
        targets.push(Target {
            label: "an encrypted seed file keyed by the systemd credential vta-seed-kek",
            secrets: encrypted_file(
                current,
                KekSource::SystemdCreds {
                    credential: SYSTEMD_KEK_CREDENTIAL.into(),
                },
            ),
        });
    }

    #[cfg(feature = "keyring")]
    targets.push(Target {
        label: "the platform keyring",
        secrets: selecting(current, SecretBackend::Keyring),
    });

    targets
}

/// `current` with the cleartext seed removed and `backend` selected; every
/// other setting (cache TTL, keyring service name, …) carried over.
fn selecting(current: &SecretsConfig, backend: SecretBackend) -> SecretsConfig {
    let mut secrets = current.clone();
    secrets.backend = Some(backend);
    secrets.seed = None;
    secrets.allow_plaintext = false;
    secrets.encrypted_file = None;
    secrets
}

fn encrypted_file(current: &SecretsConfig, kek: KekSource) -> SecretsConfig {
    let mut secrets = selecting(current, SecretBackend::EncryptedFile);
    secrets.encrypted_file = Some(EncryptedFileConfig::new(kek));
    secrets
}

/// Move a cleartext seed to the first unattended backend, at boot, before the
/// seed store is opened. Does nothing when the seed is already protected, or
/// when [`ALLOW_INSECURE_SEED_BACKEND_ENV`] keeps a development VTA on its
/// cleartext seed. On success `config.secrets` names the new backend.
pub async fn move_cleartext_seed(config: &mut AppConfig) -> Result<Option<Moved>, String> {
    let Some(from) = insecure_seed_backend(&config.secrets) else {
        return Ok(None);
    };
    if std::env::var(ALLOW_INSECURE_SEED_BACKEND_ENV).is_ok_and(|v| v == "1") {
        return Ok(None);
    }
    let targets = unattended_targets(&config.secrets);
    move_to(config, from, &targets).await.map(Some)
}

/// [`move_cleartext_seed`] over an explicit list of targets (tests).
pub async fn move_to(
    config: &mut AppConfig,
    from: &'static str,
    targets: &[Target],
) -> Result<Moved, String> {
    let data_dir = config.store.data_dir.clone();
    let seed = read_seed(&config.secrets, &data_dir).await.map_err(|e| {
        format!("the master seed is kept in {from} and could not be read to move it: {e}")
    })?;

    let mut refused = Vec::new();
    let mut chosen = None;
    for target in targets {
        match place(&target.secrets, &data_dir, &seed).await {
            Ok(()) => {
                chosen = Some(target);
                break;
            }
            Err(e) => refused.push(format!("{}: {e}", target.label)),
        }
    }
    let Some(target) = chosen else {
        return Err(no_target(from, &refused));
    };

    // The seed is safe in its new home; only now does the config stop naming
    // the old one. A failure here leaves the old backend in charge — and the
    // seed in both, which the next boot's move accepts as already done.
    let plaintext_file = matches!(from_kind(&config.secrets), Cleartext::File)
        .then(|| data_dir.join(PLAINTEXT_SEED_FILENAME));
    rewrite_secrets(&config.config_path, &target.secrets)
        .map_err(|e| format!("moved the master seed to {}, but {e}", target.label))?;
    config.secrets = target.secrets.clone();

    if std::env::var_os("VTA_SECRETS_SEED").is_some() {
        tracing::warn!(
            "SECURITY: VTA_SECRETS_SEED is set; the master seed now lives in {} and the \
             variable is no longer read. Remove it from the deployment.",
            target.label
        );
    }

    if let Some(path) = plaintext_file
        && let Err(e) = scrub(&path)
    {
        // The config no longer names the file; the next boot removes it.
        tracing::warn!(
            path = %path.display(),
            "SECURITY: the master seed moved, but its plaintext file could not be removed \
             ({e}); the next start retries"
        );
    }

    Ok(Moved {
        from,
        to: target.label,
    })
}

/// Remove a plaintext seed file a move left behind (killed after the config was
/// rewritten, before the file was deleted) — only when the configured backend
/// holds the very same seed, so a file that is not a leftover is never touched.
pub async fn remove_stale_plaintext_seed(config: &AppConfig) {
    if insecure_seed_backend(&config.secrets).is_some() {
        return;
    }
    let path = config.store.data_dir.join(PLAINTEXT_SEED_FILENAME);
    let Ok(contents) = std::fs::read_to_string(&path).map(Zeroizing::new) else {
        return;
    };
    let Ok(left) = hex::decode(contents.trim()).map(Zeroizing::new) else {
        return;
    };
    let Ok(current) = read_seed(&config.secrets, &config.store.data_dir).await else {
        return;
    };
    if bool::from(left.as_slice().ct_eq(current.as_slice())) {
        match scrub(&path) {
            Ok(()) => tracing::warn!(
                path = %path.display(),
                "SECURITY: removed the plaintext copy of the master seed left by an \
                 interrupted move"
            ),
            Err(e) => tracing::warn!(
                path = %path.display(),
                "SECURITY: a plaintext copy of the master seed remains and could not be \
                 removed: {e}"
            ),
        }
    }
}

enum Cleartext {
    File,
    Config,
}

fn from_kind(secrets: &SecretsConfig) -> Cleartext {
    match secrets.backend {
        Some(SecretBackend::Plaintext) => Cleartext::File,
        Some(SecretBackend::ConfigSeed) => Cleartext::Config,
        _ if secrets.seed.is_some() => Cleartext::Config,
        _ => Cleartext::File,
    }
}

async fn read_seed(secrets: &SecretsConfig, data_dir: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let store = vti_secrets::create_seed_store(secrets, data_dir).map_err(|e| e.to_string())?;
    match store.get().await {
        Ok(Some(seed)) => Ok(Zeroizing::new(seed)),
        Ok(None) => Err("no seed is stored there".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Write `seed` to the backend `secrets` selects and read it back.
async fn place(secrets: &SecretsConfig, data_dir: &Path, seed: &[u8]) -> Result<(), String> {
    let mut uncached = secrets.clone();
    uncached.cache_ttl_secs = 0; // the read-back must reach the backend
    let store = vti_secrets::create_seed_store(&uncached, data_dir).map_err(|e| e.to_string())?;
    let within = |what| {
        format!(
            "did not answer within {}s ({what})",
            TARGET_TIMEOUT.as_secs()
        )
    };

    let existing = tokio::time::timeout(TARGET_TIMEOUT, store.get())
        .await
        .map_err(|_| within("reading"))?
        .map_err(|e| e.to_string())?
        .map(Zeroizing::new);
    match existing {
        Some(held) if bool::from(held.as_slice().ct_eq(seed)) => return Ok(()),
        Some(_) => {
            return Err("it already holds a different seed, which is never overwritten".into());
        }
        None => {}
    }

    tokio::time::timeout(TARGET_TIMEOUT, store.set(seed))
        .await
        .map_err(|_| within("writing"))?
        .map_err(|e| e.to_string())?;
    let back = tokio::time::timeout(TARGET_TIMEOUT, store.get())
        .await
        .map_err(|_| within("reading back"))?
        .map_err(|e| e.to_string())?
        .map(Zeroizing::new);
    match back {
        Some(held) if bool::from(held.as_slice().ct_eq(seed)) => Ok(()),
        _ => Err("the seed read back does not match what was written".into()),
    }
}

fn no_target(from: &str, refused: &[String]) -> String {
    let tried = if refused.is_empty() {
        "No unattended protected backend is available on this host.".to_string()
    } else {
        format!(
            "None of the protected backends here took it: {}.",
            refused.join("; ")
        )
    };
    format!(
        "the master seed is kept in {from}, and a VTA's store is always encrypted under a key \
         derived from it, so anyone who can read that file can decrypt the store and forge any \
         token. {tried} Configure a protected [secrets] backend and move the seed to it: a cloud \
         secret manager (aws / gcp / azure), HashiCorp Vault, Kubernetes, the platform keyring, or \
         backend = \"encrypted_file\" keyed by the TPM, a systemd credential \
         ({SYSTEMD_KEK_CREDENTIAL}) or a passphrase. For local development only, \
         {ALLOW_INSECURE_SEED_BACKEND_ENV}=1 starts it as it is."
    )
}

/// Replace `[secrets]` in `config.toml` with `secrets`, atomically.
///
/// Edits the file's own table rather than serialising the loaded config, so
/// values that came from environment overrides are not baked into the file.
/// The old file is kept as `config.toml.bak` unless it holds the seed itself.
fn rewrite_secrets(config_path: &Path, secrets: &SecretsConfig) -> Result<(), String> {
    let original = Zeroizing::new(std::fs::read_to_string(config_path).map_err(|e| {
        format!(
            "{} could not be read to record it: {e}",
            config_path.display()
        )
    })?);
    let mut doc: toml::Table = original
        .parse()
        .map_err(|e| format!("{} does not parse: {e}", config_path.display()))?;
    let holds_seed = doc.get("secrets").and_then(|s| s.get("seed")).is_some();
    // Only the keys that select the backend change; everything else in the
    // file's own table stays as written.
    let selection = toml::Table::try_from(secrets)
        .map_err(|e| format!("the new [secrets] table does not serialise: {e}"))?;
    let table = match doc
        .entry("secrets")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
    {
        toml::Value::Table(t) => t,
        _ => {
            return Err(format!(
                "{}: [secrets] is not a table",
                config_path.display()
            ));
        }
    };
    for key in ["seed", "allow_plaintext", "encrypted_file", "backend"] {
        table.remove(key);
    }
    for key in ["backend", "encrypted_file"] {
        if let Some(value) = selection.get(key) {
            table.insert(key.into(), value.clone());
        }
    }
    let rendered =
        toml::to_string_pretty(&doc).map_err(|e| format!("the config does not serialise: {e}"))?;

    if !holds_seed {
        let backup = with_suffix(config_path, ".bak");
        std::fs::copy(config_path, &backup)
            .map_err(|e| format!("{} could not be written: {e}", backup.display()))?;
    }
    let tmp = with_suffix(config_path, ".tmp");
    let _ = std::fs::remove_file(&tmp);
    vti_common::secure_file::write_secret_file(&tmp, rendered.as_bytes())
        .map_err(|e| format!("{} could not be written: {e}", tmp.display()))?;
    std::fs::rename(&tmp, config_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{} could not be replaced: {e}", config_path.display())
    })?;
    if let Some(dir) = config_path.parent()
        && let Ok(dir) = std::fs::File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Overwrite a file with zeros, sync, and delete it. On a copy-on-write or
/// journalling filesystem the old blocks may survive the overwrite; the
/// deletion is what is promised, the overwrite is best effort.
fn scrub(path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let len = std::fs::metadata(path)?.len();
    {
        let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
        file.write_all(&vec![0u8; usize::try_from(len).unwrap_or(0)])?;
        file.sync_all()?;
    }
    std::fs::remove_file(path)
}

#[cfg(test)]
#[path = "seed_move_tests.rs"]
mod tests;
