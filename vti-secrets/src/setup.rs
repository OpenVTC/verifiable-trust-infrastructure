//! What a setup wizard needs to choose where a service's secret is kept: the
//! host probe, the backend menu, and the `encrypted_file` key-encryption-key
//! questions. Shared by `vta setup` and `vtc setup` so the two offer the same
//! backends, the same defaults and the same checks on the same host.
//!
//! Nothing here touches a terminal. The questions go through
//! [`SetupPrompter`], which each wizard implements over `dialoguer` and its
//! tests implement with scripted answers.
//!
//! The rules (#3181, and the VTC's issue that followed it):
//!
//! - A secret kept in the clear (`config` / `plaintext`) is offered only when
//!   the caller says the operator opted in for development
//!   ([`SeedHost::insecure_allowed`]), marked as such, and never the default.
//!   A service's at-rest storage key is derived from that secret, so anyone
//!   who can read the file decrypts the store.
//! - The OS keyring is not offered on Linux without a D-Bus session bus (an
//!   SSH login, a container, a systemd unit), and is never the default on
//!   Linux, where it is the login session's Secret Service.
//! - The default is the keyring on macOS / Windows, otherwise an encrypted
//!   file whose key-encryption key is the TPM where there is one, else a
//!   passphrase file beside `config.toml`, which setup offers to create
//!   (256 random bits, mode 0600, never replacing a file).
//! - Every key-encryption-key choice is checked when it is made, because
//!   setup encrypts the secret with it at the end.

use std::path::{Path, PathBuf};

use crate::KekSource;

/// Error type of the prompts: the wizard's own, boxed.
pub type PromptError = Box<dyn std::error::Error>;

/// The three prompt kinds the secret questions use. Each wizard implements it
/// over its terminal; tests over scripted answers.
pub trait SetupPrompter {
    /// Free-text input. `default` is offered when the operator just presses
    /// enter; `allow_empty` permits an empty answer; `validate`, when set,
    /// rejects (and in a terminal re-prompts on) bad input.
    fn text(
        &self,
        prompt: &str,
        default: Option<&str>,
        allow_empty: bool,
        validate: Option<&dyn Fn(&str) -> Result<(), String>>,
    ) -> Result<String, PromptError>;

    /// Yes/no confirmation.
    fn confirm(&self, prompt: &str, default: bool) -> Result<bool, PromptError>;

    /// Single choice among `items`; returns the chosen index.
    fn select(&self, prompt: &str, items: &[&str], default: usize) -> Result<usize, PromptError>;
}

/// How the questions name the service they are setting up.
#[derive(Debug, Clone, Copy)]
pub struct ServiceNames {
    /// `"VTA"` / `"VTC"`.
    pub service: &'static str,
    /// The command that runs setup, for the systemd example (`"vta setup"`).
    pub setup_command: &'static str,
    /// What the secret is called in prose (`"seed"` / `"key bundle"`).
    pub secret: &'static str,
    /// The `encrypted_file` default, as shown (`"<data_dir>/seed.enc"`).
    pub encrypted_file_default: &'static str,
    /// What still recovers the secret without the passphrase file, said when
    /// setup creates one.
    pub recovery: &'static str,
}

/// What this host offers for keeping the secret, read once before the backend
/// question so the menu offers only what will work.
#[derive(Debug, Clone)]
pub struct SeedHost {
    /// The operator opted in to cleartext backends for development: they are
    /// offered, marked development only, never the default.
    pub insecure_allowed: bool,
    /// Whether the platform keyring can be reached from here; `Err` says why
    /// not. Only read when the caller compiled the keyring in.
    pub keyring: Result<(), String>,
    /// Linux: even a reachable keyring is the desktop Secret Service, which a
    /// systemd unit does not have, so it is never the default there.
    pub keyring_is_session_only: bool,
    /// A TPM 2.0 resource manager is present and this build can seal to it.
    pub tpm: bool,
    /// `$CREDENTIALS_DIRECTORY`, when setup itself runs with systemd
    /// credentials delivered (e.g. under `systemd-run`).
    pub credentials_dir: Option<PathBuf>,
}

impl SeedHost {
    /// Read the running host. `insecure_allowed` is the caller's development
    /// opt-in, decided by its own rule.
    pub fn detect(insecure_allowed: bool) -> Self {
        Self {
            insecure_allowed,
            keyring: detect_keyring(),
            keyring_is_session_only: cfg!(target_os = "linux"),
            tpm: detect_tpm(),
            credentials_dir: std::env::var_os("CREDENTIALS_DIRECTORY")
                .filter(|d| !d.is_empty())
                .map(PathBuf::from),
        }
    }
}

/// The Linux keyring is the D-Bus Secret Service on the *session* bus. A
/// server reached over SSH, a container and a systemd unit have none, and then
/// the write at the very end of setup is what fails.
#[cfg(target_os = "linux")]
fn detect_keyring() -> Result<(), String> {
    let has_bus_env = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
    let has_runtime_bus =
        std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|dir| Path::new(&dir).join("bus").exists());
    if has_bus_env || has_runtime_bus {
        Ok(())
    } else {
        Err(
            "there is no D-Bus session bus here (DBUS_SESSION_BUS_ADDRESS is unset), so the \
             Secret Service the Linux keyring uses cannot be reached"
                .into(),
        )
    }
}

#[cfg(not(target_os = "linux"))]
fn detect_keyring() -> Result<(), String> {
    Ok(())
}

#[cfg(all(feature = "tpm", target_os = "linux"))]
fn detect_tpm() -> bool {
    Path::new("/dev/tpmrm0").exists()
}

#[cfg(not(all(feature = "tpm", target_os = "linux")))]
fn detect_tpm() -> bool {
    false
}

/// The backends the calling binary was built with. Passed in rather than read
/// from this crate's features, which a workspace build unifies across every
/// consumer.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompiledBackends {
    pub aws: bool,
    pub gcp: bool,
    pub azure: bool,
    pub vault: bool,
    pub k8s: bool,
    /// The secret inline in `config.toml`.
    pub config: bool,
    pub keyring: bool,
}

/// A seed-backend menu entry's backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendKind {
    Aws,
    Gcp,
    Azure,
    Vault,
    K8s,
    /// The secret inline in `config.toml` (cleartext).
    Config,
    Keyring,
    EncryptedFile,
    /// A plaintext file (cleartext).
    Plaintext,
}

impl BackendKind {
    /// Kept in the clear: whoever reads the file has the secret.
    pub fn is_cleartext(self) -> bool {
        matches!(self, Self::Config | Self::Plaintext)
    }
}

pub const BACKEND_CONFIG_LABEL: &str =
    "Config file (hex-encoded seed in config.toml; development only)";
pub const BACKEND_KEYRING_LABEL: &str = "OS keyring";
pub const BACKEND_ENCRYPTED_FILE_LABEL: &str =
    "Encrypted file (passphrase, systemd-creds or TPM key)";
pub const BACKEND_PLAINTEXT_LABEL: &str = "Plaintext file (development only)";

/// One entry of the seed-backend menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendOption {
    pub label: &'static str,
    pub kind: BackendKind,
}

/// The seed-backend menu for a host.
#[derive(Debug, Clone)]
pub struct BackendMenu {
    /// Every backend the build has and the service accepts here.
    pub options: Vec<BackendOption>,
    /// Index into `options` of one that also starts unattended on this host.
    pub default: usize,
    /// What was left out, and why, for the operator (the keyring's reason).
    pub notes: Vec<String>,
    /// The cleartext backends were left out; the caller says how its service
    /// opts in.
    pub cleartext_withheld: bool,
}

/// Build the seed-backend menu for `host` from what the caller compiled.
pub fn backend_menu(compiled: &CompiledBackends, host: &SeedHost) -> BackendMenu {
    let mut options = Vec::new();
    let mut notes = Vec::new();
    let mut push = |label, kind| options.push(BackendOption { label, kind });

    if compiled.aws {
        push("AWS Secrets Manager", BackendKind::Aws);
    }
    if compiled.gcp {
        push("GCP Secret Manager", BackendKind::Gcp);
    }
    if compiled.azure {
        push("Azure Key Vault", BackendKind::Azure);
    }
    if compiled.vault {
        push("HashiCorp Vault", BackendKind::Vault);
    }
    if compiled.k8s {
        push("Kubernetes Secret", BackendKind::K8s);
    }
    if compiled.config && host.insecure_allowed {
        push(BACKEND_CONFIG_LABEL, BackendKind::Config);
    }
    if compiled.keyring {
        match &host.keyring {
            Ok(()) => push(BACKEND_KEYRING_LABEL, BackendKind::Keyring),
            Err(why) => notes.push(format!("OS keyring is not offered: {why}.")),
        }
    }
    push(BACKEND_ENCRYPTED_FILE_LABEL, BackendKind::EncryptedFile);
    if host.insecure_allowed {
        push(BACKEND_PLAINTEXT_LABEL, BackendKind::Plaintext);
    }

    // The default must start unattended on this host. The keyring does on a
    // desktop OS; on Linux it is the session's Secret Service, which a system
    // service does not have, so an encrypted file is the default there.
    let preferred = if compiled.keyring && host.keyring.is_ok() && !host.keyring_is_session_only {
        BackendKind::Keyring
    } else {
        BackendKind::EncryptedFile
    };
    let default = options
        .iter()
        .position(|o| o.kind == preferred)
        .or_else(|| {
            options
                .iter()
                .position(|o| o.kind == BackendKind::EncryptedFile)
        })
        .unwrap_or(0);
    BackendMenu {
        options,
        default,
        notes,
        cleartext_withheld: !host.insecure_allowed,
    }
}

/// Said when the operator picks the keyring on Linux.
pub fn session_keyring_note(names: &ServiceNames) -> String {
    format!(
        "The Linux keyring is your login session's Secret Service. A {} run as a system \
         service has no session bus and will not start on it; use an encrypted file for that.",
        names.service
    )
}

pub const KEK_PASSPHRASE_FILE_LABEL: &str = "Passphrase in a file";
pub const KEK_PASSPHRASE_CREDENTIAL_LABEL: &str = "Passphrase in a systemd credential";
pub const KEK_SYSTEMD_KEY_LABEL: &str = "32-byte key in a systemd credential (systemd-creds)";
pub const KEK_TPM_LABEL: &str = "Key sealed to this host's TPM 2.0";

/// The `encrypted_file` backend's key-encryption key source and, when the
/// operator gave one, the file's location. The KEK has to be readable now:
/// setup writes the secret with it. So each choice is checked as it is made,
/// not when the secret is written at the end.
pub fn prompt_encrypted_file<P: SetupPrompter + ?Sized>(
    p: &P,
    host: &SeedHost,
    config_path: &Path,
    names: &ServiceNames,
) -> Result<(Option<PathBuf>, KekSource), PromptError> {
    let mut labels = vec![
        KEK_PASSPHRASE_FILE_LABEL,
        KEK_PASSPHRASE_CREDENTIAL_LABEL,
        KEK_SYSTEMD_KEY_LABEL,
    ];
    if host.tpm {
        labels.push(KEK_TPM_LABEL);
    }
    // A TPM, when there is one, keeps the key off the disk entirely; otherwise
    // a passphrase file works on any host, unattended.
    let default = if host.tpm { labels.len() - 1 } else { 0 };
    let choice = labels[p.select("Key-encryption key source", &labels, default)?];
    let kek = match choice {
        KEK_PASSPHRASE_FILE_LABEL => KekSource::Passphrase {
            file: Some(prompt_passphrase_file(p, config_path, names)?),
            credential: None,
        },
        KEK_PASSPHRASE_CREDENTIAL_LABEL => KekSource::Passphrase {
            file: None,
            credential: Some(prompt_systemd_credential(
                p,
                host,
                names,
                "systemd credential name (LoadCredential=/LoadCredentialEncrypted=)",
            )?),
        },
        KEK_SYSTEMD_KEY_LABEL => KekSource::SystemdCreds {
            credential: prompt_systemd_credential(
                p,
                host,
                names,
                "systemd credential name holding the key",
            )?,
        },
        _ => {
            let pcrs = p.text(
                "Bind to SHA-256 PCRs (comma-separated, e.g. 7; empty for none)",
                None,
                true,
                Some(&|s: &str| parse_pcr_list(s).map(|_| ())),
            )?;
            KekSource::Tpm {
                pcrs: parse_pcr_list(&pcrs)?,
                tcti: None,
            }
        }
    };
    let path = p.text(
        &format!(
            "Encrypted file path (empty for {})",
            names.encrypted_file_default
        ),
        None,
        true,
        None,
    )?;
    let path = path.trim();
    Ok(((!path.is_empty()).then(|| PathBuf::from(path)), kek))
}

/// A systemd credential must be delivered to setup itself, which seals the
/// secret with it now. Refused at once — not after the remaining questions —
/// when it is not.
pub fn prompt_systemd_credential<P: SetupPrompter + ?Sized>(
    p: &P,
    host: &SeedHost,
    names: &ServiceNames,
    prompt: &str,
) -> Result<String, PromptError> {
    let Some(dir) = host.credentials_dir.clone() else {
        return Err(format!(
            "a systemd credential can only be used when setup runs with it delivered \
             ($CREDENTIALS_DIRECTORY is not set here), because setup encrypts the {} with it \
             now. Run setup under the same credential, for example \
             `systemd-run --pty -p LoadCredentialEncrypted=<name>:<path> {}`, or choose \
             \"{KEK_PASSPHRASE_FILE_LABEL}\".",
            names.secret, names.setup_command
        )
        .into());
    };
    let name = p.text(
        prompt,
        None,
        false,
        Some(&|s: &str| {
            let s = s.trim();
            if s.is_empty() || s.contains('/') || s == "." || s == ".." {
                return Err(format!("{s:?} is not a credential name"));
            }
            if dir.join(s).is_file() {
                Ok(())
            } else {
                Err(format!(
                    "no credential {s:?} is delivered in {}",
                    dir.display()
                ))
            }
        }),
    )?;
    Ok(name.trim().to_string())
}

/// What is at a proposed passphrase-file path.
#[derive(Debug, PartialEq, Eq)]
pub enum PassphraseFile {
    /// Nothing yet: setup can create it.
    Missing,
    /// A usable passphrase file.
    Usable,
}

/// Check a passphrase file the service will read at every start. Refused: a
/// directory, an empty file, and (on Unix) one readable by anyone but its
/// owner — whoever can read it decrypts the secret.
pub fn check_passphrase_file(path: &Path) -> Result<PassphraseFile, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PassphraseFile::Missing),
        Err(e) => return Err(format!("{} cannot be read: {e}", path.display())),
    };
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() == 0 {
        return Err(format!("{} is empty", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is readable by others (mode {mode:o}); run `chmod 600 {}`",
                path.display(),
                path.display()
            ));
        }
    }
    std::fs::File::open(path).map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
    Ok(PassphraseFile::Usable)
}

/// Where a passphrase file goes by default: beside `config.toml`, so it is
/// not inside the data directory (and so not in a copy of it), as an absolute
/// path — the service may start from another working directory.
pub fn default_passphrase_path(config_path: &Path) -> PathBuf {
    let dir = config_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::path::absolute(dir.join("seed.passphrase")).unwrap_or_else(|_| dir.join("seed.passphrase"))
}

/// Create a passphrase file holding 256 bits from the OS CSPRNG, owner-only
/// (0600) from the moment it exists, refusing to replace anything.
pub fn create_passphrase_file(path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("{} could not be created: {e}", dir.display()))?;
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    rand::fill(&mut bytes[..]);
    let mut contents = zeroize::Zeroizing::new(hex::encode(&bytes[..]));
    contents.push('\n');
    vti_common::secure_file::write_secret_file(path, contents.as_bytes())
        .map_err(|e| format!("{} could not be written: {e}", path.display()))
}

/// Ask where the passphrase file is, check it now, and offer to create it.
pub fn prompt_passphrase_file<P: SetupPrompter + ?Sized>(
    p: &P,
    config_path: &Path,
    names: &ServiceNames,
) -> Result<PathBuf, PromptError> {
    let default = default_passphrase_path(config_path);
    let entered = p.text(
        &format!(
            "Passphrase file (readable by the {} user only; never put the passphrase in config)",
            names.service
        ),
        Some(&default.to_string_lossy()),
        false,
        Some(&|s: &str| check_passphrase_file(Path::new(s.trim())).map(|_| ())),
    )?;
    let entered = PathBuf::from(entered.trim());
    let path = std::path::absolute(&entered).unwrap_or(entered);
    match check_passphrase_file(&path)? {
        PassphraseFile::Usable => Ok(path),
        PassphraseFile::Missing => {
            if !p.confirm(
                &format!(
                    "{} does not exist. Create it with a random passphrase (mode 0600)?",
                    path.display()
                ),
                true,
            )? {
                return Err(format!(
                    "the passphrase file must exist before setup encrypts the {} with it. \
                     Create it readable by the {} user only, for example \
                     `(umask 077; head -c 32 /dev/urandom | base64 > {})`, and run setup again",
                    names.secret,
                    names.service,
                    path.display()
                )
                .into());
            }
            create_passphrase_file(&path)?;
            eprintln!();
            eprintln!(
                "  \x1b[2mCreated {}. Keep a copy apart from the data directory: without it the \
                 {} cannot be decrypted ({}).\x1b[0m",
                path.display(),
                names.secret,
                names.recovery
            );
            Ok(path)
        }
    }
}

/// A comma-separated list of SHA-256 PCR indices (0-23).
pub fn parse_pcr_list(s: &str) -> Result<Vec<u8>, String> {
    s.split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| match t.parse::<u8>() {
            Ok(n) if n <= 23 => Ok(n),
            _ => Err(format!("'{t}' is not a PCR index (0-23)")),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    /// Every backend compiled.
    fn everything() -> CompiledBackends {
        CompiledBackends {
            aws: true,
            gcp: true,
            azure: true,
            vault: true,
            k8s: true,
            config: true,
            keyring: true,
        }
    }

    /// A plain Linux VPS: no TPM, no systemd credentials, no session bus.
    fn plain_linux_vps() -> SeedHost {
        SeedHost {
            insecure_allowed: false,
            keyring: Err("no session bus".into()),
            keyring_is_session_only: true,
            tpm: false,
            credentials_dir: None,
        }
    }

    fn desktop() -> SeedHost {
        SeedHost {
            insecure_allowed: false,
            keyring: Ok(()),
            keyring_is_session_only: false,
            tpm: false,
            credentials_dir: None,
        }
    }

    const NAMES: ServiceNames = ServiceNames {
        service: "TEST",
        setup_command: "test setup",
        secret: "secret",
        encrypted_file_default: "<data_dir>/secret.enc",
        recovery: "nothing else recovers it",
    };

    enum Answer {
        Text(String),
        Bool(bool),
        Index(usize),
    }

    struct Scripted(RefCell<VecDeque<Answer>>);

    impl SetupPrompter for Scripted {
        fn text(
            &self,
            prompt: &str,
            _: Option<&str>,
            _: bool,
            _: Option<&dyn Fn(&str) -> Result<(), String>>,
        ) -> Result<String, PromptError> {
            match self.0.borrow_mut().pop_front() {
                Some(Answer::Text(s)) => Ok(s),
                _ => Err(format!("unexpected text prompt {prompt:?}").into()),
            }
        }
        fn confirm(&self, prompt: &str, _: bool) -> Result<bool, PromptError> {
            match self.0.borrow_mut().pop_front() {
                Some(Answer::Bool(b)) => Ok(b),
                _ => Err(format!("unexpected confirm {prompt:?}").into()),
            }
        }
        fn select(&self, prompt: &str, _: &[&str], _: usize) -> Result<usize, PromptError> {
            match self.0.borrow_mut().pop_front() {
                Some(Answer::Index(i)) => Ok(i),
                _ => Err(format!("unexpected select {prompt:?}").into()),
            }
        }
    }

    #[test]
    fn cleartext_is_never_offered_without_the_opt_in() {
        for host in [desktop(), plain_linux_vps()] {
            let menu = backend_menu(&everything(), &host);
            assert!(menu.cleartext_withheld);
            assert!(menu.options.iter().all(|o| !o.kind.is_cleartext()));
            assert!(!menu.options[menu.default].kind.is_cleartext());
        }
    }

    #[test]
    fn the_opt_in_offers_cleartext_but_never_as_the_default() {
        let host = SeedHost {
            insecure_allowed: true,
            ..plain_linux_vps()
        };
        let menu = backend_menu(&everything(), &host);
        assert!(!menu.cleartext_withheld);
        let kinds: Vec<_> = menu.options.iter().map(|o| o.kind).collect();
        assert!(kinds.contains(&BackendKind::Config));
        assert!(kinds.contains(&BackendKind::Plaintext));
        assert_eq!(menu.options[menu.default].kind, BackendKind::EncryptedFile);
    }

    #[test]
    fn a_plain_linux_vps_defaults_to_an_encrypted_file_and_says_why_no_keyring() {
        let menu = backend_menu(&everything(), &plain_linux_vps());
        assert_eq!(menu.options[menu.default].kind, BackendKind::EncryptedFile);
        assert!(menu.options.iter().all(|o| o.kind != BackendKind::Keyring));
        assert!(
            menu.notes
                .iter()
                .any(|n| n.contains("OS keyring is not offered"))
        );
    }

    #[test]
    fn a_build_with_nothing_but_the_defaults_still_offers_an_encrypted_file() {
        let menu = backend_menu(&CompiledBackends::default(), &plain_linux_vps());
        assert_eq!(
            menu.options,
            vec![BackendOption {
                label: BACKEND_ENCRYPTED_FILE_LABEL,
                kind: BackendKind::EncryptedFile
            }]
        );
        assert_eq!(menu.default, 0);
    }

    #[test]
    fn a_desktop_keyring_is_the_default_and_a_session_one_is_not() {
        let compiled = CompiledBackends {
            keyring: true,
            ..Default::default()
        };
        let menu = backend_menu(&compiled, &desktop());
        assert_eq!(menu.options[menu.default].kind, BackendKind::Keyring);
        let session = SeedHost {
            keyring_is_session_only: true,
            ..desktop()
        };
        let menu = backend_menu(&compiled, &session);
        assert!(menu.options.iter().any(|o| o.kind == BackendKind::Keyring));
        assert_eq!(menu.options[menu.default].kind, BackendKind::EncryptedFile);
    }

    #[test]
    fn a_tpm_is_the_default_key_source_where_there_is_one() {
        let dir = tempfile::tempdir().unwrap();
        let host = SeedHost {
            tpm: true,
            ..plain_linux_vps()
        };
        // Index 3 is the TPM; empty PCR list; default path.
        let p = Scripted(RefCell::new(
            [
                Answer::Index(3),
                Answer::Text(String::new()),
                Answer::Text(String::new()),
            ]
            .into(),
        ));
        let (path, kek) =
            prompt_encrypted_file(&p, &host, &dir.path().join("config.toml"), &NAMES).unwrap();
        assert!(path.is_none());
        assert_eq!(
            kek,
            KekSource::Tpm {
                pcrs: vec![],
                tcti: None
            }
        );
    }

    #[test]
    fn a_systemd_credential_not_delivered_to_setup_is_refused_at_once() {
        let p = Scripted(RefCell::new([Answer::Index(2)].into()));
        let err = prompt_encrypted_file(
            &p,
            &plain_linux_vps(),
            Path::new("/tmp/config.toml"),
            &NAMES,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("CREDENTIALS_DIRECTORY"), "{err}");
        assert!(err.contains("test setup"), "{err}");
    }

    #[test]
    fn declining_to_create_the_passphrase_file_writes_nothing_and_says_how() {
        let dir = tempfile::tempdir().unwrap();
        let pass = dir.path().join("seed.passphrase");
        let p = Scripted(RefCell::new(
            [
                Answer::Index(0),
                Answer::Text(pass.to_string_lossy().into_owned()),
                Answer::Bool(false),
            ]
            .into(),
        ));
        let err = prompt_encrypted_file(
            &p,
            &plain_linux_vps(),
            &dir.path().join("config.toml"),
            &NAMES,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("umask 077"), "{err}");
        assert!(!pass.exists());
    }

    #[cfg(unix)]
    #[test]
    fn passphrase_files_are_checked_before_the_secret_is_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pass");
        assert_eq!(check_passphrase_file(&path), Ok(PassphraseFile::Missing));

        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_passphrase_file(&path).unwrap_err().contains("empty"));

        std::fs::write(&path, "correct horse").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = check_passphrase_file(&path).unwrap_err();
        assert!(err.contains("chmod 600"), "{err}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(check_passphrase_file(&path), Ok(PassphraseFile::Usable));

        assert!(check_passphrase_file(dir.path()).is_err(), "a directory");
    }

    #[cfg(unix)]
    #[test]
    fn a_created_passphrase_file_is_owner_only_random_and_never_replaces_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/seed.passphrase");
        create_passphrase_file(&path).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents.trim().len(), 64, "256 bits, hex");
        assert_eq!(check_passphrase_file(&path), Ok(PassphraseFile::Usable));

        assert!(create_passphrase_file(&path).is_err(), "never overwritten");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);

        let other = dir.path().join("other");
        create_passphrase_file(&other).unwrap();
        assert_ne!(std::fs::read_to_string(&other).unwrap(), contents);
    }

    #[test]
    fn the_default_passphrase_file_sits_beside_the_config_as_an_absolute_path() {
        let p = default_passphrase_path(Path::new("/etc/vtc/config.toml"));
        assert_eq!(p, PathBuf::from("/etc/vtc/seed.passphrase"));
        assert!(default_passphrase_path(Path::new("config.toml")).is_absolute());
    }

    #[test]
    fn pcr_lists_are_bounded() {
        assert_eq!(parse_pcr_list(" 7, 11 ").unwrap(), vec![7, 11]);
        assert!(parse_pcr_list("24").is_err());
        assert_eq!(parse_pcr_list("").unwrap(), Vec::<u8>::new());
    }
}
