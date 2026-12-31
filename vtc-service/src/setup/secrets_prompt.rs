//! `vtc setup`'s secret-store question: where the VTC's key bundle is kept.
//!
//! The VTC's at-rest storage key is derived from the key bundle (SEC-4254),
//! so the bundle in a cleartext file (`plaintext`, or `config` inline in
//! `config.toml`) leaves the whole store readable by anyone who can read that
//! file; the daemon warns at every boot on one. The menu therefore offers
//! only protected backends, with the same host probe, defaults and checks as
//! `vta setup` (`vti_secrets::setup`):
//!
//! - no cleartext backend. The VTC's one opt-in for a cleartext bundle is the
//!   explicit `[secrets] backend = "plaintext"` / `"config"` selector
//!   (VTI-B184), written in a `vtc setup --from` file; the interactive wizard
//!   offers no second, weaker way in. Existing installs on one keep starting
//!   (with the warning);
//! - the OS keyring only where it can be reached, and the default only on
//!   macOS / Windows;
//! - otherwise an encrypted file, keyed by the TPM where there is one, else a
//!   passphrase file beside `config.toml` that setup offers to create.

use std::path::Path;

use vti_common::error::AppError;
use vti_common::setup::secrets_prompt::{
    AvailableBackends, SecretsBackendChoice, configure_secrets,
};
use vti_secrets::setup::{
    BackendKind, CompiledBackends, PromptError, SeedHost, ServiceNames, SetupPrompter,
};

use crate::config::{SecretBackend, SecretsConfig};

/// How the shared secret questions name the VTC.
pub(crate) const VTC_NAMES: ServiceNames = ServiceNames {
    service: "VTC",
    setup_command: "vtc setup",
    noun: "key bundle",
    encrypted_file_default: "<data_dir>/secret.enc",
    recovery: "an encrypted VTC backup still restores it",
};

/// Said when the cleartext backends are left out.
pub(crate) const CLEARTEXT_NOTE: &str = "A key bundle kept in the clear (config.toml or a \
     plaintext file) is not offered: the VTC's store is encrypted under a key derived from the \
     bundle, so anyone who can read that file decrypts the store. For local development only, \
     write `backend = \"plaintext\"` under [secrets] in a `vtc setup --from <toml>` file.";

/// The backends this build has. The VTC's wizard has no Vault picker (Vault is
/// configured through `setup --from`).
pub(crate) fn compiled_backends() -> CompiledBackends {
    CompiledBackends {
        aws: cfg!(feature = "aws-secrets"),
        gcp: cfg!(feature = "gcp-secrets"),
        azure: cfg!(feature = "azure-secrets"),
        vault: false,
        k8s: cfg!(feature = "k8s-secrets"),
        config: cfg!(feature = "config-secret"),
        keyring: cfg!(feature = "keyring"),
    }
}

/// The running host, with no cleartext opt-in (see the module docs).
pub(crate) fn detect_host() -> SeedHost {
    SeedHost::detect(false)
}

/// Ask where the key bundle is kept, on a terminal.
pub(crate) fn prompt_secrets_config(config_path: &Path) -> Result<SecretsConfig, AppError> {
    choose_secrets(
        &TerminalPrompter,
        &detect_host(),
        config_path,
        &compiled_backends(),
    )
}

/// The question itself, over any prompter (the tests script it).
pub(crate) fn choose_secrets<P: SetupPrompter + ?Sized>(
    p: &P,
    host: &SeedHost,
    config_path: &Path,
    compiled: &CompiledBackends,
) -> Result<SecretsConfig, AppError> {
    let menu = vti_secrets::setup::backend_menu(compiled, host);
    let mut notes = menu.notes.clone();
    if menu.cleartext_withheld {
        notes.push(CLEARTEXT_NOTE.to_string());
    }
    eprintln!();
    for note in &notes {
        eprintln!("  \x1b[2m{note}\x1b[0m");
    }
    let labels: Vec<&str> = menu.options.iter().map(|o| o.label).collect();
    let choice = if labels.len() == 1 {
        eprintln!("  Secret storage backend: {}", labels[0]);
        0
    } else {
        p.select("Secret storage backend", &labels, menu.default)
            .map_err(prompt_failed)?
    };

    match menu.options[choice].kind {
        BackendKind::EncryptedFile => {
            let (path, kek) =
                vti_secrets::setup::prompt_encrypted_file(p, host, config_path, &VTC_NAMES)
                    .map_err(prompt_failed)?;
            let mut encrypted = vti_secrets::EncryptedFileConfig::new(kek);
            encrypted.path = path;
            Ok(SecretsConfig {
                backend: Some(SecretBackend::EncryptedFile),
                encrypted_file: Some(encrypted),
                ..SecretsConfig::default()
            })
        }
        BackendKind::Keyring => {
            if host.keyring_is_session_only {
                eprintln!();
                eprintln!(
                    "  \x1b[2m{}\x1b[0m",
                    vti_secrets::setup::session_keyring_note(&VTC_NAMES)
                );
            }
            let service = p
                .text(
                    "Keyring service name (use a unique name per VTC instance)",
                    Some("vtc"),
                    false,
                    None,
                )
                .map_err(prompt_failed)?;
            Ok(super::wizard::secrets_choice_to_config(
                SecretsBackendChoice::Keyring { service },
            ))
        }
        kind @ (BackendKind::Aws | BackendKind::Gcp | BackendKind::Azure | BackendKind::K8s) => {
            cloud_secrets(kind)
        }
        // Never on the menu: the VTC's wizard offers no cleartext backend and
        // no Vault picker.
        other => Err(AppError::Internal(format!(
            "secret backend {other:?} is not offered by vtc setup"
        ))),
    }
}

/// A cloud or Kubernetes backend, asked by the shared prompts with the VTC's
/// listing resolvers. Only the chosen backend is passed in, so the shared
/// prompt asks no second backend question.
fn cloud_secrets(kind: BackendKind) -> Result<SecretsConfig, AppError> {
    let available = AvailableBackends {
        aws: kind == BackendKind::Aws,
        gcp: kind == BackendKind::Gcp,
        azure: kind == BackendKind::Azure,
        k8s: kind == BackendKind::K8s,
        ..Default::default()
    };
    let choice = configure_secrets(&available, "vtc", super::wizard::cloud_resolvers())
        .map_err(super::wizard::secrets_prompt_err)?;
    Ok(super::wizard::secrets_choice_to_config(choice))
}

fn prompt_failed(e: PromptError) -> AppError {
    AppError::Validation(format!("secret storage: {e}"))
}

/// The terminal, through `dialoguer`.
pub(crate) struct TerminalPrompter;

impl SetupPrompter for TerminalPrompter {
    fn text(
        &self,
        prompt: &str,
        default: Option<&str>,
        allow_empty: bool,
        validate: Option<&dyn Fn(&str) -> Result<(), String>>,
    ) -> Result<String, PromptError> {
        let mut input =
            dialoguer::Input::<String>::new().with_prompt(vti_common::terminal::shown(prompt));
        if let Some(d) = default {
            input = input.default(d.to_owned());
        }
        if allow_empty {
            input = input.allow_empty(true);
        }
        let out = match validate {
            Some(v) => input
                .validate_with(move |s: &String| v(s.as_str()))
                .interact_text()?,
            None => input.interact_text()?,
        };
        Ok(out)
    }

    fn confirm(&self, prompt: &str, default: bool) -> Result<bool, PromptError> {
        Ok(dialoguer::Confirm::new()
            .with_prompt(vti_common::terminal::shown(prompt))
            .default(default)
            .interact()?)
    }

    fn select(&self, prompt: &str, items: &[&str], default: usize) -> Result<usize, PromptError> {
        Ok(dialoguer::Select::new()
            .with_prompt(vti_common::terminal::shown(prompt))
            .items(items.iter().map(|item| vti_common::terminal::shown(item)))
            .default(default)
            .interact()?)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use vti_secrets::setup::{
        BACKEND_ENCRYPTED_FILE_LABEL, BACKEND_KEYRING_LABEL, KEK_PASSPHRASE_FILE_LABEL,
        KEK_SYSTEMD_KEY_LABEL, PassphraseFile, check_passphrase_file,
    };

    pub(crate) enum Answer {
        Text(String),
        Bool(bool),
        Label(&'static str),
    }

    /// Scripted answers; a select is answered by the label to pick, and a
    /// prompt nobody scripted fails the test.
    pub(crate) struct Scripted(RefCell<VecDeque<Answer>>);

    impl Scripted {
        pub(crate) fn new(answers: Vec<Answer>) -> Self {
            Self(RefCell::new(answers.into()))
        }
    }

    impl SetupPrompter for Scripted {
        fn text(
            &self,
            prompt: &str,
            _: Option<&str>,
            _: bool,
            validate: Option<&dyn Fn(&str) -> Result<(), String>>,
        ) -> Result<String, PromptError> {
            match self.0.borrow_mut().pop_front() {
                Some(Answer::Text(s)) => {
                    // A terminal would re-prompt; a script that gives a bad
                    // answer is a broken test.
                    if let Some(v) = validate {
                        v(&s).map_err(|e| format!("{prompt:?} refused {s:?}: {e}"))?;
                    }
                    Ok(s)
                }
                _ => Err(format!("unexpected text prompt {prompt:?}").into()),
            }
        }
        fn confirm(&self, prompt: &str, _: bool) -> Result<bool, PromptError> {
            match self.0.borrow_mut().pop_front() {
                Some(Answer::Bool(b)) => Ok(b),
                _ => Err(format!("unexpected confirm {prompt:?}").into()),
            }
        }
        fn select(&self, prompt: &str, items: &[&str], _: usize) -> Result<usize, PromptError> {
            match self.0.borrow_mut().pop_front() {
                Some(Answer::Label(l)) => items
                    .iter()
                    .position(|i| *i == l)
                    .ok_or_else(|| format!("{prompt:?} does not offer {l:?}: {items:?}").into()),
                _ => Err(format!("unexpected select {prompt:?}").into()),
            }
        }
    }

    /// The tester's host: a plain Linux VPS — no TPM, no systemd credentials,
    /// no session bus.
    pub(crate) fn plain_linux_vps() -> SeedHost {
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

    /// Every backend the VTC's wizard could have.
    fn everything() -> CompiledBackends {
        CompiledBackends {
            aws: true,
            gcp: true,
            azure: true,
            vault: false,
            k8s: true,
            config: true,
            keyring: true,
        }
    }

    /// The reported failure: the VTC's menu offered "Config file" and
    /// "Plaintext file" only. With every backend compiled, `config-secret`
    /// included, it offers neither, says why, and offers an encrypted file.
    #[test]
    fn the_menu_never_offers_a_cleartext_bundle() {
        for host in [desktop(), plain_linux_vps()] {
            let menu = vti_secrets::setup::backend_menu(&everything(), &host);
            assert!(menu.cleartext_withheld);
            assert!(menu.options.iter().all(|o| !o.kind.is_cleartext()));
            assert!(
                menu.options
                    .iter()
                    .any(|o| o.kind == BackendKind::EncryptedFile)
            );
            assert!(!menu.options[menu.default].kind.is_cleartext());
        }
        // And this build's menu, whatever it compiled, does the same.
        let menu = vti_secrets::setup::backend_menu(&compiled_backends(), &plain_linux_vps());
        assert!(menu.options.iter().all(|o| !o.kind.is_cleartext()));
        assert!(CLEARTEXT_NOTE.contains("setup --from"));
    }

    /// The VTC never turns the development opt-in on: its one way to a
    /// cleartext bundle is the explicit selector in a `setup --from` file.
    #[test]
    fn the_vtc_has_no_interactive_cleartext_opt_in() {
        assert!(!detect_host().insecure_allowed);
    }

    #[test]
    fn a_plain_linux_vps_defaults_to_an_encrypted_file() {
        let menu = vti_secrets::setup::backend_menu(&compiled_backends(), &plain_linux_vps());
        assert_eq!(menu.options[menu.default].kind, BackendKind::EncryptedFile);
        assert!(
            menu.options
                .iter()
                .all(|o| o.label != BACKEND_KEYRING_LABEL)
        );
        #[cfg(feature = "keyring")]
        assert!(
            menu.notes
                .iter()
                .any(|n| n.contains("OS keyring is not offered"))
        );
    }

    #[cfg(feature = "keyring")]
    #[test]
    fn a_desktop_keyring_is_the_default_and_keeps_the_vtc_service_name() {
        let menu = vti_secrets::setup::backend_menu(&compiled_backends(), &desktop());
        assert_eq!(menu.options[menu.default].kind, BackendKind::Keyring);
        let dir = tempfile::tempdir().unwrap();
        let p = Scripted::new(vec![
            Answer::Label(BACKEND_KEYRING_LABEL),
            Answer::Text("vtc-two".into()),
        ]);
        let config = choose_secrets(
            &p,
            &desktop(),
            &dir.path().join("config.toml"),
            &compiled_backends(),
        )
        .unwrap();
        assert_eq!(config.keyring_service, "vtc-two");
        assert!(config.encrypted_file.is_none());
    }

    /// A systemd credential setup cannot read is refused when chosen, naming
    /// `vtc setup`, not after the remaining questions.
    #[test]
    fn a_systemd_credential_not_delivered_to_setup_is_refused_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut answers = Vec::new();
        if vti_secrets::setup::backend_menu(&compiled_backends(), &plain_linux_vps())
            .options
            .len()
            > 1
        {
            answers.push(Answer::Label(BACKEND_ENCRYPTED_FILE_LABEL));
        }
        answers.push(Answer::Label(KEK_SYSTEMD_KEY_LABEL));
        let err = choose_secrets(
            &Scripted::new(answers),
            &plain_linux_vps(),
            &dir.path().join("config.toml"),
            &compiled_backends(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("CREDENTIALS_DIRECTORY"), "{err}");
        assert!(err.contains("vtc setup"), "{err}");
    }

    /// A passphrase file readable by others is refused when entered.
    #[cfg(unix)]
    #[test]
    fn a_passphrase_file_readable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let pass = dir.path().join("seed.passphrase");
        std::fs::write(&pass, "correct horse").unwrap();
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut answers = Vec::new();
        if vti_secrets::setup::backend_menu(&compiled_backends(), &plain_linux_vps())
            .options
            .len()
            > 1
        {
            answers.push(Answer::Label(BACKEND_ENCRYPTED_FILE_LABEL));
        }
        answers.extend([
            Answer::Label(KEK_PASSPHRASE_FILE_LABEL),
            Answer::Text(pass.to_string_lossy().into_owned()),
        ]);
        let err = choose_secrets(
            &Scripted::new(answers),
            &plain_linux_vps(),
            &dir.path().join("config.toml"),
            &compiled_backends(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("chmod 600"), "{err}");
    }

    /// The defaults on a plain Linux VPS: an encrypted file under a passphrase
    /// file setup creates beside `config.toml`, owner-only.
    pub(crate) fn vps_defaults(config_path: &Path) -> SecretsConfig {
        let passphrase = config_path.parent().unwrap().join("seed.passphrase");
        let menu = vti_secrets::setup::backend_menu(&compiled_backends(), &plain_linux_vps());
        assert_eq!(menu.options[menu.default].kind, BackendKind::EncryptedFile);
        let mut answers = Vec::new();
        if menu.options.len() > 1 {
            answers.push(Answer::Label(menu.options[menu.default].label));
        }
        answers.extend([
            Answer::Label(KEK_PASSPHRASE_FILE_LABEL), // the default, no TPM
            Answer::Text(passphrase.to_string_lossy().into_owned()),
            Answer::Bool(true),          // create it
            Answer::Text(String::new()), // <data_dir>/secret.enc
        ]);
        let config = choose_secrets(
            &Scripted::new(answers),
            &plain_linux_vps(),
            config_path,
            &compiled_backends(),
        )
        .expect("the defaults are accepted");
        assert_eq!(
            check_passphrase_file(&passphrase),
            Ok(PassphraseFile::Usable)
        );
        assert_eq!(config.backend, Some(SecretBackend::EncryptedFile));
        let encrypted = config.encrypted_file.as_ref().unwrap();
        assert!(encrypted.path.is_none());
        assert_eq!(
            encrypted.kek,
            vti_secrets::KekSource::Passphrase {
                file: Some(passphrase),
                credential: None,
            }
        );
        config
    }

    #[test]
    fn the_vps_defaults_choose_an_encrypted_file_under_a_created_passphrase_file() {
        let dir = tempfile::tempdir().unwrap();
        vps_defaults(&dir.path().join("config.toml"));
    }
}
