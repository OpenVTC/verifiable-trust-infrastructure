//! Retired settings in `config.toml` (`vta_config::retired`): comment them out
//! at boot, and offline with `vta config migrate`.
//!
//! [`vta_config::AppConfig::load`] has already applied the registry by the
//! time either runs: a `Refuse` setting failed the load, and an `Ignore` one is
//! in [`AppConfig::retired`] with its effect undone in memory. What is left is
//! the file, so an operator is not warned about the same line at every start:
//!
//! - **At boot** ([`comment_out_at_boot`]) each `Ignore` line is commented out
//!   in place, stamped with the date, this VTA's version and the reason, when
//!   the file is writable. A file the VTA cannot write — a Kubernetes
//!   ConfigMap, a read-only mount — is not an error: each line gets a warning
//!   naming the file, the line and the setting, and the boot goes on.
//! - **Offline** ([`run_migrate`], `vta config migrate [--dry-run]`) the same
//!   edit, printed as a diff, for an operator whose `config.toml` is generated
//!   from a template or a ConfigMap and has to be fixed at its source.
//!
//! A retired value is never logged unless it is a boolean: a config line can
//! hold a secret. Operator guide: `docs/02-vta/retired-settings.md`.

use std::path::{Path, PathBuf};

use vta_config::retired::{self, Disposition, LineEdit, RetiredSetting, Rewrite, Stamp};
use vti_common::own_text;
use vti_common::terminal::{OwnText, print_own};

use crate::config::AppConfig;

/// The version stamped on a commented-out line.
pub const VTA_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Today in UTC, `YYYY-MM-DD`.
pub fn today() -> String {
    crate::clock::rfc3339_secs(crate::clock::now())[..10].to_string()
}

fn ignored(settings: &[&'static RetiredSetting]) -> Vec<&'static RetiredSetting> {
    settings
        .iter()
        .copied()
        .filter(|s| s.disposition == Disposition::Ignore)
        .collect()
}

/// Whether an edit held a secret, so the original must not be kept as a
/// backup copy either.
fn holds_secret(edits: &[LineEdit]) -> bool {
    edits.iter().any(|e| e.setting.value_is_secret)
}

/// Comment the retired `Ignore` settings of `config` out of its file. Never
/// fails: what cannot be edited is logged, once per line, and the VTA carries
/// on with the setting ignored.
pub fn comment_out_at_boot(config: &AppConfig) {
    let settings = ignored(&config.retired);
    if settings.is_empty() {
        return;
    }
    let path = config.config_path.as_path();
    let date = today();
    let stamp = Stamp {
        date: &date,
        vta_version: VTA_VERSION,
    };
    let rewrite = match std::fs::read_to_string(path)
        .map_err(|e| format!("it could not be read: {e}"))
        .and_then(|text| retired::comment_out(&text, &settings, &stamp).map(|r| (text, r)))
    {
        Ok(found) => found,
        Err(e) => {
            for s in &settings {
                tracing::warn!(
                    "{}: retired {} is ignored ({}), but the file was not edited: {e}. Remove \
                     the line from the source configuration.",
                    path.display(),
                    s.display(),
                    s.reason,
                );
            }
            return;
        }
    };
    let (text, rewrite) = rewrite;
    for m in &rewrite.manual {
        tracing::warn!(
            "{}{}: retired {} is ignored ({}), but the line was not edited because {}. Remove \
             it by hand from the source configuration.",
            path.display(),
            m.line.map(|l| format!(":{l}")).unwrap_or_default(),
            m.setting.display(),
            m.setting.reason,
            m.why,
        );
    }
    let Some(new_text) = rewrite.text.as_deref() else {
        return;
    };
    match retired::write_rewrite(path, &text, new_text, &date, !holds_secret(&rewrite.edits)) {
        Ok(written) => {
            let backup = written
                .backup
                .map(|b| format!("; the original is kept as {}", b.display()))
                .unwrap_or_default();
            for e in &rewrite.edits {
                tracing::info!(
                    "commented out retired {} at {}:{} ({}){backup}",
                    e.setting.display(),
                    written.path.display(),
                    e.line,
                    e.setting.reason,
                );
            }
        }
        Err(err) => {
            for e in &rewrite.edits {
                tracing::warn!(
                    "{}:{}: retired {} is ignored ({}), but the file is not writable ({err}). \
                     Remove the line from the source configuration, or run `vta config migrate \
                     --config <source file>` on it.",
                    path.display(),
                    e.line,
                    e.setting.display(),
                    e.setting.reason,
                );
            }
        }
    }
}

/// Say what this boot does to the store when `[hardened] enabled = false` was
/// in the file: nothing, if the store is already in the encrypted form, or
/// convert it, before anything reads it (`hardened_bootstrap::load_boot_secrets`).
pub async fn announce_store_conversion(config: &AppConfig, store: &crate::store::Store) {
    if !config.retired.iter().any(|s| s.path == "hardened.enabled") {
        return;
    }
    match vta_support::store_format::is_hidden(store).await {
        Ok(true) => tracing::info!(
            "`[hardened] enabled = false` is stale: this VTA's store is already encrypted"
        ),
        Ok(false) => tracing::warn!(
            "`[hardened] enabled = false` is retired: a VTA's store is always encrypted. This \
             start converts the store to the encrypted form before anything reads it. The \
             conversion is crash-safe (each row is rewritten and its old form deleted in one \
             batch; an interrupted run is finished by the next start) and one way: a VTA older \
             than this one cannot read the result. This VTA keeps no plaintext copy; a backup \
             is your volume snapshot."
        ),
        Err(e) => tracing::warn!("could not read the store's format marker: {e}"),
    }
}

/// The error an offline command gives on a store `[hardened] enabled = false`
/// left plaintext, which only a VTA start converts. `None` when it may go on.
pub async fn unconverted_store_refusal(
    config: &AppConfig,
    store: &crate::store::Store,
) -> Option<String> {
    if !config.retired.iter().any(|s| s.path == "hardened.enabled") {
        return None;
    }
    match vta_support::store_format::is_hidden(store).await {
        Ok(true) => None,
        _ => Some(format!(
            "{} says `[hardened] enabled = false`, and this VTA's store has not been converted \
             to the encrypted form yet. A VTA's store is always encrypted: start the VTA once \
             (it converts the store before anything reads it), then run this command again.",
            config.config_path.display()
        )),
    }
}

/// Render the edits of `rewrite` as a unified-style diff of `path`.
pub fn render_diff(path: &Path, rewrite: &Rewrite) -> OwnText {
    let mut out = own_text!("--- {0}\n+++ {0} (migrated)\n", path.display());
    for e in &rewrite.edits {
        out.add(&own_text!(
            "@@ -{0},1 +{0},2 @@ {1}\n",
            e.line,
            e.setting.display()
        ));
        match &e.original {
            Some(line) => out.add(&own_text!("-{line}\n")),
            None => out.add(&own_text!(
                "-<this line's value is a secret and is not shown>\n"
            )),
        }
        for line in &e.replacement {
            out.add(&own_text!("+{line}\n"));
        }
    }
    out
}

/// What [`migrate_file`] found and did.
#[derive(Debug)]
pub struct Migration {
    /// The configuration file.
    pub path: PathBuf,
    /// The edits, applied unless it was a dry run.
    pub rewrite: Rewrite,
    /// Retired settings this VTA refuses: the operator edits them.
    pub refused: Vec<&'static RetiredSetting>,
    /// Where the file was written, and its backup; `None` on a dry run or
    /// when nothing changed.
    pub written: Option<retired::Written>,
}

impl Migration {
    /// Settings left for a person: refused ones, and ones the editor could
    /// not edit.
    pub fn needs_a_person(&self) -> usize {
        self.refused.len() + self.rewrite.manual.len()
    }
}

/// `vta config migrate`: comment the retired `Ignore` settings out of `path`
/// (unless `dry_run`), and report the rest. Reads the file as TOML, not as a
/// VTA configuration, so a file with a refused setting can still be migrated.
pub fn migrate_file(path: &Path, dry_run: bool, date: &str) -> Result<Migration, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
    let table: toml::Table = text
        .parse()
        .map_err(|e| format!("{} does not parse: {e}", path.display()))?;
    let found = retired::find(&table);
    let refused: Vec<_> = found
        .iter()
        .copied()
        .filter(|s| s.disposition == Disposition::Refuse)
        .collect();
    let stamp = Stamp {
        date,
        vta_version: VTA_VERSION,
    };
    let rewrite = retired::comment_out(&text, &ignored(&found), &stamp)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let written = match (&rewrite.text, dry_run) {
        (Some(new_text), false) => Some(
            retired::write_rewrite(path, &text, new_text, date, !holds_secret(&rewrite.edits))
                .map_err(|e| format!("{} could not be written: {e}", path.display()))?,
        ),
        _ => None,
    };
    Ok(Migration {
        path: path.to_path_buf(),
        rewrite,
        refused,
        written,
    })
}

/// `vta config migrate [--dry-run]`, printing the diff and what is left.
/// Fails (exit 1) when a setting still needs a person.
pub fn run_migrate(
    config_path: Option<PathBuf>,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let path = AppConfig::resolve_path(config_path);
    let m = migrate_file(&path, dry_run, &today())?;
    if m.rewrite.edits.is_empty() && m.needs_a_person() == 0 {
        println!("{}: no retired settings.", path.display());
        return Ok(());
    }
    if !m.rewrite.edits.is_empty() {
        print_own(&render_diff(&path, &m.rewrite));
        match &m.written {
            Some(w) => {
                println!("\nWrote {}.", w.path.display());
                if let Some(b) = &w.backup {
                    println!("The original is kept as {}.", b.display());
                }
            }
            None if dry_run => println!("\nDry run: nothing written."),
            None => {}
        }
    }
    for s in &m.refused {
        println!(
            "\n{}: {} must be changed by hand — this VTA refuses to start with it.\n  {}",
            path.display(),
            s.display(),
            s.guidance
        );
    }
    for e in &m.rewrite.manual {
        println!(
            "\n{}{}: {} is retired and ignored, but was not edited because {}. Remove it by hand.\n  {}",
            path.display(),
            e.line.map(|l| format!(":{l}")).unwrap_or_default(),
            e.setting.display(),
            e.why,
            e.setting.guidance
        );
    }
    match m.needs_a_person() {
        0 => Ok(()),
        n => Err(format!("{n} retired setting(s) need a manual edit").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "\
vta_did = \"did:key:z6MkTest\"

[server]
trust_xff = false

[hardened]
enabled = false
";

    #[test]
    fn a_dry_run_prints_the_diff_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, OLD).unwrap();
        let m = migrate_file(&path, true, "2026-12-10").unwrap();
        assert_eq!(m.rewrite.edits.len(), 2);
        assert!(m.written.is_none());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), OLD);
        let diff = render_diff(&path, &m.rewrite);
        assert!(diff.contains("-enabled = false\n"), "{diff}");
        assert!(
            diff.contains(&format!(
                "+# 2026-12-10 retired (vta {VTA_VERSION}): a VTA's store is always encrypted"
            )),
            "{diff}"
        );
        assert!(diff.contains("+# trust_xff = false\n"), "{diff}");
    }

    #[test]
    fn migrate_writes_the_file_which_then_loads_clean() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, OLD).unwrap();
        let m = migrate_file(&path, false, "2026-12-10").unwrap();
        assert_eq!(m.needs_a_person(), 0);
        assert!(dir.path().join("config.toml.bak-2026-12-10").exists());
        let config = AppConfig::load(Some(path.clone())).unwrap();
        assert!(config.retired.is_empty());
        assert!(config.hardened.enabled);
        // Running it again changes nothing.
        let again = migrate_file(&path, false, "2026-12-10").unwrap();
        assert!(again.rewrite.edits.is_empty() && again.written.is_none());
    }

    /// A refused setting is reported, not edited, and the file is still
    /// migrated for the rest — `AppConfig::load` would not get this far.
    #[test]
    fn refused_settings_are_reported_not_edited() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let text = format!("{OLD}\n[auth.step_up]\nenabled = true\n");
        std::fs::write(&path, &text).unwrap();
        let m = migrate_file(&path, false, "d").unwrap();
        assert_eq!(m.refused.len(), 1);
        assert_eq!(m.refused[0].path, "auth.step_up");
        assert_eq!(m.rewrite.edits.len(), 2);
        let now = std::fs::read_to_string(&path).unwrap();
        assert!(now.contains("[auth.step_up]\nenabled = true\n"));
    }

    /// The boot edit: `[hardened] enabled = false` over an already-encrypted
    /// store loads, is commented out, and the next load finds nothing retired.
    #[test]
    fn the_boot_comments_out_the_retired_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, OLD).unwrap();
        let config = AppConfig::load(Some(path.clone())).unwrap();
        assert_eq!(config.retired.len(), 2);
        comment_out_at_boot(&config);
        let now = std::fs::read_to_string(&path).unwrap();
        assert!(now.contains("\n# enabled = false\n"), "{now}");
        assert!(AppConfig::load(Some(path)).unwrap().retired.is_empty());
    }

    fn store_in(dir: &Path) -> crate::store::Store {
        crate::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS)
    }

    /// D8, store already encrypted: `[hardened] enabled = false` is stale.
    /// The VTA loads (with encryption on), the store is not touched, offline
    /// commands may go on, and the boot comments the line out.
    #[tokio::test]
    async fn hardened_false_over_an_encrypted_store_starts_and_is_commented_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[hardened]\nenabled = false\n").unwrap();
        let store = store_in(&dir.path().join("store"));
        crate::hardened_bootstrap::migrate_store(&store, [7; 32])
            .await
            .unwrap();

        let config = AppConfig::load(Some(path.clone())).unwrap();
        assert!(config.hardened.enabled);
        config.hardened.check().expect("the boot gate passes");
        assert!(unconverted_store_refusal(&config, &store).await.is_none());
        announce_store_conversion(&config, &store).await;
        comment_out_at_boot(&config);
        let now = std::fs::read_to_string(&path).unwrap();
        assert!(now.ends_with("\n# enabled = false\n"), "{now}");
    }

    /// D8, plaintext store: the start converts it (the same
    /// `hardened_bootstrap::migrate_store` every hardened boot runs, which is
    /// crash-safe and resumable). Until then an offline command refuses with
    /// what to do, instead of failing on every row it reads.
    #[tokio::test]
    async fn hardened_false_over_a_plaintext_store_is_converted_by_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[hardened]\nenabled = false\n").unwrap();
        let store = store_in(&dir.path().join("store"));
        store
            .keyspace(crate::keyspaces::ACL)
            .unwrap()
            .insert_raw("acl:did:key:zOld", b"plaintext".to_vec())
            .await
            .unwrap();

        let config = AppConfig::load(Some(path)).unwrap();
        assert!(config.hardened.enabled);
        let refusal = unconverted_store_refusal(&config, &store).await.unwrap();
        assert!(refusal.contains("start the VTA once"), "{refusal}");

        let key = [9; 32];
        assert!(
            crate::hardened_bootstrap::migrate_store(&store, key)
                .await
                .unwrap()
                >= 1
        );
        assert!(unconverted_store_refusal(&config, &store).await.is_none());
        let acl = store
            .keyspace(crate::keyspaces::ACL)
            .unwrap()
            .with_encryption(key);
        assert_eq!(
            acl.get_raw("acl:did:key:zOld").await.unwrap().as_deref(),
            Some(&b"plaintext"[..])
        );
    }

    /// A read-only file (a ConfigMap) does not stop the boot: the setting is
    /// ignored in memory and the file is left exactly as it was.
    #[cfg(unix)]
    #[test]
    fn a_read_only_config_is_left_alone_and_the_boot_goes_on() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        if std::fs::metadata(dir.path()).unwrap().uid() == 0 {
            return; // root writes through permission bits
        }
        let path = dir.path().join("config.toml");
        std::fs::write(&path, OLD).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let config = AppConfig::load(Some(path.clone())).unwrap();
        assert!(config.hardened.enabled);
        comment_out_at_boot(&config);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), OLD);
        assert!(migrate_file(&path, false, "d").is_err(), "the CLI says so");
    }
}
