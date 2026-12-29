use super::*;
use crate::AppConfig;

const STAMP: Stamp<'static> = Stamp {
    date: "2026-12-10",
    vta_version: "9.9.9",
};

fn setting(path: &str, applies: Applies) -> &'static RetiredSetting {
    RETIRED_SETTINGS
        .iter()
        .find(|s| s.path == path && s.applies == applies)
        .expect("registered")
}

fn hardened() -> &'static RetiredSetting {
    setting("hardened.enabled", Applies::Bool(false))
}

/// A secret-valued entry, to show its value never survives an edit.
static SECRET: RetiredSetting = RetiredSetting {
    path: "auth.old_token",
    applies: Applies::AnyValue,
    retired_in: "test",
    reason: "test secret",
    guidance: "remove it",
    disposition: Disposition::Ignore,
    value_is_secret: true,
    normalize: None,
};

fn load(contents: &str) -> Result<(AppConfig, tempfile::TempDir), String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, contents).unwrap();
    AppConfig::load(Some(path))
        .map(|c| (c, dir))
        .map_err(|e| e.to_string())
}

// ── Registry ────────────────────────────────────────────────────────────────

#[test]
fn every_reason_fits_on_one_comment_line() {
    for s in RETIRED_SETTINGS {
        assert!(!s.reason.contains('\n'), "{}", s.path);
        assert!(!s.reason.is_empty() && !s.guidance.is_empty(), "{}", s.path);
    }
}

/// Every `Ignore` entry must parse and load — otherwise "ignored" is a lie —
/// and must leave nothing in the unknown-key warnings.
#[test]
fn every_ignore_entry_loads_and_is_recorded() {
    for s in RETIRED_SETTINGS
        .iter()
        .filter(|s| s.disposition == Disposition::Ignore)
    {
        let (section, key) = s.path.rsplit_once('.').unwrap();
        let value = match s.applies {
            Applies::Bool(b) => b.to_string(),
            _ => "true".into(),
        };
        let (config, _dir) = load(&format!("[{section}]\n{key} = {value}\n"))
            .unwrap_or_else(|e| panic!("{} must load: {e}", s.path));
        assert!(
            config.retired.iter().any(|r| std::ptr::eq(*r, s)),
            "{}",
            s.path
        );
        assert!(config.unknown_keys.is_empty(), "{:?}", config.unknown_keys);
        config.validate().expect("a retired key is a warning");
    }
}

/// D8: `[hardened] enabled = false` no longer stops a VTA. It loads as
/// `true` — retiring the setting never turns encryption off.
#[test]
fn hardened_enabled_false_is_ignored_and_never_turns_encryption_off() {
    let (config, _dir) = load("[hardened]\nenabled = false\n").unwrap();
    assert!(config.hardened.enabled, "the store is always encrypted");
    config.hardened.check().expect("normalised to true");
    assert_eq!(config.retired.len(), 1);
    assert!(std::ptr::eq(config.retired[0], hardened()));
    assert_eq!(hardened().display(), "`[hardened] enabled = false`");

    let (config, _dir) = load("[hardened]\nenabled = true\n").unwrap();
    assert!(config.hardened.enabled);
    assert!(config.retired.is_empty(), "true is not retired");
}

/// A value that bypasses `load` is still refused.
#[test]
fn hardened_check_still_refuses_false_outside_load() {
    let cfg: AppConfig = toml::from_str("[hardened]\nenabled = false\n").unwrap();
    assert!(cfg.hardened.check().is_err());
}

/// `trust_xff = false` meant what its absence means now: ignored. `true`
/// would collapse every client behind a proxy into one bucket: refused.
#[test]
fn trust_xff_false_is_ignored_true_is_refused() {
    let (config, _dir) = load("[server]\ntrust_xff = false\n").unwrap();
    assert_eq!(config.retired.len(), 1);
    assert_eq!(config.retired[0].disposition, Disposition::Ignore);

    let err = load("[server]\ntrust_xff = true\n").unwrap_err();
    assert!(err.contains("trust_xff_cidrs"), "{err}");
    let err = load("[server]\ntrust_xff = \"yes\"\n").unwrap_err();
    assert!(err.contains("trust_xff_cidrs"), "{err}");
    // And outside `load`, by the field's own deserializer.
    assert!(toml::from_str::<AppConfig>("[server]\ntrust_xff = true\n").is_err());
    toml::from_str::<AppConfig>("[server]\ntrust_xff = false\n").unwrap();
}

#[test]
fn refused_settings_fail_the_load_with_the_registry_message() {
    let err = load("[[policy.require_consent]]\ntask = \"x\"\n").unwrap_err();
    assert!(err.contains("policy.approvals"), "{err}");
    let err = load("[auth.step_up]\nenabled = true\n").unwrap_err();
    assert!(err.contains("pnm approvals require"), "{err}");
}

#[test]
fn unknown_keys_that_are_not_retired_keep_todays_behaviour() {
    let (config, _dir) = load("[hardened]\nenabled = false\nmystery = 1\n").unwrap();
    assert_eq!(config.unknown_keys, vec!["hardened.mystery".to_string()]);
}

// ── The line rewriter ───────────────────────────────────────────────────────

#[test]
fn comments_out_the_key_in_its_section_and_nothing_else() {
    let text = "\
# my VTA
vta_did = \"did:key:z6Mk\"   # identity

[server]
enabled = false   # a different `enabled`

[hardened]
# keep this comment
enabled = false
storage_key_salt = \"salt\"
";
    let rw = comment_out(text, &[hardened()], &STAMP).unwrap();
    assert!(rw.manual.is_empty(), "{:?}", rw.manual);
    assert_eq!(rw.edits.len(), 1);
    assert_eq!(rw.edits[0].line, 9);
    assert_eq!(rw.edits[0].original.as_deref(), Some("enabled = false"));
    let expected = text.replace(
        "# keep this comment\nenabled = false\n",
        "# keep this comment\n\
         # 2026-12-10 retired (vta 9.9.9): a VTA's store is always encrypted; `false` no longer turns encryption off\n\
         # enabled = false\n",
    );
    assert_eq!(rw.text.as_deref(), Some(expected.as_str()));
    // The result loads with nothing retired left, and the salt intact.
    let (config, _dir) = load(rw.text.as_deref().unwrap()).unwrap();
    assert!(config.retired.is_empty());
    assert_eq!(config.hardened.storage_key_salt, "salt");
}

#[test]
fn a_dotted_key_and_its_indentation_and_crlf_are_kept() {
    let text = "a = 1\r\n  hardened.enabled = false # old\r\nb = 2";
    let rw = comment_out(text, &[hardened()], &STAMP).unwrap();
    let out = rw.text.expect("edited");
    assert!(out.starts_with("a = 1\r\n  # 2026-12-10 retired (vta 9.9.9): "));
    assert!(out.ends_with("\r\n  # hardened.enabled = false # old\r\nb = 2"));
}

#[test]
fn the_last_line_without_a_newline_is_edited() {
    let text = "[hardened]\nenabled = false";
    let out = comment_out(text, &[hardened()], &STAMP)
        .unwrap()
        .text
        .unwrap();
    assert!(out.ends_with("\n# enabled = false"), "{out}");
    assert_eq!(out.lines().count(), 3);
}

#[test]
fn a_multi_line_value_is_left_for_a_person() {
    let text = "[collection]\ncollect_by_default = [\n  true,\n]\n";
    let s = setting("collection.collect_by_default", Applies::AnyValue);
    let rw = comment_out(text, &[s], &STAMP).unwrap();
    assert!(rw.text.is_none());
    assert_eq!(rw.manual.len(), 1);
    assert_eq!(rw.manual[0].line, Some(2));
}

#[test]
fn an_inline_table_is_left_for_a_person() {
    let text = "hardened = { enabled = false, storage_key_salt = \"s\" }\n";
    let rw = comment_out(text, &[hardened()], &STAMP).unwrap();
    assert!(rw.text.is_none());
    assert_eq!(rw.manual[0].why, "it is set inside an inline table");
}

/// A `[hardened]` look-alike inside a multi-line string is not a header.
#[test]
fn headers_inside_multi_line_strings_are_not_sections() {
    let text = "note = \"\"\"\n[hardened]\nenabled = false\n\"\"\"\n[hardened]\nenabled = false\n";
    let rw = comment_out(text, &[hardened()], &STAMP).unwrap();
    assert_eq!(rw.edits.len(), 1);
    assert_eq!(rw.edits[0].line, 6);
    let out = rw.text.unwrap();
    assert!(out.starts_with("note = \"\"\"\n[hardened]\nenabled = false\n\"\"\"\n"));
}

#[test]
fn refuse_entries_are_never_edited() {
    let text = "[server]\ntrust_xff = true\n";
    let s = setting("server.trust_xff", Applies::AnyValue);
    let rw = comment_out(text, &[s], &STAMP).unwrap();
    assert!(rw.text.is_none() && rw.edits.is_empty() && rw.manual.is_empty());
}

#[test]
fn a_secret_value_is_not_kept_in_the_comment() {
    let text = "[auth]\nold_token = \"s3cr3t-value\"\n";
    let rw = comment_out(text, &[&SECRET], &STAMP).unwrap();
    let out = rw.text.unwrap();
    assert!(!out.contains("s3cr3t-value"), "{out}");
    assert!(out.contains("# old_token = <value removed>"), "{out}");
    assert!(rw.edits[0].original.is_none());
    assert!(
        rw.edits[0]
            .replacement
            .iter()
            .all(|l| !l.contains("s3cr3t"))
    );
}

#[test]
fn a_file_that_is_not_toml_is_an_error() {
    assert!(comment_out("[hardened\n", &[hardened()], &STAMP).is_err());
}

// ── Writing the file ────────────────────────────────────────────────────────

#[cfg(unix)]
fn mode(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
fn running_as_root(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(dir).unwrap().uid() == 0
}

#[cfg(unix)]
#[test]
fn write_keeps_permissions_and_a_one_time_backup() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let text = "[hardened]\nenabled = false\n";
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    let new = comment_out(text, &[hardened()], &STAMP)
        .unwrap()
        .text
        .unwrap();
    let written = write_rewrite(&path, text, &new, "2026-12-10", true).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), new);
    assert_eq!(mode(&path), 0o640);
    let backup = written.backup.unwrap();
    assert_eq!(
        backup,
        std::fs::canonicalize(dir.path())
            .unwrap()
            .join("config.toml.bak-2026-12-10")
    );
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), text);
    assert_eq!(mode(&backup), 0o640);

    // A second edit the same day keeps the first backup as it was.
    let again = format!("{new}x = 1\n");
    write_rewrite(&path, &new, &again, "2026-12-10", true).unwrap();
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), text);
    // No temporary file is left behind.
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

#[cfg(unix)]
#[test]
fn write_follows_a_symlink_and_keeps_it() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.toml");
    let link = dir.path().join("config.toml");
    std::fs::write(&real, "a = 1\n").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let written = write_rewrite(&link, "a = 1\n", "a = 2\n", "d", false).unwrap();
    assert!(written.backup.is_none());
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(std::fs::read_to_string(&real).unwrap(), "a = 2\n");
}

#[test]
fn write_refuses_a_file_that_changed_underneath() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "a = 1\n").unwrap();
    assert!(write_rewrite(&path, "a = 0\n", "b = 1\n", "d", true).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "a = 1\n");
}

/// A read-only file (a ConfigMap) or directory is an error to report, and
/// leaves the file exactly as it was.
#[cfg(unix)]
#[test]
fn a_read_only_file_or_directory_is_reported_and_untouched() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    if running_as_root(dir.path()) {
        return; // root writes through permission bits
    }
    let text = "[hardened]\nenabled = false\n";
    let new = comment_out(text, &[hardened()], &STAMP)
        .unwrap()
        .text
        .unwrap();

    let path = dir.path().join("config.toml");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(write_rewrite(&path, text, &new, "d", true).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

    let ro = dir.path().join("ro");
    std::fs::create_dir(&ro).unwrap();
    let path = ro.join("config.toml");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    let err = write_rewrite(&path, text, &new, "d", true);
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(err.is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    assert_eq!(std::fs::read_dir(&ro).unwrap().count(), 1);
}
