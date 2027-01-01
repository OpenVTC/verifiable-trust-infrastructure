//! The configuration file, kept while a backup import replaces it, or `vtc keys
//! refresh` where the file holds the key bundle.
//!
//! An import writes the restored identity into `config.toml` in place: the file
//! may be a single bind mount, which cannot be renamed over. A process killed
//! during that write leaves the file empty or cut short, the operator's own
//! settings with it. So the import first copies the file beside itself, readable
//! by its owner only, and takes the copy away once it is complete.
//!
//! The copy's name says how far the write came. While it is
//! `<config>.before-import`, the file is either the copy's twin or damaged: a
//! file cut short at the end of a line, or an empty one, still parses. Once the
//! new file is complete on the disk the copy is `<config>.before-import.kept`.
//!
//! Nothing here puts a copy back: [`check`] names the command that does.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use vti_common::error::AppError;

use crate::config::AppConfig;

/// The copy until the new file is complete.
fn unwritten(config: &Path) -> PathBuf {
    beside(config, ".before-import")
}

/// The copy from then on.
fn written(config: &Path) -> PathBuf {
    beside(config, ".before-import.kept")
}

/// The copy while it is itself being written, when it says nothing yet.
fn unfinished(config: &Path) -> PathBuf {
    beside(config, ".before-import.new")
}

fn beside(config: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(config);
    name.push(suffix);
    PathBuf::from(name)
}

/// Copy `contents`, what the file `config` holds, beside it. A copy an earlier
/// import left is replaced: `config` passed [`check`], so it is whole.
pub(crate) fn keep(config: &Path, contents: &[u8]) -> Result<(), AppError> {
    let (copy, new) = (unwritten(config), unfinished(config));
    // Named as the copy only once it is whole: `check` tells the operator to use it.
    let kept = remove_file(&new)
        .and_then(|()| vti_common::secure_file::write_secret_file(&new, contents))
        .and_then(|()| std::fs::rename(&new, &copy))
        .and_then(|()| remove_file(&written(config)))
        .and_then(|()| sync_folder(config));
    kept.map_err(|e| {
        AppError::Conflict(format!(
            "this changes {}, and a copy of it could not be kept at {}: {e}. Nothing was \
             changed. Let the user the service runs as write to that folder (in a container, \
             mount the folder, not the file alone) and try again",
            config.display(),
            copy.display()
        ))
    })
}

/// The new `config` was written: make it durable, and say so in the copy's name.
pub(crate) fn config_written(config: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .open(config)?
        .sync_all()?;
    match std::fs::rename(unwritten(config), written(config)) {
        // The import found no file to copy.
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        done => done.and_then(|()| sync_folder(config)),
    }
}

/// Remove the copy of an import that failed before it touched `config`.
pub(crate) fn remove_if_untouched(config: &Path) {
    let copy = unwritten(config);
    if let (Ok(now), Ok(before)) = (std::fs::read(config), std::fs::read(&copy))
        && now == before
    {
        remove(config);
    }
}

/// Remove the copy: no import is under way, and `config` is whole.
pub(crate) fn remove(config: &Path) {
    for copy in [unfinished(config), unwritten(config), written(config)] {
        if let Err(e) = remove_file(&copy) {
            tracing::warn!(
                path = %copy.display(),
                error = %e,
                "the copy of the configuration file a backup import kept could not be removed; \
                 delete it, it may hold secrets"
            );
        }
    }
}

/// Refuse a `config` an import was writing when it stopped.
///
/// # Errors
/// What happened, and the command that puts the copy back.
pub(crate) fn check(config: &Path) -> Result<(), AppError> {
    let present = |copy: &Path| std::fs::symlink_metadata(copy).is_ok();
    let (unwritten, written) = (unwritten(config), written(config));
    let copy = if present(&unwritten) {
        unwritten
    } else if present(&written) {
        written.clone()
    } else {
        return Ok(());
    };
    let now = std::fs::read(config).map_err(AppError::Io)?;
    let whole = if copy == written {
        std::str::from_utf8(&now).is_ok_and(|text| toml::from_str::<AppConfig>(text).is_ok())
    } else {
        std::fs::read(&copy).is_ok_and(|before| before == now)
    };
    if whole {
        return Ok(());
    }
    Err(AppError::Config(format!(
        "{} is damaged: a backup import or `vtc keys refresh` stopped while it wrote the file. {} \
         Then run that command again (`vtc admin import-backup <FILE>`, or the same `vtc keys \
         refresh`). (If you changed the file yourself since, and it is as it should be, delete the \
         copy instead.)",
        config.display(),
        put_back(config, &copy),
    )))
}

fn put_back(config: &Path, copy: &Path) -> String {
    format!(
        "The settings from before are in {}. Put them back, as the user the service runs as, with \
         `cp {} {}`.",
        copy.display(),
        shell_quoted(copy),
        shell_quoted(config),
    )
}

/// How to put back the copy of `config`, where there is one.
pub(crate) fn put_back_advice(config: &Path) -> Option<String> {
    let copies = [unwritten(config), written(config)];
    let copy = copies.iter().find(|copy| copy.exists())?;
    Some(put_back(config, copy))
}

/// `path` as one word of a shell command.
fn shell_quoted(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

fn remove_file(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// Make a name created or changed beside `config` durable.
fn sync_folder(config: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let folder = config
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::File::open(folder)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = config;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BEFORE: &str = "vtc_name = \"before\"\n[server]\nport = 8100\n";
    const AFTER: &str = "vtc_name = \"after\"\n[server]\nport = 8100\n";

    fn config(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, contents).unwrap();
        (dir, path)
    }

    /// Empty, cut inside a word, cut at the end of a line (which parses), and
    /// cut inside a character: each is refused with the command that repairs it.
    #[test]
    fn a_config_cut_short_at_any_byte_is_refused_until_the_copy_is_put_back() {
        let (_dir, path) = config(BEFORE);
        keep(&path, BEFORE.as_bytes()).unwrap();
        check(&path).expect("not written to yet");
        let new = "vtc_name = \"näher\"\n[server]\nport = 8100\n".as_bytes();
        for cut in 0..=new.len() {
            std::fs::write(&path, &new[..cut]).unwrap();
            let said = check(&path).expect_err("damaged").to_string();
            // On one line: a printed error marks every further one, and a marked
            // command cannot be copied.
            assert!(!said.contains('\n'), "{said}");
            let at = said.find("`cp ").expect("a command") + 1;
            let command = said[at..].split('`').next().unwrap();
            let done = std::process::Command::new("sh")
                .args(["-c", command])
                .status()
                .unwrap();
            assert!(done.success());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), BEFORE, "{cut}");
            check(&path).expect("put back");
        }
    }

    #[test]
    fn a_complete_config_is_accepted_and_a_later_damage_still_names_the_copy() {
        let (_dir, path) = config(BEFORE);
        keep(&path, BEFORE.as_bytes()).unwrap();
        std::fs::write(&path, AFTER).unwrap();
        config_written(&path).unwrap();
        check(&path).expect("complete");
        std::fs::write(&path, "vtc_name = \"aft").unwrap();
        let said = check(&path).expect_err("does not parse").to_string();
        assert!(said.contains(".before-import.kept' "), "{said}");
        remove(&path);
        check(&path).expect("no copy, nothing to say");
        assert!(!written(&path).exists());
    }

    /// Killed while it wrote the copy: the file is whole, and the half copy is
    /// never offered in its place.
    #[test]
    fn a_copy_cut_short_is_not_offered() {
        let (_dir, path) = config(BEFORE);
        std::fs::write(unfinished(&path), "vtc_na").unwrap();
        check(&path).expect("the file was not touched");
        keep(&path, BEFORE.as_bytes()).unwrap();
        assert_eq!(std::fs::read_to_string(unwritten(&path)).unwrap(), BEFORE);
        assert!(!unfinished(&path).exists());
    }

    #[test]
    fn a_path_is_one_word_of_the_command() {
        assert_eq!(
            shell_quoted(Path::new("/srv/it's here/c.toml")),
            r"'/srv/it'\''s here/c.toml'"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_copy_is_its_owners_only_and_a_folder_that_cannot_be_written_is_said() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, path) = config(BEFORE);
        keep(&path, BEFORE.as_bytes()).unwrap();
        keep(&path, BEFORE.as_bytes()).expect("replaces an earlier copy");
        let mode = std::fs::metadata(unwritten(&path))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        remove(&path);

        let folder = |mode| {
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap()
        };
        folder(0o500);
        // Root writes anywhere.
        if std::fs::write(dir.path().join("probe"), "").is_err() {
            let said = keep(&path, BEFORE.as_bytes())
                .expect_err("not writable")
                .to_string();
            assert!(said.contains("Nothing was changed"), "{said}");
        }
        folder(0o700);
    }
}
