//! Plaintext on-disk JSON [`SessionBackend`] for hosts with no OS credential
//! store — an encrypted volume, a locked-down container, CI.
//!
//! Sessions live at `<sessions_dir>/sessions.json`, written at mode `0600`
//! inside a `0700` directory. Reachable only by explicit choice: the
//! `config-session` feature, or `VTI_SECURE_STORE=file`. See
//! [`super`] for why there is no longer a silent fallback into this backend.
//!
//! # Mode is set before content
//!
//! The file holds an admin private key. Writing it and then hardening it leaves
//! a window — however short — in which it is readable at the process umask, and
//! on a shared host that window is the whole vulnerability. So the file is
//! created empty with its mode already restrictive, and only then written.
//! `pnm`'s bootstrap-secrets path has always done this; the session store did
//! not, which is the inconsistency #1027 names.

use std::path::PathBuf;

use crate::session::SessionBackend;

pub(crate) struct FileBackend {
    pub(crate) sessions_dir: PathBuf,
    /// How this backend came to be selected, for the one-time notice. Always an
    /// explicit choice — there is no fallback path into here.
    pub(crate) reason: &'static str,
}

impl FileBackend {
    fn sessions_path(&self) -> PathBuf {
        self.sessions_dir.join("sessions.json")
    }

    /// Announce plaintext storage once per process, not once per access.
    ///
    /// The previous implementation printed on every `load` and `save`, which
    /// trained everyone to ignore it.
    fn notice_once(&self) {
        use std::sync::Once;
        static NOTICE: Once = Once::new();
        let reason = self.reason;
        let path = self.sessions_path();
        NOTICE.call_once(|| {
            eprintln!(
                "note: sessions are stored as plaintext at mode 0600 in {} \
                 (selected by {reason}).",
                path.display()
            );
        });
    }

    fn lock_path(&self) -> PathBuf {
        self.sessions_dir.join("sessions.json.lock")
    }

    /// Hold an exclusive advisory lock across a whole read-modify-write of the
    /// sessions file, so two processes saving at once (two `pnm` invocations)
    /// cannot each read the old map and the later write drop the earlier one's
    /// session. A sidecar file, because the sessions file itself is replaced by
    /// rename and a lock on a replaced inode excludes nobody.
    fn lock_exclusive(&self) -> std::io::Result<std::fs::File> {
        let path = self.lock_path();
        create_owner_only(&path)?;
        let file = std::fs::OpenOptions::new().write(true).open(&path)?;
        file.lock()?;
        Ok(file)
    }

    /// The stored map, or `Ok(empty)` when there is no file yet.
    ///
    /// A file that is present but unreadable or unparsable is an error, not an
    /// empty map: a writer that took it for empty would then save a map with
    /// only its own entry and destroy every other stored session (VTI-B064).
    fn try_load_map(
        &self,
    ) -> Result<std::collections::HashMap<String, serde_json::Value>, Box<dyn std::error::Error>>
    {
        let path = self.sessions_path();
        // A file left group- or world-readable (written by a build from before
        // the mode-before-content hardening, or chmod'ed by hand) is repaired
        // before it is read, not only on the next write; one that cannot be
        // made owner-only is not read at all (SEC-4254). It holds private keys.
        // Refused as an error, so a save does not then replace it with a map
        // holding only its own entry.
        if let Err(e) = ensure_owner_only_for_read(&path) {
            return Err(format!(
                "not reading sessions file {}: {e}. Make it owner-only (chmod 600).",
                path.display()
            )
            .into());
        }
        let data = match std::fs::read_to_string(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(std::collections::HashMap::new());
            }
            Err(e) => {
                return Err(format!("failed to read sessions file {}: {e}", path.display()).into());
            }
        };
        // Pre-created empty by `create_owner_only` and never written: no sessions.
        if data.trim().is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        serde_json::from_str(&data).map_err(|e| {
            format!(
                "sessions file {} is not valid JSON ({e}); refusing to overwrite it — move it \
                 aside to start afresh",
                path.display()
            )
            .into()
        })
    }

    /// For reads: an unreadable file reads as no sessions, with a warning.
    fn load_map(&self) -> std::collections::HashMap<String, serde_json::Value> {
        self.try_load_map().unwrap_or_else(|e| {
            tracing::warn!("{e}");
            std::collections::HashMap::new()
        })
    }

    /// Replace the sessions file atomically: write a fresh `0600` temporary
    /// file beside it, fsync it, rename it over the target, then fsync the
    /// directory. `std::fs::write` truncated the live file first, so a crash or
    /// a concurrent writer could leave it empty or torn, and the next load read
    /// every stored session as gone (VTI-B064).
    fn save_map(
        &self,
        map: &std::collections::HashMap<String, serde_json::Value>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write as _;
        let path = self.sessions_path();
        let json = serde_json::to_string_pretty(map)?;
        create_dir_owner_only(&self.sessions_dir)?;
        let tmp = self.sessions_dir.join(format!(
            ".sessions.json.{}.{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let written = (|| -> std::io::Result<()> {
            let mut file = create_new_owner_only(&tmp)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            std::fs::rename(&tmp, &path)?;
            sync_dir(&self.sessions_dir);
            Ok(())
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        Ok(())
    }
}

/// Before reading: tighten an existing sessions file to `0600` and fail if it
/// is still accessible to group or others. A missing file is fine — there is
/// nothing to read. The SDK cannot reach `vti_common::secure_file`, so this
/// mirrors its `ensure_file_owner_only`.
fn ensure_owner_only_for_read(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if meta.permissions().mode() & 0o077 != 0 {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "it is accessible to other accounts (mode {:o})",
                        mode & 0o777
                    ),
                ));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Create `path` fresh (never an existing file, never through a symlink) at
/// mode `0600`.
fn create_new_owner_only(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Best-effort fsync of a directory, so a rename into it survives a crash.
fn sync_dir(dir: &std::path::Path) {
    #[cfg(unix)]
    {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Create the sessions directory owner-only (`0700`).
///
/// A `0600` file inside a world-traversable directory is fine on its own, but
/// the directory listing leaks which VTAs an operator holds sessions for, and a
/// group-writable directory lets someone swap the file underneath us.
fn create_dir_owner_only(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir)?.permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(dir, perms)?;
    }
    Ok(())
}

/// Ensure the sessions file exists at mode `0600` *before* anything is written
/// into it.
///
/// `std::fs::write` on a fresh path creates at `0666 & !umask`, which on a
/// default umask is world-readable. Pre-creating with an explicit mode closes
/// that, and re-asserting the mode on an existing file repairs one written by
/// an older build.
fn create_owner_only(path: &std::path::Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        create_dir_owner_only(parent)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        // `.mode()` applies only on creation, so an existing file keeps
        // whatever it had — including a world-readable mode from a build
        // before this hardening. Re-assert it.
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }

    #[cfg(not(unix))]
    {
        // Windows: the file inherits the parent directory's ACL, and the
        // per-user config dir is already user-scoped. `vti_common::secure_file`
        // holds the explicit-ACL treatment for the paths that need it; the SDK
        // is a leaf crate and cannot reach it.
        if !path.exists() {
            std::fs::File::create(path)?;
        }
    }

    Ok(())
}

impl SessionBackend for FileBackend {
    fn load(&self, key: &str) -> Option<zeroize::Zeroizing<String>> {
        self.notice_once();
        let map = self.load_map();
        map.get(key).map(|v| v.to_string().into())
    }

    fn save(&self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.notice_once();
        let parsed: serde_json::Value = serde_json::from_str(value)?;
        let _lock = self.lock_exclusive()?;
        let mut map = self.try_load_map()?;
        map.insert(key.to_string(), parsed);
        self.save_map(&map)
    }

    fn clear(&self, key: &str) {
        let Ok(_lock) = self.lock_exclusive() else {
            tracing::warn!("could not lock the sessions file to clear a session");
            return;
        };
        match self.try_load_map() {
            Ok(mut map) => {
                if map.remove(key).is_some()
                    && let Err(e) = self.save_map(&map)
                {
                    tracing::warn!("failed to clear a session: {e}");
                }
            }
            // Leave an unreadable file as it is rather than replace it.
            Err(e) => tracing::warn!("{e}"),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode_of(p: &std::path::Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// The point of the whole change: an admin private key must never land in a
    /// world-readable file, not even for the instant between write and chmod.
    #[test]
    fn a_saved_session_is_owner_only() {
        let dir = std::env::temp_dir().join(format!("vta-sdk-file-backend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let backend = FileBackend {
            sessions_dir: dir.clone(),
            reason: "a test",
        };

        backend.save("k", r#"{"private_key":"secret"}"#).unwrap();

        assert_eq!(
            mode_of(&backend.sessions_path()),
            0o600,
            "file must be 0600"
        );
        assert_eq!(mode_of(&dir), 0o700, "directory must be 0700");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// VTI-B064: a sessions file that does not parse is not taken for an empty
    /// one. Saving over it would replace every stored session with the one
    /// being saved; it is refused and the file left exactly as it was.
    #[test]
    fn vti_b064_an_unparsable_sessions_file_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FileBackend {
            sessions_dir: dir.path().join("s"),
            reason: "a test",
        };
        std::fs::create_dir_all(&backend.sessions_dir).unwrap();
        let torn = r#"{"vta-a": {"private_key": "sec"#;
        std::fs::write(backend.sessions_path(), torn).unwrap();

        backend
            .save("vta-b", r#"{"private_key":"other"}"#)
            .expect_err("a torn file is refused, not replaced");
        assert_eq!(
            std::fs::read_to_string(backend.sessions_path()).unwrap(),
            torn,
            "the torn file is left for the operator to recover"
        );
    }

    /// VTI-B064: concurrent savers each keep their session. Each save reads,
    /// adds and replaces the whole file; unlocked, a saver could read the map
    /// before another's write and then drop that session with its own.
    #[test]
    fn vti_b064_concurrent_saves_keep_every_session() {
        let dir = tempfile::tempdir().unwrap();
        let sessions_dir = dir.path().join("s");
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let sessions_dir = sessions_dir.clone();
                std::thread::spawn(move || {
                    let backend = FileBackend {
                        sessions_dir,
                        reason: "a test",
                    };
                    backend
                        .save(&format!("vta-{i}"), &format!(r#"{{"private_key":"k{i}"}}"#))
                        .unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let backend = FileBackend {
            sessions_dir: sessions_dir.clone(),
            reason: "a test",
        };
        for i in 0..16 {
            assert!(
                backend.load(&format!("vta-{i}")).is_some(),
                "session {i} survived the concurrent saves"
            );
        }
        let leftovers: Vec<_> = std::fs::read_dir(&sessions_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "no temporary file is left behind");
    }

    /// A sessions file written by a build from before this hardening is
    /// repaired on the next write rather than left permanently exposed.
    #[test]
    fn an_existing_world_readable_file_is_repaired() {
        let dir = std::env::temp_dir().join(format!(
            "vta-sdk-file-backend-legacy-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.json");
        std::fs::write(&path, "{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(mode_of(&path), 0o644, "precondition: starts world-readable");

        let backend = FileBackend {
            sessions_dir: dir.clone(),
            reason: "a test",
        };
        backend.save("k", r#"{"private_key":"secret"}"#).unwrap();

        assert_eq!(
            mode_of(&path),
            0o600,
            "an existing file must be re-hardened"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Reading repairs a world-readable file too, before its contents are used.
    #[test]
    fn a_world_readable_file_is_repaired_before_it_is_read() {
        let dir =
            std::env::temp_dir().join(format!("vta-sdk-file-backend-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sessions.json");
        std::fs::write(&path, r#"{"k":{"a":1}}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let backend = FileBackend {
            sessions_dir: dir.clone(),
            reason: "a test",
        };
        assert!(backend.load("k").is_some());
        assert_eq!(mode_of(&path), 0o600, "reading must re-harden the file");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
