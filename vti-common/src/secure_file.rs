//! Cross-platform file / directory permission tightening for
//! secret-bearing paths (bootstrap seeds, keystores, export bundles).
//!
//! # Unix
//!
//! `restrict_file_to_owner` → `chmod 0600`, `restrict_dir_to_owner` →
//! `chmod 0700`. Mirrors the discipline already applied inline at
//! existing call sites.
//!
//! # Windows
//!
//! `icacls <path> /inheritance:r /grant:r <user>:(F)` — removes any
//! inherited ACEs and replaces the DACL with a single full-control
//! grant to the current user. This is defence-in-depth on top of the
//! user-profile defaults (which already keep other local users out,
//! but inherited admin / Users group grants can slip through on
//! misconfigured boxes or when the data lives outside the profile).
//!
//! Shell-out to `icacls` rather than native `SetNamedSecurityInfoW`
//! because `icacls` is universally available on every supported Windows
//! version, gets the quirks right (inheritance flags, SID lookup), and
//! doesn't force the crate to carry a pile of unsafe Windows API code
//! on a platform we don't exercise in CI. A future iteration can swap
//! to the native API if `icacls` becomes insufficient.
//!
//! Errors are non-fatal at call sites: callers log a warning and
//! continue, matching how the existing Unix `PermissionsExt` calls are
//! already wired (best-effort hardening, not a correctness gate).

use std::path::Path;

/// Restrict `path` (a file) so only the owner can read / write.
///
/// Returns `Ok(())` on platforms where the operation either succeeded
/// or is a no-op (everything non-Unix / non-Windows falls through —
/// Unix gets 0600, Windows gets an icacls-applied user-only DACL).
pub fn restrict_file_to_owner(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(path)?.permissions();
        perm.set_mode(0o600);
        std::fs::set_permissions(path, perm)?;
    }
    #[cfg(windows)]
    {
        apply_windows_user_only_dacl(path)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

/// Replace the contents of `path`, putting back what it held when the write
/// fails part way (a full disk). A file that was not there before is removed
/// again.
///
/// In place rather than by rename: a config file may be a single bind mount,
/// which cannot be renamed over, and its mode and owner stay as they are. A
/// process killed during the write can therefore still leave a short file.
pub fn replace_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    replace_file_with(path, |path| std::fs::write(path, contents))
}

fn replace_file_with(
    path: &Path,
    write: impl FnOnce(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let before = match std::fs::read(path) {
        Ok(before) => Some(before),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    write(path).inspect_err(|_| {
        let put_back = match before {
            Some(before) => std::fs::write(path, before),
            None => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        };
        if let Err(e) = put_back {
            tracing::error!(path = %path.display(), error = %e,
                "the file could not be put back after a failed write");
        }
    })
}

/// The permission bits of `path` when group or others can read it. `None`
/// when they cannot, when the mode cannot be read, and off Unix.
pub fn mode_readable_by_others(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
        (mode & 0o044 != 0).then_some(mode)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Restrict `path` (a file) to its owner, and fail unless it ends up so.
///
/// For a secret-bearing file the process is about to *read*: the tightening
/// is attempted, and then the result is checked. On Unix a file still
/// readable or writable by group or others (`mode & 0o077 != 0`) is an
/// [`std::io::ErrorKind::PermissionDenied`] error, whether or not the chmod
/// itself reported failure — a filesystem that ignores the mode must not
/// leave a private key world-readable behind a warning. A file the chmod
/// could not touch but that is already owner-only passes. On Windows the
/// DACL is applied and its failure is the error.
///
/// Unlike [`restrict_file_to_owner`], callers treat an error as fatal.
pub fn ensure_file_owner_only(path: &Path) -> std::io::Result<()> {
    let restricted = restrict_file_to_owner(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            let why = match &restricted {
                Ok(()) => String::new(),
                Err(e) => format!(" (chmod 0600 failed: {e})"),
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} is accessible to other accounts (mode {:o}){why}; it holds secret \
                     material, so it must be owner-only (chmod 600)",
                    path.display(),
                    mode & 0o777
                ),
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        restricted
    }
}

/// Restrict `path` (a directory) so only the owner can traverse / read /
/// write. On Unix: `0700`. On Windows: inheritance removed and DACL
/// replaced with full control to the current user only.
pub fn restrict_dir_to_owner(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perm = std::fs::metadata(path)?.permissions();
        perm.set_mode(0o700);
        std::fs::set_permissions(path, perm)?;
    }
    #[cfg(windows)]
    {
        apply_windows_user_only_dacl(path)?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

/// Write `bytes` to a new file at `path` that only the owner can read.
///
/// For exports that carry secret material, such as backup envelopes.
///
/// - The file is opened with `create_new`, so an existing path (including a
///   symlink, dangling or not) is never truncated or followed. The call fails
///   with [`std::io::ErrorKind::AlreadyExists`] and the caller decides whether
///   to remove the old file first.
/// - On Unix the file is created with mode `0600`, so it is not readable by
///   anyone else at any point, including between create and write.
/// - The data is flushed with `sync_all` before returning.
/// - On Windows the owner-only DACL from [`restrict_file_to_owner`] is applied
///   after the write.
///
/// Unlike the other helpers in this module, a hardening failure is an error.
/// If any step after the file is created fails, the file is removed, so no
/// secret is left behind with the wrong permissions and a retry is not
/// blocked by `AlreadyExists`.
pub fn write_secret_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;

    if let Err(e) = write_and_harden(file, path, bytes) {
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

fn write_and_harden(mut file: std::fs::File, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(windows)]
    restrict_file_to_owner(path)?;
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
}

#[cfg(windows)]
fn apply_windows_user_only_dacl(path: &Path) -> std::io::Result<()> {
    use std::process::Command;

    // Resolve the current user. `USERNAME` is present on every modern
    // Windows shell environment; fall back to `USERDOMAIN\USERNAME`
    // only if the plain name is missing. A missing `USERNAME` means
    // the process is running in an unusual execution context
    // (service, scheduled task without user context, etc.) — surface
    // that via an error rather than silently leaving the file
    // wide-open.
    let user = std::env::var("USERNAME").map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "USERNAME env var not set — cannot apply Windows user-only DACL",
        )
    })?;
    let user_trimmed = user.trim();
    if user_trimmed.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "USERNAME is empty — cannot apply Windows user-only DACL",
        ));
    }

    let path_str = path.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is not valid UTF-8 — cannot pass to icacls",
        )
    })?;

    // `icacls <path> /inheritance:r /grant:r "user:(F)"`
    //   /inheritance:r → remove inherited ACEs
    //   /grant:r       → replace any existing grant for <user>
    //   user:(F)       → full control
    let output = Command::new("icacls")
        .arg(path_str)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(format!("{user_trimmed}:(F)"))
        .output()?;

    if !output.status.success() {
        return Err(std::io::Error::other(format!(
            "icacls failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_partial_write_puts_the_old_contents_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let partial = |path: &Path| {
            std::fs::write(path, "[mess")?;
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        };

        replace_file_with(&path, partial).unwrap_err();
        assert!(!path.exists());

        std::fs::write(&path, "before").unwrap();
        let err = replace_file_with(&path, partial).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::StorageFull);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "before");

        replace_file(&path, b"after").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "after");
    }

    #[test]
    fn restrict_file_sets_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("vta-test-secure-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join("secret.bin");
        std::fs::write(&f, b"sensitive").unwrap();

        // Start with permissive mode so we can see the change.
        let mut perm = std::fs::metadata(&f).unwrap().permissions();
        perm.set_mode(0o644);
        std::fs::set_permissions(&f, perm).unwrap();

        restrict_file_to_owner(&f).expect("restrict_file_to_owner succeeds");

        let mode = std::fs::metadata(&f).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn restrict_dir_sets_0700_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("vta-test-secure-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();

        let mut perm = std::fs::metadata(&tmp).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&tmp, perm).unwrap();

        restrict_dir_to_owner(&tmp).expect("restrict_dir_to_owner succeeds");

        let mode = std::fs::metadata(&tmp).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A plain `std::fs::write` lands at `0644` under the common `022` umask.
    /// The secret-file helper must not.
    #[test]
    fn write_secret_file_is_0600_under_a_022_umask() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!("vta-test-secure-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join("export.vtcbak");

        // SAFETY: `umask` has no memory-safety preconditions; it only swaps the
        // process file-creation mask, which is restored straight after.
        #[allow(unsafe_code)]
        let previous = unsafe { libc::umask(0o022) };
        let result = write_secret_file(&f, b"sensitive");
        #[allow(unsafe_code)]
        unsafe {
            libc::umask(previous)
        };
        result.expect("write_secret_file succeeds");

        let mode = std::fs::metadata(&f).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "got {:o}", mode & 0o777);
        assert_eq!(std::fs::read(&f).unwrap(), b"sensitive");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_secret_file_refuses_an_existing_path() {
        let tmp = std::env::temp_dir().join(format!("vta-test-secure-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join("export.vtcbak");
        std::fs::write(&f, b"original").unwrap();

        let err = write_secret_file(&f, b"replacement").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        // The existing file is neither truncated nor removed.
        assert_eq!(std::fs::read(&f).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_secret_file_does_not_follow_a_symlink() {
        let tmp = std::env::temp_dir().join(format!("vta-test-secure-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let target = tmp.join("elsewhere");
        let link = tmp.join("export.vtcbak");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_secret_file(&link, b"sensitive").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!target.exists(), "the symlink target must not be created");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(all(test, unix))]
mod owner_only_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ensure_file_owner_only_tightens_a_permissive_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.json");
        std::fs::write(&path, b"{}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        ensure_file_owner_only(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn ensure_file_owner_only_fails_on_a_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure_file_owner_only(&dir.path().join("absent")).is_err());
    }
}
