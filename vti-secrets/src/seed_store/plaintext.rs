use std::fs::OpenOptions;
use std::future::Future;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};

use tracing::warn;

use vti_common::error::AppError;

use super::encrypted_file::write_atomic;

/// Plaintext file-based seed store (NOT secure — use only for development).
///
/// The seed is stored as a hex-encoded string in a plaintext file.
/// A warning is emitted on every access. Even though this backend is
/// dev-only, the file is still written with owner-only permissions
/// (`0600` on Unix; user-only DACL on Windows) so a misconfigured dev
/// VM can't trivially leak the BIP-32 master seed to other local users.
pub struct PlaintextSeedStore {
    path: PathBuf,
}

impl PlaintextSeedStore {
    /// Store at `<data_dir>/seed.plaintext` (the VTA default).
    pub fn new(data_dir: &std::path::Path) -> Self {
        Self::with_filename(data_dir, "seed.plaintext")
    }

    /// Store at `<data_dir>/<filename>`. Lets a consumer pin a
    /// backend-specific filename (e.g. the VTC uses `secret.plaintext`)
    /// while sharing this implementation.
    pub fn with_filename(data_dir: &std::path::Path, filename: &str) -> Self {
        Self {
            path: data_dir.join(filename),
        }
    }
}

/// Replace the file at `path`, so that a crash leaves the old content or the new:
/// see [`write_atomic`]. A symlink is followed.
///
/// Where no new file can take its place (a directory that cannot be written, a
/// file that is a mount of its own), an existing file is written in place, which
/// a crash can cut off. Any other failure, such as a full disk, leaves it alone.
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // One write at a time in this process: `remove_leftovers` would take the new
    // file of another.
    static WRITING: Mutex<()> = Mutex::new(());
    let _writing = WRITING.lock().unwrap_or_else(PoisonError::into_inner);

    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    remove_leftovers(path);
    match write_atomic(path, bytes) {
        Err(e)
            if path.exists()
                && matches!(
                    e.kind(),
                    ErrorKind::PermissionDenied
                        | ErrorKind::ReadOnlyFilesystem
                        | ErrorKind::ResourceBusy
                ) =>
        {
            warn!(
                path = %path.display(),
                error = %e,
                "the plaintext seed file cannot be replaced by a new file; writing it in place, \
                 so a crash during the write can lose it"
            );
            write_in_place(path, bytes)
        }
        done => done,
    }
}

/// Remove the new files that crashes left beside `path`: they hold a secret, whole
/// or in part, and nothing reads them.
fn remove_leftovers(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return;
    };
    let prefix = format!(".{}.tmp-", name.to_string_lossy());
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix)
            && let Err(e) = std::fs::remove_file(entry.path())
        {
            warn!(path = %entry.path().display(), error = %e,
                "a leftover of an interrupted write holds a secret and could not be removed");
        }
    }
}

fn write_in_place(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).truncate(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    vti_common::secure_file::restrict_file_to_owner(path)
}

impl super::SeedStore for PlaintextSeedStore {
    fn get(&self) -> Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, AppError>> + Send + '_>> {
        Box::pin(async {
            warn!(
                path = %self.path.display(),
                "reading seed from PLAINTEXT file — this is NOT secure for production use"
            );
            match std::fs::read_to_string(&self.path) {
                Ok(hex_seed) => {
                    let bytes = hex::decode(hex_seed.trim()).map_err(|e| {
                        AppError::SecretStore(format!(
                            "failed to decode hex seed from plaintext file: {e}"
                        ))
                    })?;
                    Ok(Some(bytes))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(AppError::SecretStore(format!(
                    "failed to read plaintext seed file: {e}"
                ))),
            }
        })
    }

    fn set(&self, seed: &[u8]) -> Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + '_>> {
        let hex_seed = hex::encode(seed);
        Box::pin(async move {
            warn!(
                path = %self.path.display(),
                "writing seed to PLAINTEXT file — this is NOT secure for production use"
            );
            // Creates a missing directory, for the owner only.
            replace(&self.path, hex_seed.as_bytes()).map_err(|e| {
                AppError::SecretStore(format!("failed to write plaintext seed file: {e}"))
            })?;

            Ok(())
        })
    }

    fn holds_secret_in_cleartext(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::SeedStore;
    use super::*;

    /// A service deriving its storage key from this secret warns on it.
    #[test]
    fn reports_that_it_holds_the_secret_in_cleartext() {
        let store = PlaintextSeedStore::new(std::path::Path::new("/nonexistent"));
        assert!(store.holds_secret_in_cleartext());
    }

    /// Pin the owner-only file-mode invariant on Unix. A misconfigured
    /// dev VM with the plaintext backend (banner notwithstanding) is
    /// one operator-typo away from leaking the BIP-32 master seed to
    /// every local user — `0600` is the cheapest defence.
    #[cfg(unix)]
    #[tokio::test]
    async fn set_writes_file_at_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = PlaintextSeedStore::new(dir.path());
        store.set(b"\x42".repeat(32).as_slice()).await.unwrap();
        let mode = std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "plaintext seed file must be owner-only");
    }

    /// Re-writing an existing file must keep the restrictive mode even
    /// if the existing file had a permissive mode: a new `0600` file takes
    /// its place.
    #[cfg(unix)]
    #[tokio::test]
    async fn set_overwrite_re_restricts_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = PlaintextSeedStore::new(dir.path());

        // Pre-create the file at 0644 to simulate a plaintext seed
        // file that was originally written by an older buggy version.
        std::fs::write(&store.path, "stale").unwrap();
        let mut perm = std::fs::metadata(&store.path).unwrap().permissions();
        perm.set_mode(0o644);
        std::fs::set_permissions(&store.path, perm).unwrap();

        store.set(b"\x42".repeat(32).as_slice()).await.unwrap();
        let mode = std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "overwriting an existing seed file must re-apply 0600"
        );
    }

    /// Round-trip sanity — the security fix didn't break get/set.
    #[tokio::test]
    async fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = PlaintextSeedStore::new(dir.path());
        let seed: Vec<u8> = (0..32).collect();
        store.set(&seed).await.unwrap();
        let got = store.get().await.unwrap().expect("seed present");
        assert_eq!(got, seed);
    }

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_missing_directory_is_created_for_the_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("a").join("data");
        let store = PlaintextSeedStore::new(&data);
        store.set(&[1; 32]).await.unwrap();
        assert_eq!(store.get().await.unwrap().unwrap(), [1; 32]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&data).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    /// What a crash in the middle of a write leaves: the old file, and half a new
    /// one, which is not read and goes with the next write.
    #[tokio::test]
    async fn half_a_new_file_does_no_harm() {
        let dir = tempfile::tempdir().unwrap();
        let store = PlaintextSeedStore::new(dir.path());
        store.set(&[1; 32]).await.unwrap();
        let half = dir.path().join(".seed.plaintext.tmp-0011223344556677");
        std::fs::write(&half, "0202020").unwrap();
        std::fs::write(dir.path().join(".secret.plaintext.tmp-00"), "of another").unwrap();

        let again = PlaintextSeedStore::new(dir.path());
        assert_eq!(again.get().await.unwrap().unwrap(), [1; 32]);
        again.set(&[3; 32]).await.unwrap();
        assert_eq!(again.get().await.unwrap().unwrap(), [3; 32]);
        assert_eq!(
            names(dir.path()),
            [".secret.plaintext.tmp-00", "seed.plaintext"]
        );
    }

    /// The old file is not touched: whoever has it open still reads the old content.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_write_replaces_the_file_and_keeps_a_symlink() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("seed");
        std::fs::write(&target, "01").unwrap();
        let store = PlaintextSeedStore::new(dir.path());
        std::os::unix::fs::symlink(&target, &store.path).unwrap();
        let mut old = std::fs::File::open(&target).unwrap();

        store.set(&[2]).await.unwrap();
        let mut was = String::new();
        old.read_to_string(&mut was).unwrap();
        assert_eq!(was, "01");
        assert!(store.path.is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "02");
        assert_eq!(names(elsewhere.path()), ["seed"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_file_in_a_read_only_directory_is_still_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = PlaintextSeedStore::new(dir.path());
        store.set(&[1; 32]).await.unwrap();
        let allow = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(dir.path(), mode).unwrap();
        };
        allow(0o500);
        let written = store.set(&[2]).await;
        allow(0o700);
        written.unwrap();
        assert_eq!(store.get().await.unwrap().unwrap(), [2]);
    }
}
