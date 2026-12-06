//! `CliStore` — thin store wrapper for offline CLI commands under hardened configuration.
//!
//! Offline CLI commands (ACL, keys, vault, webvh, …) need to open fjall
//! keyspaces with the same per-value AES-256-GCM encryption that the running
//! daemon uses. `CliStore` abstracts that: it derives the storage-encryption
//! key from the master seed (when `hardened.enabled = true`) and wraps every
//! `keyspace()` call with `with_encryption(key)` transparently.
//!
//! When `hardened.enabled = false` the wrapper is a zero-cost pass-through —
//! callers never need to branch on the hardened flag.

use crate::hardened_bootstrap::derive_storage_key;
use crate::store::KeyspaceHandle;

/// Derive the storage-encryption key for an offline CLI command.
///
/// Loads the master seed from the configured secret-store backend, derives the
/// storage key via HKDF, and returns it. Returns `None` when
/// `hardened.enabled = false` (no encryption in use).
///
/// This is the single shared helper for all offline CLI commands that need to
/// open fjall keyspaces with the correct encryption state. If the seed load
/// fails the error is returned and the caller should surface it to the operator.
pub async fn load_storage_key_for_cli(
    config: &crate::config::AppConfig,
) -> Result<Option<[u8; 32]>, Box<dyn std::error::Error>> {
    // A VTA's store is always encrypted (D8).
    config.hardened.check()?;
    let seed_store = crate::keys::seed_store::create_seed_store(config)
        .map_err(|e| format!("hardened: failed to create seed store: {e}"))?;
    let seed = zeroize::Zeroizing::new(
        seed_store
            .get()
            .await
            .map_err(|e| format!("hardened: seed load failed: {e}"))?
            .ok_or("hardened: no seed in secret store — run `vta setup` first")?,
    );
    let key = *derive_storage_key(&seed, &config.hardened.storage_key_salt);
    // seed is zeroized here when Zeroizing<Vec<u8>> drops.
    Ok(Some(key))
}

/// Actor recorded for a write made through the offline CLI.
pub const BREAK_GLASS_ACTOR: &str = "vta-cli (break-glass)";

/// Channel recorded for a write made through the offline CLI.
pub const BREAK_GLASS_CHANNEL: &str = "vta-cli";

/// A thin store wrapper for offline CLI commands.
///
/// Holds an open `Store` and an optional storage-encryption key derived from
/// the master seed. Every call to `keyspace()` transparently wraps the handle
/// with `with_encryption(key)` when hardened configuration is active, or returns a bare
/// handle when it is not — callers never branch on `hardened.enabled`.
///
/// Implements `Deref<Target=Store>` so `cs.persist()`, `cs.keyspace_raw()`,
/// etc. work directly without going through `.store`.
///
/// # Usage
///
/// ```rust,ignore
/// let cs = CliStore::open(&config).await?;
/// let acl_ks  = cs.keyspace(crate::keyspaces::ACL)?;
/// let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
/// cs.persist().await?;
/// ```
pub struct CliStore {
    /// The underlying fjall store.  Exposed as a field so callers can pass
    /// `&cs.store` to functions that explicitly require `&Store`; prefer
    /// the `Deref` impl (`&*cs` or just `&cs`) in new code.
    pub store: crate::store::Store,
    enc_key: Option<[u8; 32]>,
    /// The audit sink break-glass rows are written through, built on first
    /// use. One per store, so successive rows share one chain head.
    audit: std::sync::OnceLock<vta_audit::SharedAuditSink>,
}

impl std::ops::Deref for CliStore {
    type Target = crate::store::Store;
    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

impl Drop for CliStore {
    fn drop(&mut self) {
        // Zeroize the storage-encryption key when the CLI command finishes so
        // it does not linger in heap memory. Mirrors `HardenedBootSecrets::drop`.
        if let Some(ref mut key) = self.enc_key {
            zeroize::Zeroize::zeroize(key);
        }
    }
}

impl CliStore {
    /// Open the store and, if `hardened.enabled`, load the master seed from
    /// the configured backend and derive the storage-encryption key.
    pub async fn open(
        config: &crate::config::AppConfig,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let enc_key = load_storage_key_for_cli(config).await?;
        let store = crate::store::Store::open(&config.store)
            .map_err(|e| format!("failed to open store: {e}"))?
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        // Read the store in the form the server left it: hidden keys once
        // the store says it has moved (`vta_support::store_format`).
        if enc_key.is_some() {
            vta_support::store_format::apply(&store)
                .await
                .map_err(|e| format!("failed to read the store's format: {e}"))?;
        }
        Ok(Self::from_store(store, enc_key))
    }

    /// Construct a `CliStore` from an already-open `Store` and an optional
    /// encryption key.  Use this when the store open needs a custom error
    /// handler (e.g. `status.rs` which returns early if the daemon is
    /// running) and the enc_key has been pre-loaded with
    /// [`load_storage_key_for_cli`]. The caller applies the store's format
    /// first (`vta_support::store_format::apply`), as [`Self::open`] does.
    pub fn from_store(store: crate::store::Store, enc_key: Option<[u8; 32]>) -> Self {
        Self {
            store,
            enc_key,
            audit: std::sync::OnceLock::new(),
        }
    }

    /// The storage-encryption key, if hardened configuration is active.
    /// Pass this to `build_app_state(…, enc_key, …)` for code paths that
    /// use the full app-state builder instead of opening keyspaces directly.
    pub fn enc_key(&self) -> Option<[u8; 32]> {
        self.enc_key
    }

    /// The sink break-glass rows go through: the chained sink, as the daemon
    /// writes, so a row made offline is as tamper-evident as one made online
    /// (VTI-AUD-004). The offline CLI holds the store exclusively, so this is
    /// the only writer of the chain while it runs.
    fn audit_sink(&self) -> Result<vta_audit::SharedAuditSink, vti_common::error::AppError> {
        if let Some(sink) = self.audit.get() {
            return Ok(sink.clone());
        }
        let sink = vta_audit::shared_chained_sink(
            self.keyspace(crate::keyspaces::AUDIT)?,
            self.keyspace(crate::keyspaces::AUDIT_KEY)?,
        );
        Ok(self.audit.get_or_init(|| sink).clone())
    }

    /// Record an offline, break-glass write in the audit log.
    ///
    /// The offline CLI has no authenticated caller and makes no authorization
    /// decision, so what it writes is made visible rather than prevented
    /// (VTI-AUD-001). A write of authority must not survive without its row:
    /// call [`audit_or_undo`](Self::audit_or_undo) right after the write, and
    /// this directly only where there is nothing to undo.
    pub async fn audit_break_glass(
        &self,
        action: &str,
        resource: &str,
        context_id: Option<&str>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        vta_audit::record(
            &self.audit_sink()?,
            action,
            BREAK_GLASS_ACTOR,
            Some(resource),
            "success",
            Some(BREAK_GLASS_CHANNEL),
            context_id,
        )
        .await?;
        Ok(())
    }

    /// Record `action` for a write just made, or undo the write.
    ///
    /// The write lands first so the row records what happened, not what was
    /// about to. If the row cannot be written, `undo` reverses the write before
    /// anything is persisted, so a recovery path that changed authority never
    /// leaves the change without its row — the silent case VTI-AUD-001 exists
    /// to expose. Either way the command fails; the message says whether the
    /// store was left as it was.
    pub async fn audit_or_undo<F, Fut>(
        &self,
        action: &str,
        resource: &str,
        context_id: Option<&str>,
        undo: F,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), vti_common::error::AppError>>,
    {
        let Err(audit) = self.audit_break_glass(action, resource, context_id).await else {
            return Ok(());
        };
        match undo().await {
            Ok(()) => {
                self.persist().await?;
                Err(format!(
                    "{action} on {resource} was undone: its audit row could not be written \
                     ({audit}). Nothing changed."
                )
                .into())
            }
            Err(undo) => Err(format!(
                "{action} on {resource}: its audit row could not be written ({audit}), and \
                 undoing the write failed ({undo}). The change is in the store without a row; \
                 inspect it before starting the VTA."
            )
            .into()),
        }
    }

    /// Open a keyspace, wrapping it with AES-256-GCM encryption when
    /// hardened configuration is active. Equivalent to:
    /// ```rust,ignore
    /// let ks = store.keyspace(name)?;
    /// let ks = if let Some(key) = enc_key { ks.with_encryption(key) } else { ks };
    /// ```
    pub fn keyspace(&self, name: &str) -> Result<KeyspaceHandle, vti_common::error::AppError> {
        let ks = self.store.keyspace(name)?;
        Ok(match self.enc_key {
            Some(key) => ks.with_encryption(key),
            None => ks,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only keyspace names — not real production keyspaces; defined as
    // constants so the `no_bare_keyspace_literals` guard stays happy.
    const KS_TEST: &str = "test";
    const KS_SECRETS: &str = "secrets";
    const KS_DATA: &str = "data";

    fn temp_cli_store(enc_key: Option<[u8; 32]>) -> (CliStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = crate::store::Store::open(&config)
            .expect("open store")
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        (CliStore::from_store(store, enc_key), dir)
    }

    /// `from_store` with `None` enc_key → `keyspace()` returns a bare handle.
    #[tokio::test]
    async fn cli_store_no_key_returns_bare_handle() {
        let (cs, _dir) = temp_cli_store(None);
        let ks = cs.keyspace(KS_TEST).expect("keyspace");
        assert!(
            !ks.is_encrypted(),
            "handle must be bare when enc_key is None"
        );
        ks.insert_raw("row", b"value".to_vec()).await.unwrap();
        let raw = cs
            .store
            .keyspace(KS_TEST)
            .unwrap()
            .get_raw("row")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(raw, b"value", "bare write must be plaintext on disk");
    }

    /// `from_store` with `Some(key)` → `keyspace()` returns an encrypted handle.
    #[tokio::test]
    async fn cli_store_with_key_returns_encrypted_handle() {
        let enc_key = [0xABu8; 32];
        let (cs, _dir) = temp_cli_store(Some(enc_key));
        let ks = cs.keyspace(KS_SECRETS).expect("keyspace");
        assert!(
            ks.is_encrypted(),
            "handle must be encrypted when enc_key is Some"
        );
        ks.insert_raw("row", b"sensitive".to_vec()).await.unwrap();
        let on_disk = cs
            .store
            .keyspace(KS_SECRETS)
            .unwrap()
            .get_raw("row")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(on_disk, b"sensitive", "value must be encrypted on disk");
        assert!(on_disk.starts_with(b"VAE1"), "must carry VAE1 magic");
    }

    /// Same key round-trips across two `CliStore` instances.
    #[tokio::test]
    async fn cli_store_round_trips_with_same_key() {
        let enc_key = [0x77u8; 32];
        let dir = tempfile::tempdir().expect("tempdir");
        let config = vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };

        {
            let store = crate::store::Store::open(&config)
                .expect("open")
                .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            let cs = CliStore::from_store(store, Some(enc_key));
            cs.keyspace(KS_DATA)
                .unwrap()
                .insert_raw("key", b"secret".to_vec())
                .await
                .unwrap();
            cs.persist().await.unwrap();
        }
        {
            let store = crate::store::Store::open(&config)
                .expect("reopen")
                .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            let cs = CliStore::from_store(store, Some(enc_key));
            let val = cs
                .keyspace(KS_DATA)
                .unwrap()
                .get_raw("key")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(val, b"secret");
        }
    }

    /// A different key fails to decrypt rows written by another key.
    #[tokio::test]
    async fn cli_store_wrong_key_fails_to_decrypt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };

        {
            let store = crate::store::Store::open(&config)
                .expect("open")
                .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            let cs = CliStore::from_store(store, Some([0x11u8; 32]));
            cs.keyspace(KS_DATA)
                .unwrap()
                .insert_raw("row", b"secret".to_vec())
                .await
                .unwrap();
            cs.persist().await.unwrap();
        }
        {
            let store = crate::store::Store::open(&config)
                .expect("reopen")
                .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            let cs = CliStore::from_store(store, Some([0x22u8; 32]));
            let result = cs.keyspace(KS_DATA).unwrap().get_raw("row").await;
            assert!(result.is_err(), "wrong key must fail AAD authentication");
        }
    }

    /// `enc_key()` returns the key passed to `from_store`.
    #[test]
    fn cli_store_enc_key_accessor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = crate::store::Store::open(&config)
            .expect("open")
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);

        let cs_none = CliStore::from_store(store.clone(), None);
        assert!(cs_none.enc_key().is_none());

        let key = [0x55u8; 32];
        let cs_some = CliStore::from_store(store, Some(key));
        assert_eq!(cs_some.enc_key(), Some(key));
    }

    /// `Deref` to `Store` — `cs.persist()` works without going through `.store`.
    #[tokio::test]
    async fn cli_store_deref_persist() {
        let (cs, _dir) = temp_cli_store(None);
        cs.persist().await.expect("persist via Deref must work");
    }
}
