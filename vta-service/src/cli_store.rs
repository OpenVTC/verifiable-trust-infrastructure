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
        // `[hardened] enabled = false` is retired and ignored, but only a VTA
        // start converts the plaintext store it left; reading one through
        // encrypted handles would fail on every row.
        if let Some(refusal) =
            crate::config_migrate::unconverted_store_refusal(config, &store).await
        {
            return Err(refusal.into());
        }
        // Read the store in the form the server left it (hidden keys once it
        // has moved) and seal it under the key, as the daemon does.
        if let Some(key) = enc_key {
            vta_support::store_format::seal(&store, key)
                .await
                .map_err(|e| format!("failed to read the store's format: {e}"))?;
        }
        Ok(Self::from_store(store, None)?)
    }

    /// Construct a `CliStore` from an already-open `Store`, sealing it under
    /// `enc_key` when one is given (pre-loaded with
    /// [`load_storage_key_for_cli`]). Use this when the store open needs a
    /// custom error handler (e.g. `status.rs`, which returns early if the
    /// daemon is running). The caller applies the store's format first
    /// (`vta_support::store_format::apply`), as [`Self::open`] does; a store
    /// the caller has already sealed takes `None`.
    ///
    /// The key is held by the store from here: keyspaces opened through the
    /// `Deref` come out encrypted, and the `CliStore` keeps no copy.
    pub fn from_store(
        store: crate::store::Store,
        enc_key: Option<[u8; 32]>,
    ) -> Result<Self, vti_common::error::AppError> {
        if let Some(key) = enc_key {
            store.seal(key, vta_keyspaces::UNENCRYPTED)?;
        }
        Ok(Self {
            store,
            audit: std::sync::OnceLock::new(),
        })
    }

    /// The sink break-glass rows go through: the chained sink, as the daemon
    /// writes, so a row made offline is as tamper-evident as one made online
    /// (VTI-AUD-004). The offline CLI holds the store exclusively, so this is
    /// the only writer of the chain while it runs.
    pub fn audit_sink(&self) -> Result<vta_audit::SharedAuditSink, vti_common::error::AppError> {
        if let Some(sink) = self.audit.get() {
            return Ok(sink.clone());
        }
        let sink = vta_audit::shared_chained_sink(
            self.keyspace(crate::keyspaces::AUDIT)?,
            self.keyspace(crate::keyspaces::AUDIT_KEY)?,
        );
        Ok(self.audit.get_or_init(|| sink).clone())
    }

    /// Write rows through `sink` from here on.
    #[cfg(any(test, feature = "test-support"))]
    pub fn record_through(&mut self, sink: vta_audit::SharedAuditSink) {
        self.audit = std::sync::OnceLock::from(sink);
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

    /// [`audit_break_glass`](Self::audit_break_glass) with a detail — what was
    /// decided and why — for a write whose row must say more than its action.
    pub async fn audit_break_glass_with_detail(
        &self,
        action: &str,
        resource: &str,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        vta_audit::record_with_detail(
            &self.audit_sink()?,
            action,
            BREAK_GLASS_ACTOR,
            Some(resource),
            "committing",
            Some(BREAK_GLASS_CHANNEL),
            None,
            Some(detail),
        )
        .await?;
        Ok(())
    }

    /// Refuse an ACL entry for `subject` when its key is a DID document's key
    /// this VTA holds (VTI-KEY-021), as every online path does. Break-glass
    /// authority does not change what a key is for: the refusal is audited
    /// and the error names the fix.
    pub async fn refuse_a_did_documents_key(
        &self,
        subject: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let keys_ks = self.keyspace(crate::keyspaces::KEYS)?;
        let refused = crate::operations::acl_subject::refuse_a_did_documents_key(
            &keys_ks,
            &self.audit_sink()?,
            BREAK_GLASS_ACTOR,
            subject,
            BREAK_GLASS_CHANNEL,
        )
        .await;
        if let Err(e) = refused {
            // Keep the refusal's row even though nothing else is written.
            if let Err(persist) = self.persist().await {
                tracing::warn!(error = %persist, "could not persist the refusal's audit row");
            }
            return Err(e.to_string().into());
        }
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
        (CliStore::from_store(store, enc_key).unwrap(), dir)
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
            .unsealed_keyspace(KS_TEST)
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
            .unsealed_keyspace(KS_SECRETS)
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
            let cs = CliStore::from_store(store, Some(enc_key)).unwrap();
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
            let cs = CliStore::from_store(store, Some(enc_key)).unwrap();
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
            let cs = CliStore::from_store(store, Some([0x11u8; 32])).unwrap();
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
            let cs = CliStore::from_store(store, Some([0x22u8; 32])).unwrap();
            let result = cs.keyspace(KS_DATA).unwrap().get_raw("row").await;
            assert!(result.is_err(), "wrong key must fail AAD authentication");
        }
    }

    /// `from_store` seals the store under the key it is given, and only then.
    #[test]
    fn from_store_seals_only_with_a_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = crate::store::Store::open(&config)
            .expect("open")
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);

        let cs_none = CliStore::from_store(store.restarted(), None).unwrap();
        assert!(!cs_none.is_sealed());
        let cs_some = CliStore::from_store(store, Some([0x55u8; 32])).unwrap();
        assert!(cs_some.is_sealed());
    }

    /// `Deref` to `Store` — `cs.persist()` works without going through `.store`.
    #[tokio::test]
    async fn cli_store_deref_persist() {
        let (cs, _dir) = temp_cli_store(None);
        cs.persist().await.expect("persist via Deref must work");
    }
}
