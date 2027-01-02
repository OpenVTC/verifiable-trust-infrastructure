//! The service side of a portable restore: which kind of deployment this VTA
//! is, how it adopts a restored seed, applying a staged restore at boot, and
//! the reboot that gets from one to the other.
//!
//! The mechanism lives in `vta-backup` and `vta_support::restore_stage`; this
//! module is the glue that knows about `AppState`, the enclave's KMS and
//! anti-rollback counter, and the two binaries' boot sequences. Design note:
//! `docs/05-design-notes/backup-restore-portability.md`.

use std::sync::atomic::{AtomicBool, Ordering};

use tracing::info;

use vta_backup::restore::{PendingRestore, RestoreProvenance};
use vta_backup::{
    BackupTarget, BeforeCommit, PreparedCommit, RestoreCommitter, RestoredSecrets,
    SeedStoreCommitter,
};
use vta_sdk::protocols::backup_management::types::BackupEnvironment;
use vti_common::error::AppError;
use vti_common::store::{KeyPurpose, KeyspaceHandle, Store};

use crate::config::AppConfig;
use crate::server::AppState;

/// The kind of deployment a running VTA is, as a backup names it.
///
/// An enclave is the one with a TEE context; a hardened VTA is the one whose
/// store is encrypted without one. Nothing else encrypts the store.
#[must_use]
pub fn environment_of(storage_key: Option<[u8; 32]>, in_enclave: bool) -> BackupEnvironment {
    match (in_enclave, storage_key) {
        (true, Some(_)) => BackupEnvironment::Tee,
        (_, Some(_)) => BackupEnvironment::Hardened,
        (_, None) => BackupEnvironment::Plain,
    }
}

/// The key the persona correlation index is blinded under: derived by the
/// store from its storage key for that one purpose
/// ([`KeyPurpose::PersonaCorrelation`]), over an all-zero key on a plain
/// store, so the compromise of one does not hand over the other.
#[must_use]
pub fn persona_correlation_key(store: &Store) -> [u8; 32] {
    match store.derived_key(KeyPurpose::PersonaCorrelation) {
        Some(key) => *key,
        None => {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"vta-persona/correlation-index/v1");
            h.update([0u8; 32]);
            h.finalize().into()
        }
    }
}

// ── Boot ────────────────────────────────────────────────────────────────

/// Apply a committed restore, if one is staged. **Every binary calls this as
/// soon as it knows its seed and storage key, before anything else reads the
/// store** — `vta` after deriving the hardened key (and before loading the JWT
/// key from the store), `vta-enclave` after the KMS bootstrap (and before the
/// stored identity is reconciled).
///
/// Returns the provenance of the restore it applied, if any. An error leaves the
/// stage in place, so the next boot tries again; it is never swallowed, because
/// the store is part-way through being replaced.
pub async fn apply_pending_restore(
    store: &Store,
    storage_key: Option<[u8; 32]>,
    environment: BackupEnvironment,
    seed: &[u8],
    config: &mut AppConfig,
) -> Result<Option<RestoreProvenance>, AppError> {
    // The stage was written by a server reading the store's current form:
    // read it, and restore into it, in that form (hidden keys once moved).
    if let Some(key) = storage_key {
        vta_support::store_format::apply(store).await?;
        // The store holds the key from here: the restore, and everything the
        // boot opens after it, gets encrypted handles without it.
        store.seal(key, crate::hardened_bootstrap::MIGRATION_EXCLUDED_KEYSPACES)?;
    }
    let target = BackupTarget { store, environment };
    let ready = match vta_backup::restore::load_pending(&target, seed).await? {
        PendingRestore::None | PendingRestore::Discarded { .. } => return Ok(None),
        PendingRestore::Ready(ready) => ready,
    };
    // Hard-deleted HCP entries: carry their ids across the wipe, so a backup
    // taken before a hard delete cannot bring the entry back (HCP 5.4.2).
    #[cfg(feature = "hcp")]
    crate::operations::hcp::carry_erased_across_restore(
        |name| target.keyspace(name),
        &target.bootstrap()?,
    )
    .await?;
    let applied = ready.apply(&target, config).await?;
    // Derived indexes, rebuilt before the stage is dropped: a crash here must
    // re-run the restore rather than leave the indexes empty for good.
    vta_persona::PersonaStore::new(
        target.keyspace(crate::keyspaces::PERSONA)?,
        persona_correlation_key(store),
    )
    .rebuild_blinded_indexes()
    .await?;
    // External-account secrets are not in a backup: a restored account must
    // not still show the fingerprint of one, and waits for setup again.
    vta_external::store::forget_secrets_after_restore(
        &target.keyspace(crate::keyspaces::EXTERNAL_ACCOUNTS)?,
        &target.keyspace(crate::keyspaces::EXTERNAL_SECRETS)?,
    )
    .await?;
    // The HCP read index is never backed up: rebuild it from the restored
    // audit chain (docs/05-design-notes/hcp.md §7, §10).
    #[cfg(feature = "hcp")]
    crate::operations::hcp::rebuild_index_after_restore(|name| target.keyspace(name)).await?;
    // A restored grant is never live: end them all, so a revocation made after
    // the backup was taken survives the restore (hcp.md §10).
    #[cfg(feature = "hcp")]
    crate::operations::hcp::end_grants_after_restore(|name| target.keyspace(name)).await?;
    // A hard delete made after the backup was taken stays made.
    #[cfg(feature = "hcp")]
    crate::operations::hcp::erase_entries_after_restore(
        |name| target.keyspace(name),
        &target.bootstrap()?,
    )
    .await?;
    ready.finish(&target).await?;
    #[cfg(feature = "hcp")]
    crate::operations::hcp::clear_erased_carry(&target.bootstrap()?).await?;
    info!(
        restore_id = %applied.provenance.restore_id,
        source_did = applied.provenance.source_did.as_deref().unwrap_or("unknown"),
        source_environment = ?applied.provenance.source_environment,
        target_environment = %applied.provenance.target_environment,
        "this VTA's state now derives from a restore"
    );
    Ok(Some(applied.provenance))
}

/// Write the restore to the audit trail, once, on the first boot that has an
/// audit sink. VTI-VTA-051: a restore MUST be recorded in the audit trail. It
/// cannot be recorded by the restore itself — the trail is part of the state
/// the restore replaced.
pub async fn audit_restore_once(state: &AppState) -> Result<(), AppError> {
    let access = state.backup_access();
    let target = access.target();
    let Some(p) = vta_backup::restore::read_provenance(&target).await? else {
        return Ok(());
    };
    if p.audited {
        return Ok(());
    }
    let detail = format!(
        "restore={} source={} source_env={} target_env={} staged_at={}{}{}{}",
        p.restore_id,
        p.source_did.as_deref().unwrap_or("unknown"),
        p.source_environment
            .map_or_else(|| "unknown".to_string(), |e| e.to_string()),
        p.target_environment,
        crate::clock::rfc3339_offset(p.staged_at),
        if p.internal_keys_lost.is_empty() {
            String::new()
        } else {
            format!(" internal_keys_lost={}", p.internal_keys_lost.join(","))
        },
        if p.hosted_dids_detached.is_empty() {
            String::new()
        } else {
            format!(" hosted_dids_detached={}", p.hosted_dids_detached.join(","))
        },
        if p.damaged_rows.is_empty() {
            String::new()
        } else {
            format!(" damaged_rows={}", p.damaged_rows.join(","))
        },
    );
    crate::audit::record_with_detail(
        &state.audit_sink,
        "backup.restore.applied",
        &p.staged_by,
        p.source_did.as_deref(),
        "success",
        None,
        None,
        Some(&detail),
    )
    .await?;
    vta_backup::restore::mark_provenance_audited(&target).await
}

// ── Reboot ──────────────────────────────────────────────────────────────

static REBOOT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Ask the running server to stop so the binary boots again from the top — the
/// only way a committed restore takes effect. A soft restart is not enough: it
/// keeps the storage key the process started with, and a restore may have
/// changed it.
///
/// The caller marks its outcome `with_restart()`, which stops the current
/// generation once the reply has been sent; this flag turns that stop into an
/// exit.
pub fn request_reboot() {
    REBOOT_REQUESTED.store(true, Ordering::SeqCst);
}

/// Whether [`request_reboot`] was called. The server's run loop returns instead
/// of soft-restarting, and the binary then calls [`reexec`].
#[must_use]
pub fn reboot_requested() -> bool {
    REBOOT_REQUESTED.load(Ordering::SeqCst)
}

/// Whether a restore is staged, committed or not. One whose import failed keeps
/// other imports out until a boot applies or discards it, so a restart that finds
/// one has to be a boot.
pub(crate) async fn stage_is_there(store: &Store) -> bool {
    let header = async {
        let bootstrap = store.keyspace(crate::keyspaces::BOOTSTRAP)?;
        vta_support::restore_stage::read_stage_header(&bootstrap).await
    };
    match header.await {
        Ok(stage) => stage.is_some(),
        Err(e) => {
            tracing::warn!(error = %e, "whether a restore is staged could not be read");
            false
        }
    }
}

/// Replace this process with a fresh copy of itself, same arguments and
/// environment. A fresh process is the point: every piece of state derived from
/// the old seed — keyspace handles, the integrity sealer, caches — goes with
/// the old image, and the boot applies the staged restore before any of it is
/// rebuilt. The PID is kept, so a supervisor sees no exit; in an enclave, which
/// nothing restarts, it is the only way to boot again at all.
pub fn reexec() -> ! {
    let exe = std::env::current_exe();
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    if let Ok(exe) = &exe {
        use std::os::unix::process::CommandExt;
        info!("re-executing to apply the committed restore");
        let err = std::process::Command::new(exe).args(&args).exec();
        tracing::error!("re-exec failed: {err}");
    }
    // Not unix, or exec failed: exit so a supervisor restarts us. The restore
    // is committed and applies on whatever boot comes next.
    tracing::error!(
        "the VTA could not restart itself; start it again to apply the committed restore"
    );
    let _ = exe;
    std::process::exit(75)
}

// ── Committing an import ────────────────────────────────────────────────

/// What a backup or restore needs from a running VTA, whichever transport's
/// state the request arrived on.
pub struct BackupAccess<'a> {
    /// The running VTA's store, sealed under its storage key unless plain.
    pub store: &'a Store,
    pub in_enclave: bool,
    pub seed_store: &'a dyn crate::keys::seed_store::SeedStore,
    pub config: &'a tokio::sync::RwLock<AppConfig>,
}

impl<'a> BackupAccess<'a> {
    /// The store as a backup sees it: every keyspace, this deployment's at-rest
    /// key, and which kind of deployment it is.
    pub fn target(&self) -> BackupTarget<'a> {
        BackupTarget {
            store: self.store,
            environment: environment_of(self.store.is_sealed().then_some([0; 32]), self.in_enclave),
        }
    }

    /// The committer for the deployment this is.
    pub async fn committer(&self) -> ServiceCommitter<'a> {
        #[cfg(feature = "tee")]
        if self.in_enclave {
            let config = self.config.read().await;
            if let Some(kms) = config.tee.kms.clone() {
                let running_jwt = config
                    .auth
                    .jwt_signing_key
                    .as_deref()
                    .and_then(|b64| {
                        use base64::Engine;
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(b64)
                            .ok()
                    })
                    .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
                return ServiceCommitter::Enclave(Box::new(EnclaveCommitter {
                    kms,
                    store: self.store.clone(),
                    running_did: config.vta_did.clone(),
                    running_jwt,
                }));
            }
        }
        ServiceCommitter::SeedStore(SeedStoreCommitter {
            seed_store: self.seed_store,
        })
    }
}

/// How the running deployment adopts a restored seed.
pub enum ServiceCommitter<'a> {
    SeedStore(SeedStoreCommitter<'a>),
    #[cfg(feature = "tee")]
    Enclave(Box<EnclaveCommitter>),
}

#[async_trait::async_trait]
impl RestoreCommitter for ServiceCommitter<'_> {
    async fn before_commit(
        &self,
        bootstrap: &KeyspaceHandle,
        seed: &[u8],
    ) -> Result<BeforeCommit, AppError> {
        match self {
            Self::SeedStore(c) => c.before_commit(bootstrap, seed).await,
            #[cfg(feature = "tee")]
            Self::Enclave(c) => c.before_commit(bootstrap, seed).await,
        }
    }
    async fn prepare(&self, secrets: &RestoredSecrets<'_>) -> Result<PreparedCommit, AppError> {
        match self {
            Self::SeedStore(c) => c.prepare(secrets).await,
            #[cfg(feature = "tee")]
            Self::Enclave(c) => c.prepare(secrets).await,
        }
    }
    async fn commit(
        &self,
        secrets: &RestoredSecrets<'_>,
        prepared: PreparedCommit,
    ) -> Result<(), AppError> {
        match self {
            Self::SeedStore(c) => c.commit(secrets, prepared).await,
            #[cfg(feature = "tee")]
            Self::Enclave(c) => c.commit(secrets, prepared).await,
        }
    }
    async fn abort(&self) {
        match self {
            Self::SeedStore(c) => c.abort().await,
            #[cfg(feature = "tee")]
            Self::Enclave(c) => c.abort().await,
        }
    }
}

/// How an enclave adopts a restored seed: sealed under attested KMS as one
/// row, with the anti-rollback counter for the restored identity reserved.
#[cfg(feature = "tee")]
pub struct EnclaveCommitter {
    kms: crate::config::TeeKmsConfig,
    store: Store,
    running_did: Option<String>,
    running_jwt: Option<[u8; 32]>,
}

#[cfg(feature = "tee")]
impl EnclaveCommitter {
    /// Reserve the anti-rollback version the restored boot must find. For the
    /// identity this enclave already runs as, that is the live sealer's final
    /// seal; for another identity, its counter is moved on by one (or created)
    /// here. Either way a later replay of this staged restore finds the counter
    /// somewhere else and is refused.
    async fn reserve_anchor(
        &self,
        did: &str,
        live: Option<(u64, bool)>,
    ) -> Result<Option<vta_support::restore_stage::AnchorBinding>, AppError> {
        if self.kms.anchor.is_none() {
            return Ok(None);
        }
        if self.running_did.as_deref() == Some(did)
            && let Some((version, true)) = live
        {
            return Ok(Some(vta_support::restore_stage::AnchorBinding {
                did: did.to_owned(),
                version,
            }));
        }
        let Some(counter) = build_anchor_counter(&self.kms, Some(did)).await? else {
            return Ok(None);
        };
        let version = match counter.read().await? {
            None => {
                counter.init(0, [0u8; 32]).await?;
                0
            }
            Some(n) => {
                counter.set(n, n + 1, [0u8; 32]).await?;
                n + 1
            }
        };
        Ok(Some(vta_support::restore_stage::AnchorBinding {
            did: did.to_owned(),
            version,
        }))
    }
}

#[cfg(feature = "tee")]
#[async_trait::async_trait]
impl RestoreCommitter for EnclaveCommitter {
    /// The committed row and its stage take effect only together: a boot that
    /// finds one without the other starts as the enclave was.
    async fn before_commit(
        &self,
        bootstrap: &KeyspaceHandle,
        _seed: &[u8],
    ) -> Result<BeforeCommit, AppError> {
        use vta_support::restore_stage::{TEE_RESTORED_SECRETS_KEY, read_stage_header};
        if let Some(stage) = read_stage_header(bootstrap).await?
            && bootstrap.get_raw(TEE_RESTORED_SECRETS_KEY).await?.is_some()
        {
            return Ok(BeforeCommit::Waiting {
                restore_id: stage.restore_id,
            });
        }
        Ok(BeforeCommit::StageCanGo)
    }

    async fn prepare(&self, secrets: &RestoredSecrets<'_>) -> Result<PreparedCommit, AppError> {
        let jwt = secrets.jwt_key.or(self.running_jwt).ok_or_else(|| {
            AppError::Internal(
                "neither the backup nor this enclave has a JWT signing key to seal".into(),
            )
        })?;
        let row =
            crate::tee::kms_bootstrap::seal_restored_secrets(&self.kms, secrets.seed, &jwt).await?;
        // From here the running enclave refuses covered mutations: one landing
        // before the reboot would move the counter off the reservation.
        let live = vti_common::integrity::seal_and_freeze_for_restore().await?;
        let anchor = match secrets.vta_did {
            Some(did) => match self.reserve_anchor(did, live).await {
                Ok(anchor) => anchor,
                Err(e) => {
                    vti_common::integrity::thaw_after_aborted_restore();
                    return Err(e);
                }
            },
            None => None,
        };
        Ok(PreparedCommit {
            tee_secrets_row: Some(row),
            anchor,
        })
    }

    async fn commit(
        &self,
        _secrets: &RestoredSecrets<'_>,
        prepared: PreparedCommit,
    ) -> Result<(), AppError> {
        let row = prepared
            .tee_secrets_row
            .ok_or_else(|| AppError::Internal("enclave commit without a sealed row".into()))?;
        let bootstrap = self.store.keyspace(crate::keyspaces::BOOTSTRAP)?;
        bootstrap
            .insert_raw(vta_support::restore_stage::TEE_RESTORED_SECRETS_KEY, row)
            .await?;
        bootstrap.persist().await
    }

    async fn abort(&self) {
        vti_common::integrity::thaw_after_aborted_restore();
    }
}

/// The external anti-rollback counter for `vta_did`, when `[tee.kms.anchor]` is
/// configured (P0.2b), written with the attestation-gated writer credential
/// when one is sealed (P0.2c). `None` when no anchor is configured, or when
/// there is no identity to key it on.
#[cfg(feature = "tee")]
pub async fn build_anchor_counter(
    kms: &crate::config::TeeKmsConfig,
    vta_did: Option<&str>,
) -> Result<Option<std::sync::Arc<dyn vti_common::integrity::AnchorCounter>>, AppError> {
    use base64::Engine;

    let (Some(anchor_cfg), Some(vta_did)) = (kms.anchor.as_ref(), vta_did) else {
        if kms.anchor.is_some() {
            tracing::warn!(
                "tee.kms.anchor is configured but vta_did is unset — booting \
                 manifest-only (P0.2a); the external rollback counter is disabled"
            );
        }
        return Ok(None);
    };
    // P0.2c: if a sealed writer credential is configured, unseal it through the
    // attestation-gated KMS Decrypt so the counter is written with the
    // `vta-anchor-writer` principal (which the instance role is IAM-denied)
    // rather than the instance role a root-on-parent attacker shares. A
    // configured-but-unsealable credential is fatal — falling back to the
    // instance role would silently downgrade to P0.2b.
    let writer = match anchor_cfg.writer_credential_ciphertext.as_ref() {
        Some(b64) => {
            let ct = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| {
                    AppError::Config(format!(
                        "tee.kms.anchor.writer_credential_ciphertext is not valid base64: {e}"
                    ))
                })?;
            let pt = crate::tee::kms_bootstrap::attested_decrypt(kms, &ct).await?;
            let creds: crate::tee::anchor::WriterCredentials = serde_json::from_slice(&pt)
                .map_err(|e| {
                    AppError::Config(format!(
                        "anchor writer credential did not decrypt to \
                         {{access_key_id, secret_access_key}}: {e}"
                    ))
                })?;
            info!("anchor writer credential unsealed (attestation-gated, P0.2c)");
            Some(creds)
        }
        None => None,
    };
    Ok(Some(std::sync::Arc::new(
        crate::tee::anchor::DynamoAnchorCounter::new(
            &kms.region,
            anchor_cfg.table_name.clone(),
            vta_did.to_owned(),
            writer,
        )
        .await,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A restart sees a staged restore, whichever way its import ended.
    #[tokio::test]
    async fn a_staged_restore_is_seen() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap();
        assert!(!stage_is_there(&store).await);
        let header = vta_support::restore_stage::StageHeader {
            restore_id: "of-a-failed-import".into(),
            chunks: 1,
            nonce: String::new(),
        };
        let row = serde_json::to_vec(&header).unwrap();
        let bootstrap = store.keyspace(crate::keyspaces::BOOTSTRAP).unwrap();
        bootstrap
            .insert_raw(vta_support::restore_stage::STAGE_HEADER_KEY, row)
            .await
            .unwrap();
        assert!(stage_is_there(&store).await);
    }

    #[test]
    fn the_environment_follows_the_storage_key_and_the_enclave() {
        assert_eq!(environment_of(None, false), BackupEnvironment::Plain);
        assert_eq!(
            environment_of(Some([1; 32]), false),
            BackupEnvironment::Hardened
        );
        assert_eq!(environment_of(Some([1; 32]), true), BackupEnvironment::Tee);
    }

    /// `vta-backup` writes an enclave's identity rows under these names without
    /// depending on `vta-tee`; the enclave reads them under its own constants.
    #[cfg(feature = "tee")]
    #[test]
    fn restore_row_names_match_the_enclave_s() {
        assert_eq!(
            vta_backup::restore::TEE_VTA_DID_KEY,
            crate::tee::did_autogen::VTA_DID_STORE_KEY
        );
        assert_eq!(
            vta_backup::restore::TEE_DID_LOG_KEY,
            crate::tee::did_autogen::DID_LOG_STORE_KEY
        );
        assert_eq!(
            vta_backup::restore::TEE_CARVEOUT_CLOSED_KEY,
            crate::tee::admin_bootstrap::BOOTSTRAP_CARVEOUT_CLOSED_KEY
        );
    }

    /// An enclave's failed import takes its stage with it, whatever seed it
    /// carried: the committed row counts only beside one. Both together are a
    /// restore that waits for its boot.
    #[cfg(feature = "tee")]
    #[tokio::test]
    async fn an_enclave_s_commit_counts_only_beside_its_stage() {
        use vta_support::restore_stage::{STAGE_HEADER_KEY, StageHeader};
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let bootstrap = store.keyspace(crate::keyspaces::BOOTSTRAP).unwrap();
        let committer = EnclaveCommitter {
            kms: serde_json::from_value(serde_json::json!({ "region": "r", "key_arn": "k" }))
                .unwrap(),
            store: store.clone(),
            running_did: None,
            running_jwt: None,
        };
        let seed = [1; 32];
        let stands = async || committer.before_commit(&bootstrap, &seed).await.unwrap();
        assert_eq!(stands().await, BeforeCommit::StageCanGo);

        let secrets = RestoredSecrets {
            seed: &seed,
            jwt_key: None,
            vta_did: None,
        };
        let prepared = PreparedCommit {
            tee_secrets_row: Some(b"sealed".to_vec()),
            anchor: None,
        };
        committer.commit(&secrets, prepared).await.unwrap();
        assert_eq!(stands().await, BeforeCommit::StageCanGo);

        let header = StageHeader {
            restore_id: "r-1".into(),
            chunks: 1,
            nonce: String::new(),
        };
        bootstrap
            .insert_raw(STAGE_HEADER_KEY, serde_json::to_vec(&header).unwrap())
            .await
            .unwrap();
        let restore_id = "r-1".into();
        assert_eq!(stands().await, BeforeCommit::Waiting { restore_id });
    }

    /// The boot glue end to end: a plain VTA's backup restored into a hardened
    /// one lands under the restored seed's storage key, the identity is saved,
    /// and the persona correlation index — keyed from the storage key, so never
    /// carried — works again once the restore has run.
    #[tokio::test]
    async fn a_restore_applied_at_boot_rebuilds_what_it_does_not_carry() {
        use vta_persona::model::{Provenance, ValueType};

        let open = || {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&vti_common::config::StoreConfig {
                data_dir: dir.path().into(),
            })
            .unwrap()
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            (dir, store)
        };
        let source_seed = [0x11u8; 32];
        let (_sd, source) = open();

        // The source: a plain VTA whose holder has the same phone number on
        // two attributes — reuse the correlation index exists to see.
        let persona = vta_persona::PersonaStore::new(
            source.keyspace(crate::keyspaces::PERSONA).unwrap(),
            persona_correlation_key(&source),
        );
        let phone = |v: &str| {
            vta_persona::store::new_attribute(
                "phone.mobile",
                ValueType::String,
                serde_json::json!(v),
                Provenance::SelfAsserted,
            )
        };
        let a = phone("+61 400");
        persona.put(a.clone(), None).await.unwrap();
        persona.put(phone("+61 400"), None).await.unwrap();

        let mut source_config: AppConfig = toml::from_str("").unwrap();
        source_config.vta_did = Some("did:example:restored".into());
        let seed_store = vta_backup_test_seed(&source_seed);
        let envelope = vta_backup::ops::export_backup(
            &BackupTarget {
                store: &source,
                environment: BackupEnvironment::Plain,
            },
            &seed_store,
            &source_config,
            &crate::test_support::super_admin_claims(),
            "restore-glue-password",
            false,
        )
        .await
        .unwrap();
        let payload = vta_backup::ops::decrypt_backup(&envelope, "restore-glue-password").unwrap();

        // The target: a hardened VTA on a seed of its own.
        let (td, target) = open();
        let target_seed_store = vta_backup_test_seed(&[0x22u8; 32]);
        let key_for = |seed: &[u8]| *crate::hardened_bootstrap::derive_storage_key(seed, "salt");
        // The running VTA's view of the store: sealed under its own key. The
        // boot below sees the same database afresh, as a restarted process.
        let running = target.restarted();
        running
            .seal(
                key_for(&[0x22u8; 32]),
                crate::hardened_bootstrap::MIGRATION_EXCLUDED_KEYSPACES,
            )
            .unwrap();
        let before = BackupTarget {
            store: &running,
            environment: BackupEnvironment::Hardened,
        };
        let mut config: AppConfig = toml::from_str("").unwrap();
        config.config_path = td.path().join("config.toml");
        let config_lock = tokio::sync::RwLock::new(config);
        vta_backup::ops::stage_import(
            payload,
            vta_backup::ops::StageRequest {
                target: &before,
                config: &config_lock,
                committer: &SeedStoreCommitter {
                    seed_store: &target_seed_store,
                },
                auth: &crate::test_support::super_admin_claims(),
                replace_identity: false,
                move_identity: false,
            },
        )
        .await
        .unwrap();

        // Boot.
        let seed = crate::keys::seed_store::SeedStore::get(&target_seed_store)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(seed, source_seed, "the commit adopted the restored seed");
        let key = key_for(&seed);
        let storage_key = Some(key);
        let mut config = config_lock.into_inner();
        let provenance = apply_pending_restore(
            &target,
            storage_key,
            BackupEnvironment::Hardened,
            &seed,
            &mut config,
        )
        .await
        .unwrap()
        .expect("a committed restore is applied");
        assert_eq!(
            provenance.source_did.as_deref(),
            Some("did:example:restored")
        );

        assert!(
            target.is_sealed(),
            "the boot sealed the store under {key:?}"
        );
        let restored = vta_persona::PersonaStore::new(
            target.keyspace(crate::keyspaces::PERSONA).unwrap(),
            persona_correlation_key(&target),
        );
        assert_eq!(
            restored
                .correlation_count(&serde_json::json!("+61 400"), &a.attribute_id)
                .await
                .unwrap(),
            1,
            "the correlation index is rebuilt under the target's key"
        );
        let saved = std::fs::read_to_string(td.path().join("config.toml")).unwrap();
        assert!(
            saved.contains("did:example:restored"),
            "the restored identity survives a process restart"
        );
        // Applied once: the next boot finds nothing to do.
        assert!(
            apply_pending_restore(
                &target,
                storage_key,
                BackupEnvironment::Hardened,
                &seed,
                &mut config
            )
            .await
            .unwrap()
            .is_none()
        );
    }

    /// A seed store that keeps what it is given, as a real one does.
    fn vta_backup_test_seed(seed: &[u8]) -> MemSeed {
        MemSeed(std::sync::Mutex::new(seed.to_vec()))
    }

    struct MemSeed(std::sync::Mutex<Vec<u8>>);

    impl crate::keys::seed_store::SeedStore for MemSeed {
        fn get(
            &self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Option<Vec<u8>>, AppError>> + Send + '_>,
        > {
            let v = self.0.lock().unwrap().clone();
            Box::pin(async move { Ok(Some(v)) })
        }
        fn set(
            &self,
            seed: &[u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + '_>>
        {
            *self.0.lock().unwrap() = seed.to_vec();
            Box::pin(async { Ok(()) })
        }
    }

    /// A memory item's recorded writer — on a live version and on a tombstone —
    /// survives a backup and restore (hcp-memory-one-store §9 phase 1).
    #[tokio::test]
    async fn a_restore_keeps_each_memory_item_s_writer() {
        use crate::operations::{app_state, memory};

        let open = || {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&vti_common::config::StoreConfig {
                data_dir: dir.path().into(),
            })
            .unwrap()
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            (dir, store)
        };
        let seed = [0x44u8; 32];
        let (_sd, source) = open();
        let mem = source.keyspace(crate::keyspaces::MEMORY).unwrap();
        let locks = Default::default();
        memory::put_by(&mem, &locks, "ctx", "kept", "v", None, "did:key:zAgent")
            .await
            .unwrap();
        memory::put_by(&mem, &locks, "ctx", "gone", "v", None, "did:key:zAgent")
            .await
            .unwrap();
        memory::delete_by(&mem, &locks, "ctx", "gone", None, "did:key:zPerson")
            .await
            .unwrap();

        let mut config: AppConfig = toml::from_str("").unwrap();
        config.vta_did = Some("did:example:same".into());
        let seed_store = vta_backup_test_seed(&seed);
        let envelope = vta_backup::ops::export_backup(
            &BackupTarget {
                store: &source,
                environment: BackupEnvironment::Plain,
            },
            &seed_store,
            &config,
            &crate::test_support::super_admin_claims(),
            "restore-glue-password",
            false,
        )
        .await
        .unwrap();
        let payload = vta_backup::ops::decrypt_backup(&envelope, "restore-glue-password").unwrap();

        let (td, target) = open();
        let before = BackupTarget {
            store: &target,
            environment: BackupEnvironment::Plain,
        };
        config.config_path = td.path().join("config.toml");
        let config_lock = tokio::sync::RwLock::new(config);
        vta_backup::ops::stage_import(
            payload,
            vta_backup::ops::StageRequest {
                target: &before,
                config: &config_lock,
                committer: &SeedStoreCommitter {
                    seed_store: &seed_store,
                },
                auth: &crate::test_support::super_admin_claims(),
                replace_identity: false,
                move_identity: false,
            },
        )
        .await
        .unwrap();
        let mut config = config_lock.into_inner();
        apply_pending_restore(&target, None, BackupEnvironment::Plain, &seed, &mut config)
            .await
            .unwrap()
            .expect("a committed restore is applied");

        let restored = target.keyspace(crate::keyspaces::MEMORY).unwrap();
        let writer = |key: &'static str| {
            let ks = restored.clone();
            async move {
                app_state::stored_writer(&ks, "ctx", memory::NAMESPACE, key)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(writer("kept").await, Some(Some("did:key:zAgent".into())));
        assert_eq!(writer("gone").await, Some(Some("did:key:zPerson".into())));
    }

    fn external_account(id: &str, secret: bool) -> vta_external::model::AccountRecord {
        let now = crate::clock::now();
        vta_external::model::AccountRecord {
            id: id.into(),
            label: id.into(),
            context: "ctx".into(),
            settings: serde_json::json!({ "model": "s3-static-presign" }),
            state: vta_external::model::AccountState::Active,
            public_material: None,
            secret: secret.then(|| vta_external::model::SecretInfo {
                fingerprint: "zQmBeforeTheBackup".into(),
                set_at: now,
                seed_id: 0,
            }),
            bindings: Vec::new(),
            // As after a probe that cleared it: the restore must set it again.
            provider_setup_required: false,
            last_probe: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// External-account secrets are not in a backup, so a restored account
    /// reports its secret unset — no fingerprint — and waits for setup again.
    #[tokio::test]
    async fn a_restored_external_account_shows_no_secret_it_does_not_hold() {
        use vta_external::store;

        let open = || {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&vti_common::config::StoreConfig {
                data_dir: dir.path().into(),
            })
            .unwrap()
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            (dir, store)
        };
        let seed = [0x55u8; 32];
        let (_sd, source) = open();
        let accounts = source
            .keyspace(crate::keyspaces::EXTERNAL_ACCOUNTS)
            .unwrap();
        assert!(
            store::insert_new(&accounts, &external_account("with-secret", true))
                .await
                .unwrap()
        );
        assert!(
            store::insert_new(&accounts, &external_account("no-secret", false))
                .await
                .unwrap()
        );

        let mut config: AppConfig = toml::from_str("").unwrap();
        config.vta_did = Some("did:example:same".into());
        let seed_store = vta_backup_test_seed(&seed);
        let envelope = vta_backup::ops::export_backup(
            &BackupTarget {
                store: &source,
                environment: BackupEnvironment::Plain,
            },
            &seed_store,
            &config,
            &crate::test_support::super_admin_claims(),
            "restore-glue-password",
            false,
        )
        .await
        .unwrap();
        let payload = vta_backup::ops::decrypt_backup(&envelope, "restore-glue-password").unwrap();

        let (td, target) = open();
        config.config_path = td.path().join("config.toml");
        let config_lock = tokio::sync::RwLock::new(config);
        vta_backup::ops::stage_import(
            payload,
            vta_backup::ops::StageRequest {
                target: &BackupTarget {
                    store: &target,
                    environment: BackupEnvironment::Plain,
                },
                config: &config_lock,
                committer: &SeedStoreCommitter {
                    seed_store: &seed_store,
                },
                auth: &crate::test_support::super_admin_claims(),
                replace_identity: false,
                move_identity: false,
            },
        )
        .await
        .unwrap();
        let mut config = config_lock.into_inner();
        apply_pending_restore(&target, None, BackupEnvironment::Plain, &seed, &mut config)
            .await
            .unwrap()
            .expect("a committed restore is applied");

        let restored = target
            .keyspace(crate::keyspaces::EXTERNAL_ACCOUNTS)
            .unwrap();
        let rec = store::get(&restored, "ctx", "with-secret")
            .await
            .unwrap()
            .expect("the account itself is restored");
        assert!(rec.secret.is_none());
        assert!(rec.provider_setup_required);
        assert!(
            rec.to_wire(&[]).get("secret").is_none(),
            "a read shows no fingerprint"
        );
        let untouched = store::get(&restored, "ctx", "no-secret")
            .await
            .unwrap()
            .unwrap();
        assert!(
            !untouched.provider_setup_required,
            "an account with no secret recorded is left as it was"
        );
    }

    /// Only a secret that is no longer stored is forgotten.
    #[tokio::test]
    async fn an_external_secret_still_stored_is_kept() {
        use vta_external::store;

        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let accounts = st.keyspace(crate::keyspaces::EXTERNAL_ACCOUNTS).unwrap();
        let secrets = st.keyspace(crate::keyspaces::EXTERNAL_SECRETS).unwrap();
        let rec = external_account("held", true);
        store::insert_new(&accounts, &rec).await.unwrap();
        secrets
            .insert_raw("secret:external:ctx:held", b"wrapped".to_vec())
            .await
            .unwrap();

        assert_eq!(
            store::forget_secrets_after_restore(&accounts, &secrets)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            store::get(&accounts, "ctx", "held").await.unwrap(),
            Some(rec)
        );
    }

    #[test]
    fn restore_row_names_match_the_hardened_bootstrap_s() {
        assert_eq!(
            vta_backup::restore::HARDENED_JWT_KEY,
            crate::hardened_bootstrap::HARDENED_JWT_KEY
        );
    }

    /// HCP 5.4.2 through a real restore: an entry erased after the backup was
    /// taken stays erased once that backup is restored, and the carry the
    /// restore keeps in `bootstrap` is gone afterwards.
    #[cfg(feature = "hcp")]
    #[tokio::test]
    async fn a_restore_does_not_bring_back_an_entry_erased_after_the_backup() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let seed = [0x33u8; 32];
        let target = BackupTarget {
            store: &store,
            environment: BackupEnvironment::Plain,
        };
        let entries = store.keyspace(crate::keyspaces::HCP_ENTRIES).unwrap();
        entries
            .insert("entry:e-erased", &serde_json::json!({ "held": "before" }))
            .await
            .unwrap();
        entries
            .insert("entry:e-kept", &serde_json::json!({ "held": "before" }))
            .await
            .unwrap();

        // The backup holds both entries and no marker.
        let mut config: AppConfig = toml::from_str("").unwrap();
        config.vta_did = Some("did:example:same".into());
        let seed_store = vta_backup_test_seed(&seed);
        let envelope = vta_backup::ops::export_backup(
            &target,
            &seed_store,
            &config,
            &crate::test_support::super_admin_claims(),
            "restore-glue-password",
            false,
        )
        .await
        .unwrap();
        let payload = vta_backup::ops::decrypt_backup(&envelope, "restore-glue-password").unwrap();

        // After the backup: a hard delete leaves no row and its marker.
        entries.remove("entry:e-erased").await.unwrap();
        entries
            .insert("erased:e-erased", &crate::clock::now())
            .await
            .unwrap();

        config.config_path = dir.path().join("config.toml");
        let config_lock = tokio::sync::RwLock::new(config);
        vta_backup::ops::stage_import(
            payload,
            vta_backup::ops::StageRequest {
                target: &target,
                config: &config_lock,
                committer: &SeedStoreCommitter {
                    seed_store: &seed_store,
                },
                auth: &crate::test_support::super_admin_claims(),
                replace_identity: false,
                move_identity: false,
            },
        )
        .await
        .unwrap();
        let mut config = config_lock.into_inner();
        apply_pending_restore(&store, None, BackupEnvironment::Plain, &seed, &mut config)
            .await
            .unwrap()
            .expect("a committed restore is applied");

        assert!(
            entries.get_raw("entry:e-erased").await.unwrap().is_none(),
            "the backup's copy of the erased entry was dropped again"
        );
        assert!(entries.get_raw("erased:e-erased").await.unwrap().is_some());
        assert!(
            entries.get_raw("entry:e-kept").await.unwrap().is_some(),
            "an entry nobody erased is restored as it was"
        );
        assert!(
            target
                .bootstrap()
                .unwrap()
                .get_raw("hcp:erased-carry")
                .await
                .unwrap()
                .is_none(),
            "the carry goes with the finished restore"
        );
    }
}

#[cfg(test)]
mod audit_tests {
    use vta_sdk::protocols::backup_management::types::BackupEnvironment;

    /// The audit row of a restore names the rows that were damaged.
    #[tokio::test]
    async fn the_audit_row_of_a_restore_names_damaged_rows() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let provenance = vta_backup::restore::RestoreProvenance {
            restore_id: "restore-1".into(),
            applied_at: crate::clock::now(),
            staged_at: crate::clock::now(),
            staged_by: "did:key:z6MkStager".into(),
            source_did: None,
            source_environment: None,
            target_environment: BackupEnvironment::Plain,
            internal_keys_lost: vec![],
            hosted_dids_detached: vec![],
            moved: false,
            damaged_rows: vec!["`ties:key:broken` of the backup".into()],
            audited: false,
        };
        state
            .keys_ks
            .insert(vta_backup::restore::PROVENANCE_KEY, &provenance)
            .await
            .unwrap();
        super::audit_restore_once(&state).await.unwrap();
        let rows = state.audit_ks.prefix_iter_raw("").await.unwrap();
        assert!(rows.iter().any(|(_, row)| {
            let row = String::from_utf8_lossy(row);
            row.contains("backup.restore.applied")
                && row.contains("damaged_rows=`ties:key:broken` of the backup")
        }));
    }
}
