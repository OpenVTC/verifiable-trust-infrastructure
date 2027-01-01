use std::sync::Arc;

use tracing::info;

use crate::audit::{self, audit};
use vta_sdk::keys::KeyOrigin;
use vta_sdk::protocols::seed_management::{
    list::{ListSeedsResultBody, SeedInfo},
    rotate::{RotateSeedResultBody, SEED_ROTATION_REFUSED},
};

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::keys::KeyRecord;
use crate::keys::imported;
use crate::keys::seed_store::SeedStore;
use crate::keys::seeds::{self as seeds, get_active_seed_id, load_seed_bytes};
use crate::operations::key_custody::require_instance_authority;
use crate::server::AppState;
use crate::store::KeyspaceHandle;

/// List the seed generations (metadata only: never seed bytes).
///
/// **Instance-wide: super-admin only**, enforced here so every transport
/// shares one audited gate (FTL-29904). Seed state belongs to no context, so no
/// context-scoped authority covers it (VTI-ACL-022, VTI-ACL-092). The generation
/// history is itself sensitive: it discloses the operator's rotation cadence.
pub async fn list_seeds(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    audit: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<ListSeedsResultBody, AppError> {
    require_instance_authority(auth, "seed.list", audit, channel).await?;

    let active_id = get_active_seed_id(keys_ks)
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;
    let records = seeds::list_seed_records(keys_ks)
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;

    let seeds_info: Vec<SeedInfo> = records
        .into_iter()
        .map(|r| SeedInfo {
            id: r.id,
            status: if r.retired_at.is_some() {
                "retired".into()
            } else {
                "active".into()
            },
            created_at: r.created_at,
            retired_at: r.retired_at,
        })
        .collect();

    info!(channel, count = seeds_info.len(), active_id, "seeds listed");
    audit::record_best_effort(
        audit,
        "seed.list",
        &auth.did,
        Some("seed"),
        "success",
        Some(channel),
        None,
    )
    .await;

    Ok(ListSeedsResultBody {
        seeds: seeds_info,
        active_seed_id: active_id,
    })
}

/// Serialises seed rotation process-wide. Two concurrent rotations
/// would both read active generation N and both write N+1 — corrupting
/// the generation chain and racing `reencrypt_all` with mismatched
/// old/new seed pairs.
static ROTATE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Refuse to rotate the instance-wide BIP-32 master seed, before anything is
/// read or written ([`SEED_ROTATION_REFUSED`]). Who may not rotate it at all is
/// told that, as before.
pub(crate) async fn rotate_seed_of(
    state: &AppState,
    auth: &AuthClaims,
    _mnemonic: Option<&str>,
    channel: &str,
) -> Result<RotateSeedResultBody, AppError> {
    require_instance_authority(auth, "seed.rotate", &state.audit_sink, channel).await?;
    super::subject_authority::require_authority_over_all(state, auth, "vta/seeds/rotate", channel)
        .await?;
    refuse_rotation(&state.audit_sink, auth, channel).await
}

/// [`rotate_seed_of`], for a caller that has the stores and not the state. It
/// refuses as that one does, and touches none of the stores.
#[allow(clippy::too_many_arguments)]
pub async fn rotate_seed(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    seed_store: &Arc<dyn SeedStore>,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    mnemonic: Option<&str>,
    channel: &str,
) -> Result<RotateSeedResultBody, AppError> {
    let _ = (keys_ks, imported_ks, seed_store, mnemonic);
    require_instance_authority(auth, "seed.rotate", audit, channel).await?;
    refuse_rotation(audit, auth, channel).await
}

/// The refusal, in the log and the audit trail.
async fn refuse_rotation(
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    channel: &str,
) -> Result<RotateSeedResultBody, AppError> {
    tracing::warn!(channel, actor = %auth.did, "a seed rotation was refused");
    audit::record_best_effort(
        audit,
        "seed.rotate",
        &auth.did,
        Some("seed"),
        "refused",
        Some(channel),
        None,
    )
    .await;
    Err(AppError::Conflict(SEED_ROTATION_REFUSED.into()))
}

/// Rotate the instance-wide BIP-32 master seed in the given stores, for a caller
/// `entitled` admits.
///
/// **No door reaches this** ([`rotate_seed_of`]): it does not encrypt the store
/// again, whose key is derived from the seed. It is kept, with its tests, for
/// the change that does.
///
/// **Instance-wide: super-admin only**, enforced here, before the rotation
/// lock and before any storage check, so a context-scoped caller is refused
/// by authorization on every deployment. It is not left to the TEE store's
/// `Conflict` (FTL-29904). Rotation re-encrypts every retired generation and
/// every imported key in the store, with no context filtering at any step.
///
/// The seed makes the keys of the whole VTA, its own among them, so the
/// caller's own stored entry must not be narrowed either, as for the seed's
/// release and a backup
/// ([`require_authority_over_all`](super::subject_authority::require_authority_over_all)).
/// No approval stands in for that. Asked again once this rotation's turn comes.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
async fn rotate_in<Asked: Future<Output = Result<(), AppError>>>(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    seed_store: &Arc<dyn SeedStore>,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    mnemonic: Option<&str>,
    channel: &str,
    entitled: impl Fn() -> Asked,
) -> Result<RotateSeedResultBody, AppError> {
    require_instance_authority(auth, "seed.rotate", audit, channel).await?;
    entitled().await?;
    let actor = auth.did.as_str();

    // Held across read-generation → archive → write-new → re-encrypt.
    let _rotation_guard = ROTATE_LOCK.lock().await;
    entitled().await?;

    // Refuse rotation on a seed store whose `set` does not survive a
    // restart (the TEE KMS store). Rotating would bump `active_seed_id`
    // to a generation whose bytes live only in enclave memory; the next
    // boot would restore the original seed and every key minted after
    // rotation would be permanently unrecoverable. Typed Conflict so the
    // CLI can render operator guidance rather than a generic 500.
    if !seed_store.set_persists_across_restart() {
        return Err(AppError::Conflict(
            "seed rotation is unavailable on this VTA: the active seed store does \
             not persist a rotated seed across a restart, so every key minted after \
             rotation would become unrecoverable on the next boot. TEE/KMS \
             deployments re-seed via a fresh enclave bootstrap, not in-place rotation."
                .into(),
        ));
    }

    let previous_id = get_active_seed_id(keys_ks)
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;

    // Load old seed for re-encryption of imported secrets
    let old_seed = load_seed_bytes(keys_ks, &**seed_store, Some(previous_id))
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;

    let new_id = seeds::rotate_seed(keys_ks, &**seed_store, mnemonic)
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;

    // Re-encrypt imported secrets with the new seed
    let new_seed = load_seed_bytes(keys_ks, &**seed_store, Some(new_id))
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;

    // Collect imported key records for AAD
    let raw = keys_ks.prefix_iter_raw("key:").await?;
    let imported_keys: Vec<(String, String)> = raw
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<KeyRecord>(&v).ok())
        .filter(|r| r.origin == KeyOrigin::Imported && r.status == vta_sdk::keys::KeyStatus::Active)
        .map(|r| (r.key_id, r.key_type.to_string()))
        .collect();

    // Also with no such key: a secret left under a key's old name goes along.
    let count =
        imported::reencrypt_all(imported_ks, keys_ks, &old_seed, &new_seed, &imported_keys).await?;
    if count > 0 {
        info!(
            channel,
            count, "re-encrypted imported secrets after seed rotation"
        );
    }

    info!(channel, previous_id, new_id, "seed rotated");
    audit!(
        "seed.rotate",
        actor = actor,
        resource = "seed",
        outcome = "success"
    );
    audit::record_best_effort(
        audit,
        "seed.rotate",
        actor,
        Some("seed"),
        "success",
        Some(channel),
        None,
    )
    .await;

    Ok(RotateSeedResultBody {
        previous_seed_id: previous_id,
        new_seed_id: new_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    use crate::keys::seed_store::SeedStore;
    use crate::keys::seeds::{SeedRecord, get_seed_record, save_seed_record};
    use crate::store::KeyspaceHandle;

    /// A mock seed store backed by a Mutex so `set` persists across calls.
    struct MockSeedStore(Mutex<Option<Vec<u8>>>);

    impl SeedStore for MockSeedStore {
        fn get(
            &self,
        ) -> Pin<
            Box<
                dyn std::future::Future<Output = Result<Option<Vec<u8>>, crate::error::AppError>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async { Ok(self.0.lock().await.clone()) })
        }
        fn set(
            &self,
            seed: &[u8],
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<(), crate::error::AppError>> + Send + '_>,
        > {
            let seed = seed.to_vec();
            Box::pin(async move {
                *self.0.lock().await = Some(seed);
                Ok(())
            })
        }
    }

    struct TestHarness {
        keys_ks: KeyspaceHandle,
        imported_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
        audit_ks: KeyspaceHandle,
        seed_store: Arc<dyn SeedStore>,
        _dir: tempfile::TempDir,
    }

    impl TestHarness {
        async fn new() -> Self {
            let dir = tempfile::tempdir().expect("temp dir");
            let store_config = StoreConfig {
                data_dir: dir.path().to_path_buf(),
            };
            let store = Store::open(&store_config).expect("open store");

            let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
            let imported_ks = store.keyspace(crate::keyspaces::IMPORTED_SECRETS).unwrap();
            let audit_ks = store.keyspace(crate::keyspaces::AUDIT).unwrap();
            let audit: vta_audit::SharedAuditSink =
                vta_audit::shared_keyspace_sink(audit_ks.clone());

            let initial_seed = vec![0xABu8; 32];
            let seed_store: Arc<dyn SeedStore> =
                Arc::new(MockSeedStore(Mutex::new(Some(initial_seed))));

            // Bootstrap: create a seed record for generation 0 so rotation works
            let now = chrono::Utc::now();
            save_seed_record(
                &keys_ks,
                &SeedRecord {
                    id: 0,
                    seed_hex: None,
                    seed_enc: None,
                    created_at: now,
                    retired_at: None,
                },
            )
            .await
            .expect("save initial seed record");

            Self {
                keys_ks,
                imported_ks,
                audit,
                audit_ks,
                seed_store,
                _dir: dir,
            }
        }
    }

    fn claims(did: &str, contexts: &[&str]) -> AuthClaims {
        AuthClaims {
            did: did.to_string(),
            role: vti_common::acl::Role::Admin,
            allowed_contexts: contexts.iter().map(|c| c.to_string()).collect(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        }
    }

    fn super_admin() -> AuthClaims {
        claims("did:key:z6MkTestAdmin", &[])
    }

    /// FTL-29904: `role: admin` scoped to one context.
    fn tenant_admin() -> AuthClaims {
        claims("did:key:z6MkTenantA", &["tenant-a"])
    }

    async fn audit_rows(
        audit_ks: &KeyspaceHandle,
    ) -> Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry> {
        audit_ks
            .prefix_iter_raw("log:")
            .await
            .expect("scan audit")
            .iter()
            .filter_map(|(_, v)| serde_json::from_slice(v).ok())
            .collect()
    }

    /// FTL-29904 / VTI-ACL-022: seed state is instance-wide, so a
    /// context-scoped admin is refused both seed operations by authorization.
    /// The refusal is audited (VTI-AUD-003), and rotation changes nothing.
    #[tokio::test]
    async fn ftl_29904_context_scoped_admin_cannot_list_or_rotate_the_seed() {
        let h = TestHarness::new().await;
        let tenant = tenant_admin();

        let list = list_seeds(&h.keys_ks, &tenant, &h.audit, "test").await;
        assert!(
            matches!(list, Err(AppError::Forbidden(_))),
            "list must be Forbidden, got {list:?}"
        );

        let before = seeds::get_active_seed_id(&h.keys_ks).await.unwrap();
        let rotate = rotate_in(
            &h.keys_ks,
            &h.imported_ks,
            &h.seed_store,
            &h.audit,
            &tenant,
            None,
            "test",
            || async { Ok(()) },
        )
        .await;
        assert!(
            matches!(rotate, Err(AppError::Forbidden(_))),
            "rotate must be Forbidden (not Conflict, not Ok), got {rotate:?}"
        );
        assert_eq!(
            seeds::get_active_seed_id(&h.keys_ks).await.unwrap(),
            before,
            "a refused rotation must not advance the generation"
        );

        let refusals: Vec<_> = audit_rows(&h.audit_ks)
            .await
            .into_iter()
            .filter(|r| {
                r.action == crate::operations::key_custody::INSTANCE_AUTHORITY_ACTION
                    && r.actor == tenant.did
                    && r.outcome == "denied"
            })
            .collect();
        assert_eq!(refusals.len(), 2, "both refusals are audited: {refusals:?}");
    }

    /// The super-admin keeps both, and a successful list is audited too.
    #[tokio::test]
    async fn super_admin_lists_and_rotates_the_seed() {
        let h = TestHarness::new().await;
        let admin = super_admin();
        list_seeds(&h.keys_ks, &admin, &h.audit, "test")
            .await
            .expect("super-admin lists");
        rotate_in(
            &h.keys_ks,
            &h.imported_ks,
            &h.seed_store,
            &h.audit,
            &admin,
            None,
            "test",
            || async { Ok(()) },
        )
        .await
        .expect("super-admin rotates");
        let actions: Vec<String> = audit_rows(&h.audit_ks)
            .await
            .into_iter()
            .map(|r| r.action)
            .collect();
        assert!(actions.contains(&"seed.list".to_string()), "{actions:?}");
        assert!(actions.contains(&"seed.rotate".to_string()), "{actions:?}");
    }

    /// P0.6: rotation must refuse on a seed store whose `set` does not
    /// survive a restart (the TEE KMS store), and must mutate nothing —
    /// otherwise a TEE operator who runs `keys rotate-seed` silently
    /// loses every key minted afterwards on the next enclave boot.
    #[cfg(feature = "tee")]
    #[tokio::test]
    async fn rotate_seed_refused_on_non_durable_store_and_leaves_state_intact() {
        use crate::keys::seed_store::KmsTeeSeedStore;

        let dir = tempfile::tempdir().expect("temp dir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        let imported_ks = store.keyspace(crate::keyspaces::IMPORTED_SECRETS).unwrap();
        let audit: vta_audit::SharedAuditSink =
            vta_audit::shared_keyspace_sink(store.keyspace(crate::keyspaces::AUDIT).unwrap());

        // Bootstrap generation 0 as the active seed.
        save_seed_record(
            &keys_ks,
            &SeedRecord {
                id: 0,
                seed_hex: None,
                seed_enc: None,
                created_at: chrono::Utc::now(),
                retired_at: None,
            },
        )
        .await
        .expect("save gen-0 record");

        let seed_store: Arc<dyn SeedStore> = Arc::new(KmsTeeSeedStore::new(
            vec![0xABu8; 32],
            "arn:aws:kms:test".into(),
            "us-east-1".into(),
        ));

        let err = rotate_in(
            &keys_ks,
            &imported_ks,
            &seed_store,
            &audit,
            &super_admin(),
            None,
            "test",
            || async { Ok(()) },
        )
        .await
        .expect_err("TEE rotation must be refused");
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");

        // Nothing mutated: active id unchanged, gen-0 still active (not
        // archived/retired), no gen-1 record created.
        assert_eq!(get_active_seed_id(&keys_ks).await.unwrap(), 0);
        let gen0 = get_seed_record(&keys_ks, 0).await.unwrap().unwrap();
        assert!(gen0.retired_at.is_none(), "gen-0 must not be retired");
        assert!(gen0.seed_hex.is_none(), "gen-0 must stay active");
        assert!(
            get_seed_record(&keys_ks, 1).await.unwrap().is_none(),
            "no gen-1 record may be created by a refused rotation"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_rotations_produce_distinct_generations() {
        // Without ROTATE_LOCK both rotations read active generation 0
        // and both write generation 1, corrupting the chain.
        let h = TestHarness::new().await;

        let mut handles = Vec::new();
        for _ in 0..2 {
            let keys_ks = h.keys_ks.clone();
            let imported_ks = h.imported_ks.clone();
            let audit = h.audit.clone();
            let seed_store = h.seed_store.clone();
            handles.push(tokio::spawn(async move {
                rotate_in(
                    &keys_ks,
                    &imported_ks,
                    &seed_store,
                    &audit,
                    &super_admin(),
                    None,
                    "test",
                    || async { Ok(()) },
                )
                .await
                .expect("rotate")
            }));
        }
        let mut new_ids = Vec::new();
        for hd in handles {
            new_ids.push(hd.await.expect("join").new_seed_id);
        }
        new_ids.sort_unstable();
        assert_eq!(
            new_ids,
            vec![1, 2],
            "two concurrent rotations must produce generations 1 and 2"
        );
        let active = get_active_seed_id(&h.keys_ks).await.expect("active id");
        assert_eq!(active, 2);
    }

    #[tokio::test]
    async fn test_rotate_seed() {
        let h = TestHarness::new().await;

        // Verify initial state: active_seed_id == 0
        let initial_id = get_active_seed_id(&h.keys_ks)
            .await
            .expect("get active seed id");
        assert_eq!(initial_id, 0);

        // Capture the generation-0 seed before rotation so we can assert it is
        // recoverable from the (now encrypted) archive afterwards.
        let gen0_seed = h
            .seed_store
            .get()
            .await
            .expect("seed get")
            .expect("gen-0 seed present");

        // Rotate the seed
        let result = rotate_in(
            &h.keys_ks,
            &h.imported_ks,
            &h.seed_store,
            &h.audit,
            &super_admin(),
            None,
            "test",
            || async { Ok(()) },
        )
        .await
        .expect("rotate_seed should succeed");

        assert_eq!(result.previous_seed_id, 0);
        assert_eq!(result.new_seed_id, 1);

        // The old seed (generation 0) is now retired and archived as CIPHERTEXT
        // (P0.7b) — never plaintext hex.
        let old_record = get_seed_record(&h.keys_ks, 0)
            .await
            .expect("get seed record")
            .expect("old seed record should exist");
        assert!(
            old_record.seed_enc.is_some(),
            "retired seed should have an encrypted archive"
        );
        assert!(
            old_record.seed_hex.is_none(),
            "retired seed must NOT be archived as plaintext hex (P0.7b)"
        );
        assert!(
            old_record.retired_at.is_some(),
            "retired seed should have retired_at timestamp"
        );

        // The new seed (generation 1) is active — no archive of either kind.
        let new_record = get_seed_record(&h.keys_ks, 1)
            .await
            .expect("get seed record")
            .expect("new seed record should exist");
        assert!(
            new_record.seed_hex.is_none() && new_record.seed_enc.is_none(),
            "active seed should not carry an archive"
        );
        assert!(
            new_record.retired_at.is_none(),
            "active seed should not have retired_at"
        );

        // Active seed ID should now be 1
        let new_active_id = get_active_seed_id(&h.keys_ks)
            .await
            .expect("get active seed id");
        assert_eq!(new_active_id, 1);

        // The retired generation-0 seed must still be recoverable (the whole
        // point of archiving) — and it must come back as the ORIGINAL bytes,
        // decrypted from the archive, not the new active seed.
        let recovered = load_seed_bytes(&h.keys_ks, &*h.seed_store, Some(0))
            .await
            .expect("load retired gen-0 seed");
        assert_eq!(
            recovered.as_slice(),
            gen0_seed.as_slice(),
            "decrypted archive must yield the original generation-0 seed"
        );
        let active_seed = load_seed_bytes(&h.keys_ks, &*h.seed_store, Some(1))
            .await
            .expect("load active gen-1 seed");
        assert_ne!(
            recovered.as_slice(),
            active_seed.as_slice(),
            "retired and active seeds must differ"
        );
    }

    /// A rotation that waited for its turn is for the caller as its entry then
    /// stands.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rotation_that_waited_is_decided_by_the_entry_as_it_stands() {
        use vti_common::acl::{AclEntry, Capability, Role, store_acl_entry};
        for narrowed in [true, false] {
            let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
            let auth = crate::test_support::super_admin_claims();
            let mut entry = AclEntry::new(auth.did.clone(), Role::Admin, "test");
            store_acl_entry(&state.acl_ks, &entry).await.unwrap();
            let before = get_active_seed_id(&state.keys_ks).await.unwrap();

            let turn = ROTATE_LOCK.lock().await;
            let waiting = tokio::spawn({
                let state = state.clone();
                async move {
                    let entitled = || {
                        crate::operations::subject_authority::require_authority_over_all(
                            &state,
                            &auth,
                            "vta/seeds/rotate",
                            "test",
                        )
                    };
                    rotate_in(
                        &state.keys_ks,
                        &state.imported_ks,
                        &state.seed_store,
                        &state.audit_sink,
                        &auth,
                        None,
                        "test",
                        entitled,
                    )
                    .await
                }
            });
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert!(!waiting.is_finished());
            if narrowed {
                entry.capabilities = vec![Capability::KeyMint, Capability::Sign];
                store_acl_entry(&state.acl_ks, &entry).await.unwrap();
            }
            drop(turn);

            let done = waiting.await.unwrap();
            assert_eq!(
                matches!(done, Err(AppError::Forbidden(_))),
                narrowed,
                "{done:?}"
            );
            assert_eq!(
                get_active_seed_id(&state.keys_ks).await.unwrap(),
                before + u32::from(!narrowed)
            );
        }
    }

    /// The operation refuses whoever may ask, in words that say what to do, and
    /// the seed, its generation and the store stay as they are.
    #[tokio::test]
    async fn a_rotation_is_refused_and_changes_nothing() {
        use vti_common::acl::{AclEntry, Role, store_acl_entry};
        const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                             abandon abandon abandon about";
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let entry = AclEntry::new(auth.did.clone(), Role::Admin, "test");
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
        let seed = || state.seed_store.get();
        let rows = || state.keys_ks.prefix_iter_raw("");
        let (seed_before, rows_before) = (seed().await.unwrap(), rows().await.unwrap());
        for mnemonic in [None, Some(WORDS), Some("no mnemonic")] {
            let refused = super::rotate_seed_of(&state, &auth, mnemonic, "test")
                .await
                .unwrap_err();
            let AppError::Conflict(why) = &refused else {
                panic!("{refused:?}");
            };
            assert_eq!(why, SEED_ROTATION_REFUSED);
            assert!(!why.contains("mnemonic"));
            let refused = super::rotate_seed(
                &state.keys_ks,
                &state.imported_ks,
                &state.seed_store,
                &state.audit_sink,
                &auth,
                mnemonic,
                "test",
            )
            .await;
            assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
        }
        assert_eq!(seed().await.unwrap(), seed_before);
        assert_eq!(rows().await.unwrap(), rows_before);
    }

    /// The fault the refusal stands for: after a rotation the store is opened
    /// with a key derived from the new seed, and was written with the old one's.
    /// Passes once a rotation has the store follow the seed.
    #[tokio::test]
    #[ignore = "a seed rotation leaves the store unreadable: refused at every door until repaired"]
    async fn a_store_opens_again_after_a_rotation() {
        use crate::hardened_bootstrap::derive_storage_key;
        const SALT: &str = "0011223344556677";
        let dir = tempfile::tempdir().unwrap();
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let seed_store: Arc<dyn SeedStore> =
            Arc::new(MockSeedStore(Mutex::new(Some(vec![0xAB; 32]))));
        let open = async || {
            let seed = seed_store.get().await.unwrap().unwrap();
            (
                Store::open(&config).unwrap(),
                *derive_storage_key(&seed, SALT),
            )
        };
        {
            let (store, key) = open().await;
            let keys_ks = store
                .keyspace(crate::keyspaces::KEYS)
                .unwrap()
                .with_encryption(key);
            let imported_ks = store
                .keyspace(crate::keyspaces::IMPORTED_SECRETS)
                .unwrap()
                .with_encryption(key);
            let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(
                store
                    .keyspace(crate::keyspaces::AUDIT)
                    .unwrap()
                    .with_encryption(key),
            );
            rotate_in(
                &keys_ks,
                &imported_ks,
                &seed_store,
                &audit,
                &super_admin(),
                None,
                "test",
                || async { Ok(()) },
            )
            .await
            .unwrap();
            store.persist().await.unwrap();
        }
        let (store, key) = open().await;
        let keys_ks = store
            .keyspace(crate::keyspaces::KEYS)
            .unwrap()
            .with_encryption(key);
        assert_eq!(get_active_seed_id(&keys_ks).await.unwrap(), 1);
        load_seed_bytes(&keys_ks, &*seed_store, Some(0))
            .await
            .unwrap();
    }
}
