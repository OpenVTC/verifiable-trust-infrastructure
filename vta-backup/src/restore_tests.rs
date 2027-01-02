//! End-to-end restore tests: export from one store, stage into another, boot
//! (load + apply + finish), and check what the target holds — across every
//! pairing of plain, hardened and enclave deployments.
//!
//! The storage key a hardened VTA or an enclave derives from its seed is
//! modelled by [`storage_key_for`]; what matters to a restore is only that it
//! is a function of the seed, which both real derivations are.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use sha2::{Digest, Sha256};

use vta_sdk::protocols::backup_management::types::{BackupEnvironment, BackupPayload};
use vta_support::restore_stage::AnchorBinding;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::ops::{StageRequest, decrypt_backup, export_backup, stage_import};
use crate::restore::{self, PendingRestore};
use crate::test_support::{
    MemSeedStore, TestStore, open_test_store, super_admin_claims, test_app_config,
};
use crate::{BackupTarget, PreparedCommit, RestoreCommitter, RestoredSecrets, SeedStoreCommitter};

const PASSWORD: &str = "restore-test-password";
const SOURCE_SEED: [u8; 32] = [0x51; 32];
const TARGET_SEED: [u8; 32] = [0x7a; 32];

/// The storage key a seed-keyed deployment derives. Stands in for the real
/// HKDF derivations, which differ only in salt and info.
fn storage_key_for(env: BackupEnvironment, seed: &[u8]) -> Option<[u8; 32]> {
    match env {
        BackupEnvironment::Plain => None,
        BackupEnvironment::Hardened | BackupEnvironment::Tee => {
            Some(Sha256::digest([seed, &[env as u8]].concat()).into())
        }
    }
}

/// The store as a deployment booted on `seed` sees it: the test store's
/// database, sealed under the storage key that seed yields (a plain store is
/// not sealed). Each call is a fresh "boot", so a restore that brings another
/// seed is sealed under that seed's key.
fn target_for<'a>(ts: &'a TestStore, env: BackupEnvironment, seed: &[u8]) -> BackupTarget<'a> {
    let store = ts.store.restarted();
    if let Some(key) = storage_key_for(env, seed) {
        store
            .seal(key, &[vta_keyspaces::BOOTSTRAP])
            .expect("seal the test store");
    }
    BackupTarget {
        // Leaked so the target can borrow it for the test's lifetime, as a
        // booted VTA's target borrows the store it runs on.
        store: Box::leak(Box::new(store)),
        environment: env,
    }
}

/// An enclave's committer, minus KMS: records the restored seed where the
/// "enclave" will find it at boot, and reports a KMS row and an anchor
/// reservation the stage must bind to.
struct FakeTeeCommitter<'a> {
    seed_store: &'a MemSeedStore,
    anchor: Option<AnchorBinding>,
}

#[async_trait::async_trait]
impl RestoreCommitter for FakeTeeCommitter<'_> {
    async fn prepare(&self, _: &RestoredSecrets<'_>) -> Result<PreparedCommit, AppError> {
        Ok(PreparedCommit {
            tee_secrets_row: Some(b"kms-sealed".to_vec()),
            anchor: self.anchor.clone(),
        })
    }
    async fn commit(
        &self,
        secrets: &RestoredSecrets<'_>,
        _: PreparedCommit,
    ) -> Result<(), AppError> {
        use vta_keys::seed_store::SeedStore;
        self.seed_store.set(secrets.seed).await
    }
}

/// A committer whose commit never happens — the import dies at the point of
/// no return.
struct FailingCommitter;

#[async_trait::async_trait]
impl RestoreCommitter for FailingCommitter {
    async fn prepare(&self, _: &RestoredSecrets<'_>) -> Result<PreparedCommit, AppError> {
        Ok(PreparedCommit::default())
    }
    async fn commit(&self, _: &RestoredSecrets<'_>, _: PreparedCommit) -> Result<(), AppError> {
        Err(AppError::Internal("the process died here".into()))
    }
}

/// `BackupPayload` zeroizes on drop and so is not `Clone`; a test that restores
/// one payload twice round-trips it through JSON.
fn clone_payload(payload: &BackupPayload) -> BackupPayload {
    serde_json::from_value(serde_json::to_value(payload).unwrap()).unwrap()
}

async fn put(ks: &KeyspaceHandle, key: &str, value: &[u8]) {
    ks.insert_raw(key, value.to_vec()).await.unwrap();
}

async fn get(ks: &KeyspaceHandle, key: &str) -> Option<Vec<u8>> {
    ks.get_raw(key).await.unwrap()
}

/// Export `source` (a `source_env` deployment on `SOURCE_SEED`) and decrypt it.
async fn export_from(
    source: &TestStore,
    source_env: BackupEnvironment,
    config: &vta_config::AppConfig,
) -> BackupPayload {
    let seed_store = MemSeedStore::new(&SOURCE_SEED);
    let env = export_backup(
        &target_for(source, source_env, &SOURCE_SEED),
        &seed_store,
        config,
        &super_admin_claims(),
        PASSWORD,
        true,
    )
    .await
    .expect("export");
    decrypt_backup(&env, PASSWORD).expect("decrypt")
}

/// Stage `payload` into `target` (a `target_env` deployment currently on
/// `TARGET_SEED`), then "reboot": derive the storage key from whatever seed the
/// target now has, and apply. Returns the post-restore target description and
/// config.
async fn restore_into<'a>(
    target: &'a TestStore,
    target_env: BackupEnvironment,
    payload: BackupPayload,
    running_did: Option<&str>,
    replace_identity: bool,
) -> (
    BackupTarget<'a>,
    vta_config::AppConfig,
    restore::AppliedRestore,
) {
    restore_into_as(
        target,
        target_env,
        payload,
        running_did,
        replace_identity,
        false,
    )
    .await
}

/// [`restore_into`], optionally as a move (`move_identity`).
async fn restore_into_as<'a>(
    target: &'a TestStore,
    target_env: BackupEnvironment,
    payload: BackupPayload,
    running_did: Option<&str>,
    replace_identity: bool,
    move_identity: bool,
) -> (
    BackupTarget<'a>,
    vta_config::AppConfig,
    restore::AppliedRestore,
) {
    let seed_store = MemSeedStore::new(&TARGET_SEED);
    let mut config = test_app_config(target.data_dir.clone());
    config.vta_did = running_did.map(str::to_owned);
    let config_lock = tokio::sync::RwLock::new(config);
    let before = target_for(target, target_env, &TARGET_SEED);

    let seed_committer = SeedStoreCommitter {
        seed_store: &seed_store,
    };
    let tee_committer = FakeTeeCommitter {
        seed_store: &seed_store,
        anchor: Some(AnchorBinding {
            did: payload.config.vta_did.clone().unwrap_or_default(),
            version: 4,
        }),
    };
    let committer: &dyn RestoreCommitter = if target_env == BackupEnvironment::Tee {
        &tee_committer
    } else {
        &seed_committer
    };
    stage_import(
        payload,
        StageRequest {
            target: &before,
            config: &config_lock,
            committer,
            auth: &super_admin_claims(),
            replace_identity,
            move_identity,
        },
    )
    .await
    .expect("stage");

    // Reboot.
    let seed = seed_store.current();
    let after = target_for(target, target_env, &seed);
    let mut config = config_lock.into_inner();
    let PendingRestore::Ready(ready) = restore::load_pending(&after, &seed).await.unwrap() else {
        panic!("a committed restore must be pending after the reboot");
    };
    let applied = ready.apply(&after, &mut config).await.expect("apply");
    ready.finish(&after).await.unwrap();
    (after, config, applied)
}

/// A key of one of `name`'s declared families (the store's key census refuses
/// any other): the head of its last family with segments, each segment `census`.
/// The last, because the first is usually the keyspace's main record (`key:`),
/// which a restore may read as one.
fn census_key(name: &str) -> String {
    use vti_common::store::key_layout::{End, Kind};
    let layout = vta_keyspaces::layouts::LAYOUTS
        .iter()
        .find(|l| l.keyspace == name)
        .expect("every keyspace has a layout");
    let family = layout
        .families
        .iter()
        .rev()
        .find(|f| !f.segments.is_empty())
        .unwrap_or(&layout.families[0]);
    let mut key = family.head.to_vec();
    for seg in family.segments {
        match seg.kind {
            Kind::Literal(tag) => key.extend_from_slice(tag),
            _ => key.extend_from_slice(b"census"),
        }
        if let End::Byte(sep) = seg.end {
            key.push(sep);
        }
    }
    String::from_utf8(key).expect("utf-8 census key")
}

/// A value unique to one keyspace, so a row landing in the wrong one shows.
fn census_value(name: &str) -> Vec<u8> {
    format!("census-of-{name}").into_bytes()
}

/// Plant one row in every keyspace — backed up or not — plus the
/// deployment-bound rows a backup must leave behind.
async fn plant_census(ts: &TestStore, target: &BackupTarget<'_>) {
    for name in vta_keyspaces::ALL {
        if *name == vta_keyspaces::BOOTSTRAP {
            continue;
        }
        put(
            &target.keyspace(name).unwrap(),
            &census_key(name),
            &census_value(name),
        )
        .await;
    }
    let keys = target.keyspace(vta_keyspaces::KEYS).unwrap();
    put(&keys, "tee:vta_did", b"did:example:source-enclave").await;
    put(&keys, "hardened:jwt_key", &[9u8; 32]).await;
    put(
        &target.keyspace(vta_keyspaces::PERSONA).unwrap(),
        "pxi:blinded",
        b"[]",
    )
    .await;
    let _ = ts;
}

/// **The fidelity census.** Every keyspace in `BACKED_UP` comes back, row for
/// row; nothing from `EXCLUDED_FROM_BACKUP` or the deployment-bound rows
/// travels; and the target's own state from before the restore is gone.
///
/// This is the test that fails if a keyspace is ever listed as backed up and
/// silently not exported — which is what happened to ten of them while export
/// was a set of per-keyspace collectors.
#[tokio::test]
async fn every_backed_up_keyspace_survives_a_round_trip() {
    for (source_env, target_env) in [
        (BackupEnvironment::Plain, BackupEnvironment::Plain),
        (BackupEnvironment::Plain, BackupEnvironment::Hardened),
        (BackupEnvironment::Hardened, BackupEnvironment::Plain),
        (BackupEnvironment::Plain, BackupEnvironment::Tee),
        (BackupEnvironment::Tee, BackupEnvironment::Plain),
        (BackupEnvironment::Tee, BackupEnvironment::Tee),
        (BackupEnvironment::Hardened, BackupEnvironment::Tee),
        (BackupEnvironment::Tee, BackupEnvironment::Hardened),
    ] {
        let source = open_test_store().await;
        let source_target = target_for(&source, source_env, &SOURCE_SEED);
        plant_census(&source, &source_target).await;
        let mut config = test_app_config(source.data_dir.clone());
        config.vta_did = Some("did:example:restored".into());
        let payload = export_from(&source, source_env, &config).await;

        // The target has a life of its own before the restore.
        let target = open_test_store().await;
        let before = target_for(&target, target_env, &TARGET_SEED);
        put(
            &before.keyspace(vta_keyspaces::SESSIONS).unwrap(),
            "session:stale",
            b"x",
        )
        .await;
        put(
            &before.keyspace(vta_keyspaces::MEMORY).unwrap(),
            "mem:ctx:stale",
            b"x",
        )
        .await;

        let (after, _config, _) = restore_into(&target, target_env, payload, None, false).await;

        for name in vta_keyspaces::BACKED_UP {
            let ks = after.keyspace(name).unwrap();
            assert_eq!(
                get(&ks, &census_key(name)).await,
                Some(census_value(name)),
                "{source_env} → {target_env}: `{name}` did not survive the round trip"
            );
        }
        for name in vta_keyspaces::EXCLUDED_FROM_BACKUP {
            if *name == vta_keyspaces::BOOTSTRAP {
                continue;
            }
            let ks = target.store.keyspace(name).unwrap();
            assert!(
                ks.get_raw(census_key(name)).await.unwrap().is_none(),
                "{source_env} → {target_env}: excluded `{name}` travelled"
            );
        }
        assert!(
            target
                .store
                .keyspace(vta_keyspaces::SESSIONS)
                .unwrap()
                .prefix_keys(Vec::<u8>::new())
                .await
                .unwrap()
                .is_empty(),
            "{source_env} → {target_env}: the target's pre-restore sessions survived"
        );
        assert_eq!(
            get(
                &after.keyspace(vta_keyspaces::MEMORY).unwrap(),
                "mem:ctx:stale"
            )
            .await,
            None,
            "{source_env} → {target_env}: a pre-restore row survived in a restored keyspace"
        );
        assert_eq!(
            get(
                &after.keyspace(vta_keyspaces::PERSONA).unwrap(),
                "pxi:blinded"
            )
            .await,
            None,
            "blinded persona indexes are rebuilt, never carried"
        );
    }
}

/// hcp.md §4.2, §10 (task A2): a round trip keeps the HCP tombstones and
/// drops the token hashes, written as the provider writes them.
#[tokio::test]
async fn hcp_10_a_round_trip_keeps_tombstones_and_drops_token_hashes() {
    use vta_hcp::model::{GrantId, TokenRecord, Tombstone};
    use vta_hcp::{AccessToken, HcpStores, Vid};

    let source = open_test_store().await;
    let source_target = target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED);
    let hcp = HcpStores::open_with(|n| source_target.keyspace(n)).unwrap();
    let grant = GrantId::mint();
    let token = AccessToken::mint();
    let now = affinidi_time::now();
    hcp.insert_token(
        &token.hash(),
        &TokenRecord {
            grant_id: grant.clone(),
            minted_at: now,
        },
    )
    .await
    .unwrap();
    assert!(
        hcp.insert_tombstone(&Tombstone {
            grant_id: grant.clone(),
            revoked_at: now,
            revoked_by: Vid::new("did:key:z6MkAdmin"),
        })
        .await
        .unwrap()
    );
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:example:restored".into());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let (after, _, _) = restore_into(&target, BackupEnvironment::Plain, payload, None, false).await;
    let restored = HcpStores::open_with(|n| after.keyspace(n)).unwrap();
    assert!(
        restored.tombstone(&grant).await.unwrap().is_some(),
        "the tombstone came back"
    );
    assert!(
        restored.token(&token.hash()).await.unwrap().is_none(),
        "a token hash is never restored"
    );
}

async fn restore_gap(target: &BackupTarget<'_>) -> vta_support::restore_gap::RestoreGap {
    let webvh = target.keyspace(vta_keyspaces::WEBVH).unwrap();
    vta_support::restore_gap::read(&webvh)
        .await
        .unwrap()
        .expect("a restore leaves its gap")
}

/// Every restore records when its backup was made. A backup made after a
/// restore, and restored in turn, still says from when the first one's DIDs
/// may be missing; one an operator ended is not carried on.
#[tokio::test]
async fn a_restore_records_the_age_of_its_backup_and_of_the_one_before() {
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let before = affinidi_time::now();
    let first = export_from(&source, BackupEnvironment::Plain, &config).await;
    let made = first.created_at.expect("an export says when it was made");
    assert!(made >= before - std::time::Duration::from_secs(1) && made <= affinidi_time::now());

    let middle = open_test_store().await;
    let (after, _, _) = restore_into(&middle, BackupEnvironment::Plain, first, None, false).await;
    assert_eq!(restore_gap(&after).await.since, Some(made));

    let second = export_from(&middle, BackupEnvironment::Plain, &config).await;
    assert!(second.created_at.unwrap() > made);
    let last = open_test_store().await;
    let (after, _, _) = restore_into(&last, BackupEnvironment::Plain, second, None, false).await;
    assert_eq!(restore_gap(&after).await.since, Some(made));

    let webvh = after.keyspace(vta_keyspaces::WEBVH).unwrap();
    vta_support::restore_gap::end(&webvh).await.unwrap();
    let third = export_from(&last, BackupEnvironment::Plain, &config).await;
    let made = third.created_at;
    let again = open_test_store().await;
    let (after, _, _) = restore_into(&again, BackupEnvironment::Plain, third, None, false).await;
    assert_eq!(restore_gap(&after).await.since, made);
}

/// VTI-CTX-035: a holder of record under `context-secrets-release` survives a
/// round trip, beside the entry that took delivery, so the restored node's
/// held-key guard still waits on it.
#[tokio::test]
async fn vti_ctx_035_holder_rows_survive_a_round_trip() {
    use vti_common::acl::{AclEntry, Capability, Role, SecretsHolder};

    let source = open_test_store().await;
    let source_target = target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED);
    let acl = source_target.keyspace(vta_keyspaces::ACL).unwrap();
    let mut entry = AclEntry::new("did:key:z6MkHolder", Role::Initiator, "did:key:z6MkRoot")
        .with_contexts(vec!["ctx".into()])
        .with_capabilities(vec![Capability::ContextSecretsRelease]);
    entry.entry_id = Some("entry-1".into());
    vti_common::acl::store_acl_entry(&acl, &entry)
        .await
        .unwrap();
    let (_, bytes) = vti_common::acl::get_acl_entry_with_bytes(&acl, &entry.did)
        .await
        .unwrap()
        .unwrap();
    let holder = SecretsHolder::new("entry-1", &entry.did, "did:webvh:scid:example.org");
    assert!(
        vti_common::acl::mark_secrets_holder(&acl, &holder, bytes)
            .await
            .unwrap()
    );
    // As it is stored: the release itself stamps when it first happened.
    let recorded = vti_common::acl::list_secrets_holders(&acl).await.unwrap();
    let [row] = recorded.as_slice() else {
        panic!("one holder of record: {recorded:?}");
    };
    assert_eq!(
        (&row.entry, &row.subject, &row.did),
        (&holder.entry, &holder.subject, &holder.did)
    );
    assert!(row.first_released_at.is_some());
    let config = test_app_config(source.data_dir.clone());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let (after, _, _) = restore_into(&target, BackupEnvironment::Plain, payload, None, false).await;
    let restored = after.keyspace(vta_keyspaces::ACL).unwrap();
    assert_eq!(
        vti_common::acl::list_secrets_holders(&restored)
            .await
            .unwrap(),
        recorded
    );
}

/// VTI-CTX-031 item 1 on restore: an entry holding `context-secrets-release`
/// for no single context is refused before anything is staged, as every entry
/// write refuses it.
#[test]
fn vti_ctx_031_a_restored_entry_out_of_scope_is_refused() {
    use vti_common::acl::{AclEntry, Capability, Role};
    let entry = AclEntry::new("did:key:z6MkHolder", Role::Initiator, "did:key:z6MkRoot")
        .with_contexts(vec!["a".into(), "b".into()])
        .with_capabilities(vec![Capability::ContextSecretsRelease]);
    let value = serde_json::to_vec(&entry).unwrap();
    assert!(
        crate::ops::check_restored_acl_row(vta_keyspaces::ACL, b"acl:did:key:z6MkHolder", &value)
            .is_err()
    );
    assert!(
        crate::ops::check_restored_acl_row(
            vta_keyspaces::ACL,
            b"acl:did:key:z6MkHolder",
            br#"{"capabilities":["context-secrets-release"]}"#
        )
        .is_err()
    );
    let mut ok = entry.clone();
    ok.allowed_contexts = vec!["a".into()];
    let value = serde_json::to_vec(&ok).unwrap();
    assert!(
        crate::ops::check_restored_acl_row(vta_keyspaces::ACL, b"acl:did:key:z6MkHolder", &value)
            .is_ok()
    );
}

/// Plain → hardened: the restore lands under the storage key the *restored*
/// seed yields, and the JWT key goes where a hardened VTA looks for it.
#[tokio::test]
async fn a_restore_into_a_hardened_vta_is_sealed_under_the_restored_seed() {
    let source = open_test_store().await;
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:example:restored".into());
    config.auth.jwt_signing_key = Some(BASE64.encode([0x33u8; 32]));
    put(
        &target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED)
            .keyspace(vta_keyspaces::ACL)
            .unwrap(),
        "acl:did:example:admin",
        b"{}",
    )
    .await;
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let (after, config, applied) =
        restore_into(&target, BackupEnvironment::Hardened, payload, None, false).await;

    after
        .store
        .seal(
            storage_key_for(BackupEnvironment::Hardened, &SOURCE_SEED).unwrap(),
            &[vta_keyspaces::BOOTSTRAP],
        )
        .expect("the next boot derives its storage key from the restored seed");
    let keys = after.keyspace(vta_keyspaces::KEYS).unwrap();
    assert_eq!(
        get(&keys, restore::HARDENED_JWT_KEY).await,
        Some(vec![0x33u8; 32])
    );
    assert!(
        get(
            &after.keyspace(vta_keyspaces::ACL).unwrap(),
            "acl:did:example:admin"
        )
        .await
        .is_some()
    );
    // Under the *old* key, the restored rows are unreadable — the proof that
    // they were written for the new one.
    let stale = target_for(&target, BackupEnvironment::Hardened, &TARGET_SEED);
    assert!(
        stale
            .keyspace(vta_keyspaces::ACL)
            .unwrap()
            .get_raw("acl:did:example:admin")
            .await
            .is_err()
    );
    assert_eq!(config.vta_did.as_deref(), Some("did:example:restored"));
    assert_eq!(
        config.auth.jwt_signing_key, None,
        "a hardened VTA never keeps its JWT key in config"
    );
    assert_eq!(
        applied.provenance.target_environment,
        BackupEnvironment::Hardened
    );
    assert_eq!(
        applied.provenance.source_environment,
        Some(BackupEnvironment::Plain)
    );
}

/// Hidden → hidden across a storage-key change: a backup of a store with
/// hidden keys carries logical keys, and the restore writes them hidden under
/// the key the restored seed yields — tokens and values under one key, so the
/// next boot reads them (post-quantum-vta design note, §5.1.1).
#[tokio::test]
async fn a_hidden_store_round_trips_into_a_hidden_store_under_a_new_key() {
    let source = open_test_store().await;
    let source_key = storage_key_for(BackupEnvironment::Hardened, &SOURCE_SEED).unwrap();
    vta_support::store_format::migrate(&source.store, source_key)
        .await
        .unwrap();
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:example:restored".into());
    config.auth.jwt_signing_key = Some(BASE64.encode([0x33u8; 32]));
    let src = target_for(&source, BackupEnvironment::Hardened, &SOURCE_SEED);
    let src_acl = src.keyspace(vta_keyspaces::ACL).unwrap();
    assert!(src_acl.hides_keys());
    put(&src_acl, "acl:did:example:admin", b"{}").await;
    let payload = export_from(&source, BackupEnvironment::Hardened, &config).await;

    let target = open_test_store().await;
    let target_key = storage_key_for(BackupEnvironment::Hardened, &TARGET_SEED).unwrap();
    vta_support::store_format::migrate(&target.store, target_key)
        .await
        .unwrap();
    let (after, _config, _) =
        restore_into(&target, BackupEnvironment::Hardened, payload, None, false).await;

    let acl = after.keyspace(vta_keyspaces::ACL).unwrap();
    assert!(acl.hides_keys());
    assert!(get(&acl, "acl:did:example:admin").await.is_some());
    assert_eq!(
        acl.prefix_keys("acl:").await.unwrap(),
        vec![b"acl:did:example:admin".to_vec()],
        "a scan returns logical keys"
    );
}

/// Anything → enclave: the identity is written where an enclave's boot reads
/// it (the store, not the parent-delivered config), the Mode-B carve-out is
/// closed, and the manifest re-baseline carries the anchor reservation.
#[tokio::test]
async fn a_restore_into_an_enclave_writes_what_its_boot_reads() {
    let source = open_test_store().await;
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:webvh:scid:example.com".into());
    let source_webvh = target_for(&source, BackupEnvironment::Hardened, &SOURCE_SEED)
        .keyspace(vta_keyspaces::WEBVH)
        .unwrap();
    put(
        &source_webvh,
        "log:did:webvh:scid:example.com",
        b"{\"versionId\":\"1-abc\"}",
    )
    .await;
    // A key-role identity (minted at level 2, or raised): the marker that
    // makes boot read the document strictly (`webvh_store::mark_own_raised`).
    put(
        &source_webvh,
        "own_raised:did:webvh:scid:example.com",
        b"plan-1",
    )
    .await;
    let payload = export_from(&source, BackupEnvironment::Hardened, &config).await;

    let target = open_test_store().await;
    let (after, config, _) =
        restore_into(&target, BackupEnvironment::Tee, payload, None, false).await;

    let keys = after.keyspace(vta_keyspaces::KEYS).unwrap();
    assert_eq!(
        get(&keys, restore::TEE_VTA_DID_KEY).await.as_deref(),
        Some(&b"did:webvh:scid:example.com"[..])
    );
    assert_eq!(
        get(&keys, restore::TEE_DID_LOG_KEY).await.as_deref(),
        Some(&b"{\"versionId\":\"1-abc\"}"[..])
    );
    assert_eq!(
        get(&after.bootstrap().unwrap(), restore::TEE_DID_LOG_KEY)
            .await
            .as_deref(),
        Some(&b"{\"versionId\":\"1-abc\"}"[..]),
        "the parent-side proxy serves the log from the bootstrap copy"
    );
    assert_eq!(
        get(
            &after.keyspace(vta_keyspaces::WEBVH).unwrap(),
            "own_raised:did:webvh:scid:example.com"
        )
        .await
        .as_deref(),
        Some(&b"plan-1"[..]),
        "a key-role identity's raise marker comes with its two rows: without it the \
         restored enclave would read its own document leniently and could sign with \
         level-1 keys a raise retired"
    );
    assert!(
        get(&keys, restore::TEE_CARVEOUT_CLOSED_KEY).await.is_some(),
        "a restored enclave must not leave the single-use admin carve-out open"
    );
    let marker = restore::read_rebaseline_marker(&after)
        .await
        .unwrap()
        .expect("an enclave restore must ask its boot to re-baseline the manifest");
    assert_eq!(
        marker.anchor,
        Some(AnchorBinding {
            did: "did:webvh:scid:example.com".into(),
            version: 4
        })
    );
    assert_eq!(
        config.vta_did.as_deref(),
        Some("did:webvh:scid:example.com")
    );
}

/// Enclave → plain: the enclave's own rows stay behind, and the identity and
/// JWT key land in config.
#[tokio::test]
async fn a_restore_out_of_an_enclave_lands_in_config() {
    let source = open_test_store().await;
    let source_target = target_for(&source, BackupEnvironment::Tee, &SOURCE_SEED);
    let keys = source_target.keyspace(vta_keyspaces::KEYS).unwrap();
    put(&keys, "tee:vta_did", b"did:example:enclave").await;
    put(&keys, "tee:bootstrap-carveout-closed", b"did:example:admin").await;
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:example:enclave".into());
    config.auth.jwt_signing_key = Some(BASE64.encode([0x44u8; 32]));
    let payload = export_from(&source, BackupEnvironment::Tee, &config).await;

    let target = open_test_store().await;
    let (after, config, _) =
        restore_into(&target, BackupEnvironment::Plain, payload, None, false).await;

    assert_eq!(config.vta_did.as_deref(), Some("did:example:enclave"));
    assert_eq!(
        config.auth.jwt_signing_key.as_deref(),
        Some(BASE64.encode([0x44u8; 32]).as_str())
    );
    let keys = after.keyspace(vta_keyspaces::KEYS).unwrap();
    assert!(get(&keys, "tee:vta_did").await.is_none());
    assert!(get(&keys, "tee:bootstrap-carveout-closed").await.is_none());
    assert!(
        restore::read_rebaseline_marker(&after)
            .await
            .unwrap()
            .is_none()
    );
}

/// An import that dies before its commit leaves a stage nothing can open. The
/// next boot drops it, and the VTA is exactly what it was.
#[tokio::test]
async fn an_uncommitted_restore_is_discarded_and_changes_nothing() {
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let before = target_for(&target, BackupEnvironment::Hardened, &TARGET_SEED);
    put(
        &before.keyspace(vta_keyspaces::ACL).unwrap(),
        "acl:mine",
        b"{}",
    )
    .await;
    let config_lock = tokio::sync::RwLock::new(test_app_config(target.data_dir.clone()));
    stage_import(
        payload,
        StageRequest {
            target: &before,
            config: &config_lock,
            committer: &FailingCommitter,
            auth: &super_admin_claims(),
            replace_identity: false,
            move_identity: false,
        },
    )
    .await
    .expect_err("the commit failed");

    assert!(matches!(
        restore::load_pending(&before, &TARGET_SEED).await.unwrap(),
        PendingRestore::Discarded { .. }
    ));
    assert!(matches!(
        restore::load_pending(&before, &TARGET_SEED).await.unwrap(),
        PendingRestore::None
    ));
    assert!(
        get(&before.keyspace(vta_keyspaces::ACL).unwrap(), "acl:mine")
            .await
            .is_some()
    );
}

/// A seed store whose write fails, before the new seed is in place or after,
/// and which may then not be readable.
struct FailingSeedStore {
    inner: MemSeedStore,
    lands: bool,
    read_after: bool,
    written: std::sync::atomic::AtomicBool,
}

impl vta_keys::seed_store::SeedStore for FailingSeedStore {
    fn get(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<Vec<u8>>, vti_common::error::AppError>>
                + Send
                + '_,
        >,
    > {
        if self.written.load(std::sync::atomic::Ordering::SeqCst) && !self.read_after {
            return Box::pin(async { Err(AppError::Internal("not readable".into())) });
        }
        self.inner.get()
    }

    fn set(
        &self,
        seed: &[u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), vti_common::error::AppError>> + Send + '_>,
    > {
        self.written
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if self.lands {
            *self.inner.0.lock().unwrap() = seed.to_vec();
        }
        Box::pin(async { Err(AppError::Internal("not written".into())) })
    }
}

/// Stage `payload` into `target` through `seed_store`.
async fn stage_through(
    target: &BackupTarget<'_>,
    data_dir: &std::path::Path,
    seed_store: &dyn vta_keys::seed_store::SeedStore,
    payload: BackupPayload,
) -> Result<(), AppError> {
    let config = tokio::sync::RwLock::new(test_app_config(data_dir.to_path_buf()));
    stage_import(
        payload,
        StageRequest {
            target,
            config: &config,
            committer: &SeedStoreCommitter { seed_store },
            auth: &super_admin_claims(),
            replace_identity: false,
            move_identity: false,
        },
    )
    .await
    .map(drop)
}

/// A restore whose seed store fails is not applied by the next boot. A backup that
/// carries the seed in place needs no write, and is committed. Where the new seed
/// did land, the store
/// is readable only once its restore is applied: that restore is committed, or,
/// where the seed store cannot say so, its error does.
#[tokio::test]
async fn a_restore_whose_seed_store_fails_is_applied_only_if_its_seed_landed() {
    #[derive(Debug, PartialEq)]
    enum Next {
        Discards,
        Applies,
    }
    for (seed, lands, read_after, reported, next) in [
        (SOURCE_SEED, false, true, true, Next::Applies),
        (SOURCE_SEED, false, false, true, Next::Applies),
        (SOURCE_SEED, true, true, true, Next::Applies),
        (SOURCE_SEED, true, false, true, Next::Applies),
        (TARGET_SEED, false, true, false, Next::Discards),
        (TARGET_SEED, false, false, false, Next::Discards),
        (TARGET_SEED, true, true, true, Next::Applies),
        (TARGET_SEED, true, false, false, Next::Applies),
    ] {
        let case = format!("own={} {lands} {read_after}", seed == SOURCE_SEED);
        let source = open_test_store().await;
        let config = test_app_config(source.data_dir.clone());
        let payload = export_from(&source, BackupEnvironment::Plain, &config).await;
        let target = open_test_store().await;
        let before = target_for(&target, BackupEnvironment::Hardened, &seed);
        let seed_store = FailingSeedStore {
            inner: MemSeedStore::new(&seed),
            lands,
            read_after,
            written: false.into(),
        };
        let staged = stage_through(&before, &target.data_dir, &seed_store, payload).await;
        assert_eq!(staged.is_ok(), reported, "{case}: {staged:?}");
        if let Err(e) = staged {
            let told = e.to_string().contains("applies this restore");
            assert!(told, "{case}: {e}");
        }

        let found = match restore::load_pending(&before, &seed_store.inner.current())
            .await
            .unwrap()
        {
            PendingRestore::Ready(_) => Next::Applies,
            PendingRestore::None => panic!("{case}: no stage is there"),
            PendingRestore::Discarded { .. } => Next::Discards,
        };
        assert_eq!(found, next, "{case}");
    }
}

/// A committed restore keeps its stage until a boot applies it: another import
/// before that is refused, whether the seed store reported the commit or not.
#[tokio::test]
async fn an_import_is_refused_while_a_committed_restore_waits() {
    for failed in [false, true] {
        let source = open_test_store().await;
        let config = test_app_config(source.data_dir.clone());
        let payload = export_from(&source, BackupEnvironment::Plain, &config).await;
        let target = open_test_store().await;
        let before = target_for(&target, BackupEnvironment::Hardened, &TARGET_SEED);
        let seed_store = FailingSeedStore {
            inner: MemSeedStore::new(&TARGET_SEED),
            lands: true,
            read_after: false,
            written: false.into(),
        };
        let again = clone_payload(&payload);
        let first = if failed {
            stage_through(&before, &target.data_dir, &seed_store, payload).await
        } else {
            stage_through(&before, &target.data_dir, &seed_store.inner, payload).await
        };
        assert_eq!(first.is_err(), failed, "{first:?}");

        // The seed store can be read again, and still takes no write.
        let seed_store = FailingSeedStore {
            read_after: true,
            written: false.into(),
            ..seed_store
        };
        let second = stage_through(&before, &target.data_dir, &seed_store, again).await;
        assert!(matches!(second, Err(AppError::Conflict(_))), "{second:?}");
        assert!(
            matches!(
                restore::load_pending(&before, &seed_store.inner.current())
                    .await
                    .unwrap(),
                PendingRestore::Ready(_)
            ),
            "the store is readable only once the first restore is applied"
        );
    }
}

/// A remote seed store that answers a write with an error, and may take it later.
/// It can cache reads as `CachingSeedStore` does: a write drops what is cached,
/// a read fills it.
struct LateSeedStore {
    held: std::sync::Mutex<Vec<u8>>,
    cached: std::sync::Mutex<Option<Vec<u8>>>,
    caches: bool,
}

impl vta_keys::seed_store::SeedStore for LateSeedStore {
    fn get(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<Vec<u8>>, vti_common::error::AppError>>
                + Send
                + '_,
        >,
    > {
        let mut cached = self.cached.lock().unwrap();
        let seed = match cached.take() {
            Some(seed) if self.caches => seed,
            _ => self.held.lock().unwrap().clone(),
        };
        *cached = Some(seed.clone());
        Box::pin(async move { Ok(Some(seed)) })
    }

    fn set(
        &self,
        _: &[u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), vti_common::error::AppError>> + Send + '_>,
    > {
        *self.cached.lock().unwrap() = None;
        Box::pin(async { Err(AppError::Internal("timed out".into())) })
    }
}

/// An import failed, and its seed lands before the next import, after it or
/// never. In every order the boot that finds that seed finds its restore, and a
/// boot under the former seed applies nothing.
#[tokio::test]
async fn a_second_import_never_takes_the_stage_a_late_seed_needs() {
    const THIRD_SEED: [u8; 32] = [0x33; 32];
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Lands {
        Before,
        After,
        Never,
    }
    for caches in [false, true] {
        for second in [TARGET_SEED, SOURCE_SEED, THIRD_SEED] {
            for lands in [Lands::Before, Lands::After, Lands::Never] {
                let case = format!("caches={caches} second={:#x} {lands:?}", second[0]);
                let source = open_test_store().await;
                let config = test_app_config(source.data_dir.clone());
                let payload = export_from(&source, BackupEnvironment::Plain, &config).await;
                let mut next = clone_payload(&payload);
                next.active_seed_hex = hex::encode(second);
                let target = open_test_store().await;
                let before = target_for(&target, BackupEnvironment::Hardened, &TARGET_SEED);
                let store = LateSeedStore {
                    held: TARGET_SEED.to_vec().into(),
                    cached: None.into(),
                    caches,
                };
                let land = || *store.held.lock().unwrap() = SOURCE_SEED.to_vec();

                stage_through(&before, &target.data_dir, &store, payload)
                    .await
                    .expect_err("the first import is answered with an error");
                if lands == Lands::Before {
                    land();
                }
                let again = stage_through(&before, &target.data_dir, &store, next).await;
                if second == SOURCE_SEED {
                    // Without a cache the seed is seen before anything is staged.
                    let seen = lands == Lands::Before && caches;
                    assert_eq!(again.is_ok(), seen, "{case}: {again:?}");
                } else {
                    assert!(
                        matches!(again, Err(AppError::Conflict(_))),
                        "{case}: {again:?}"
                    );
                }
                if lands == Lands::After {
                    land();
                }

                let held = store.held.lock().unwrap().clone();
                let pending = restore::load_pending(&before, &held).await.unwrap();
                match lands {
                    Lands::Never => {
                        assert!(
                            matches!(pending, PendingRestore::Discarded { .. }),
                            "{case}"
                        )
                    }
                    _ => assert!(matches!(pending, PendingRestore::Ready(_)), "{case}"),
                }
            }
        }
    }
}

/// An import whose stage could not be written in full is not applied by the next
/// boot, also where the backup carries the seed in place, which opens what is
/// there of it.
#[tokio::test]
async fn an_import_whose_stage_fails_leaves_none() {
    use crate::fault::{At, FAILS};
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;
    let target = open_test_store().await;
    let before = target_for(&target, BackupEnvironment::Hardened, &SOURCE_SEED);
    let seed_store = MemSeedStore::new(&SOURCE_SEED);
    let import = |payload| stage_through(&before, &target.data_dir, &seed_store, payload);
    FAILS
        .scope(At::Stage, import(clone_payload(&payload)))
        .await
        .expect_err("the stage is not written");
    let pending = restore::load_pending(&before, &SOURCE_SEED).await.unwrap();
    assert!(matches!(pending, PendingRestore::None));
    import(payload).await.expect("nothing is in its way");
}

/// A committed import is answered as committed, and applied by the next boot, also
/// where its bundle could not be recorded as such.
#[tokio::test]
async fn an_import_is_answered_as_committed_without_its_record() {
    use crate::backup_bundle_store::{BundleKind, BundleRecord, BundleState, store_bundle};
    use crate::fault::{At, FAILS};
    use crate::ops::descriptors::{DescriptorDeps, finalize_import};
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let copy = export_backup(
        &target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED),
        &MemSeedStore::new(&SOURCE_SEED),
        &config,
        &super_admin_claims(),
        PASSWORD,
        false,
    )
    .await
    .unwrap();
    let target = open_test_store().await;
    let upload = target.data_dir.join("upload.vtabak");
    std::fs::write(&upload, serde_json::to_vec(&copy).unwrap()).unwrap();
    let bundles = target
        .store
        .keyspace(vta_keyspaces::BACKUP_BUNDLES)
        .unwrap();
    let record = BundleRecord {
        bundle_id: uuid::Uuid::new_v4(),
        kind: BundleKind::Import,
        state: BundleState::ImportReceived,
        created_at: affinidi_time::now(),
        expires_at: affinidi_time::now() + std::time::Duration::from_secs(300),
        created_by: super_admin_claims().did,
        algorithm: "stream".into(),
        expected_sha256: "00".repeat(32),
        expected_size_bytes: 1,
        token_hash: [0; 32],
        blob_path: Some(upload),
    };
    store_bundle(&bundles, &record).await.unwrap();
    let seeds = std::sync::Arc::new(MemSeedStore::new(&TARGET_SEED));
    let seed_store: std::sync::Arc<dyn vta_keys::seed_store::SeedStore> = seeds.clone();
    let config = tokio::sync::RwLock::new(test_app_config(target.data_dir.clone()));
    let before = target_for(&target, BackupEnvironment::Hardened, &TARGET_SEED);
    let deps = DescriptorDeps {
        bundles_ks: &bundles,
        blob_dir: &target.data_dir,
        target: before,
        seed_store: &seed_store,
        config: &config,
        committer: &SeedStoreCommitter {
            seed_store: &*seeds,
        },
    };
    let body = serde_json::json!({
        "bundleId": record.bundle_id.to_string(),
        "password": PASSWORD,
        "confirm": true,
    });
    let auth = super_admin_claims();
    let asked = finalize_import(&deps, &auth, serde_json::from_value(body).unwrap());
    let answer = FAILS.scope(At::BundleRecord, asked).await;
    let answer = answer.expect("the restore is committed");
    assert_eq!(answer.status, "committed");
    assert!(answer.message.unwrap().contains("Warning"));
    assert_eq!(seeds.current(), SOURCE_SEED);
    let pending = restore::load_pending(&before, &SOURCE_SEED).await.unwrap();
    assert!(matches!(pending, PendingRestore::Ready(_)));
}

/// An import is refused, and stages nothing, when the seed store cannot be read.
#[tokio::test]
async fn an_import_needs_a_seed_store_that_can_be_read() {
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;
    let target = open_test_store().await;
    let before = target_for(&target, BackupEnvironment::Plain, &TARGET_SEED);
    let seed_store = FailingSeedStore {
        inner: MemSeedStore::new(&TARGET_SEED),
        lands: true,
        read_after: false,
        written: true.into(),
    };
    stage_through(&before, &target.data_dir, &seed_store, payload)
        .await
        .expect_err("which seed is in place is not known");
    assert_eq!(seed_store.inner.current(), TARGET_SEED);
    assert!(matches!(
        restore::load_pending(&before, &TARGET_SEED).await.unwrap(),
        PendingRestore::None
    ));
}

/// A boot interrupted while applying applies again, to the same result.
#[tokio::test]
async fn applying_a_restore_twice_is_the_same_as_once() {
    let source = open_test_store().await;
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:example:restored".into());
    put(
        &target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED)
            .keyspace(vta_keyspaces::VAULT)
            .unwrap(),
        "vault:1",
        b"secret",
    )
    .await;
    let tie = |context: &str| vta_support::ties::Tie {
        did: "did:web:kept.example".into(),
        context: Some(context.into()),
        stated: vta_support::ties::Stated::default(),
    };
    let webvh_of = |target: &BackupTarget<'_>| target.keyspace(vta_keyspaces::WEBVH).unwrap();
    vta_support::ties::keep(
        &webvh_of(&target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED)),
        &tie("of-the-backup"),
    )
    .await
    .unwrap();
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let seed_store = MemSeedStore::new(&TARGET_SEED);
    let before = target_for(&target, BackupEnvironment::Hardened, &TARGET_SEED);
    vta_support::ties::keep(&webvh_of(&before), &tie("of-this-vta"))
        .await
        .unwrap();
    let config_lock = tokio::sync::RwLock::new(test_app_config(target.data_dir.clone()));
    stage_import(
        payload,
        StageRequest {
            target: &before,
            config: &config_lock,
            committer: &SeedStoreCommitter {
                seed_store: &seed_store,
            },
            auth: &super_admin_claims(),
            replace_identity: false,
            move_identity: false,
        },
    )
    .await
    .unwrap();

    let seed = seed_store.current();
    let after = target_for(&target, BackupEnvironment::Hardened, &seed);
    let mut config = config_lock.into_inner();
    let PendingRestore::Ready(first) = restore::load_pending(&after, &seed).await.unwrap() else {
        panic!("pending")
    };
    first.apply(&after, &mut config).await.unwrap();
    // "Crash" before finish: the stage is still there, and applies again.
    let PendingRestore::Ready(second) = restore::load_pending(&after, &seed).await.unwrap() else {
        panic!("an unfinished restore must still be pending")
    };
    second.apply(&after, &mut config).await.unwrap();
    second.finish(&after).await.unwrap();
    // What both knew of a DID is kept, and once.
    let kept = vta_support::ties::all(&webvh_of(&after)).await.unwrap();
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert!(kept.contains(&tie("of-the-backup")) && kept.contains(&tie("of-this-vta")));

    assert_eq!(
        get(&after.keyspace(vta_keyspaces::VAULT).unwrap(), "vault:1").await,
        Some(b"secret".to_vec())
    );
    assert!(matches!(
        restore::load_pending(&after, &seed).await.unwrap(),
        PendingRestore::None
    ));
}

/// A stage committed for one kind of deployment is not applied by another:
/// the identity and JWT key would land where that deployment does not look.
#[tokio::test]
async fn a_restore_is_applied_only_by_the_deployment_it_was_staged_for() {
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let seed_store = MemSeedStore::new(&TARGET_SEED);
    let before = target_for(&target, BackupEnvironment::Hardened, &TARGET_SEED);
    let config_lock = tokio::sync::RwLock::new(test_app_config(target.data_dir.clone()));
    stage_import(
        payload,
        StageRequest {
            target: &before,
            config: &config_lock,
            committer: &SeedStoreCommitter {
                seed_store: &seed_store,
            },
            auth: &super_admin_claims(),
            replace_identity: false,
            move_identity: false,
        },
    )
    .await
    .unwrap();

    let seed = seed_store.current();
    let as_plain = target_for(&target, BackupEnvironment::Plain, &seed);
    let PendingRestore::Ready(ready) = restore::load_pending(&as_plain, &seed).await.unwrap()
    else {
        panic!("pending")
    };
    let mut config = config_lock.into_inner();
    let Err(err) = ready.apply(&as_plain, &mut config).await else {
        panic!("a hardened stage must not apply on a plain boot");
    };
    assert!(
        format!("{err}").contains("staged for a hardened deployment"),
        "{err}"
    );
}

/// Restoring onto the VTA that took the backup keeps its internal keys;
/// restoring anywhere else cannot, and says which keys were lost.
#[tokio::test]
async fn internal_keys_survive_only_a_restore_onto_their_own_vta() {
    internal_keys_after_a_restore(false).await;
}

/// The same when the store hides its rows' names, as a hardened VTA's does.
#[tokio::test]
async fn hidden_internal_keys_survive_only_a_restore_onto_their_own_vta() {
    internal_keys_after_a_restore(true).await;
}

async fn internal_keys_after_a_restore(hidden: bool) {
    use vta_sdk::keys::{KeyOrigin, KeyType};

    let source = open_test_store().await;
    if hidden {
        let key = storage_key_for(BackupEnvironment::Hardened, &SOURCE_SEED).unwrap();
        vta_support::store_format::migrate(&source.store, key)
            .await
            .unwrap();
    }
    let source_target = target_for(&source, BackupEnvironment::Hardened, &SOURCE_SEED);
    let mut record = crate::ops::tests::mk_key_record("ik1", "");
    record.origin = KeyOrigin::Internal;
    source_target
        .keyspace(vta_keyspaces::KEYS)
        .unwrap()
        .insert(vta_keys::store_key("ik1"), &record)
        .await
        .unwrap();
    vta_keys::internal::generate(
        &source_target
            .keyspace(vta_keyspaces::INTERNAL_KEYS)
            .unwrap(),
        "ik1",
        KeyType::Ed25519,
    )
    .await
    .unwrap();
    let config = test_app_config(source.data_dir.clone());
    let payload = export_from(&source, BackupEnvironment::Hardened, &config).await;
    assert_eq!(payload.internal_keys_not_carried, vec!["ik1".to_string()]);

    // Elsewhere: the record comes back, the material cannot.
    let elsewhere = open_test_store().await;
    let (after, _, applied) = restore_into(
        &elsewhere,
        BackupEnvironment::Hardened,
        clone_payload(&payload),
        None,
        false,
    )
    .await;
    assert_eq!(
        applied.provenance.internal_keys_lost,
        vec!["ik1".to_string()]
    );
    assert!(
        !vta_keys::internal::exists(
            &after.keyspace(vta_keyspaces::INTERNAL_KEYS).unwrap(),
            "ik1"
        )
        .await
        .unwrap()
    );

    // Onto the source itself (same seed, same storage key): kept.
    let seed_store = MemSeedStore::new(&SOURCE_SEED);
    let config_lock = tokio::sync::RwLock::new(test_app_config(source.data_dir.clone()));
    stage_import(
        payload,
        StageRequest {
            target: &source_target,
            config: &config_lock,
            committer: &SeedStoreCommitter {
                seed_store: &seed_store,
            },
            auth: &super_admin_claims(),
            replace_identity: false,
            move_identity: false,
        },
    )
    .await
    .unwrap();
    let PendingRestore::Ready(ready) = restore::load_pending(&source_target, &SOURCE_SEED)
        .await
        .unwrap()
    else {
        panic!("pending")
    };
    let mut config = config_lock.into_inner();

    // A read error says nothing about the key: the restore stops, and the next
    // start runs it again.
    use crate::fault::{At, FAILS};
    let stopped = FAILS
        .scope(At::InternalKey, ready.apply(&source_target, &mut config))
        .await;
    let why = stopped.err().expect("the restore stops").to_string();
    assert!(why.contains("injected failure"), "{why}");
    let PendingRestore::Ready(ready) = restore::load_pending(&source_target, &SOURCE_SEED)
        .await
        .unwrap()
    else {
        panic!("still pending")
    };
    let applied = ready.apply(&source_target, &mut config).await.unwrap();
    assert!(applied.provenance.internal_keys_lost.is_empty());
    assert!(
        vta_keys::internal::exists(
            &source_target
                .keyspace(vta_keyspaces::INTERNAL_KEYS)
                .unwrap(),
            "ik1"
        )
        .await
        .unwrap()
    );
}

/// A pre-v2 backup still restores — including the P0.5 fidelity it already
/// had: path counters carried forward, ACL entries restored losslessly.
#[tokio::test]
async fn a_v1_backup_restores_with_its_fidelity() {
    use vti_common::acl::{AclEntry, Role};

    let base = "m/26'/2'/0'";
    let mut entry = AclEntry::new("did:key:zAcl", Role::Admin, "did:key:zSetup");
    entry.expires_at = Some(1_900_000_000);
    let payload = BackupPayload {
        created_at: None,
        active_seed_hex: hex::encode(SOURCE_SEED),
        active_seed_id: 0,
        seed_records: vec![],
        jwt_signing_key: None,
        key_records: vec![
            crate::ops::tests::mk_key_record("k0", &format!("{base}/0'")),
            crate::ops::tests::mk_key_record("k1", &format!("{base}/1'")),
        ],
        context_records: vec![],
        context_counter: 0,
        path_counters: vec![],
        subcontext_counters: vec![],
        acl_entries: vec![],
        acl_entries_full: vec![serde_json::to_value(&entry).unwrap()],
        seal: None,
        webvh_servers: vec![],
        webvh_dids: vec![],
        webvh_logs: vec![],
        config: vta_sdk::protocols::backup_management::types::BackupConfig {
            vta_did: Some("did:example:v1".into()),
            vta_name: None,
            public_url: None,
            mediator_url: None,
            mediator_did: None,
        },
        audit_logs: vec![],
        imported_secrets: vec![],
        imported_kek_salt: None,
        keyspaces: vec![],
        source_environment: None,
        internal_keys_not_carried: vec![],
    };

    let target = open_test_store().await;
    let (after, config, _) =
        restore_into(&target, BackupEnvironment::Tee, payload, None, false).await;
    assert_eq!(
        restore_gap(&after).await.since,
        None,
        "a backup that does not say when it was made"
    );

    let keys = after.keyspace(vta_keyspaces::KEYS).unwrap();
    assert_eq!(
        keys.get_raw(format!("path_counter:{base}"))
            .await
            .unwrap()
            .as_deref(),
        Some(2u32.to_le_bytes().as_slice()),
        "the recomputed counter must skip both in-use indices"
    );
    let restored: AclEntry = after
        .keyspace(vta_keyspaces::ACL)
        .unwrap()
        .get("acl:did:key:zAcl")
        .await
        .unwrap()
        .expect("acl entry restored");
    assert_eq!(restored.expires_at, Some(1_900_000_000));
    assert_eq!(config.vta_did.as_deref(), Some("did:example:v1"));
}

/// Replacing a different identity detaches hosted-DID registrations: they were
/// made by the source, and re-publishing from here would clobber its slot.
#[tokio::test]
async fn replacing_an_identity_detaches_hosted_dids() {
    let source = open_test_store().await;
    let now = affinidi_time::now();
    let record = vta_sdk::webvh::WebvhDidRecord {
        did: "did:webvh:scid:host.example".into(),
        server_id: "prod".into(),
        mnemonic: "hosted/path".into(),
        scid: "scid".into(),
        context_id: "ctx".into(),
        portable: true,
        log_entry_count: 1,
        pre_rotation_count: 0,
        next_fragment_id: 1,
        created_at: now,
        updated_at: now,
    };
    target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED)
        .keyspace(vta_keyspaces::WEBVH)
        .unwrap()
        .insert(format!("did:{}", record.did), &record)
        .await
        .unwrap();
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:example:lost".into());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    // Refused without the flag…
    let target = open_test_store().await;
    let before = target_for(&target, BackupEnvironment::Plain, &TARGET_SEED);
    let mut running = test_app_config(target.data_dir.clone());
    running.vta_did = Some("did:example:fresh".into());
    let seed_store = MemSeedStore::new(&TARGET_SEED);
    let err = stage_import(
        clone_payload(&payload),
        StageRequest {
            target: &before,
            config: &tokio::sync::RwLock::new(running),
            committer: &SeedStoreCommitter {
                seed_store: &seed_store,
            },
            auth: &super_admin_claims(),
            replace_identity: false,
            move_identity: false,
        },
    )
    .await
    .unwrap_err();
    assert!(format!("{err}").contains("--replace-identity"));

    // …and detaches with it.
    let (after, config, applied) = restore_into(
        &target,
        BackupEnvironment::Plain,
        payload,
        Some("did:example:fresh"),
        true,
    )
    .await;
    assert_eq!(config.vta_did.as_deref(), Some("did:example:lost"));
    assert_eq!(
        applied.provenance.hosted_dids_detached,
        vec!["did:webvh:scid:host.example".to_string()]
    );
    let restored: vta_sdk::webvh::WebvhDidRecord = after
        .keyspace(vta_keyspaces::WEBVH)
        .unwrap()
        .get("did:did:webvh:scid:host.example")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored.server_id, "serverless");
    assert!(restored.mnemonic.is_empty());
}

/// A **move** keeps hosted-DID registrations: the source is retired and this
/// VTA holds the same keys, so it is the same owner of the same slots. The
/// provenance says it was a move.
#[tokio::test]
async fn a_move_keeps_hosted_dids_attached() {
    let source = open_test_store().await;
    let now = affinidi_time::now();
    let record = vta_sdk::webvh::WebvhDidRecord {
        did: "did:webvh:scid:host.example".into(),
        server_id: "prod".into(),
        mnemonic: "agents/my-vta".into(),
        scid: "scid".into(),
        context_id: "ctx".into(),
        portable: true,
        log_entry_count: 1,
        pre_rotation_count: 0,
        next_fragment_id: 1,
        created_at: now,
        updated_at: now,
    };
    target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED)
        .keyspace(vta_keyspaces::WEBVH)
        .unwrap()
        .insert(format!("did:{}", record.did), &record)
        .await
        .unwrap();
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some("did:example:embedded".into());
    let payload = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let (after, config, applied) = restore_into_as(
        &target,
        BackupEnvironment::Plain,
        payload,
        Some("did:example:fresh"),
        false,
        true,
    )
    .await;
    assert_eq!(config.vta_did.as_deref(), Some("did:example:embedded"));
    assert!(applied.provenance.moved);
    assert!(applied.provenance.hosted_dids_detached.is_empty());
    let restored: vta_sdk::webvh::WebvhDidRecord = after
        .keyspace(vta_keyspaces::WEBVH)
        .unwrap()
        .get("did:did:webvh:scid:host.example")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored.server_id, "prod");
    assert_eq!(restored.mnemonic, "agents/my-vta");
}

/// A did:webs slot is detached too when a restore replaces a different
/// identity — into an enclave, whose own identity is the did:webs: the record
/// keeps its slot (the DID names it) and loses only its server, so nothing is
/// published from here to the source's host. The enclave's identity row names
/// the restored DID.
#[tokio::test]
async fn replacing_an_identity_detaches_hosted_webs_dids() {
    const WEBS_DID: &str = "did:webs:did.example.com%3A8443:nodes:EAbcAid";
    let source = open_test_store().await;
    let record = serde_json::json!({
        "did": WEBS_DID,
        "aid": "EAbcAid",
        "contextId": "vta",
        "serverId": "vta-host",
        "mnemonic": "nodes/EAbcAid",
        "domain": "did.example.com:8443",
        "published": true,
        "createdAt": "2026-11-12T00:00:00Z",
        "updatedAt": "2026-11-12T00:00:00Z",
    });
    target_for(&source, BackupEnvironment::Tee, &SOURCE_SEED)
        .keyspace(vta_keyspaces::WEBS)
        .unwrap()
        .insert(format!("did:{WEBS_DID}"), &record)
        .await
        .unwrap();
    let mut config = test_app_config(source.data_dir.clone());
    config.vta_did = Some(WEBS_DID.into());
    let payload = export_from(&source, BackupEnvironment::Tee, &config).await;

    // The same identity keeps its attachment…
    let same = open_test_store().await;
    let (after, _, applied) = restore_into(
        &same,
        BackupEnvironment::Tee,
        clone_payload(&payload),
        Some(WEBS_DID),
        false,
    )
    .await;
    assert!(applied.provenance.hosted_dids_detached.is_empty());
    let kept: serde_json::Value = after
        .keyspace(vta_keyspaces::WEBS)
        .unwrap()
        .get(format!("did:{WEBS_DID}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept["serverId"], "vta-host");

    // …and another one is detached.
    let target = open_test_store().await;
    let (after, config, applied) = restore_into(
        &target,
        BackupEnvironment::Tee,
        payload,
        Some("did:webvh:scid:fresh.example"),
        true,
    )
    .await;
    assert_eq!(
        applied.provenance.hosted_dids_detached,
        vec![WEBS_DID.to_string()]
    );
    let detached: serde_json::Value = after
        .keyspace(vta_keyspaces::WEBS)
        .unwrap()
        .get(format!("did:{WEBS_DID}"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(detached["serverId"], "");
    assert_eq!(
        detached["mnemonic"], "nodes/EAbcAid",
        "the slot is the DID's"
    );
    let mut rest = detached.clone();
    rest["serverId"] = record["serverId"].clone();
    assert_eq!(rest, record, "only the server is cleared");
    assert_eq!(
        get(
            &after.keyspace(vta_keyspaces::KEYS).unwrap(),
            restore::TEE_VTA_DID_KEY
        )
        .await
        .as_deref(),
        Some(WEBS_DID.as_bytes())
    );
    assert_eq!(config.vta_did.as_deref(), Some(WEBS_DID));
}

// ─── Keys made after a restore ───────────────────────────────────────────────

const CTX_BASE: &str = "m/26'/2'/0'";

struct Handles {
    keys: KeyspaceHandle,
    contexts: KeyspaceHandle,
}

fn handles(target: &BackupTarget<'_>) -> Handles {
    Handles {
        keys: target.keyspace(vta_keyspaces::KEYS).unwrap(),
        contexts: target.keyspace(vta_keyspaces::CONTEXTS).unwrap(),
    }
}

impl Handles {
    async fn new_key(&self) -> String {
        vta_keys::paths::allocate_path(&self.keys, CTX_BASE)
            .await
            .unwrap()
    }

    /// A child of the context `acme`, whose base is [`CTX_BASE`].
    async fn new_child(&self) -> String {
        vta_support::contexts::allocate_context_index(&self.contexts, CTX_BASE, "ctx_counter:acme")
            .await
            .unwrap()
            .1
    }

    async fn new_context(&self) -> String {
        let base = vta_support::contexts::CONTEXT_KEY_BASE;
        vta_support::contexts::allocate_context_index(&self.contexts, base, "ctx_counter")
            .await
            .unwrap()
            .1
    }

    async fn branch(&self) -> Option<u32> {
        use vti_common::store::branch::{CONTEXT_BRANCH_ROW, KEY_BRANCH_ROW, in_force};
        let keys = in_force(&self.keys, KEY_BRANCH_ROW).await.unwrap();
        let contexts = in_force(&self.contexts, CONTEXT_BRANCH_ROW).await.unwrap();
        assert_eq!(keys, contexts, "keys and contexts are in the same branch");
        keys
    }

    async fn count(&self, row: &str) -> u32 {
        let ks = if row.starts_with("ctx") {
            &self.contexts
        } else {
            &self.keys
        };
        vti_common::store::counter::peek_u32(ks, row).await.unwrap()
    }
}

/// The same backup restored over the VTA that went on, and on two fresh
/// machines: no path is handed out twice, by any of them.
#[tokio::test]
async fn a_restore_never_hands_out_a_path_again() {
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let live = target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED);
    handles(&live).new_key().await;
    handles(&live).new_child().await;
    let backup = export_from(&source, BackupEnvironment::Plain, &config).await;

    let mut keys = Vec::new();
    let mut children = Vec::new();
    let mut contexts = Vec::new();
    for _ in 0..3 {
        keys.push(handles(&live).new_key().await);
        children.push(handles(&live).new_child().await);
        contexts.push(handles(&live).new_context().await);
    }
    let mut branches = std::collections::BTreeSet::new();
    let (first, second) = (open_test_store().await, open_test_store().await);
    for store in [&source, &first, &second] {
        let (after, _, _) = restore_into(
            store,
            BackupEnvironment::Plain,
            clone_payload(&backup),
            None,
            false,
        )
        .await;
        let after = handles(&after);
        branches.insert(after.branch().await.expect("a restore draws a branch"));
        for _ in 0..3 {
            keys.push(after.new_key().await);
            children.push(after.new_child().await);
            contexts.push(after.new_context().await);
        }
    }
    assert_eq!(branches.len(), 3, "each restore has its own: {branches:?}");
    for paths in [&keys, &children, &contexts] {
        let distinct: std::collections::BTreeSet<_> = paths.iter().collect();
        assert_eq!(distinct.len(), paths.len(), "{paths:?}");
    }
}

/// The counters come back at the highest value known: the backup's, this
/// VTA's own, or what a kept key's path shows.
#[tokio::test]
async fn a_restore_never_puts_a_counter_back() {
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let row = |n: u8| format!("path_counter:m/26'/2'/{n}'");
    let set = |ks: KeyspaceHandle, row: String, n: u32| async move {
        ks.insert_raw(row, n.to_le_bytes().to_vec()).await.unwrap()
    };
    let of_backup = handles(&target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED));
    set(of_backup.keys.clone(), row(0), 9).await;
    set(of_backup.keys.clone(), row(1), 2).await;
    set(of_backup.contexts.clone(), "ctx_counter".into(), 3).await;
    set(of_backup.contexts.clone(), "ctx_counter:acme".into(), 6).await;
    let backup = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let own = handles(&target_for(&target, BackupEnvironment::Plain, &TARGET_SEED));
    set(own.keys.clone(), row(0), 4).await;
    set(own.keys.clone(), row(1), 7).await;
    set(own.contexts.clone(), "ctx_counter".into(), 8).await;
    set(own.contexts.clone(), "ctx_counter:acme".into(), 1).await;
    // Of a deleted key whose counter is lost, and of one at a path that was
    // chosen by hand, far above every counter.
    let tie = |id: &str, path: &str| serde_json::json!({ "keyId": id, "publicKey": "z6Mk", "derivationPath": path });
    for (id, path) in [
        ("a", "m/26'/2'/2'/11'"),
        ("b", "m/26'/2'/2'/900000'"),
        ("c", "m/26'/2'/2'/2000000000'"),
    ] {
        own.keys
            .insert(format!("ties:key:{id}"), &tie(id, path))
            .await
            .unwrap();
    }

    let (after, _, _) = restore_into(&target, BackupEnvironment::Plain, backup, None, false).await;
    let after = handles(&after);
    assert_eq!(after.count(&row(0)).await, 9, "the backup's");
    assert_eq!(after.count(&row(1)).await, 7, "this VTA's");
    assert_eq!(after.count(&row(2)).await, 12, "a kept key's");
    assert_eq!(after.count("ctx_counter").await, 8);
    assert_eq!(after.count("ctx_counter:acme").await, 6);
}

/// A row that cannot be read stops neither the import nor, once the store is
/// emptied, the restore: not one of this VTA's own, nor one of the backup.
#[tokio::test]
async fn a_restore_passes_over_counters_that_cannot_be_read() {
    let source = open_test_store().await;
    let config = test_app_config(source.data_dir.clone());
    let live = handles(&target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED));
    live.new_key().await;
    let bad = |ks: &KeyspaceHandle, row: &'static str| {
        let ks = ks.clone();
        async move { ks.insert_raw(row, vec![1, 2, 3]).await.unwrap() }
    };
    bad(&live.keys, "path_counter:m/26'/2'/7'").await;
    bad(&live.keys, "ties:key:broken").await;
    bad(&live.contexts, "ctx_counter:lost").await;
    // One name, as its digest is one: the VTA's own can be read.
    bad(&live.keys, "ties:key:both").await;
    let backup = export_from(&source, BackupEnvironment::Plain, &config).await;

    let target = open_test_store().await;
    let own = handles(&target_for(&target, BackupEnvironment::Plain, &TARGET_SEED));
    own.new_key().await;
    own.new_key().await;
    bad(&own.keys, "path_counter:m/26'/2'/8'").await;
    bad(&own.contexts, "ctx_counter").await;
    bad(&own.keys, "ties:key:own").await;
    let tie = serde_json::json!({ "keyId": "k", "publicKey": "z6Mk" });
    own.keys.insert("ties:key:both", &tie).await.unwrap();

    // The person who restores is told, in the preview and in the answer.
    let before = target_for(&target, BackupEnvironment::Plain, &TARGET_SEED);
    let rows = crate::ops::damaged_rows(&before, &backup).await.unwrap();
    let of_backup = crate::ops::damaged_rows_of_backup(&backup);
    let note = crate::ops::damage_note(&rows);
    for row in [
        "path_counter:m/26'/2'/7'",
        "ctx_counter:lost",
        "ties:key:broken",
        "ties:key:both",
    ] {
        let named = format!("`{}` of the backup", row.escape_debug());
        assert!(of_backup.contains(&named), "{of_backup:?}");
        assert!(note.contains(&named), "{note}");
    }
    for row in ["path_counter:m/26'/2'/8'", "ctx_counter", "ties:key:own"] {
        let named = format!("`{}` of this VTA", row.escape_debug());
        assert!(note.contains(&named), "{note}");
    }
    assert!(note.contains("refuses to release any private key"));
    assert_eq!(crate::ops::damage_note(&[]), "");
    // The answer itself, from a VTA of its own.
    let fresh = open_test_store().await;
    let config = tokio::sync::RwLock::new(test_app_config(fresh.data_dir.clone()));
    let answer = stage_import(
        clone_payload(&backup),
        StageRequest {
            target: &target_for(&fresh, BackupEnvironment::Plain, &TARGET_SEED),
            config: &config,
            committer: &SeedStoreCommitter {
                seed_store: &MemSeedStore::new(&TARGET_SEED),
            },
            auth: &super_admin_claims(),
            replace_identity: false,
            move_identity: false,
        },
    )
    .await
    .unwrap();
    let told = crate::ops::damage_note(&crate::ops::some_of_each(of_backup));
    assert!(answer.message.unwrap().ends_with(&told));
    // Many of one kind hide neither the other nor their number.
    let mut many = vec!["`path_counter:x` of the backup".to_string(); 30];
    many.push("`ties:key:x` of the backup".into());
    let some = crate::ops::some_of_each(many);
    assert_eq!(some.len(), 12, "{some:?}");
    assert_eq!(some[11], "20 more");
    assert!(crate::ops::damage_note(&some).contains("refuses to release any private key"));

    let (after, _, applied) =
        restore_into(&target, BackupEnvironment::Plain, backup, None, false).await;
    assert_eq!(applied.provenance.damaged_rows, rows, "for the audit row");
    let after = handles(&after);
    // Kept, so that whoever asks whose a key was is still refused.
    for (row, readable) in [("broken", false), ("own", false), ("both", true)] {
        let value = after.keys.get_raw(format!("ties:key:{row}")).await.unwrap();
        let value = value.expect("no row is dropped");
        let read = serde_json::from_slice::<vta_support::ties::KeyTie>(&value);
        assert_eq!(read.is_ok(), readable, "{row}");
    }
    assert!(vta_support::ties::all_keys(&after.keys).await.is_err());
    let branch = after.branch().await.expect("a branch is in force");
    assert_eq!(after.count(&format!("path_counter:{CTX_BASE}")).await, 2);
    // Written anew, so that nothing trips over them later.
    assert_eq!(after.count("path_counter:m/26'/2'/7'").await, 0);
    // Every plain index counts as a child's (VTI-CTX-037).
    let all = vti_common::store::branch::FIRST;
    assert_eq!(after.count("ctx_counter:lost").await, all);
    assert_eq!(after.count("ctx_counter").await, all);
    assert_eq!(after.new_key().await, format!("{CTX_BASE}/{branch}'/0'"));
}

/// A restore that stops after the wipe, or before the branch is written, is
/// applied again at the next start and ends the same way as one that did not
/// stop: a branch in force, no counter put back.
#[tokio::test]
async fn a_restore_cut_off_is_finished_by_the_next_start() {
    for stops in [crate::fault::At::Wiped, crate::fault::At::StateWritten] {
        for env in [BackupEnvironment::Plain, BackupEnvironment::Hardened] {
            let source = open_test_store().await;
            let config = test_app_config(source.data_dir.clone());
            let live = target_for(&source, BackupEnvironment::Plain, &SOURCE_SEED);
            handles(&live).new_key().await;
            let backup = export_from(&source, BackupEnvironment::Plain, &config).await;

            let target = open_test_store().await;
            let before = target_for(&target, env, &TARGET_SEED);
            for _ in 0..4 {
                handles(&before).new_key().await;
                handles(&before).new_child().await;
            }
            let seed_store = MemSeedStore::new(&TARGET_SEED);
            let config_lock = tokio::sync::RwLock::new(test_app_config(target.data_dir.clone()));
            stage_import(
                backup,
                StageRequest {
                    target: &before,
                    config: &config_lock,
                    committer: &SeedStoreCommitter {
                        seed_store: &seed_store,
                    },
                    auth: &super_admin_claims(),
                    replace_identity: false,
                    move_identity: false,
                },
            )
            .await
            .unwrap();
            let seed = seed_store.current();
            let after = target_for(&target, env, &seed);
            let mut config = config_lock.into_inner();
            let ready = || async {
                match restore::load_pending(&after, &seed).await.unwrap() {
                    PendingRestore::Ready(ready) => ready,
                    _ => panic!("{stops:?}/{env:?}: the restore must still be pending"),
                }
            };
            let first = ready().await;
            let cut = crate::fault::FAILS
                .scope(stops, first.apply(&after, &mut config))
                .await;
            assert!(cut.is_err(), "{stops:?}/{env:?}");

            let second = ready().await;
            second.apply(&after, &mut config).await.unwrap();
            second.finish(&after).await.unwrap();
            let h = handles(&after);
            let branch = h.branch().await.expect("a branch is in force");
            assert_eq!(h.count(&format!("path_counter:{CTX_BASE}")).await, 4);
            assert_eq!(h.count("ctx_counter:acme").await, 4);
            assert_eq!(h.new_key().await, format!("{CTX_BASE}/{branch}'/0'"));
        }
    }
}

/// Two restores in a row: each draws its own branch, and the counters of the
/// first stay known, for a search.
#[tokio::test]
async fn a_second_restore_keeps_what_the_first_branch_counted() {
    let store = open_test_store().await;
    let config = test_app_config(store.data_dir.clone());
    let live = target_for(&store, BackupEnvironment::Plain, &SOURCE_SEED);
    handles(&live).new_key().await;
    let backup = export_from(&store, BackupEnvironment::Plain, &config).await;

    let mut seen = Vec::new();
    for turn in 0..2 {
        let (after, _, _) = restore_into(
            &store,
            BackupEnvironment::Plain,
            clone_payload(&backup),
            None,
            false,
        )
        .await;
        let h = handles(&after);
        for _ in 0..=turn {
            h.new_key().await;
            h.new_child().await;
        }
        seen.push(h.branch().await.unwrap());
    }
    assert_ne!(seen[0], seen[1]);
    let h = handles(&live);
    let bases = vta_keys::paths::counted_bases(&h.keys, CTX_BASE)
        .await
        .unwrap();
    let next = |branch| bases.iter().find(|b| b.branch == branch).map(|b| b.next);
    assert_eq!(next(None), Some(1));
    assert_eq!(next(Some(seen[0])), Some(1));
    assert_eq!(next(Some(seen[1])), Some(2));
    assert_eq!(h.count(&format!("ctx_counter:acme~{}", seen[0])).await, 1);
    assert_eq!(h.count(&format!("ctx_counter:acme~{}", seen[1])).await, 2);
}
