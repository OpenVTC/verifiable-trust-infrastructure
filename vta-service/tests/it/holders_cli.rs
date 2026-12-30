//! `vta holders`, driven as an operator drives it: the real `vta` binary, a
//! real config file and a real store on disk; and the record it keeps, carried
//! by a backup into another store on disk (VTI-KEY-226, VTI-KEY-227).
#![cfg(feature = "webvh")]

use std::path::{Path, PathBuf};
use std::process::Command;

use vta_backup::{BackupTarget, SeedStoreCommitter, ops, restore};
use vta_sdk::protocols::backup_management::types::BackupEnvironment;
use vta_service::audit::VtaAuditEvent;
use vta_service::config::AppConfig;
use vta_service::keys::seed_store::SeedStore;
use vta_service::operations::dids::holder_record;
use vta_service::webvh_store;
use vti_common::config::StoreConfig;
use vti_common::error::AppError;
use vti_common::store::Store;

const SEED: [u8; 64] = [0x42; 64];
const OWN: &str = "did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD";
const REGISTRY: &str = "did:webvh:QmRegistry:registry.example";
const FREE: &str = "did:webvh:QmFree:free.example";
const UNHELD: &str = "did:webvh:QmNobody:nobody.example";
const CREDENTIAL: &str = "did:key:z6MkRegistryCredential";
const OTHER: &str = "did:webvh:QmOther:other-vta.example";
const PASSWORD: &str = "correct horse battery staple";

fn storage_key() -> [u8; 32] {
    *vta_service::hardened_bootstrap::derive_storage_key(&SEED, "vta-storage-v1")
}

fn write_config(dir: &Path) -> PathBuf {
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let path = dir.join("config.toml");
    let seed: String = SEED.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(
        &path,
        format!(
            "vta_did = \"{OWN}\"\n[store]\ndata_dir = \"{}\"\n[auth]\njwt_signing_key = \
             \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n[secrets]\nseed = \"{seed}\"\n",
            data_dir.display()
        ),
    )
    .unwrap();
    path
}

fn vta(config: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vta"))
        .arg("--config")
        .arg(config)
        .args(args)
        .output()
        .expect("run vta");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

fn ok(config: &Path, args: &[&str]) -> String {
    let (ok, out) = vta(config, args);
    assert!(ok, "{args:?}: {out}");
    out
}

fn refused(config: &Path, args: &[&str]) -> String {
    let (ok, out) = vta(config, args);
    assert!(!ok, "{args:?} was not refused: {out}");
    out
}

/// The store as the `vta` binary opens it. Dropped before the binary runs:
/// one process holds it at a time.
fn open(dir: &Path) -> Store {
    let store = Store::open(&StoreConfig {
        data_dir: dir.join("data"),
    })
    .expect("open store")
    .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    store
        .seal(storage_key(), &[vta_keyspaces::BOOTSTRAP])
        .expect("seal");
    store
}

/// A VTA's store on disk with two DIDs, the registry's keys released to a
/// credential.
async fn seeded(dir: &Path) -> PathBuf {
    let config = write_config(dir);
    // The binary formats the store.
    ok(&config, &["contexts", "create", "--id", "registry"]);
    let store = open(dir);
    let webvh = store.keyspace(vta_keyspaces::WEBVH).unwrap();
    let now = affinidi_time::now();
    for did in [REGISTRY, FREE] {
        let record = vta_sdk::webvh::WebvhDidRecord {
            did: did.into(),
            server_id: "prod".into(),
            mnemonic: "hosted".into(),
            scid: did.split(':').nth(2).unwrap().into(),
            context_id: "registry".into(),
            portable: false,
            log_entry_count: 1,
            pre_rotation_count: 1,
            next_fragment_id: 2,
            created_at: now,
            updated_at: now,
        };
        webvh_store::store_did(&webvh, &record).await.unwrap();
    }
    webvh_store::mark_secrets_exported(&webvh, REGISTRY, "trust-task")
        .await
        .unwrap();
    let acl = store.keyspace(vta_keyspaces::ACL).unwrap();
    holder_record::record_taken(
        &webvh,
        &acl,
        REGISTRY,
        Some(CREDENTIAL),
        Some("trust-registry"),
        "provision-integration",
    )
    .await
    .unwrap();
    store.persist().await.unwrap();
    config
}

/// `(action, resource, detail)` of every correction in the audit log, whose
/// chain must still verify.
async fn corrections(dir: &Path) -> Vec<(String, String, String)> {
    let store = open(dir);
    let ks = store.keyspace(vta_keyspaces::AUDIT).unwrap();
    let report = vta_service::operations::audit::verify_audit_chain(&ks)
        .await
        .unwrap();
    assert!(report.verified, "{report:?}");
    let mut rows = Vec::new();
    for (key, value) in ks.prefix_iter_raw("log:").await.unwrap() {
        if String::from_utf8_lossy(&key).contains("chain") {
            continue;
        }
        let env: vta_service::audit::VtaAuditEnvelope = serde_json::from_slice(&value).unwrap();
        let VtaAuditEvent::VtaOperation(op) = env.event else {
            continue;
        };
        if op.action.starts_with("did.holder.") {
            assert_eq!(
                env.actor_did_plain.as_deref(),
                Some("vta-cli (break-glass)")
            );
            rows.push((
                op.action,
                op.resource.or(env.target_did_plain).unwrap_or_default(),
                op.detail.unwrap_or_default(),
            ));
        }
    }
    rows
}

/// The three commands, one process each, on one store.
#[tokio::test]
async fn an_operator_lists_and_corrects_the_holder_record() {
    let dir = tempfile::tempdir().unwrap();
    let config = seeded(dir.path()).await;

    let out = ok(&config, &["holders", "list"]);
    for said in [REGISTRY, "this VTA", CREDENTIAL, "a trust-registry"] {
        assert!(out.contains(said), "`{said}` is missing: {out}");
    }
    assert!(!out.contains(FREE), "a DID nobody holds is left out: {out}");
    let out = ok(&config, &["holders", "list", FREE]);
    assert!(out.contains("nobody outside this VTA"), "{out}");

    // What is refused changes nothing and leaves no audit row.
    let set = |did: &'static str, to: &'static str| {
        [
            "holders",
            "set-owner",
            did,
            "--vta",
            to,
            "--reason",
            "moved",
        ]
    };
    refused(&config, &set(REGISTRY, "the other site"));
    refused(&config, &set("did:web:nobody.example", OTHER));
    let back = |did: &'static str| {
        [
            "holders",
            "set-owner",
            did,
            "--this-vta",
            "--reason",
            "back",
        ]
    };
    refused(&config, &back(UNHELD));
    let out = refused(&config, &set(OWN, OTHER));
    assert!(out.contains("own identity"), "{out}");
    let out = refused(&config, &set(REGISTRY, OWN));
    assert!(out.contains("--this-vta"), "{out}");
    refused(
        &config,
        &["holders", "set-owner", REGISTRY, "--reason", "x"],
    );
    refused(&config, &["holders", "clear", REGISTRY]);
    refused(&config, &["holders", "clear", FREE, "--reason", "x"]);
    assert_eq!(corrections(dir.path()).await, []);

    let out = ok(&config, &set(REGISTRY, OTHER));
    assert!(out.contains(&format!("the VTA {OTHER}")), "{out}");
    ok(&config, &set(REGISTRY, OTHER));
    let out = ok(
        &config,
        &["holders", "clear", REGISTRY, "--reason", "host retired"],
    );
    assert!(out.contains("nobody outside this VTA"), "{out}");
    let out = ok(&config, &["holders", "list"]);
    assert!(
        out.contains(REGISTRY) && out.contains(OTHER) && !out.contains(CREDENTIAL),
        "cleared, and still listed for its owner: {out}"
    );
    let out = ok(&config, &back(REGISTRY));
    assert!(!out.contains("Warning"), "its log is here: {out}");
    let out = ok(&config, &["holders", "list"]);
    assert!(!out.contains(REGISTRY), "{out}");

    let rows = corrections(dir.path()).await;
    let what: Vec<_> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(
        what,
        [
            "did.holder.owner_set",
            "did.holder.cleared",
            "did.holder.owner_set"
        ],
        "one row per change made: {rows:?}"
    );
    assert!(rows.iter().all(|r| r.1 == REGISTRY), "{rows:?}");
    assert!(rows[0].2.contains("moved") && rows[1].2.contains("host retired"));

    // One not held here, as after a restore from an older backup. Taking it
    // back warns: nothing here says whether anybody uses it.
    let out = ok(&config, &set(UNHELD, OTHER));
    assert!(!out.contains("Warning"), "{out}");
    let out = ok(&config, &["holders", "list"]);
    assert!(out.contains(UNHELD) && out.contains(OTHER), "{out}");
    let out = ok(&config, &back(UNHELD));
    assert!(
        out.contains("Warning") && out.contains("holds no log"),
        "{out}"
    );
    assert_eq!(corrections(dir.path()).await.len(), rows.len() + 2);
}

/// A seed store on the config file's seed, as both VTAs here are.
struct ConfigSeed;

impl SeedStore for ConfigSeed {
    fn get(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<Vec<u8>>, AppError>> + Send + '_>,
    > {
        Box::pin(async { Ok(Some(SEED.to_vec())) })
    }
    fn set(
        &self,
        seed: &[u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + '_>>
    {
        assert_eq!(seed, SEED, "the restored seed is the source's");
        Box::pin(async { Ok(()) })
    }
}

fn target(store: &Store) -> BackupTarget<'_> {
    BackupTarget {
        store,
        environment: BackupEnvironment::Hardened,
    }
}

/// A DID handed over stays handed over through a backup: restored on another
/// host, the VTA still refuses to write its log, and an operator can still see
/// who took its keys.
#[tokio::test]
async fn a_recorded_owner_survives_a_backup_round_trip() {
    let source = tempfile::tempdir().unwrap();
    let config = seeded(source.path()).await;
    ok(
        &config,
        &[
            "holders",
            "set-owner",
            REGISTRY,
            "--vta",
            OTHER,
            "--reason",
            "moved",
        ],
    );
    let listed = ok(&config, &["holders", "list"]);

    let auth = vti_common::auth::AuthClaims {
        did: "did:key:z6MkAdmin".into(),
        role: vti_common::acl::Role::Admin,
        allowed_contexts: Vec::new(),
        session_id: "internal:backup".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    };
    let envelope = {
        let store = open(source.path());
        let config = AppConfig::load(Some(config)).unwrap();
        ops::export_backup(
            &target(&store),
            &ConfigSeed,
            &config,
            &auth,
            PASSWORD,
            false,
        )
        .await
        .expect("export")
    };
    let payload = ops::decrypt_backup(&envelope, PASSWORD).expect("decrypt");

    let restored = tempfile::tempdir().unwrap();
    let config = write_config(restored.path());
    ok(&config, &["contexts", "create", "--id", "replaced"]);
    let running = tokio::sync::RwLock::new(AppConfig::load(Some(config.clone())).unwrap());
    {
        let store = open(restored.path());
        ops::stage_import(
            payload,
            ops::StageRequest {
                target: &target(&store),
                config: &running,
                committer: &SeedStoreCommitter {
                    seed_store: &ConfigSeed,
                },
                auth: &auth,
                replace_identity: false,
                move_identity: false,
            },
        )
        .await
        .expect("stage");
        store.persist().await.unwrap();
    }
    {
        // The next start applies it.
        let store = open(restored.path());
        let restore::PendingRestore::Ready(ready) =
            restore::load_pending(&target(&store), &SEED).await.unwrap()
        else {
            panic!("the restore is pending");
        };
        let mut config = running.into_inner();
        ready
            .apply(&target(&store), &mut config)
            .await
            .expect("apply");
        ready.finish(&target(&store)).await.unwrap();

        let webvh = store.keyspace(vta_keyspaces::WEBVH).unwrap();
        let refusal = holder_record::refuse_other_owner(&webvh, REGISTRY)
            .await
            .unwrap_err();
        assert!(refusal.to_string().contains(OTHER), "{refusal}");
        holder_record::refuse_other_owner(&webvh, FREE)
            .await
            .unwrap();
        store.persist().await.unwrap();
    }
    assert_eq!(
        ok(&config, &["holders", "list"]),
        listed,
        "the restored VTA lists what the source did"
    );

    // The restore protects the slots created since the backup, until an
    // operator ends that, once.
    let end = [
        "did-mgmt",
        "servers",
        "end-restore-protection",
        "--reason",
        "all accounted for",
    ];
    refused(&config, &end[..3]);
    ok(&config, &end);
    let out = refused(&config, &end);
    assert!(out.contains("no protection is in force"), "{out}");
}

/// `vta holders confirm`: the one way to close a revocation whose holder never
/// answers. It is recorded as an operator's word and audited, and is taken only
/// for a holder of the change and the answer the change waits for.
#[tokio::test]
async fn an_operator_confirms_for_a_holder_that_cannot_answer() {
    let dir = tempfile::tempdir().unwrap();
    let config = seeded(dir.path()).await;
    let key = format!("held-changes:{REGISTRY}");
    let row = serde_json::json!({ "changes": [{
        "changeId": "urn:uuid:revocation",
        "did": REGISTRY,
        "contextId": "registry",
        "phase": "revoke",
        "state": "waitingForHolder",
        "add": [],
        "remove": [{ "keyId": format!("{REGISTRY}#key-1"), "messaging": true }],
        "holders": [{ "entry": "entry-of-registry" }],
        "letOut": true,
        "startedBy": CREDENTIAL,
        "startedAt": 1_800_000_000,
    }]});
    {
        let store = open(dir.path());
        let webvh = store.keyspace(vta_keyspaces::WEBVH).unwrap();
        webvh.insert(key.clone(), &row).await.unwrap();
        store.persist().await.unwrap();
    }
    let confirm = |change: &'static str, holder: &'static str, gate: &'static str| {
        [
            "holders",
            "confirm",
            REGISTRY,
            "--change",
            change,
            "--holder",
            holder,
            "--gate",
            gate,
            "--reason",
            "disk wiped",
        ]
    };
    let id = "urn:uuid:revocation";
    refused(
        &config,
        &confirm("urn:uuid:other", "entry-of-registry", "revoked"),
    );
    refused(&config, &confirm(id, "somebody", "revoked"));
    refused(&config, &confirm(id, "entry-of-registry", "loaded"));
    refused(&config, &confirm(id, "entry-of-registry", "sworn"));
    assert_eq!(corrections(dir.path()).await, []);

    let out = ok(&config, &confirm(id, "entry-of-registry", "revoked"));
    assert!(out.contains("completed"), "{out}");
    refused(&config, &confirm(id, "entry-of-registry", "revoked"));
    let rows = corrections(dir.path()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "did.holder.confirmed");
    assert!(rows[0].2.contains("gate=revoked") && rows[0].2.contains("disk wiped"));

    let store = open(dir.path());
    let webvh = store.keyspace(vta_keyspaces::WEBVH).unwrap();
    let after: serde_json::Value = webvh.get(key).await.unwrap().unwrap();
    let said = &after["changes"][0]["holders"][0]["confirmations"][0];
    assert_eq!(said["confirmedBy"], "administrator", "{after}");
}
