//! A VTA set up by the library's setup engine and run in this process
//! ([`vta_service::embedded::EmbeddedVta`]), driven by the real `VtaClient`
//! over its loopback REST listener — the path an application that gives its
//! user a personal VTA (openvtc's quick start) takes.
#![cfg(all(feature = "setup", feature = "rest"))]

use vta_sdk::client::{AutoConnect, VtaClient};
use vta_service::config::AppConfig;
use vta_service::embedded::EmbeddedVta;
use vta_service::setup::{SilentUi, WizardInputs, apply_inputs};

/// Set up a personal VTA with `admin` as its owner: a REST-only, `did:key` VTA
/// whose seed sits in an encrypted file under the data directory, keyed by a
/// passphrase file (the test stand-in for the host application's own protected
/// storage; a cleartext seed is refused, since the store is always encrypted
/// under a key derived from it).
async fn set_up(root: &std::path::Path, admin: &str) -> AppConfig {
    let config_path = root.join("config.toml");
    let passphrase = root.join("seed-passphrase");
    std::fs::write(&passphrase, "embedded test passphrase").expect("passphrase file");
    let inputs: WizardInputs = toml::from_str(&format!(
        r#"
        config_path = {config:?}
        data_dir    = {data:?}
        vta_name    = "embedded"
        # An embedded VTA's REST is a loopback port picked at each start, which
        # nothing advertises.
        rest_local_only = true
        admin_did   = {admin:?}

        [services]
        rest    = true
        didcomm = false

        [secrets]
        backend = "encrypted_file"
        kek = {{ source = "passphrase", file = {passphrase:?} }}

        [messaging]
        kind = "skip"

        [vta_did]
        kind = "create_did_key"
        "#,
        config = config_path.display().to_string(),
        data = root.join("data").display().to_string(),
        passphrase = passphrase.display().to_string(),
    ))
    .expect("setup inputs");
    apply_inputs(inputs, &SilentUi).await.expect("setup");
    AppConfig::load(Some(config_path)).expect("load the config setup wrote")
}

async fn connect(vta: &EmbeddedVta, vta_did: &str, admin: &str, admin_key: &str) -> VtaClient {
    VtaClient::connect_auto(AutoConnect {
        vta_url: &vta.rest_url(),
        vta_did,
        credential_did: admin,
        private_key_multibase: admin_key,
        mediator_did: None,
    })
    .await
    .expect("authenticate to the embedded VTA")
    .client
}

/// Set up, start, use, stop — then start the same VTA again in the same
/// process, which is what an application does every time its user reopens it.
/// The second start is the one that used to fail: the service assumed it owned
/// the process (a global metrics recorder installed twice panics).
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_vta_serves_its_owner_and_restarts_in_process() {
    let root = tempfile::tempdir().expect("tempdir");
    let (admin, admin_key, _) = vta_sdk::did_key::generate_did_key().expect("admin did:key");
    let config = set_up(root.path(), &admin).await;
    let vta_did = config.vta_did.clone().expect("setup minted a VTA DID");

    // The second start binds the port the first one picked, as a host
    // application does so the VTA's URL survives a restart.
    let mut port = 0;
    for generation in 0..2 {
        let vta = EmbeddedVta::start_on(config.clone(), None, port)
            .await
            .expect("start the embedded VTA");
        if generation == 0 {
            port = vta.rest_port();
        } else {
            assert_eq!(vta.rest_port(), port, "the restart keeps the port");
        }
        assert!(
            vta.rest_url().starts_with("http://127.0.0.1:"),
            "an embedded VTA listens on loopback only: {}",
            vta.rest_url()
        );

        let client = connect(&vta, &vta_did, &admin, &admin_key).await;
        let contexts = client
            .list_contexts()
            .await
            .unwrap_or_else(|e| panic!("generation {generation}: list contexts: {e}"));
        assert!(
            !contexts.contexts.is_empty(),
            "generation {generation}: setup's seed context is served"
        );

        vta.shutdown().await.expect("clean shutdown");
    }
}

/// The service as the `vta` binary runs it (or, with a `shutdown` token, as an
/// embedding application does), over a store that is then poisoned: its tables'
/// directory goes away and the next flush fails.
async fn run_until_poisoned(
    root: &std::path::Path,
    shutdown: Option<tokio_util::sync::CancellationToken>,
) -> tokio::task::JoinHandle<Result<(), vta_service::error::AppError>> {
    use std::time::{Duration, Instant};
    use vta_service::server::{RunOptions, run_with_poison_exit};

    let (admin, _, _) = vta_sdk::did_key::generate_did_key().expect("admin did:key");
    let mut config = set_up(root, &admin).await;
    config.fjall.write_buffer = Some(1024 * 1024);
    let data = config.store.data_dir.clone();
    let store = vta_service::store::Store::open_with(&config.store, &config.fjall)
        .expect("open the store")
        .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    let seeds: std::sync::Arc<dyn vta_service::keys::seed_store::SeedStore> = std::sync::Arc::from(
        vta_service::keys::seed_store::create_seed_store(&config).expect("seed store"),
    );
    let key = vta_service::hardened_bootstrap::load_boot_secrets(&config, &*seeds, &store)
        .await
        .expect("boot secrets")
        .storage_key;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let livez = format!("http://{}/livez", listener.local_addr().unwrap());

    let vta = tokio::spawn(run_with_poison_exit(
        config,
        store.clone(),
        seeds,
        Some(key),
        None,
        RunOptions {
            shutdown,
            rest_listener: Some(listener),
            ..RunOptions::default()
        },
        vti_common::health::PoisonExit {
            check_every: Duration::from_millis(50),
            grace: Duration::from_secs(1),
            // Never within the test: it would end the test runner.
            shutdown_limit: Duration::from_secs(3600),
        },
    ));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !reqwest::get(&livez).await.is_ok_and(|r| r.status() == 200) {
        assert!(!vta.is_finished(), "the VTA did not start");
        assert!(Instant::now() < deadline, "no answer on /livez");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let writes = store
        .keyspace(vta_service::keyspaces::SESSIONS)
        .expect("keyspace");
    std::fs::remove_dir_all(&data).expect("remove the data directory");
    for n in 0..4_096u32 {
        if writes
            .insert_raw(format!("session:fill-{n}").into_bytes(), vec![7u8; 1024])
            .await
            .is_err()
        {
            break;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while !writes
        .probe()
        .await
        .is_err_and(|e| e.to_string().to_lowercase().contains("poisoned"))
    {
        assert!(Instant::now() < deadline, "the store never poisoned");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    vta
}

/// `main` exits 1 on this error, and the supervisor starts the VTA again.
#[tokio::test(flavor = "multi_thread")]
async fn a_vta_with_a_poisoned_store_stops_with_an_error() {
    let root = tempfile::tempdir().expect("tempdir");
    let vta = run_until_poisoned(root.path(), None).await;
    let ended = tokio::time::timeout(std::time::Duration::from_secs(60), vta)
        .await
        .expect("the VTA did not stop")
        .expect("join");
    let err = ended.expect_err("a poisoned store is not a clean stop");
    assert!(err.to_string().contains("poisoned"), "{err}");
}

/// Nothing restarts an embedded VTA, so it stays up for its host to stop.
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_vta_with_a_poisoned_store_waits_for_its_host() {
    let root = tempfile::tempdir().expect("tempdir");
    let shutdown = tokio_util::sync::CancellationToken::new();
    let vta = run_until_poisoned(root.path(), Some(shutdown.clone())).await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert!(!vta.is_finished(), "it stopped by itself");
    shutdown.cancel();
    vta.await.expect("join").expect("an ordinary stop");
}

/// An embedded VTA exports a backup of itself in-process — the first step of a
/// move to a hosted VTA — and the backup decrypts to the same identity.
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_vta_exports_a_backup_of_itself() {
    let root = tempfile::tempdir().expect("tempdir");
    let (admin, _key, _) = vta_sdk::did_key::generate_did_key().expect("admin did:key");
    let config = set_up(root.path(), &admin).await;
    let vta_did = config.vta_did.clone().expect("a VTA DID");

    let vta = EmbeddedVta::start(config, None).await.expect("start");
    let password = "correct horse battery staple";
    let bytes = vta.export_backup(password, false).await.expect("export");
    vta.shutdown().await.expect("shutdown");

    let envelope: vta_sdk::protocols::backup_management::types::BackupEnvelope =
        serde_json::from_slice(&bytes).expect("a backup envelope");
    assert_eq!(envelope.source_did.as_deref(), Some(vta_did.as_str()));
    let (payload, preview) = vta_backup::ops::preview_import(&envelope, password)
        .await
        .expect("the password opens it");
    assert_eq!(payload.config.vta_did.as_deref(), Some(vta_did.as_str()));
    assert!(preview.key_count > 0, "the backup carries the VTA's keys");
    assert!(
        vta_backup::ops::preview_import(&envelope, "the wrong password, also long")
            .await
            .is_err()
    );
}

/// A VTA whose store holds a PIN set with browser plugin 0.2.0 converts it when it
/// starts, before it serves anything: once, and not again at the next start. The
/// store is written while the VTA is stopped, encrypted as the VTA left it.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_converts_the_pins_of_an_old_store_once() {
    use vta_sdk::protocols::device_management::{PinVerifier, UvKeyEnrolment, UvKeyMaterial};
    use vta_service::{cli_store::CliStore, keyspaces};
    use vti_common::acl::{AclEntry, DeviceBinding, Role, UvKey, get_acl_entry, store_acl_entry};

    const DEVICE: &str = "did:key:z6MkOldBrowser";
    // `operations::uv_pin`'s vector: the salt, K, and the key derived from K.
    const SALT: &str = "OXO3IPXNqiuEjMJvOv1Xyw";
    const K: &str = "nscw9OqciJT_bmfM1zrOTMJbYnz9xxsoY9njj5Smq2o";
    const KEY: &str = "sM_axsV8PYiHctJ4CYoV7B1zW8BC3mZUgksg3cec9po";

    let root = tempfile::tempdir().expect("tempdir");
    let (admin, admin_key, _) = vta_sdk::did_key::generate_did_key().expect("admin did:key");
    let config = set_up(root.path(), &admin).await;
    let vta_did = config.vta_did.clone().expect("a VTA DID");
    let run = async || {
        let vta = EmbeddedVta::start(config.clone(), None)
            .await
            .expect("start");
        let client = connect(&vta, &vta_did, &admin, &admin_key).await;
        client.list_contexts().await.expect("it serves its owner");
        vta.shutdown().await.expect("shutdown");
    };
    run().await;

    let store = CliStore::open(&config).await.expect("open the store");
    let acl_ks = store.keyspace(keyspaces::ACL).unwrap();
    let mut entry = AclEntry::new(DEVICE, Role::Reader, "test");
    entry.device = Some(DeviceBinding {
        device_id: DEVICE.into(),
        display_name: "old browser".into(),
        platform: None,
        registered_at: "2026-11-01T00:00:00Z".into(),
        last_seen_at: None,
        disabled_at: None,
        wiped_at: None,
        hpke_public_key: None,
        wake: None,
        uv_key: Some(UvKey {
            enrolment: UvKeyEnrolment {
                key: UvKeyMaterial::VtaPin {
                    salt: SALT.into(),
                    iterations: 600_000,
                    verifier: PinVerifier(K.into()),
                },
                hardware_backed: false,
                biometric_gated: false,
                attestation: None,
            },
            enrolled_at: "2026-11-01T00:00:00Z".into(),
        }),
    });
    store_acl_entry(&acl_ks, &entry).await.unwrap();
    store.persist().await.unwrap();
    drop(acl_ks);
    drop(store);

    for start in 1..=2 {
        run().await;
        let store = CliStore::open(&config).await.expect("open the store");
        let acl_ks = store.keyspace(keyspaces::ACL).unwrap();
        let entry = get_acl_entry(&acl_ks, DEVICE).await.unwrap().unwrap();
        let UvKeyMaterial::VtaPin { salt, verifier, .. } =
            entry.device.unwrap().uv_key.unwrap().enrolment.key
        else {
            panic!("still a PIN");
        };
        assert_eq!((salt.as_str(), verifier.0.as_str()), (SALT, KEY), "{start}");
        let audit = store.keyspace(keyspaces::AUDIT).unwrap();
        let recorded = audit
            .prefix_iter_raw(Vec::new())
            .await
            .unwrap()
            .into_iter()
            .filter(|(_, v)| String::from_utf8_lossy(v).contains("device.uv-pin.converted"))
            .count();
        assert_eq!(recorded, 1, "after start {start}");
    }
}
