//! D7: a cleartext seed moves to a protected backend, crash-safely.

use super::*;

const SEED: [u8; 32] = [0x5a; 32];

/// A VTA on the plaintext seed file, with its config on disk.
fn plaintext_vta(root: &Path) -> AppConfig {
    let data = root.join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join(PLAINTEXT_SEED_FILENAME), hex::encode(SEED)).unwrap();
    let path = root.join("config.toml");
    let text = format!(
        "[store]\ndata_dir = {:?}\n\n[secrets]\nbackend = \"plaintext\"\nallow_plaintext = true\n\n[log]\nlevel = \"debug\"\n",
        data.display().to_string()
    );
    std::fs::write(&path, text).unwrap();
    let mut config: AppConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    config.config_path = path;
    config
}

/// An `encrypted_file` target keyed by a passphrase file: present on every
/// test host, unlike a TPM or a systemd credential.
fn passphrase_target(root: &Path, current: &SecretsConfig) -> Target {
    let pass = root.join("pass");
    std::fs::write(&pass, "correct horse battery staple").unwrap();
    Target {
        label: "a test encrypted file",
        secrets: encrypted_file(
            current,
            KekSource::Passphrase {
                file: Some(pass),
                credential: None,
            },
        ),
    }
}

fn unreachable_target(current: &SecretsConfig) -> Target {
    Target {
        label: "a backend that is not there",
        secrets: encrypted_file(
            current,
            KekSource::SystemdCreds {
                credential: "nonexistent".into(),
            },
        ),
    }
}

#[tokio::test]
async fn a_plaintext_seed_moves_and_its_file_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = plaintext_vta(dir.path());
    let targets = [
        unreachable_target(&config.secrets),
        passphrase_target(dir.path(), &config.secrets),
    ];

    let moved = move_to(&mut config, "the plaintext seed file", &targets)
        .await
        .expect("moves");
    assert_eq!(moved.to, "a test encrypted file");

    assert!(!config.store.data_dir.join(PLAINTEXT_SEED_FILENAME).exists());
    assert_eq!(config.secrets.backend, Some(SecretBackend::EncryptedFile));
    assert!(insecure_seed_backend(&config.secrets).is_none());

    // What is on disk now boots from the new backend, with the same seed and
    // the rest of the file intact.
    let text = std::fs::read_to_string(&config.config_path).unwrap();
    let mut reread: AppConfig = toml::from_str(&text).unwrap();
    reread.config_path = config.config_path.clone();
    assert_eq!(reread.log.level, "debug");
    assert!(insecure_seed_backend(&reread.secrets).is_none());
    let seed = read_seed(&reread.secrets, &reread.store.data_dir)
        .await
        .unwrap();
    assert_eq!(seed.as_slice(), SEED);
    assert!(with_suffix(&config.config_path, ".bak").exists());
}

#[tokio::test]
async fn an_inlined_seed_leaves_no_copy_in_the_config_or_a_backup() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        format!(
            "[store]\ndata_dir = {:?}\n\n[secrets]\nseed = \"{}\"\n",
            data.display().to_string(),
            hex::encode(SEED)
        ),
    )
    .unwrap();
    let mut config: AppConfig = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    config.config_path = path.clone();
    let targets = [passphrase_target(dir.path(), &config.secrets)];

    let from = insecure_seed_backend(&config.secrets).expect("cleartext");
    move_to(&mut config, from, &targets).await.expect("moves");

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(&hex::encode(SEED)), "{text}");
    assert!(!with_suffix(&path, ".bak").exists());
    assert!(config.secrets.seed.is_none());
}

#[tokio::test]
async fn with_no_backend_available_nothing_changes_and_the_error_names_the_options() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = plaintext_vta(dir.path());
    let before = std::fs::read_to_string(&config.config_path).unwrap();
    let targets = [unreachable_target(&config.secrets)];

    let err = move_to(&mut config, "the plaintext seed file", &targets)
        .await
        .expect_err("nowhere to go");
    assert!(err.contains("a backend that is not there"), "{err}");
    assert!(err.contains("encrypted_file"), "{err}");

    assert!(config.store.data_dir.join(PLAINTEXT_SEED_FILENAME).exists());
    assert_eq!(
        std::fs::read_to_string(&config.config_path).unwrap(),
        before
    );
}

#[tokio::test]
async fn a_backend_holding_another_seed_is_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = plaintext_vta(dir.path());
    let target = passphrase_target(dir.path(), &config.secrets);
    let other = vti_secrets::create_seed_store(&target.secrets, &config.store.data_dir).unwrap();
    other.set(&[0x11; 32]).await.unwrap();

    let err = move_to(&mut config, "the plaintext seed file", &[target])
        .await
        .expect_err("refused");
    assert!(err.contains("different seed"), "{err}");
    assert_eq!(
        other.get().await.unwrap().unwrap(),
        [0x11; 32],
        "the other seed is untouched"
    );
}

/// Killed after the seed reached the new backend, before the config changed:
/// the next boot finds it already there and finishes.
#[tokio::test]
async fn a_move_interrupted_before_the_config_changed_completes_next_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = plaintext_vta(dir.path());
    let target = passphrase_target(dir.path(), &config.secrets);
    place(&target.secrets, &config.store.data_dir, &SEED)
        .await
        .unwrap();

    move_to(&mut config, "the plaintext seed file", &[target])
        .await
        .expect("completes");
    assert!(!config.store.data_dir.join(PLAINTEXT_SEED_FILENAME).exists());
}

/// Killed after the config changed, before the plaintext file was deleted:
/// the next boot removes the leftover — and only a leftover.
#[tokio::test]
async fn a_leftover_plaintext_seed_is_removed_only_when_it_matches() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = plaintext_vta(dir.path());
    let targets = [passphrase_target(dir.path(), &config.secrets)];
    move_to(&mut config, "the plaintext seed file", &targets)
        .await
        .unwrap();
    let file = config.store.data_dir.join(PLAINTEXT_SEED_FILENAME);

    std::fs::write(&file, hex::encode([0x22; 32])).unwrap();
    remove_stale_plaintext_seed(&config).await;
    assert!(file.exists(), "not this VTA's seed: left alone");

    std::fs::write(&file, hex::encode(SEED)).unwrap();
    remove_stale_plaintext_seed(&config).await;
    assert!(!file.exists());
}
