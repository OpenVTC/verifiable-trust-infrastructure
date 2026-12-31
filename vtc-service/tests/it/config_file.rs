//! What a write of `config.toml` may put in it.
//!
//! The variables are read from the process environment, so each case runs in a
//! child: this test binary re-invoked with them set.

use std::path::Path;

use vtc_service::backup::{export_backup, import_backup};
use vtc_service::config::AppConfig;
use vtc_service::keys::seed_store::{PlaintextSecretStore, SecretStore};
use vtc_service::test_support::TestVtc;

const PW: &str = "backup-test-password";
const VTC_DID: &str = "did:key:z6MkConfigFile";
const ENV_JWT: &str = "jwt-key-from-the-environment";
const ENV_BUNDLE: &str = "00112233445566778899aabbccddeeff";
const DIR_VAR: &str = "VTC_TEST_CONFIG_DIR";

/// Import a backup on a VTC started from `dir/config.toml`, with `env` set.
fn import_with(dir: &Path, env: &[(&str, &str)]) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "config_file::child_imports_a_backup",
            "--ignored",
            "--nocapture",
        ])
        .env(DIR_VAR, dir)
        .envs(env.iter().copied())
        .output()
        .expect("re-run this test binary");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
#[ignore = "run by the tests below, which set the environment"]
async fn child_imports_a_backup() {
    let path = Path::new(&std::env::var(DIR_VAR).unwrap()).join("config.toml");
    let vtc = TestVtc::builder().vtc_did(VTC_DID).build().await;
    *vtc.state.config.write().await = AppConfig::load(Some(path)).unwrap();
    let store = PlaintextSecretStore::new(vtc.data_dir());
    store.set(&hex::decode(ENV_BUNDLE).unwrap()).await.unwrap();
    let backup = export_backup(&vtc.state, &store, PW, true).await.unwrap();
    import_backup(&vtc.state, &store, &backup, PW, true)
        .await
        .unwrap();
}

fn write_config(dir: &Path, rest: &str) {
    let toml = format!(
        "vtc_did = \"{VTC_DID}\"\nvtc_name = \"before\"\n[store]\ndata_dir = {:?}\n{rest}",
        dir.join("data")
    );
    std::fs::write(dir.join("config.toml"), toml).unwrap();
}

/// A key the environment supplies stays there: not in the file, and so not in
/// force once the variable is gone.
#[test]
fn a_key_from_the_environment_is_not_written_to_the_file() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), "");
    import_with(
        dir.path(),
        &[
            ("VTC_AUTH_JWT_SIGNING_KEY", ENV_JWT),
            ("VTC_SECRETS_SECRET", ENV_BUNDLE),
        ],
    );

    let config = AppConfig::load(Some(dir.path().join("config.toml"))).unwrap();
    assert_eq!(
        (config.auth.jwt_signing_key, config.secrets.secret),
        (None, None)
    );
}

/// The file's own keys stay in it, whatever the environment says.
#[test]
fn the_files_own_keys_stay_in_it() {
    let dir = tempfile::tempdir().unwrap();
    write_config(
        dir.path(),
        "[auth]\njwt_signing_key = \"files-own\"\n[secrets]\nsecret = \"aabb\"\nvault_token = \"tok\"\n",
    );
    import_with(
        dir.path(),
        &[
            ("VTC_AUTH_JWT_SIGNING_KEY", ENV_JWT),
            ("VTC_SECRETS_SECRET", ENV_BUNDLE),
        ],
    );

    let config = AppConfig::load(Some(dir.path().join("config.toml"))).unwrap();
    assert_eq!(config.auth.jwt_signing_key.as_deref(), Some("files-own"));
    assert_eq!(config.secrets.secret.as_deref(), Some("aabb"));
    assert_eq!(config.secrets.vault_token.as_deref(), Some("tok"));
}

/// With no variable set, a restored key is written: the file is where it lives.
#[test]
fn a_restored_key_is_written_where_no_variable_supplies_it() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), "[auth]\njwt_signing_key = \"files-own\"\n");
    import_with(dir.path(), &[]);
    let config = AppConfig::load(Some(dir.path().join("config.toml"))).unwrap();
    assert_eq!(config.auth.jwt_signing_key.as_deref(), Some("files-own"));
}

/// `vtc keys refresh` cannot replace a bundle a variable supplies, and says so
/// before it touches the file.
#[test]
fn a_key_refresh_refuses_a_bundle_from_the_environment() {
    let dir = tempfile::tempdir().unwrap();
    write_config(dir.path(), "");
    let path = dir.path().join("config.toml");
    let before = std::fs::read_to_string(&path).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vtc"))
        .arg("--config")
        .arg(&path)
        .args(["keys", "refresh", "--bundle", "b.armor", "--digest", "00"])
        .env("VTC_SECRETS_SECRET", ENV_BUNDLE)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        stderr.contains("takes its keys from VTC_SECRETS_SECRET"),
        "{stderr}"
    );
    assert!(!stderr.contains(ENV_BUNDLE), "{stderr}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}
