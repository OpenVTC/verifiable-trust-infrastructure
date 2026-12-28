use vti_secrets::{SecretBackend, SecretsConfig};

use super::*;
use crate::keys::test_support::{DID, bundle, bundle_with};
use crate::keys::{ID_TOKEN_ES256, ProviderKeyring};

fn config_in(dir: &Path) -> ProviderConfig {
    let raw = format!(
        r#"
[server]
public_url = "https://signin.example.org"
listen = "0.0.0.0:8443"

[identity]
service_did = "{DID}"
service_name = "Example sign-in"

[store]
data_dir = "{data}"

[secrets]
backend = "plaintext"
allow_plaintext = true

[admission]
allow_file = "{allow}"
"#,
        data = dir.join("data").display(),
        allow = dir.join("allow.toml").display(),
    );
    ProviderConfig::from_toml_str(&raw).expect("a valid configuration")
}

async fn keep(config: &ProviderConfig, ring: &ProviderKeyring) {
    std::fs::create_dir_all(&config.store.data_dir).unwrap();
    let mut secrets = SecretsConfig::default();
    secrets.backend = Some(SecretBackend::Plaintext);
    secrets.allow_plaintext = true;
    let store = vti_secrets::create_seed_store(&secrets, &config.store.data_dir).unwrap();
    ring.save(&*store).await.unwrap();
}

#[tokio::test]
async fn a_complete_setup_passes() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    keep(&config, &ProviderKeyring::new(bundle(10)).unwrap()).await;
    std::fs::write(
        dir.path().join("allow.toml"),
        "[[allow]]\ndid = \"did:webvh:QmA:people.example.org:alice\"\n",
    )
    .unwrap();

    let report = check_config(&config).await.expect("passes");
    assert_eq!(report.service_did, DID);
    assert_eq!(report.issuer, "https://signin.example.org");
    assert_eq!(report.allowed, 1);
    assert_eq!(report.clients, 0);
}

#[tokio::test]
async fn an_absent_allow_file_is_valid_and_admits_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    keep(&config, &ProviderKeyring::new(bundle(10)).unwrap()).await;
    assert_eq!(check_config(&config).await.unwrap().allowed, 0);
}

#[tokio::test]
async fn a_store_with_no_keys_fails_and_says_to_run_setup() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let err = check_config(&config).await.unwrap_err().to_string();
    assert!(err.contains("run `vti-oidc-provider setup`"), "{err}");
}

#[tokio::test]
async fn keys_for_another_did_fail() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let other = bundle_with("did:webvh:QmOther:elsewhere.example", 10, &[]);
    keep(&config, &ProviderKeyring::new(other).unwrap()).await;
    let err = check_config(&config).await.unwrap_err().to_string();
    assert!(err.contains("not identity.service_did"), "{err}");
}

#[tokio::test]
async fn a_stored_keyring_missing_an_id_token_key_fails() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    // A keyring written by something else (or an older binary) is checked on
    // load, not trusted.
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let json = String::from_utf8(ring.to_bytes().unwrap().to_vec()).unwrap();
    let broken = json.replace(&format!("#{ID_TOKEN_ES256}"), "#other");
    std::fs::create_dir_all(&config.store.data_dir).unwrap();
    let mut secrets = SecretsConfig::default();
    secrets.backend = Some(SecretBackend::Plaintext);
    secrets.allow_plaintext = true;
    let store = vti_secrets::create_seed_store(&secrets, &config.store.data_dir).unwrap();
    store.set(broken.as_bytes()).await.unwrap();
    let _ = &mut ring;

    let err = check_config(&config).await.unwrap_err().to_string();
    assert!(err.contains("no P-256 ID-token key"), "{err}");
}

#[tokio::test]
async fn a_corrupt_allow_file_fails_every_problem_in_one_pass() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    std::fs::write(dir.path().join("allow.toml"), "[[allow]\n").unwrap();
    let err = check_config(&config).await.unwrap_err().to_string();
    assert!(err.contains("2 problem(s)"), "{err}");
    assert!(err.contains("the allow list"), "{err}");
    assert!(err.contains("no provider keys"), "{err}");
}
