use std::path::PathBuf;

use vta_sdk::sealed_transfer::{
    AssertionProof, BootstrapRequest, InMemoryNonceStore, ProducerAssertion, SealedPayloadV1,
    armor, bundle_digest, seal_payload_to,
};

use super::*;
use crate::keys::test_support::{DID, bundle};

/// A provider on disk: `provider.toml`, a plaintext secret store holding the
/// keys of `bundle(10)`, and the request and bundle files of a rotation.
struct Provider {
    dir: tempfile::TempDir,
    config: PathBuf,
}

impl Provider {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let config = dir.path().join("provider.toml");
        std::fs::write(
            &config,
            format!(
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
                data = data.display(),
                allow = dir.path().join("allow.toml").display(),
            ),
        )
        .unwrap();
        let loaded = ProviderConfig::load(&config).unwrap();
        let store =
            vti_secrets::create_seed_store(&loaded.secrets, &loaded.store.data_dir).unwrap();
        ProviderKeyring::new(bundle(10))
            .unwrap()
            .save(&*store)
            .await
            .unwrap();
        Self { dir, config }
    }

    async fn ring(&self) -> ProviderKeyring {
        open_keyring(&ProviderConfig::load(&self.config).unwrap())
            .await
            .unwrap()
            .1
    }

    /// `keys request`, then what the VTA would seal to it: the keys of
    /// `bundle(salt)`. Returns the bundle file and its digest.
    async fn rotation(&self, salt: u8) -> (PathBuf, String) {
        let out = self.dir.path().join("request.json");
        run_request(&self.config, Some(out.clone())).await.unwrap();
        let request: BootstrapRequest =
            serde_json::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
        let sealed = seal_payload_to(
            &request.recipient().unwrap(),
            request.decode_nonce().unwrap(),
            ProducerAssertion {
                producer_did: "did:key:z6MkProducer".to_string(),
                proof: AssertionProof::PinnedOnly,
            },
            &SealedPayloadV1::DidSecrets(Box::new(bundle(salt))),
            &InMemoryNonceStore::new(),
        )
        .await
        .unwrap();
        let path = self.dir.path().join("bundle.armor");
        std::fs::write(&path, armor::encode(&sealed)).unwrap();
        (path, bundle_digest(&sealed))
    }
}

#[tokio::test]
async fn drop_old_keys_works_when_run_again_after_a_plain_import() {
    let p = Provider::new().await;
    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, false).await.unwrap();
    assert_eq!(p.ring().await.retired().len(), 2);

    run_import(&p.config, &file, &digest, true).await.unwrap();
    assert!(p.ring().await.retired().is_empty());
}

#[tokio::test]
async fn drop_old_keys_works_with_a_second_request_for_the_same_keys() {
    let p = Provider::new().await;
    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, false).await.unwrap();

    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, true).await.unwrap();
    let ring = p.ring().await;
    assert!(ring.retired().is_empty());
    assert!(!ring.has_pending_request());
}

#[tokio::test]
async fn a_plain_import_of_the_same_keys_keeps_the_retired_ones() {
    let p = Provider::new().await;
    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, false).await.unwrap();

    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, false).await.unwrap();
    assert_eq!(p.ring().await.retired().len(), 2);
}
