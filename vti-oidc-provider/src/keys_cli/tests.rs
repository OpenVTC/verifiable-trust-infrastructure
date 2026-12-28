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
    run_import(&p.config, &file, &digest, false, None)
        .await
        .unwrap();
    assert_eq!(p.ring().await.retired().len(), 2);

    run_import(&p.config, &file, &digest, true, None)
        .await
        .unwrap();
    assert!(p.ring().await.retired().is_empty());
}

#[tokio::test]
async fn drop_old_keys_works_with_a_second_request_for_the_same_keys() {
    let p = Provider::new().await;
    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, false, None)
        .await
        .unwrap();

    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, true, None)
        .await
        .unwrap();
    let ring = p.ring().await;
    assert!(ring.retired().is_empty());
    assert!(!ring.has_pending_request());
}

#[tokio::test]
async fn a_plain_import_of_the_same_keys_keeps_the_retired_ones() {
    let p = Provider::new().await;
    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, false, None)
        .await
        .unwrap();

    let (file, digest) = p.rotation(50).await;
    run_import(&p.config, &file, &digest, false, None)
        .await
        .unwrap();
    assert_eq!(p.ring().await.retired().len(), 2);
}

/// One log entry whose document lists the keys of `bundle(salt)`.
fn entry(salt: u8) -> String {
    let ring = ProviderKeyring::new(bundle(salt)).unwrap();
    let methods: Vec<_> = [
        ring.service_signing_key(),
        ring.id_token_es256(),
        ring.id_token_eddsa(),
    ]
    .into_iter()
    .flatten()
    .map(|k| {
        serde_json::json!({
            "id": k.key_id,
            "publicKeyMultibase": crate::keys::public_multibase(k).unwrap(),
        })
    })
    .collect();
    let line = serde_json::json!({
        "versionId": format!("v-{salt}"),
        "state": { "id": DID, "verificationMethod": methods },
    });
    format!("{line}\n")
}

impl Provider {
    fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn served_log(&self) -> String {
        std::fs::read_to_string(crate::did_log::log_file(&self.data_dir())).unwrap()
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    }
}

#[tokio::test]
async fn an_import_the_served_log_does_not_list_changes_nothing() {
    let p = Provider::new().await;
    crate::did_log::install(&p.data_dir(), &entry(10)).unwrap();
    let (file, digest) = p.rotation(50).await;
    let err = run_import(&p.config, &file, &digest, false, None)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("--did-log"), "{err:#}");
    let ring = p.ring().await;
    assert!(ring.has_pending_request(), "the request can still be used");
    assert!(ring.retired().is_empty());

    // With the current log it goes through, and that log is the one served.
    let current = format!("{}{}", entry(10), entry(50));
    let log = p.file("current.jsonl", &current);
    run_import(&p.config, &file, &digest, false, Some(&log))
        .await
        .unwrap();
    assert_eq!(p.served_log(), current);
    assert_eq!(p.ring().await.retired().len(), 2);
}

#[tokio::test]
async fn a_log_that_does_not_fit_is_refused() {
    let p = Provider::new().await;
    crate::did_log::install(&p.data_dir(), &entry(10)).unwrap();
    let (file, digest) = p.rotation(50).await;
    for (name, text) in [
        // Not a continuation of the log held.
        ("other.jsonl", entry(50)),
        // A continuation that does not list the new keys.
        ("stale.jsonl", entry(10)),
    ] {
        let log = p.file(name, &text);
        assert!(
            run_import(&p.config, &file, &digest, false, Some(&log))
                .await
                .is_err(),
            "{name}"
        );
    }
    assert_eq!(p.served_log(), entry(10));
    assert!(p.ring().await.has_pending_request());
}

#[tokio::test]
async fn serve_answers_the_serverless_did_log() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    vta_sdk::crypto_init::install_default_crypto_provider();
    let p = Provider::new().await;
    crate::did_log::install(&p.data_dir(), &entry(10)).unwrap();
    // A port that was free a moment ago.
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let text = std::fs::read_to_string(&p.config)
        .unwrap()
        .replace("0.0.0.0:8443", &addr.to_string());
    std::fs::write(&p.config, text).unwrap();

    let config = p.config.clone();
    let server = tokio::spawn(async move { crate::serve::run(&config).await });
    let mut stream = None;
    for _ in 0..200 {
        assert!(!server.is_finished(), "serve stopped before it listened");
        match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
        }
    }
    let mut stream = stream.expect("serve listens");
    stream
        .write_all(
            b"GET /.well-known/did.jsonl HTTP/1.1\r\nHost: signin.example.org\r\n\
              Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    server.abort();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with(&entry(10)), "{response}");
}
