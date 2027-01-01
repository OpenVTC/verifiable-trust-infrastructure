use std::sync::Arc;
use std::time::SystemTime;

use didwebvh_rs::log_entry::LogEntry;
use didwebvh_rs::prelude::*;
use serde_json::json;

use super::*;
use crate::clock;
use crate::credentials::LocalSigner;
use crate::test_support::TestVtc;

/// A blocked host for a resolver, so only the log on disk is read.
const HOST: &str = "localhost%3A8200";
const PUBLIC_URL: &str = "http://localhost:8200";

/// A log with one document change, then a deactivation: the DID, its key and the
/// three lines.
async fn mint() -> (String, Secret, Vec<String>) {
    let (_, key) = didwebvh_rs::did_key::generate_did_key(KeyType::Ed25519).unwrap();
    let pk = key.get_public_keymultibase().unwrap();
    let config = CreateDIDConfig::builder()
        .address(format!("did:webvh:{{SCID}}:{HOST}"))
        .authorization_key(key.clone())
        .did_document(json!({
            "id": "{DID}",
            "@context": ["https://www.w3.org/ns/did/v1"],
            "verificationMethod": [{
                "id": "{DID}#key-0", "type": "Multikey", "controller": "{DID}",
                "publicKeyMultibase": pk,
            }],
            "authentication": ["{DID}#key-0"],
            "assertionMethod": ["{DID}#key-0"],
        }))
        .parameters(Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
            ..Default::default()
        })
        .version_time(SystemTime::now() - clock::minutes(10))
        .build()
        .unwrap();
    let created = create_did(config).await.unwrap();
    let did = created.did().to_string();
    let mut state = DIDWebVHState::from_log_entries(vec![created.log_entry().clone()]);
    state.validate().unwrap().assert_complete().unwrap();
    change(&mut state, &key, "one").await;
    state.deactivate(&key).await.unwrap();
    (did, key, text_lines(&state))
}

/// One more entry, with a service named `name`.
async fn change(state: &mut DIDWebVHState, key: &Secret, name: &str) {
    let mut doc = state.log_entries().last().unwrap().get_state().clone();
    let did = doc["id"].as_str().unwrap().to_string();
    doc["service"] = json!([{ "id": format!("{did}#{name}"), "type": "TSPTransport",
                              "serviceEndpoint": "did:example:mediator" }]);
    state.update_document(doc, key).await.unwrap();
}

fn text_lines(state: &DIDWebVHState) -> Vec<String> {
    state
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect()
}

/// A community that serves the log of `did` itself.
struct Community {
    vtc: TestVtc,
    config: AppConfig,
    did: String,
}

impl Community {
    async fn new(did: &str) -> Self {
        let vtc = TestVtc::builder().vtc_did(did).build().await;
        let mut config: AppConfig = toml::from_str("").unwrap();
        config.vtc_did = Some(did.to_string());
        config.public_url = Some(PUBLIC_URL.into());
        config.store.data_dir = vtc.data_dir().to_path_buf();
        std::fs::create_dir_all(vtc.data_dir().join("did")).unwrap();
        Self {
            vtc,
            config,
            did: did.to_string(),
        }
    }

    fn path(&self) -> std::path::PathBuf {
        let label = crate::routes::did_log::did_log_label(&self.did).unwrap();
        self.vtc
            .data_dir()
            .join("did")
            .join(format!("{label}.jsonl"))
    }

    fn serve(&self, lines: &[String]) {
        std::fs::write(self.path(), format!("{}\n", lines.join("\n"))).unwrap();
    }

    async fn check(&self) -> Result<Option<Ended>, String> {
        check(&self.config, &self.vtc.state.community_ks, &self.did).await
    }

    async fn stored(&self) -> Option<Ended> {
        stored(&self.vtc.state.community_ks, &self.did)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_verified_deactivation_is_found_and_kept() {
    let (did, _, lines) = mint().await;
    let c = Community::new(&did).await;
    c.serve(&lines[..2]);
    assert_eq!(c.check().await, Ok(None));

    c.serve(&lines);
    let ended = c.check().await.unwrap().expect("the log ends the DID");
    assert!(ended.version_id.starts_with("3-"), "{ended:?}");

    // The log is gone, or an older copy is back: it stays ended.
    std::fs::remove_file(c.path()).unwrap();
    assert_eq!(c.check().await, Ok(Some(ended.clone())));
    c.serve(&lines[..2]);
    assert_eq!(c.check().await, Ok(Some(ended)));
}

#[tokio::test]
async fn a_log_that_cannot_be_read_or_verified_ends_nothing() {
    let (did, _, lines) = mint().await;
    let c = Community::new(&did).await;
    assert!(c.check().await.is_err(), "there is no log");

    // The last entry says so, but its proof does not hold.
    let mut last: serde_json::Value = serde_json::from_str(&lines[2]).unwrap();
    last["versionTime"] = json!("2026-01-01T00:00:00Z");
    c.serve(&[lines[0].clone(), lines[1].clone(), last.to_string()]);
    assert!(c.check().await.is_err());

    // Nor does one whose entry before it is missing.
    c.serve(&[lines[0].clone(), lines[2].clone()]);
    assert!(c.check().await.is_err());

    // Another DID's.
    let (_, _, other) = mint().await;
    c.serve(&other);
    assert!(c.check().await.is_err());
    assert_eq!(c.stored().await, None);
}

/// A deactivation counts only in a log that goes on from what was seen.
#[tokio::test]
async fn an_older_or_another_copy_of_the_log_ends_nothing() {
    let (did, key, lines) = mint().await;
    let c = Community::new(&did).await;
    c.serve(&lines[..2]);
    assert_eq!(c.check().await, Ok(None));

    c.serve(&lines[..1]);
    let why = c.check().await.unwrap_err();
    assert!(why.contains("does not contain version 2-"), "{why}");

    // Signed by the same key, from the first entry on: a fork that deactivates.
    let first = LogEntry::deserialize_string(&lines[0], None).unwrap();
    let mut fork = DIDWebVHState::from_log_entries(vec![first]);
    fork.validate().unwrap().assert_complete().unwrap();
    change(&mut fork, &key, "two").await;
    fork.deactivate(&key).await.unwrap();
    c.serve(&text_lines(&fork));
    let why = c.check().await.unwrap_err();
    assert!(why.contains("does not contain version 2-"), "{why}");
    assert_eq!(c.stored().await, None);
}

#[test]
fn a_key_event_log_goes_on_from_the_same_or_a_later_event() {
    let did = "did:webs:vtc.example:EAbc";
    let at = |n: &str| Reading {
        versions: vec![n.into()],
        ended: true,
    };
    assert!(continues(did, &at("10"), "9").is_ok());
    assert!(continues(did, &at("9"), "9").is_ok());
    assert!(continues(did, &at("8"), "9").is_err());
    assert!(continues(did, &at("x"), "9").is_err());
}

#[test]
fn a_method_without_a_log_read_here_is_named() {
    assert!(covered("did:webvh:Qm:vtc.example"));
    assert!(covered("did:webs:vtc.example:EAbc"));
    assert!(!covered("did:key:z6Mk"));
    assert!(not_covered("did:key:z6Mk").contains("did:key"));
}

/// The row of another DID says nothing about this one.
#[tokio::test]
async fn the_end_of_another_did_does_not_count() {
    let (did, _, lines) = mint().await;
    let c = Community::new(&did).await;
    let other = Ended {
        did: "did:webvh:Qm:old.example".into(),
        version_id: "3-Qm".into(),
    };
    c.vtc
        .state
        .community_ks
        .insert(ENDED, &other)
        .await
        .unwrap();
    c.serve(&lines[..2]);
    assert_eq!(c.check().await, Ok(None));
}

fn ended(did: &str) -> Ended {
    Ended {
        did: did.into(),
        version_id: "3-Qm".into(),
    }
}

#[tokio::test]
async fn an_ended_signer_signs_nothing() {
    let did = "did:webvh:Qm:vtc.example";
    let signer = LocalSigner::from_ed25519_seed(did.into(), &[7; 32]);
    let copy = signer.clone();
    let doc = json!({ "id": "urn:uuid:1", "type": "x", "issuer": did,
                      "recipient": "did:key:z6Mk", "payload": {} });
    signer.sign_doc(&mut doc.clone()).await.expect("signs");

    assert!(signer.ended_switch().set(ended(did)));
    assert!(!signer.ended_switch().set(ended(did)), "once");
    for s in [&signer, &copy] {
        let refused = s.sign_doc(&mut doc.clone()).await.unwrap_err();
        assert!(refused.to_string().contains("has ended"), "{refused}");
        assert!(s.sign_operational_doc(&mut doc.clone()).await.is_err());
        assert!(s.sign_operational_response(&mut doc.clone()).await.is_err());
        assert!(s.sign_attested_response(&mut doc.clone()).await.is_err());
        assert!(s.sign_authentication_doc(&mut doc.clone()).await.is_err());
        assert!(s.ed25519_signing_key().is_none());
        assert!(s.authentication_ed25519_key().is_none());
        // What the store is encrypted with is not a signature.
        assert!(s.derivation_root().is_some());
    }
    tokio::time::timeout(Duration::from_secs(5), copy.ended_switch().wait())
        .await
        .expect("whoever waits is told");
}

/// The document of a deactivated log is not one to judge the keys by.
#[tokio::test]
async fn a_deactivated_log_gives_no_document() {
    let (did, _, lines) = mint().await;
    let c = Community::new(&did).await;
    c.serve(&lines[..2]);
    let read = crate::setup::own_document::own_log(&c.config, &did).await;
    read.expect("the log on disk has a document");
    c.serve(&lines);
    let read = crate::setup::own_document::own_log(&c.config, &did).await;
    let why = read.unwrap_err();
    assert!(why.contains("deactivated"), "{why}");
}
