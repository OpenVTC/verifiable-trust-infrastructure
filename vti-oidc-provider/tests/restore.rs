//! Step 4a acceptance: a restore from backup keeps every `sub` (plan §4, step 4).
//!
//! What an operator backs up is the secret store (the subject secret above all)
//! and the allow list. The provider's own store is never restored: these tests
//! restore into a fresh directory with an empty store, as the README's restore
//! test does.

use std::path::Path;

use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::keys::KeyType;
use vti_oidc_provider::admission::{Admission, AllowList, Decision};
use vti_oidc_provider::keys::ProviderKeyring;
use vti_oidc_provider::subject::pairwise_sub;
use vti_secrets::{SecretBackend, SecretsConfig};

const DID: &str = "did:webvh:QmSCID:signin.example.org";

fn bundle() -> DidSecretsBundle {
    let entry = |frag: &str, kt: KeyType, b: u8| {
        let mut bytes = kt.multicodec_private().to_vec();
        bytes.extend_from_slice(&[b; 32]);
        SecretEntry {
            key_id: format!("{DID}#{frag}"),
            key_type: kt,
            private_key_multibase: multibase::encode(multibase::Base::Base58Btc, bytes),
        }
    };
    DidSecretsBundle {
        did: DID.into(),
        secrets: vec![
            entry("key-0", KeyType::Ed25519, 1),
            entry("key-1", KeyType::X25519, 2),
            entry("id-token-es256", KeyType::P256, 3),
            entry("id-token-eddsa", KeyType::Ed25519, 4),
        ],
    }
}

fn plaintext() -> SecretsConfig {
    let mut secrets = SecretsConfig::default();
    secrets.backend = Some(SecretBackend::Plaintext);
    secrets.allow_plaintext = true;
    secrets
}

/// What a person's pairwise subject is, in each of two sectors.
fn subs(ring: &ProviderKeyring, subject_key: &str) -> Vec<String> {
    ["app.example.org", "wiki.example.org"]
        .iter()
        .map(|sector| pairwise_sub(ring.subject_secret(), sector, subject_key))
        .collect()
}

/// Copy the secret store's file the way a backup and restore does.
fn restore_secret_file(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    std::fs::copy(from.join("seed.plaintext"), to.join("seed.plaintext")).unwrap();
}

#[tokio::test]
async fn step_4a_a_restore_from_a_copied_secret_keeps_every_sub() {
    let old = tempfile::tempdir().unwrap();
    let store = vti_secrets::create_seed_store(&plaintext(), old.path()).unwrap();
    let ring = ProviderKeyring::new(bundle()).unwrap();
    ring.save(&*store).await.unwrap();
    let before = subs(&ring, "did:key:z6MkAlice");
    assert_ne!(before[0], before[1], "pairwise: one sub per sector");

    // A new machine: only the copied secret, nothing of the provider's store.
    let new = tempfile::tempdir().unwrap();
    restore_secret_file(old.path(), new.path());
    let restored_store = vti_secrets::create_seed_store(&plaintext(), new.path()).unwrap();
    let restored = ProviderKeyring::load(&*restored_store)
        .await
        .unwrap()
        .expect("the restored store holds the keys");

    assert_eq!(subs(&restored, "did:key:z6MkAlice"), before);
    assert_eq!(
        subs(&restored, "did:key:z6MkBob"),
        subs(&ring, "did:key:z6MkBob")
    );
    assert_eq!(restored.did(), ring.did());
}

#[tokio::test]
async fn step_4a_a_provider_without_the_copied_secret_changes_every_sub() {
    // The control: why the secret is the thing to back up.
    let a = ProviderKeyring::new(bundle()).unwrap();
    let b = ProviderKeyring::new(bundle()).unwrap();
    assert_ne!(subs(&a, "did:key:z6MkAlice"), subs(&b, "did:key:z6MkAlice"));
}

#[tokio::test]
async fn step_4a_a_restore_keeps_the_sub_across_a_did_rotation_in_previous_dids() {
    let dir = tempfile::tempdir().unwrap();
    let allow = dir.path().join("allow.toml");
    std::fs::write(
        &allow,
        "[[allow]]\ndid = \"did:key:z6MkNew\"\nprevious_dids = [\"did:key:z6MkOld\"]\n",
    )
    .unwrap();
    // Backed up and restored as a file copy.
    let restored = dir.path().join("restored.toml");
    std::fs::copy(&allow, &restored).unwrap();
    let list = AllowList::new(Some(restored));

    let ring = ProviderKeyring::new(bundle()).unwrap();
    let Decision::Admit { subject_key, .. } = list.decide("did:key:z6MkNew").await.unwrap() else {
        panic!("the new DID is admitted");
    };
    // The key is the earliest DID, so the person's sub is the one they had.
    assert_eq!(subject_key, "did:key:z6MkOld");
    assert_eq!(
        subs(&ring, &subject_key),
        subs(&ring, "did:key:z6MkOld"),
        "rotation moved the old DID to previous_dids and kept the sub"
    );
    // The old DID alone is not admitted.
    assert_eq!(
        list.decide("did:key:z6MkOld").await.unwrap(),
        Decision::Refuse
    );
}
