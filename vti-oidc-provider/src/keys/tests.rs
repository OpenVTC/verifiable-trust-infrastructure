use vta_sdk::sealed_transfer::{
    AssertionProof, InMemoryNonceStore, ProducerAssertion, bundle_digest, seal_payload_to,
};

use super::*;

use super::test_support::{DID, bundle, bundle_with, entry};

#[test]
fn the_keyring_round_trips_and_its_debug_shows_no_secret() {
    let ring = ProviderKeyring::new(bundle(10)).expect("a full bundle");
    let again = ProviderKeyring::from_bytes(&ring.to_bytes().unwrap()).unwrap();
    assert_eq!(again.did(), DID);
    assert_eq!(again.bundle().secrets.len(), 4);
    assert_eq!(
        again.subject_secret().as_bytes(),
        ring.subject_secret().as_bytes(),
        "the subject secret survives the store"
    );
    assert!(again.id_token_es256().is_some() && again.id_token_eddsa().is_some());
    assert!(
        again
            .service_signing_key()
            .unwrap()
            .key_id
            .ends_with("#key-0")
    );
    assert!(again.problems().is_empty());

    let shown = format!("{again:?} {:?}", again.subject_secret());
    assert!(shown.contains(DID), "{shown}");
    assert!(shown.contains("#id-token-es256"), "{shown}");
    for secret in again
        .bundle()
        .secrets
        .iter()
        .map(|s| &s.private_key_multibase)
    {
        assert!(!shown.contains(secret.as_str()), "{shown}");
    }
    let stored = String::from_utf8(ring.to_bytes().unwrap().to_vec()).unwrap();
    assert!(
        !shown.contains(&B64.encode(ring.subject_secret().as_bytes())),
        "Debug never prints the subject secret"
    );
    assert!(stored.contains(&B64.encode(ring.subject_secret().as_bytes())));
}

#[test]
fn an_unknown_version_or_a_damaged_blob_is_refused() {
    let ring = ProviderKeyring::new(bundle(10)).unwrap();
    let bytes = String::from_utf8(ring.to_bytes().unwrap().to_vec()).unwrap();
    let wrong = bytes.replace("\"version\":1", "\"version\":2");
    let err = ProviderKeyring::from_bytes(wrong.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("version 2"), "{err}");
    assert!(ProviderKeyring::from_bytes(b"{}").is_err());
    let short = bytes.replace(&B64.encode(ring.subject_secret().as_bytes()), "AAAA");
    assert!(ProviderKeyring::from_bytes(short.as_bytes()).is_err());
}

#[test]
fn config_requires_both_id_token_keys() {
    for (skip, needle) in [
        (ID_TOKEN_ES256, "no P-256 ID-token key"),
        (ID_TOKEN_EDDSA, "no Ed25519 ID-token key"),
    ] {
        let err = ProviderKeyring::new(bundle_with(DID, 10, &[skip])).unwrap_err();
        assert!(err.to_string().contains(needle), "{skip}: {err}");
    }
    let err = ProviderKeyring::new(bundle_with(DID, 10, &["key-0"])).unwrap_err();
    assert!(err.to_string().contains("service identity key"), "{err}");

    // Both missing: both reported in one pass.
    let err = ProviderKeyring::new(bundle_with(DID, 10, &[ID_TOKEN_ES256, ID_TOKEN_EDDSA]))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("P-256") && err.contains("Ed25519 ID-token"),
        "{err}"
    );

    // An ID-token key of the wrong type does not count.
    let mut wrong = bundle(10);
    wrong.secrets[2].key_type = KeyType::Ed25519;
    assert!(ProviderKeyring::new(wrong).is_err());
}

#[test]
fn the_id_token_ed25519_key_must_differ_from_the_service_key() {
    let mut same = bundle(10);
    same.secrets[3] = entry(
        &format!("{DID}#{ID_TOKEN_EDDSA}"),
        KeyType::Ed25519,
        [10; 32],
    );
    let err = ProviderKeyring::new(same).unwrap_err().to_string();
    assert!(err.contains("are the same key"), "{err}");
}

#[test]
fn a_damaged_private_key_is_refused() {
    let mut damaged = bundle(10);
    damaged.secrets[2].private_key_multibase = "zNotAKey".to_string();
    assert!(ProviderKeyring::new(damaged).is_err());
}

/// The messaging sessions sign with `trust_task_signing_key`, so every way a
/// keyring takes a bundle must leave the service key first, whatever order the
/// VTA's export listed the keys in.
#[test]
fn the_service_key_leads_however_the_bundle_was_ordered() {
    // The order `keys bundle` gave after a rotation: key-1, id-token-eddsa,
    // key-0 (then the P-256 key).
    let exported = |salt| {
        let mut b = bundle(salt);
        b.secrets.swap(0, 1);
        b.secrets.swap(1, 3);
        assert!(
            b.trust_task_signing_key()
                .unwrap()
                .key_id
                .ends_with("#id-token-eddsa")
        );
        b
    };
    let signs_with = |ring: &ProviderKeyring| {
        ring.bundle()
            .trust_task_signing_key()
            .unwrap()
            .key_id
            .clone()
    };
    let want = format!("{DID}#key-0");

    let set_up = ProviderKeyring::new(exported(10)).unwrap();
    assert_eq!(signs_with(&set_up), want, "setup");

    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    ring.import(exported(50), 1_000, RetirePolicy::KeepFor(300))
        .unwrap();
    assert_eq!(signs_with(&ring), want, "import");

    // A keyring stored before the order was corrected.
    let mut stale = ProviderKeyring::new(bundle(10)).unwrap();
    stale.bundle = exported(10);
    let loaded = ProviderKeyring::from_bytes(&stale.to_bytes().unwrap()).unwrap();
    assert_eq!(signs_with(&loaded), want, "load");
}

#[test]
fn keys_import_keeps_the_old_public_keys() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let subject = *ring.subject_secret().as_bytes();
    let old_es256 = public_multibase(ring.id_token_es256().unwrap()).unwrap();
    let old_eddsa = public_multibase(ring.id_token_eddsa().unwrap()).unwrap();
    let old_service = ring.service_signing_key().unwrap().key_id.clone();
    let _ = ring.begin_request();

    let report = ring
        .import(bundle(50), 1_000, RetirePolicy::KeepFor(300))
        .expect("a rotation imports");
    let ImportReport::Replaced {
        retired,
        replaced_unpublished,
    } = report
    else {
        panic!("keys changed, so something was replaced");
    };
    assert_eq!(
        retired.len(),
        2,
        "both ID-token keys are retired: {retired:?}"
    );
    assert_eq!(
        replaced_unpublished,
        vec![old_service],
        "the service key is not in the JWKS"
    );

    // The new keys are the ones in use...
    assert_ne!(
        public_multibase(ring.id_token_es256().unwrap()).unwrap(),
        old_es256
    );
    assert_ne!(
        public_multibase(ring.id_token_eddsa().unwrap()).unwrap(),
        old_eddsa
    );
    // ...the old public keys, and only public keys, are kept...
    let kept: Vec<_> = ring
        .live_retired(1_000)
        .map(|r| r.public_key_multibase.clone())
        .collect();
    assert!(
        kept.contains(&old_es256) && kept.contains(&old_eddsa),
        "{kept:?}"
    );
    for r in ring.retired() {
        assert_eq!(r.retired_at, 1_000);
        assert_eq!(r.drop_after, 1_300);
    }
    // ...until the longest token signed with them has expired...
    assert_eq!(ring.live_retired(1_299).count(), 2);
    assert_eq!(ring.live_retired(1_300).count(), 0);
    // ...every sub stays, and the request is spent.
    assert_eq!(ring.subject_secret().as_bytes(), &subject);
    assert!(!ring.has_pending_request());

    // They survive the store, and hold no private half.
    let bytes = ring.to_bytes().unwrap();
    let again = ProviderKeyring::from_bytes(&bytes).unwrap();
    assert_eq!(again.retired(), ring.retired());
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains(&old_es256));
}

#[test]
fn an_import_prunes_what_has_expired_and_can_drop_everything_at_once() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    ring.import(bundle(50), 1_000, RetirePolicy::KeepFor(300))
        .unwrap();
    assert_eq!(ring.retired().len(), 2);

    // The next rotation, well after the first keys expired: only the newest
    // retirements remain.
    ring.import(bundle(90), 5_000, RetirePolicy::KeepFor(300))
        .unwrap();
    assert_eq!(ring.retired().len(), 2);
    assert!(ring.retired().iter().all(|r| r.retired_at == 5_000));

    // Suspected compromise: nothing is kept.
    let report = ring
        .import(bundle(130), 5_100, RetirePolicy::DropNow)
        .unwrap();
    assert!(matches!(report, ImportReport::Replaced { ref retired, .. } if retired.is_empty()));
    assert!(ring.retired().is_empty());
}

#[test]
fn an_import_of_the_same_keys_changes_nothing() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let _ = ring.begin_request();
    assert_eq!(
        ring.import(bundle(10), 1_000, RetirePolicy::KeepFor(300))
            .unwrap(),
        ImportReport::Unchanged
    );
    assert!(ring.retired().is_empty());
    assert!(!ring.has_pending_request());
}

#[test]
fn an_import_for_another_did_or_an_incomplete_bundle_is_refused_and_changes_nothing() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let before = ring.to_bytes().unwrap().to_vec();

    let other = bundle_with("did:webvh:QmOther:elsewhere.example", 50, &[]);
    let err = ring
        .import(other, 1_000, RetirePolicy::DropNow)
        .unwrap_err();
    assert!(err.to_string().contains("run `setup` again"), "{err}");

    let partial = bundle_with(DID, 50, &[ID_TOKEN_EDDSA]);
    assert!(ring.import(partial, 1_000, RetirePolicy::DropNow).is_err());
    assert_eq!(ring.to_bytes().unwrap().to_vec(), before);
}

#[tokio::test]
async fn a_sealed_bundle_made_for_the_request_opens_and_imports() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let request = ring.begin_request();
    assert!(ring.has_pending_request());

    let seal = |request: &BootstrapRequest, rotated: DidSecretsBundle| {
        let nonce = request.decode_nonce().unwrap();
        let recipient = request.recipient().unwrap();
        async move {
            let producer = ProducerAssertion {
                producer_did: "did:key:z6MkProducer".to_string(),
                proof: AssertionProof::PinnedOnly,
            };
            let sealed = seal_payload_to(
                &recipient,
                nonce,
                producer,
                &SealedPayloadV1::DidSecrets(Box::new(rotated)),
                &InMemoryNonceStore::new(),
            )
            .await
            .unwrap();
            (armor::encode(&sealed), bundle_digest(&sealed))
        }
    };

    let (armored, digest) = seal(&request, bundle(50)).await;
    let opened = ring
        .open_sealed(&armored, &digest)
        .expect("opens with the pending key");
    assert_eq!(opened.did, DID);
    ring.import(opened, 1_000, RetirePolicy::KeepFor(300))
        .unwrap();
    assert_eq!(ring.retired().len(), 2);

    // The digest is checked.
    let _ = ring.begin_request();
    let again = ring.begin_request();
    let (armored, digest) = seal(&again, bundle(90)).await;
    let wrong = "0".repeat(digest.len());
    assert!(ring.open_sealed(&armored, &wrong).is_err());
    assert!(ring.open_sealed(&armored, &digest).is_ok());
}

#[tokio::test]
async fn a_bundle_sealed_to_another_request_or_with_no_request_is_refused() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    let mut other = ring.clone();
    let stale = other.begin_request();
    let _ = ring.begin_request();

    let nonce = stale.decode_nonce().unwrap();
    let producer = ProducerAssertion {
        producer_did: "did:key:z6MkProducer".to_string(),
        proof: AssertionProof::PinnedOnly,
    };
    let sealed = seal_payload_to(
        &stale.recipient().unwrap(),
        nonce,
        producer,
        &SealedPayloadV1::DidSecrets(Box::new(bundle(50))),
        &InMemoryNonceStore::new(),
    )
    .await
    .unwrap();
    let (armored, digest) = (armor::encode(&sealed), bundle_digest(&sealed));

    let err = ring.open_sealed(&armored, &digest).unwrap_err();
    assert!(err.to_string().contains("different request"), "{err}");

    let idle = ProviderKeyring::new(bundle(10)).unwrap();
    let err = idle.open_sealed(&armored, &digest).unwrap_err();
    assert!(err.to_string().contains("no pending request"), "{err}");
}

#[tokio::test]
async fn the_keyring_is_kept_in_the_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let mut secrets = vti_secrets::SecretsConfig::default();
    secrets.backend = Some(vti_secrets::SecretBackend::Plaintext);
    secrets.allow_plaintext = true;
    let store = vti_secrets::create_seed_store(&secrets, dir.path()).expect("plaintext store");

    assert!(
        ProviderKeyring::load(&*store).await.unwrap().is_none(),
        "nothing stored yet"
    );
    let ring = ProviderKeyring::new(bundle(10)).unwrap();
    ring.save(&*store).await.unwrap();
    let back = ProviderKeyring::load(&*store)
        .await
        .unwrap()
        .expect("stored");
    assert_eq!(back.did(), DID);
    assert_eq!(
        back.subject_secret().as_bytes(),
        ring.subject_secret().as_bytes()
    );
}

#[test]
fn drop_now_with_the_same_keys_drops_the_retired_ones() {
    let mut ring = ProviderKeyring::new(bundle(10)).unwrap();
    ring.import(bundle(50), 1_000, RetirePolicy::KeepFor(300))
        .unwrap();
    let report = ring
        .import(bundle(50), 1_001, RetirePolicy::DropNow)
        .unwrap();
    assert!(matches!(report, ImportReport::RetiredDropped(ids) if ids.len() == 2));
    assert!(ring.retired().is_empty());
}
