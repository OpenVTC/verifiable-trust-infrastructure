//! `pnm auth upgrade-pq` end to end against a real VTA: a did:key admin
//! session moves its ACL entry onto a fresh post-quantum did:peer with
//! `acl/swap-key`, signs in as it — `auth/authenticate/0.4` carrying an
//! Ed25519 + ML-DSA-65 proof set — and then makes an authenticated, proof-set
//! signed Trust Task call. That the VTA answers is the evidence it accepts the
//! hybrid identity as a client.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use vta_sdk::session::testing::InMemorySessionBackend;
use vta_sdk::session::{SessionBackend, SessionStore, TransportChoice};
use vta_test_support::MockVta;

#[tokio::test]
async fn a_did_key_session_moves_onto_a_pq_did_peer_and_keeps_its_authority() {
    let mock = MockVta::start_provisionable().await;
    let (did, private_key) = vta_cli_common::local_keygen::generate_unbound_admin_did_key();
    mock.grant_super_admin(&did).await;

    let store = SessionStore::with_backend(Box::new(InMemorySessionBackend::new()));
    store
        .store_direct("k", &did, &private_key, mock.vta_did())
        .unwrap();

    let upgrade = store
        .upgrade_to_post_quantum(mock.base_url(), "k")
        .await
        .expect("the upgrade completes");
    assert_eq!(upgrade.previous_did, did);
    assert!(upgrade.client_did.starts_with("did:peer:2"));
    assert!(store.is_post_quantum("k"));

    // An authenticated call as the new identity, every document a proof set.
    let client = store
        .rest_client(mock.base_url(), "k")
        .await
        .expect("the pq session signs in");
    let acl = client
        .list_acl(None)
        .await
        .expect("the pq session is served");
    let subjects: Vec<&str> = acl.entries.iter().map(|e| e.did.as_str()).collect();
    assert!(
        subjects.contains(&upgrade.client_did.as_str()),
        "the entry moved to the did:peer: {subjects:?}"
    );
    assert!(
        !subjects.contains(&did.as_str()),
        "the did:key no longer holds it: {subjects:?}"
    );

    mock.shutdown().await;
}

/// A session store the test can read and rewrite, as a keyring outlives a
/// process.
#[derive(Clone, Default)]
struct SharedBackend(Arc<Mutex<HashMap<String, String>>>);

impl SessionBackend for SharedBackend {
    fn load(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().get(key).cloned()
    }
    fn save(&self, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.0.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }
    fn clear(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

/// A VTA that advertises only a mediator, one that accepts a DID it has not
/// seen before, as the identity an upgrade mints is.
async fn vta_behind_a_mediator() -> MockVta {
    MockVta::start_with_transports_using(|b| {
        b.global_acl_default(
            affinidi_messaging_test_mediator::MediatorACLSet::from_string_ruleset("ALLOW_ALL")
                .expect("the ACL parses"),
        )
    })
    .await
}

/// Where the SDK keeps the identity of an unfinished upgrade of `k`.
const PARKED: &str = "k.pq-upgrade";

async fn moves_over(transport: TransportChoice) {
    let mock = vta_behind_a_mediator().await;
    let (did, private_key) = vta_cli_common::local_keygen::generate_unbound_admin_did_key();
    mock.grant_super_admin(&did).await;
    let backend = SharedBackend::default();
    let store = SessionStore::with_backend(Box::new(backend.clone()));
    store
        .store_direct("k", &did, &private_key, mock.vta_did())
        .unwrap();
    let before = backend.load("k").unwrap();

    let upgrade = store
        .upgrade_to_post_quantum_with_transport("k", None, transport)
        .await
        .expect("the upgrade completes through the mediator");
    assert_eq!(upgrade.previous_did, did);
    assert!(store.is_post_quantum("k") && store.has_ml_kem_key("k"));
    assert!(backend.load(PARKED).is_none(), "nothing is left parked");

    // The answer to the swap was lost, or the process died: the store still
    // holds the old identity as the session and the new one parked, while the
    // VTA has moved the entry. Running it again finishes the same move.
    let after = backend.load("k").unwrap();
    backend.save(PARKED, &after).unwrap();
    backend.save("k", &before).unwrap();
    let resumed = store
        .upgrade_to_post_quantum_with_transport("k", None, transport)
        .await
        .expect("the interrupted upgrade is finished");
    assert_eq!(resumed.client_did, upgrade.client_did, "the same identity");
    assert!(store.is_post_quantum("k"));
    assert!(backend.load(PARKED).is_none());

    let client = store
        .connect_with_transport("k", None, None, transport)
        .await
        .expect("the pq session connects");
    let acl = client.list_acl(None).await.expect("and is served");
    client.shutdown().await;
    let subjects: Vec<&str> = acl.entries.iter().map(|e| e.did.as_str()).collect();
    assert!(subjects.contains(&upgrade.client_did.as_str()));
    assert!(!subjects.contains(&did.as_str()));
    mock.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test mediator that admits a DID with two key-encapsulation keys (affinidi-messaging-mediator 0.71)"]
async fn a_session_moves_onto_a_pq_did_peer_by_default() {
    moves_over(TransportChoice::Auto).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test mediator that admits a DID with two key-encapsulation keys (affinidi-messaging-mediator 0.71)"]
async fn a_session_moves_onto_a_pq_did_peer_over_didcomm() {
    moves_over(TransportChoice::Didcomm).await;
}

/// A swap that never reached the VTA is repeated onto the identity already
/// parked, never onto a second one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test mediator that admits a DID with two key-encapsulation keys (affinidi-messaging-mediator 0.71)"]
async fn a_parked_identity_is_used_again() {
    let mock = vta_behind_a_mediator().await;
    let (did, private_key) = vta_cli_common::local_keygen::generate_unbound_admin_did_key();
    mock.grant_super_admin(&did).await;
    let backend = SharedBackend::default();
    let store = SessionStore::with_backend(Box::new(backend.clone()));
    store
        .store_direct("k", &did, &private_key, mock.vta_did())
        .unwrap();
    let parked = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
    store
        .store_direct_pq(PARKED, &parked, mock.vta_did())
        .unwrap();

    let upgrade = store
        .upgrade_to_post_quantum_with_transport("k", None, TransportChoice::Auto)
        .await
        .expect("the upgrade completes");
    assert_eq!(upgrade.client_did, parked.did);
    mock.shutdown().await;
}

/// The identity an upgrade mints is served over TSP. The mock's `#tsp` service
/// names its mediator by URL, which the upgrade reads as no TSP mediator, so
/// the tests above run over DIDComm; this one connects to it by DID.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test mediator that admits a DID with two key-encapsulation keys (affinidi-messaging-mediator 0.71)"]
async fn a_pq_did_peer_is_served_over_tsp() {
    let mock = vta_behind_a_mediator().await;
    let bundle = vta_sdk::did_peer::mint_pq_client_peer(Some(mock.mediator_did())).unwrap();
    mock.grant_super_admin(&bundle.did).await;
    let client = vta_sdk::client::VtaClient::connect_tsp_bundle(
        &bundle,
        mock.vta_did(),
        mock.mediator_did(),
        None,
    )
    .await
    .expect("the pq identity connects over TSP");
    let acl = client.list_acl(None).await.expect("and is served");
    client.shutdown().await;
    assert!(acl.entries.iter().any(|e| e.did == bundle.did));
    mock.shutdown().await;
}

/// A mediator that admits only registered DIDs refuses the new identity until
/// its administrator has added it. The refused attempt moves nothing and keeps
/// that identity, so once it is registered the next attempt finishes with it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a test mediator that admits a DID with two key-encapsulation keys (affinidi-messaging-mediator 0.71)"]
async fn a_closed_mediator_is_told_of_the_new_identity_first() {
    use affinidi_messaging_test_mediator::{AccessListModeType, MediatorACLSet};
    let mock = MockVta::start_with_transports_using(|b| {
        b.acl_mode(AccessListModeType::ExplicitAllow)
            .global_acl_default(
                MediatorACLSet::from_string_ruleset("ALLOW_ALL").expect("the ACL parses"),
            )
    })
    .await;
    let (did, private_key) = vta_cli_common::local_keygen::generate_unbound_admin_did_key();
    mock.grant_super_admin(&did).await;
    mock.register_mediator_account(&did).await;
    let backend = SharedBackend::default();
    let store = SessionStore::with_backend(Box::new(backend.clone()));
    store
        .store_direct("k", &did, &private_key, mock.vta_did())
        .unwrap();
    assert_eq!(store.parked_upgrade_did("k"), None);

    let mut waiting = None;
    for _ in 0..2 {
        let refused = store
            .upgrade_to_post_quantum_with_transport("k", None, TransportChoice::Auto)
            .await
            .expect_err("the new identity is not registered")
            .to_string();
        assert!(refused.contains("pnm messaging admit"), "{refused}");
        assert_eq!(store.loaded_session("k").unwrap().client_did, did);
        let parked = store.parked_upgrade_did("k").expect("it is kept");
        // The same one every time: what was registered must be what is used.
        assert_eq!(*waiting.get_or_insert(parked.clone()), parked);
    }
    let waiting = waiting.unwrap();

    mock.register_mediator_account(&waiting).await;
    let upgrade = store
        .upgrade_to_post_quantum_with_transport("k", None, TransportChoice::Auto)
        .await
        .expect("once registered, the upgrade completes");
    assert_eq!(upgrade.client_did, waiting);
    assert_eq!(store.parked_upgrade_did("k"), None);
    mock.shutdown().await;
}
