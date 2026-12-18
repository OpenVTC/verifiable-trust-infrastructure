//! `pnm auth upgrade-pq` end to end against a real VTA: a did:key admin
//! session moves its ACL entry onto a fresh post-quantum did:peer with
//! `acl/swap-key`, signs in as it — `auth/authenticate/0.4` carrying an
//! Ed25519 + ML-DSA-65 proof set — and then makes an authenticated, proof-set
//! signed Trust Task call. That the VTA answers is the evidence it accepts the
//! hybrid identity as a client.

use vta_sdk::session::SessionStore;
use vta_sdk::session::testing::InMemorySessionBackend;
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
