//! The producer's sealed-transfer floor is process-wide, so it is tested in a
//! process of its own: with the minimum at v3, a v1 or v2 recipient is refused
//! before anything is sealed, and a v3 recipient is sealed to as before.

#![cfg(feature = "sealed-transfer")]

use vta_sdk::sealed_transfer::{
    AssertionProof, InMemoryNonceStore, PinnedOnlyPolicy, ProducerAssertion, Recipient,
    SealedPayloadV1, SealedTransferError, VERSION_V3, generate_ed25519_keypair,
    generate_mlkem1024_keypair, generate_xwing_keypair, open_bundle_v3, seal_payload_to,
    set_minimum_version,
};

#[tokio::test]
async fn a_v3_minimum_refuses_v1_and_v2_recipients() {
    set_minimum_version(VERSION_V3).unwrap();
    let store = InMemoryNonceStore::new();
    let producer = ProducerAssertion {
        producer_did: "did:key:zP".into(),
        proof: AssertionProof::PinnedOnly,
    };
    let payload = SealedPayloadV1::AdminKeySet(Vec::new());
    let (_, ed_pub) = generate_ed25519_keypair();
    let x_pub = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed_pub).unwrap();
    let (_, xwing) = generate_xwing_keypair();
    for (id, recipient) in [
        (1u8, Recipient::X25519(x_pub)),
        (2, Recipient::XWing(xwing)),
    ] {
        let err = seal_payload_to(&recipient, [id; 16], producer.clone(), &payload, &store)
            .await
            .expect_err("below the floor");
        assert!(
            matches!(
                err,
                SealedTransferError::BelowMinimumVersion { minimum: 3, .. }
            ),
            "{err}"
        );
    }
    let (sk, pk) = generate_mlkem1024_keypair();
    let bundle = seal_payload_to(
        &Recipient::MlKem1024(pk),
        [1u8; 16],
        producer,
        &payload,
        &store,
    )
    .await
    .expect("a refused seal does not spend its bundle id");
    open_bundle_v3(
        &sk,
        &bundle,
        None,
        PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
    )
    .unwrap();
}
