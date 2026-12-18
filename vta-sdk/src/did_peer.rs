//! A throwaway `did:peer:2` reachable over TSP, minted in memory.
//!
//! A `did:key` names no service, so nothing can be sent *to* it. A party that
//! must be reached before it has any other identity (the site in an HCP
//! one-scan start, which the person's VTA fetches a request from and pushes a
//! grant to) needs a DID whose document says where to send. A `did:peer:2`
//! carries its keys and services in the identifier, so it resolves with no
//! I/O and needs no hosting.

use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint};
use affinidi_tdk::secrets_resolver::secrets::Secret;

use crate::did_key::DidKeyError;
use crate::did_secrets::{DidSecretsBundle, SecretEntry};
use crate::keys::KeyType;

/// The `did:peer` abbreviation of the `TSPTransport` service type: a resolver
/// expands it, as it expands `dm` to `DIDCommMessaging`.
const PEER_TSP_SERVICE: &str = "tsp";

/// Mint a `did:peer:2` with one Ed25519 verification key (`#key-1`, which
/// signs), one X25519 key-agreement key (`#key-2`), and one `TSPTransport`
/// service whose endpoint is `mediator_did`, so it is reached over TSP through
/// that mediator.
///
/// The keys are returned only in the bundle; the caller keeps them in memory,
/// or wherever it keeps secrets. The generator's `Secret`s zero themselves on
/// drop and each private key is moved, not copied, into the bundle; the
/// bundle's `SecretEntry` holds it as a plain `String`, as every bundle does.
pub fn mint_tsp_peer(mediator_did: &str) -> Result<DidSecretsBundle, DidKeyError> {
    if !mediator_did.starts_with("did:") {
        return Err(DidKeyError::SecretConstruction(format!(
            "a TSP service names its mediator by DID, not `{mediator_did}`"
        )));
    }
    let construction = |e: &dyn std::fmt::Display| DidKeyError::SecretConstruction(e.to_string());
    // No seed is passed, so each key is drawn from the OS CSPRNG inside the
    // generator and no copy of it is left here.
    let signing = Secret::generate_ed25519(None, None);
    let agreement = Secret::generate_x25519(None, None).map_err(|e| construction(&e))?;

    let keys = [
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Verification,
            signing
                .get_public_keymultibase()
                .map_err(|e| construction(&e))?,
        ),
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            agreement
                .get_public_keymultibase()
                .map_err(|e| construction(&e))?,
        ),
    ];
    let services = [PeerService {
        type_: PEER_TSP_SERVICE.to_string(),
        endpoint: PeerServiceEndpoint::Uri(mediator_did.to_string()),
        id: None,
    }];
    let (did, _) = DID::generate_peer(&keys, Some(&services)).map_err(|e| construction(&e))?;
    let did = did.to_string();
    Ok(DidSecretsBundle {
        secrets: vec![
            SecretEntry {
                key_id: format!("{did}#key-1"),
                key_type: KeyType::Ed25519,
                private_key_multibase: signing
                    .get_private_keymultibase()
                    .map_err(|e| construction(&e))?,
            },
            SecretEntry {
                key_id: format!("{did}#key-2"),
                key_type: KeyType::X25519,
                private_key_multibase: agreement
                    .get_private_keymultibase()
                    .map_err(|e| construction(&e))?,
            },
        ],
        did,
    })
}

/// Mint a `did:peer:2` client identity that signs post-quantum as well:
/// an Ed25519 verification key (`#key-1`), an X25519 key-agreement key
/// (`#key-2`) and an ML-DSA-65 verification key (`#key-3`), and no service —
/// a client's replies come back on its own session, as a `did:key`'s do.
///
/// Its Trust Task proofs are proof sets of `#key-1` and `#key-3`
/// ([`crate::trust_task_sign::HolderKey::with_ml_dsa_65`]), which is what a
/// `pq` VTA requires of a request (`vta/dids/_shared/0.5` §21.5). A `did:key`
/// cannot be that identity: it holds one key.
///
/// The bundle holds all three keys: the ML-DSA-65 key as its 32-byte seed.
/// The identifier carries the 1,952-byte ML-DSA-65 public key, so it is about
/// 2,700 characters — inside the 4,096 that `auth/authenticate/0.4` admits.
pub fn mint_pq_client_peer() -> Result<DidSecretsBundle, DidKeyError> {
    let construction = |e: &dyn std::fmt::Display| DidKeyError::SecretConstruction(e.to_string());
    let signing = Secret::generate_ed25519(None, None);
    let agreement = Secret::generate_x25519(None, None).map_err(|e| construction(&e))?;
    let mut pq_seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(pq_seed.as_mut()).map_err(|e| DidKeyError::Csprng(e.to_string()))?;
    let pq = Secret::generate_ml_dsa_65(None, Some(&pq_seed));

    let keys = [
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Verification,
            signing
                .get_public_keymultibase()
                .map_err(|e| construction(&e))?,
        ),
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            agreement
                .get_public_keymultibase()
                .map_err(|e| construction(&e))?,
        ),
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Verification,
            pq.get_public_keymultibase().map_err(|e| construction(&e))?,
        ),
    ];
    let (did, _) = DID::generate_peer(&keys, None).map_err(|e| construction(&e))?;
    let did = did.to_string();
    Ok(DidSecretsBundle {
        secrets: vec![
            SecretEntry {
                key_id: format!("{did}#key-1"),
                key_type: KeyType::Ed25519,
                private_key_multibase: signing
                    .get_private_keymultibase()
                    .map_err(|e| construction(&e))?,
            },
            SecretEntry {
                key_id: format!("{did}#key-2"),
                key_type: KeyType::X25519,
                private_key_multibase: agreement
                    .get_private_keymultibase()
                    .map_err(|e| construction(&e))?,
            },
            SecretEntry {
                key_id: format!("{did}#key-3"),
                key_type: KeyType::MlDsa65,
                private_key_multibase: multibase::encode(
                    multibase::Base::Base58Btc,
                    pq_seed.as_ref(),
                ),
            },
        ],
        did,
    })
}

/// The holder key a bundle from [`mint_pq_client_peer`] signs Trust Tasks
/// with: its Ed25519 key and its ML-DSA-65 key, as one proof set.
pub fn pq_client_holder_key(
    bundle: &DidSecretsBundle,
) -> Result<crate::trust_task_sign::HolderKey, crate::trust_task_sign::TrustTaskSignError> {
    use crate::trust_task_sign::{HolderKey, TrustTaskSignError};
    let of = |kind: KeyType| {
        bundle
            .secrets
            .iter()
            .find(|e| e.key_type == kind)
            .ok_or_else(|| TrustTaskSignError::NotAVerificationMethod(bundle.did.clone()))
    };
    let classical = of(KeyType::Ed25519)?;
    let pq = of(KeyType::MlDsa65)?;
    HolderKey::new(&classical.key_id, &classical.private_key_multibase)?
        .with_ml_dsa_65(&pq.key_id, &pq.private_key_multibase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_did_resolver_traits::{PeerResolver, Resolver};
    use serde_json::Value;

    const MEDIATOR: &str = "did:web:mediator.example";

    fn document(did: &str) -> Value {
        let did = DID::try_from(did).unwrap();
        let doc = PeerResolver.resolve(&did).unwrap().unwrap();
        serde_json::to_value(doc).unwrap()
    }

    /// The minted DID resolves offline to the keys in the bundle, listed where
    /// the bundle says, and names the mediator for TSP and nothing else.
    #[test]
    fn a_minted_peer_resolves_to_its_keys_and_its_tsp_mediator() {
        let bundle = mint_tsp_peer(MEDIATOR).unwrap();
        assert!(bundle.did.starts_with("did:peer:2"));
        let doc = document(&bundle.did);

        let caps = crate::protocol::matching::ServiceCapabilities::from_did_document(&doc);
        assert_eq!(caps.tsp.as_deref(), Some(MEDIATOR));
        assert_eq!(caps.didcomm, None);
        assert_eq!(caps.rest, None);

        let methods: Vec<&str> = doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["id"].as_str())
            .collect();
        for entry in &bundle.secrets {
            let fragment = entry.key_id.rsplit_once('#').unwrap().1;
            assert!(
                methods.iter().any(|m| m.ends_with(&format!("#{fragment}"))),
                "{} is in the document: {methods:?}",
                entry.key_id
            );
        }
        let signing = bundle.trust_task_signing_key().unwrap();
        assert!(signing.key_id.ends_with("#key-1"));
        // The secrets load as the session will load them.
        assert_eq!(
            crate::did_key::secrets_from_bundle(&bundle).unwrap().len(),
            2
        );
    }

    #[test]
    fn two_mints_are_two_identities() {
        let a = mint_tsp_peer(MEDIATOR).unwrap();
        let b = mint_tsp_peer(MEDIATOR).unwrap();
        assert_ne!(a.did, b.did);
    }

    #[test]
    fn a_mediator_that_is_not_a_did_is_refused() {
        assert!(mint_tsp_peer("https://mediator.example").is_err());
    }

    /// What the peer signs verifies as its own, through the resolver that
    /// resolves `did:peer` with no I/O.
    #[tokio::test]
    async fn a_document_the_peer_signs_verifies_as_the_peer() {
        let bundle = mint_tsp_peer(MEDIATOR).unwrap();
        let entry = bundle.trust_task_signing_key().unwrap();
        let key = crate::trust_task_sign::HolderKey::new(
            entry.key_id.clone(),
            entry.private_key_multibase.clone(),
        )
        .unwrap();
        let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "type": "https://trusttasks.org/spec/hcp/grants/fetch-request/0.1#response",
            "issuer": bundle.did,
            "recipient": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "issuedAt": "2026-12-06T00:00:00Z",
            "threadId": "urn:uuid:00000000-0000-4000-8000-000000000002",
            "payload": {},
        }))
        .unwrap();
        crate::trust_task_sign::sign_in_place_with(&mut doc, &key)
            .await
            .unwrap();
        let signed = serde_json::to_value(&doc).unwrap();
        let resolver = crate::trust_task_proof::TrustTaskVmResolver::did_key_only();
        let signer = crate::trust_task_proof::verify_trust_task_proof_value(&signed, &resolver)
            .await
            .unwrap();
        assert_eq!(signer, bundle.did);
    }

    /// A post-quantum client peer resolves offline to its three keys, names
    /// no service, and fits `auth/authenticate/0.4`'s 4,096 characters.
    #[test]
    fn a_pq_client_peer_resolves_to_its_three_keys() {
        let bundle = mint_pq_client_peer().unwrap();
        assert!(bundle.did.starts_with("did:peer:2"));
        assert!(bundle.did.len() <= 4096, "{}", bundle.did.len());
        let doc = document(&bundle.did);
        assert!(
            doc.get("service")
                .is_none_or(|s| s.as_array().is_some_and(Vec::is_empty))
        );
        let auth: Vec<String> = doc["authentication"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m.as_str().map(str::to_string))
            .collect();
        assert_eq!(auth.len(), 2, "{auth:?}");
        assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 1);
        assert_eq!(bundle.secrets.len(), 3);
    }

    /// What a post-quantum client peer signs is a proof set of an Ed25519 and
    /// an ML-DSA-65 proof, and it verifies — all or nothing — as the peer.
    #[tokio::test]
    async fn a_pq_client_peer_signs_a_proof_set_that_verifies() {
        let bundle = mint_pq_client_peer().unwrap();
        let key = pq_client_holder_key(&bundle).unwrap();
        assert!(key.signs_post_quantum());
        let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000003",
            "type": "https://trusttasks.org/spec/vta/dids/posture/set/1.0",
            "issuer": bundle.did,
            "recipient": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "issuedAt": "2026-12-18T00:00:00Z",
            "payload": {},
        }))
        .unwrap();
        crate::trust_task_sign::sign_in_place_with(&mut doc, &key)
            .await
            .unwrap();
        let signed = serde_json::to_value(&doc).unwrap();
        let suites: Vec<&str> = signed["proof"]
            .as_array()
            .expect("a proof set")
            .iter()
            .filter_map(|p| p["cryptosuite"].as_str())
            .collect();
        assert_eq!(suites, ["eddsa-jcs-2022", "mldsa65-jcs-2024"]);
        let resolver = crate::trust_task_proof::TrustTaskVmResolver::did_key_only();
        let signer = crate::trust_task_proof::verify_trust_task_proof_value(&signed, &resolver)
            .await
            .unwrap();
        assert_eq!(signer, bundle.did);

        // One member tampered refuses the whole set.
        let mut tampered = signed.clone();
        tampered["proof"][1]["proofValue"] = signed["proof"][0]["proofValue"].clone();
        assert!(
            crate::trust_task_proof::verify_trust_task_proof_value(&tampered, &resolver)
                .await
                .is_err()
        );
    }

    /// An ML-DSA key of another DID cannot join a holder's set (VTI-KEY-103).
    #[test]
    fn an_ml_dsa_key_of_another_did_is_refused() {
        let a = mint_pq_client_peer().unwrap();
        let b = mint_pq_client_peer().unwrap();
        let ed = a
            .secrets
            .iter()
            .find(|e| e.key_type == KeyType::Ed25519)
            .unwrap();
        let pq = b
            .secrets
            .iter()
            .find(|e| e.key_type == KeyType::MlDsa65)
            .unwrap();
        let key =
            crate::trust_task_sign::HolderKey::new(&ed.key_id, &ed.private_key_multibase).unwrap();
        assert!(
            key.with_ml_dsa_65(&pq.key_id, &pq.private_key_multibase)
                .is_err()
        );
    }
}
