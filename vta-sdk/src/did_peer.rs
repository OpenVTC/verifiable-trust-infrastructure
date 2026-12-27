//! A throwaway `did:peer:2` reachable over TSP, minted in memory.
//!
//! A `did:key` names no service, so nothing can be sent *to* it. A party that
//! must be reached before it has any other identity (the site in an HCP
//! one-scan start, which the person's VTA fetches a request from and pushes a
//! grant to) needs a DID whose document says where to send. A `did:peer:2`
//! carries its keys and services in the identifier, so it resolves with no
//! I/O and needs no hosting.

use affinidi_did_common::one_or_many::OneOrMany;
use affinidi_did_common::{
    DID, PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint, PeerServiceEndpointLong,
};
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

/// The `accept` list of a post-quantum client's DIDComm service: the hybrid
/// envelope first, then plain DIDComm v2. A sender seals the hybrid envelope
/// (`didcomm/v2;env=pq-hybrid`) only to a recipient whose document lists it
/// here *and* publishes an ML-KEM key under `keyAgreement`
/// (`affinidi_did_common::key_negotiation::recipient_ml_kem_key`).
pub const PQ_CLIENT_DIDCOMM_ACCEPT: [&str; 2] = ["didcomm/v2;env=pq-hybrid", "didcomm/v2"];

/// The `did:peer` abbreviation of the `DIDCommMessaging` service type.
const PEER_DIDCOMM_SERVICE: &str = "dm";

/// The ML-DSA parameter set a minted client identity signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PqSignatureLevel {
    /// ML-DSA-65 (NIST level 3): what [`mint_pq_client_peer`] mints.
    #[default]
    MlDsa65,
    /// ML-DSA-87 (NIST level 5, CNSA 2.0).
    MlDsa87,
}

impl PqSignatureLevel {
    fn key_type(self) -> KeyType {
        match self {
            Self::MlDsa65 => KeyType::MlDsa65,
            Self::MlDsa87 => KeyType::MlDsa87,
        }
    }
}

/// Mint a `did:peer:2` client identity that is post-quantum both ways: it
/// signs with an Ed25519 verification key (`#key-1`) and an ML-DSA-65 one
/// (`#key-3`), and it is reached with an X25519 key-agreement key (`#key-2`)
/// and an ML-KEM-1024 one (`#key-4`), so DIDComm to it can be the hybrid
/// envelope, and an `MLKEM768-X25519` one (`#key-5`), so TSP to it can be
/// sealed with the hybrid KEM. TSP and DIDComm each take only their own: a TSP
/// sender picks `#key-5` ahead of `#key-2` (`keys/_shared/0.5` §10.3).
///
/// With `mediator_did`, the identity also names one `DIDCommMessaging`
/// service whose endpoint is that mediator's DID, as every other VTI
/// `did:peer` names its mediator, accepting [`PQ_CLIENT_DIDCOMM_ACCEPT`]:
/// without the service a sender never seals the hybrid envelope to it, whatever
/// keys it publishes. The client still receives on its own session through
/// that mediator, as it did when the identity named no service. Without a
/// mediator (a VTA reached over REST only) there is no service, and nothing is
/// sent to the identity over DIDComm.
///
/// Its Trust Task proofs are proof sets of `#key-1` and `#key-3`
/// ([`crate::trust_task_sign::HolderKey::with_ml_dsa_65`]), which is what a
/// `pq` VTA requires of a request (`vta/dids/_shared/0.5` §21.5). A `did:key`
/// cannot be that identity: it holds one key.
///
/// `#key-4` comes before `#key-5` because the resolver leaves only the first
/// key-encapsulation key uncounted against its size limit, and it is the
/// longer. A resolver on the default 1,000-byte limit refuses this identity;
/// the mediator and [`crate::resolver`] raise it.
///
/// The bundle holds all five keys: the ML-DSA-65 key as its 32-byte seed, the
/// ML-KEM-1024 key as its 64-byte seed (`d ‖ z`, multicodec-prefixed, which
/// [`crate::did_key::secret_from_entry`] loads), and the `MLKEM768-X25519` key
/// as its bare 32-byte seed in base64url (`keys/_shared/0.5` §10.4). The
/// identifier carries the 1,952-byte ML-DSA-65, 1,568-byte ML-KEM-1024 and
/// 1,216-byte `MLKEM768-X25519` public keys, so with the service it is about
/// 6,800 characters: over the
/// 4,096 the registry first set for DID members and inside the 8,192 it sets
/// now (trust-tasks-tf #1648; [`crate::identifier::MAX_DID_LEN`]).
pub fn mint_pq_client_peer(mediator_did: Option<&str>) -> Result<DidSecretsBundle, DidKeyError> {
    mint_pq_client_peer_with(mediator_did, PqSignatureLevel::MlDsa65, true)
}

/// As [`mint_pq_client_peer`], choosing the ML-DSA parameter set of `#key-3`
/// and whether the identity carries the `MLKEM768-X25519` TSP key (`#key-5`).
///
/// `PqSignatureLevel::MlDsa87` with `with_tsp_key: false` is the level-5
/// DIDComm-only identity: Ed25519, X25519, ML-DSA-87 and ML-KEM-1024, about
/// 6,000 characters with the service (about 7,700 with the TSP key), inside
/// [`crate::identifier::MAX_DID_LEN`]. Its Trust Task proofs are proof sets of
/// `eddsa-jcs-2022` and `mldsa87-jcs-2024` ([`pq_client_holder_key`]).
///
/// The bundle's ML-DSA entry holds the bare 32-byte seed in base58btc, not the
/// multicodec-prefixed form `did_key::secret_from_entry` loads: load the
/// bundle with [`crate::did_key::secrets_from_bundle`], which skips it, and
/// sign with [`pq_client_holder_key`]. An ML-DSA-87 bundle is not accepted by
/// `ClientIdentity::from_bundle`, the `VtaClient::connect_*_bundle`
/// constructors or `SessionStore` (ML-DSA-65 only); use `HolderKey` directly, or
/// `DetachedTrustTasks::from_holder_key`.
pub fn mint_pq_client_peer_with(
    mediator_did: Option<&str>,
    level: PqSignatureLevel,
    with_tsp_key: bool,
) -> Result<DidSecretsBundle, DidKeyError> {
    if let Some(mediator) = mediator_did
        && !mediator.starts_with("did:")
    {
        return Err(DidKeyError::SecretConstruction(format!(
            "a DIDComm service names its mediator by DID, not `{mediator}`"
        )));
    }
    let construction = |e: &dyn std::fmt::Display| DidKeyError::SecretConstruction(e.to_string());
    // No seed is passed for the classical and ML-KEM keys, so each is drawn
    // from the OS CSPRNG inside its generator.
    let signing = Secret::generate_ed25519(None, None);
    let agreement = Secret::generate_x25519(None, None).map_err(|e| construction(&e))?;
    let mut pq_seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(pq_seed.as_mut()).map_err(|e| DidKeyError::Csprng(e.to_string()))?;
    let pq = match level {
        PqSignatureLevel::MlDsa65 => Secret::generate_ml_dsa_65(None, Some(&pq_seed)),
        PqSignatureLevel::MlDsa87 => Secret::generate_ml_dsa_87(None, Some(&pq_seed)),
    };
    let kem = Secret::generate_ml_kem_1024(None, None);
    let tsp = if with_tsp_key {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| DidKeyError::Csprng(e.to_string()))?;
        let kem = Secret::generate_mlkem768_x25519(None, Some(&seed));
        Some((seed, kem))
    } else {
        None
    };

    let mut keys = vec![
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
        PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            kem.get_public_keymultibase()
                .map_err(|e| construction(&e))?,
        ),
    ];
    if let Some((_, tsp_kem)) = &tsp {
        keys.push(PeerCreateKey::from_multibase(
            PeerKeyPurpose::Encryption,
            tsp_kem
                .get_public_keymultibase()
                .map_err(|e| construction(&e))?,
        ));
    }
    let services = mediator_did.map(|mediator| {
        [PeerService {
            type_: PEER_DIDCOMM_SERVICE.to_string(),
            endpoint: PeerServiceEndpoint::Long(OneOrMany::One(PeerServiceEndpointLong {
                uri: mediator.to_string(),
                accept: PQ_CLIENT_DIDCOMM_ACCEPT.map(str::to_string).to_vec(),
                routing_keys: vec![],
            })),
            id: None,
        }]
    });
    let (did, _) = DID::generate_peer(&keys, services.as_ref().map(|s| s.as_slice()))
        .map_err(|e| construction(&e))?;
    let did = did.to_string();
    if did.len() > crate::identifier::MAX_DID_LEN {
        return Err(DidKeyError::SecretConstruction(format!(
            "the minted identity is {} characters, over the {} a DID member admits",
            did.len(),
            crate::identifier::MAX_DID_LEN
        )));
    }
    let mut secrets = vec![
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
            key_type: level.key_type(),
            private_key_multibase: multibase::encode(multibase::Base::Base58Btc, pq_seed.as_ref()),
        },
        SecretEntry {
            key_id: format!("{did}#key-4"),
            key_type: KeyType::MlKem1024,
            private_key_multibase: kem
                .get_private_keymultibase()
                .map_err(|e| construction(&e))?,
        },
    ];
    if let Some((tsp_seed, _)) = &tsp {
        secrets.push(SecretEntry {
            key_id: format!("{did}#key-5"),
            key_type: KeyType::MlKem768X25519,
            private_key_multibase: multibase::encode(
                KeyType::MlKem768X25519.private_multibase_base(),
                tsp_seed.as_ref(),
            ),
        });
    }
    Ok(DidSecretsBundle { secrets, did })
}

/// The holder key a bundle from [`mint_pq_client_peer`] signs Trust Tasks
/// with: its Ed25519 key and its ML-DSA key (65 or 87, as the bundle holds
/// it), as one proof set.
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
    let holder = HolderKey::new(&classical.key_id, &classical.private_key_multibase)?;
    if let Ok(pq) = of(KeyType::MlDsa87) {
        return holder.with_ml_dsa_87(&pq.key_id, &pq.private_key_multibase);
    }
    let pq = of(KeyType::MlDsa65)?;
    holder.with_ml_dsa_65(&pq.key_id, &pq.private_key_multibase)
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

    /// A post-quantum client peer resolves offline to its five keys — Ed25519
    /// and ML-DSA-65 under `authentication`; X25519, ML-KEM-1024 and
    /// `MLKEM768-X25519` under `keyAgreement` — and one DIDComm service through its mediator accepting
    /// the hybrid envelope, and it fits the 8,192 characters a DID member
    /// admits (trust-tasks-tf #1648), though not the 4,096 of before.
    #[test]
    fn a_pq_client_peer_resolves_to_its_five_keys_and_its_pq_hybrid_service() {
        let bundle = mint_pq_client_peer(Some(MEDIATOR)).unwrap();
        assert!(bundle.did.starts_with("did:peer:2"));
        assert!(
            bundle.did.len() > 4_096 && bundle.did.len() < crate::identifier::MAX_DID_LEN,
            "{}",
            bundle.did.len()
        );
        crate::identifier::validate_did_core("did", &bundle.did).unwrap();
        let doc = document(&bundle.did);

        let caps = crate::protocol::matching::ServiceCapabilities::from_did_document(&doc);
        assert_eq!(caps.didcomm.as_deref(), Some(MEDIATOR));
        assert_eq!(caps.tsp, None);
        let accept = doc["service"][0]["serviceEndpoint"]
            .get("accept")
            .or_else(|| doc["service"][0]["serviceEndpoint"][0].get("accept"))
            .cloned()
            .unwrap_or_default();
        assert_eq!(accept, serde_json::json!(PQ_CLIENT_DIDCOMM_ACCEPT));

        let auth = doc["authentication"].as_array().unwrap();
        assert_eq!(auth.len(), 2, "{auth:?}");
        assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 3);
        assert_eq!(bundle.secrets.len(), 5);

        // The messaging SDK's own decision: an ML-KEM-1024 key a sender seals
        // the hybrid envelope to.
        let typed = PeerResolver
            .resolve(&DID::try_from(bundle.did.as_str()).unwrap())
            .unwrap()
            .unwrap();
        use affinidi_did_common::DocumentExt as _;
        let kids = typed.find_key_agreement(None);
        let (kid, key) = affinidi_did_common::key_negotiation::recipient_ml_kem_key(&typed, &kids)
            .expect("an ML-KEM key a sender seals pq-hybrid to");
        assert!(kid.ends_with("#key-4"), "{kid}");
        assert_eq!(key.to_bytes().len(), 1_568, "an ML-KEM-1024 public key");

        // Every messaging secret loads, the ML-KEM one included, under the id
        // the document names; the ML-DSA seed is not a messaging secret.
        let secrets = crate::did_key::secrets_from_bundle(&bundle).unwrap();
        assert_eq!(secrets.len(), 4);
        let kem = secrets
            .iter()
            .find(|s| s.id.ends_with("#key-4"))
            .expect("the ML-KEM-1024 secret");
        assert_eq!(
            kem.get_key_type(),
            affinidi_tdk::secrets_resolver::secrets::KeyType::MlKem1024
        );
    }

    /// The key a TSP sender seals to is the post-quantum `#key-5`, not the
    /// X25519 key beside it, and the bundle holds the private half of it.
    #[cfg(feature = "tsp")]
    #[test]
    fn a_tsp_sender_seals_to_a_pq_client_peers_hybrid_key() {
        use affinidi_tdk::tsp::vid::{PublishedEncryptionKey, tsp_encryption_key};
        let bundle = mint_pq_client_peer(Some(MEDIATOR)).unwrap();
        let doc = PeerResolver
            .resolve(&DID::try_from(bundle.did.as_str()).unwrap())
            .unwrap()
            .unwrap();
        let Some(PublishedEncryptionKey::MlKem768X25519 { id, key, .. }) =
            tsp_encryption_key(&doc, false).unwrap()
        else {
            panic!("a TSP sender picks the hybrid key");
        };
        assert!(id.ends_with("#key-5"), "{id}");
        let secrets = crate::did_key::secrets_from_bundle(&bundle).unwrap();
        let held = secrets.iter().find(|s| s.id == id).expect("held");
        assert_eq!(held.get_public_bytes(), &key[..]);
    }

    /// The identity resolves within the 4,096 counted bytes a mediator allows
    /// (`MAX_COUNTED_DID_BYTES`): the cache SDK leaves its ML-DSA key and its
    /// first key-encapsulation key uncounted, and counts the TSP one. What a
    /// sender then sees is the ML-KEM-1024 key and a DIDComm service accepting
    /// the hybrid envelope, and for TSP the `MLKEM768-X25519` key.
    #[tokio::test]
    async fn a_pq_client_peer_resolves_within_a_mediators_size_limit() {
        use affinidi_did_common::DocumentExt as _;
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

        let bundle = mint_pq_client_peer(Some(MEDIATOR)).unwrap();
        assert!(
            bundle.did.len() > 1_000,
            "over the default size bound, so the allowance is what admits it: {}",
            bundle.did.len()
        );
        let client = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_max_did_size_in_bytes(4_096)
                .build(),
        )
        .await
        .unwrap();
        let resolved = client.resolve(&bundle.did).await.unwrap();
        let doc = resolved.doc;

        let kids = doc.find_key_agreement(None);
        assert_eq!(kids.len(), 3, "{kids:?}");
        let (kid, key) = affinidi_did_common::key_negotiation::recipient_ml_kem_key(&doc, &kids)
            .expect("the hybrid envelope's ML-KEM key, as the messaging SDK picks it");
        assert!(kid.ends_with("#key-4"), "{kid}");
        assert_eq!(key.to_bytes().len(), 1_568, "an ML-KEM-1024 public key");

        let json = serde_json::to_value(&doc).unwrap();
        let endpoint = &json["service"][0]["serviceEndpoint"];
        let accept = endpoint
            .get("accept")
            .or_else(|| endpoint[0].get("accept"))
            .cloned()
            .unwrap_or_default();
        assert_eq!(accept, serde_json::json!(PQ_CLIENT_DIDCOMM_ACCEPT));
    }

    /// An ML-DSA-87 peer, with and without the TSP key, resolves within a
    /// mediator's 4,096-byte limit, its `#key-3` is an ML-DSA-87 key, and its
    /// length is near the computed 5,900 and 7,600 characters.
    #[tokio::test]
    async fn an_ml_dsa_87_peer_resolves_within_a_mediators_size_limit() {
        use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

        for (tsp, bound) in [(false, 6_100), (true, 7_800)] {
            let bundle =
                mint_pq_client_peer_with(Some(MEDIATOR), PqSignatureLevel::MlDsa87, tsp).unwrap();
            assert!(bundle.did.len() < bound, "{}", bundle.did.len());
            let client = DIDCacheClient::new(
                DIDCacheConfigBuilder::default()
                    .with_max_did_size_in_bytes(4_096)
                    .build(),
            )
            .await
            .unwrap();
            let resolved = client.resolve(&bundle.did).await.unwrap();
            let json = serde_json::to_value(&resolved.doc).unwrap();
            let key3 = json["verificationMethod"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["id"].as_str().is_some_and(|i| i.ends_with("#key-3")))
                .expect("#key-3");
            let (_, bytes) =
                multibase::decode(key3["publicKeyMultibase"].as_str().unwrap()).unwrap();
            assert!(bytes.starts_with(KeyType::MlDsa87.multicodec_public()));
            assert_eq!(
                bytes.len() - KeyType::MlDsa87.multicodec_public().len(),
                2_592
            );
            assert_eq!(
                json["keyAgreement"].as_array().unwrap().len(),
                if tsp { 3 } else { 2 }
            );
        }
    }

    /// Without a mediator the identity names no service: nothing could be
    /// sent to it, and nothing advertises the hybrid envelope.
    #[test]
    fn a_pq_client_peer_without_a_mediator_names_no_service() {
        let bundle = mint_pq_client_peer(None).unwrap();
        assert!(bundle.did.len() < crate::identifier::MAX_DID_LEN);
        let doc = document(&bundle.did);
        assert!(
            doc.get("service")
                .is_none_or(|s| s.as_array().is_some_and(Vec::is_empty))
        );
        assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 3);
        assert!(mint_pq_client_peer(Some("https://mediator.example")).is_err());
    }

    /// An entry declared ML-KEM-1024 whose bytes are another key is refused,
    /// not loaded as whatever its codec says.
    #[test]
    fn an_ml_kem_entry_carrying_another_key_is_refused() {
        let mut bundle = mint_pq_client_peer(Some(MEDIATOR)).unwrap();
        let x25519 = bundle
            .secrets
            .iter()
            .find(|e| e.key_type == KeyType::X25519)
            .unwrap()
            .private_key_multibase
            .clone();
        for e in &mut bundle.secrets {
            if e.key_type == KeyType::MlKem1024 {
                e.private_key_multibase = x25519.clone();
            }
        }
        assert!(crate::did_key::secrets_from_bundle(&bundle).is_err());
    }

    /// What a post-quantum client peer signs is a proof set of an Ed25519 and
    /// an ML-DSA-65 proof, and it verifies — all or nothing — as the peer.
    #[tokio::test]
    async fn a_pq_client_peer_signs_a_proof_set_that_verifies() {
        let bundle = mint_pq_client_peer(Some(MEDIATOR)).unwrap();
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
        let a = mint_pq_client_peer(Some(MEDIATOR)).unwrap();
        let b = mint_pq_client_peer(Some(MEDIATOR)).unwrap();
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

    fn level5_task(did: &str) -> trust_tasks_rs::TrustTask<Value> {
        serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000087",
            "type": "https://trusttasks.org/spec/vta/dids/posture/set/1.0",
            "issuer": did,
            "recipient": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "issuedAt": "2026-12-18T00:00:00Z",
            "payload": {},
        }))
        .unwrap()
    }

    /// A level-5 identity, with and without the TSP key, fits a DID member's
    /// limit, resolves to an ML-DSA-87 key, and every key in its bundle loads.
    #[test]
    fn an_ml_dsa_87_peer_fits_resolves_and_loads() {
        let lens: Vec<usize> = [false, true]
            .into_iter()
            .map(|tsp| {
                let bundle =
                    mint_pq_client_peer_with(Some(MEDIATOR), PqSignatureLevel::MlDsa87, tsp)
                        .unwrap();
                assert!(bundle.did.len() < crate::identifier::MAX_DID_LEN);
                crate::identifier::validate_did_core("did", &bundle.did).unwrap();
                let doc = document(&bundle.did);
                let caps = crate::protocol::matching::ServiceCapabilities::from_did_document(&doc);
                assert_eq!(caps.didcomm.as_deref(), Some(MEDIATOR));
                assert_eq!(doc["authentication"].as_array().unwrap().len(), 2);
                assert_eq!(
                    doc["keyAgreement"].as_array().unwrap().len(),
                    if tsp { 3 } else { 2 }
                );
                assert_eq!(bundle.secrets.len(), if tsp { 5 } else { 4 });
                assert_eq!(
                    bundle.secrets.iter().any(|e| e.key_id.ends_with("#key-5")),
                    tsp
                );
                let pq = bundle
                    .secrets
                    .iter()
                    .find(|e| e.key_type == KeyType::MlDsa87)
                    .expect("an ML-DSA-87 entry");
                assert!(pq.key_id.ends_with("#key-3"));
                assert!(
                    !bundle
                        .secrets
                        .iter()
                        .any(|e| e.key_type == KeyType::MlDsa65),
                    "no ML-DSA-65 key beside it"
                );
                // The ML-DSA seed is kept bare, so the messaging loader skips
                // it and the holder key reads it.
                let secrets = crate::did_key::secrets_from_bundle(&bundle).unwrap();
                assert_eq!(secrets.len(), bundle.secrets.len() - 1);
                assert!(pq_client_holder_key(&bundle).unwrap().signs_post_quantum());
                bundle.did.len()
            })
            .collect();
        assert!(lens[0] < lens[1], "{lens:?}");
    }

    /// An ML-DSA-87 peer signs a proof set of `eddsa-jcs-2022` and
    /// `mldsa87-jcs-2024` that verifies as the peer, all or nothing, and
    /// carries an ML-DSA proof, which is what a `pq` VTA looks for.
    #[tokio::test]
    async fn an_ml_dsa_87_peer_signs_a_proof_set_that_verifies() {
        let bundle =
            mint_pq_client_peer_with(Some(MEDIATOR), PqSignatureLevel::MlDsa87, false).unwrap();
        let key = pq_client_holder_key(&bundle).unwrap();
        assert!(key.signs_post_quantum());
        let mut doc = level5_task(&bundle.did);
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
        assert_eq!(suites, ["eddsa-jcs-2022", "mldsa87-jcs-2024"]);
        assert!(suites.iter().any(|c| c.starts_with("mldsa")));
        let resolver = crate::trust_task_proof::TrustTaskVmResolver::did_key_only();
        let signer = crate::trust_task_proof::verify_trust_task_proof_value(&signed, &resolver)
            .await
            .unwrap();
        assert_eq!(signer, bundle.did);

        let mut tampered = signed.clone();
        tampered["proof"][1]["proofValue"] = signed["proof"][0]["proofValue"].clone();
        assert!(
            crate::trust_task_proof::verify_trust_task_proof_value(&tampered, &resolver)
                .await
                .is_err()
        );
    }

    /// An ML-DSA-87 key presented as ML-DSA-65 signs an `mldsa65` proof the
    /// DID's ML-DSA-87 key cannot verify: the set is refused.
    #[tokio::test]
    async fn an_ml_dsa_87_key_presented_as_65_is_refused() {
        let bundle =
            mint_pq_client_peer_with(Some(MEDIATOR), PqSignatureLevel::MlDsa87, false).unwrap();
        let find = |t: KeyType| bundle.secrets.iter().find(|e| e.key_type == t).unwrap();
        let (ed, pq) = (find(KeyType::Ed25519), find(KeyType::MlDsa87));
        let key = crate::trust_task_sign::HolderKey::new(&ed.key_id, &ed.private_key_multibase)
            .unwrap()
            .with_ml_dsa_65(&pq.key_id, &pq.private_key_multibase)
            .unwrap();
        let mut doc = level5_task(&bundle.did);
        crate::trust_task_sign::sign_in_place_with(&mut doc, &key)
            .await
            .unwrap();
        let signed = serde_json::to_value(&doc).unwrap();
        assert_eq!(signed["proof"][1]["cryptosuite"], "mldsa65-jcs-2024");
        let resolver = crate::trust_task_proof::TrustTaskVmResolver::did_key_only();
        assert!(
            crate::trust_task_proof::verify_trust_task_proof_value(&signed, &resolver)
                .await
                .is_err()
        );
    }
}
