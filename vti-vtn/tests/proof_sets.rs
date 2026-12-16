//! A VTC holding a post-quantum key signs with a proof set: one Ed25519 and one ML-DSA-44
//! proof. Every proof must verify, from a key of the issuer, for the expected purpose.

use std::collections::HashMap;

use affinidi_data_integrity::signer::Signer;
use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use dtg_credentials::DTGCredential;
use std::time::{Duration, SystemTime};
use vti_vtn::VtnError;
use vti_vtn::verify::{KeyFuture, KeyResolver, PublishedKeysFuture, verify_signed_by};

const DID: &str = "did:example:community";

/// A resolver that knows each key's bytes only, and the algorithms the issuer publishes for
/// attestation: the keys it holds.
struct Keys(HashMap<String, Vec<u8>>, Vec<KeyType>);

impl Keys {
    fn of(secrets: &[&Secret]) -> Self {
        Self(
            secrets
                .iter()
                .map(|s| (s.id.clone(), s.get_public_bytes().to_vec()))
                .collect(),
            published(secrets),
        )
    }
}

fn published(secrets: &[&Secret]) -> Vec<KeyType> {
    let mut out = Vec::new();
    for s in secrets {
        if !out.contains(&s.get_key_type()) {
            out.push(s.get_key_type());
        }
    }
    out
}

impl KeyResolver for Keys {
    fn resolve<'a>(&'a self, vm: &'a str, _purpose: &'a str) -> KeyFuture<'a> {
        Box::pin(async move {
            self.0
                .get(vm)
                .cloned()
                .ok_or_else(|| VtnError::Rejected(format!("unknown key {vm}")))
        })
    }

    fn published_key_types<'a>(
        &'a self,
        _did: &'a str,
        _purpose: &'a str,
    ) -> PublishedKeysFuture<'a> {
        Box::pin(async move { Ok(self.1.clone()) })
    }
}

async fn signed_with(secrets: &[&Secret], purpose: &str) -> serde_json::Value {
    let vmc = DTGCredential::new_vmc(
        DID.into(),
        dtg_credentials::IssuerScope::Public,
        "did:example:member".into(),
        // dtg-credentials takes chrono's `DateTime<Utc>`.
        chrono::DateTime::<chrono::Utc>::from(SystemTime::now() - Duration::from_secs(5)),
        None,
        false,
    )
    .with_id("urn:uuid:00000000-0000-4000-8000-000000000001");
    let mut doc = serde_json::to_value(&vmc).unwrap();
    let signers: Vec<&dyn Signer> = secrets.iter().map(|s| *s as &dyn Signer).collect();
    let proofs = DataIntegrityProof::sign_multi(
        &doc,
        &signers,
        SignOptions::new().with_proof_purpose(purpose),
    )
    .await
    .unwrap();
    doc["proof"] = serde_json::to_value(proofs).unwrap();
    doc
}

#[tokio::test]
async fn a_proof_set_verifies_and_every_proof_counts() {
    let ed = Secret::generate_ed25519(Some(&format!("{DID}#key-0")), Some(&[1; 32]));
    let pq = Secret::generate_ml_dsa_44(Some(&format!("{DID}#key-2")), Some(&[2; 32]));
    let keys = Keys::of(&[&ed, &pq]);

    let both = signed_with(&[&ed, &pq], "assertionMethod").await;
    assert!(both["proof"].is_array());
    verify_signed_by(&both, DID, &keys, SystemTime::now())
        .await
        .unwrap();

    // One proof from a key that is not the issuer's: the set fails.
    let stranger = Secret::generate_ed25519(Some("did:example:stranger#key-0"), Some(&[3; 32]));
    let mixed = signed_with(&[&ed, &stranger], "assertionMethod").await;
    assert!(
        verify_signed_by(&mixed, DID, &keys, SystemTime::now())
            .await
            .is_err()
    );

    // Signed for the wrong purpose.
    let auth = signed_with(&[&ed, &pq], "authentication").await;
    assert!(
        verify_signed_by(&auth, DID, &keys, SystemTime::now())
            .await
            .is_err()
    );
}

/// A valid `eddsa-rdfc-2022` proof does not verify; the same document with an
/// `eddsa-jcs-2022` proof does.
#[tokio::test]
async fn only_accepted_cryptosuites_verify() {
    use affinidi_data_integrity::crypto_suites::CryptoSuite;
    const VC_V2: &str = "https://www.w3.org/ns/credentials/v2";
    const VC_EXAMPLES: &str = "https://www.w3.org/ns/credentials/examples/v2";

    let ed = Secret::generate_ed25519(Some(&format!("{DID}#key-0")), Some(&[4; 32]));
    let keys = Keys::of(&[&ed]);
    let doc = serde_json::json!({
        "@context": [VC_V2, VC_EXAMPLES],
        "type": ["VerifiableCredential"],
        "issuer": DID,
        "credentialSubject": { "id": "did:example:member" },
    });
    for (suite, accepted) in [
        (CryptoSuite::EddsaRdfc2022, false),
        (CryptoSuite::EddsaJcs2022, true),
    ] {
        let proof = DataIntegrityProof::sign(
            &doc,
            &ed,
            SignOptions::new()
                .with_cryptosuite(suite)
                .with_context(vec![VC_V2.to_string(), VC_EXAMPLES.to_string()])
                .with_proof_purpose("assertionMethod"),
        )
        .await
        .unwrap();
        let mut signed = doc.clone();
        signed["proof"] = serde_json::to_value(&proof).unwrap();
        let r = vti_vtn::verify::verify_document(&signed, DID, "assertionMethod", &keys).await;
        assert_eq!(r.is_ok(), accepted, "{suite}: {r:?}");
    }
}

/// A resolver that knows each key's algorithm, as the DID document declares it.
struct TypedKeys(HashMap<String, affinidi_data_integrity::ResolvedKey>);

impl KeyResolver for TypedKeys {
    fn resolve<'a>(&'a self, vm: &'a str, _purpose: &'a str) -> KeyFuture<'a> {
        Box::pin(async move {
            self.0
                .get(vm)
                .map(|k| k.public_key_bytes.clone())
                .ok_or_else(|| VtnError::Rejected(format!("unknown key {vm}")))
        })
    }

    fn resolve_typed<'a>(
        &'a self,
        vm: &'a str,
        _purpose: &'a str,
    ) -> vti_vtn::verify::TypedKeyFuture<'a> {
        Box::pin(async move {
            self.0
                .get(vm)
                .cloned()
                .map(Some)
                .ok_or_else(|| VtnError::Rejected(format!("unknown key {vm}")))
        })
    }

    fn published_key_types<'a>(
        &'a self,
        _did: &'a str,
        _purpose: &'a str,
    ) -> PublishedKeysFuture<'a> {
        Box::pin(async move {
            let mut out: Vec<KeyType> = Vec::new();
            for key in self.0.values() {
                if !out.contains(&key.key_type) {
                    out.push(key.key_type);
                }
            }
            Ok(out)
        })
    }
}

fn typed(secret: &Secret) -> (String, affinidi_data_integrity::ResolvedKey) {
    (
        secret.id.clone(),
        affinidi_data_integrity::ResolvedKey::new(
            secret.get_key_type(),
            secret.get_public_bytes().to_vec(),
        ),
    )
}

/// `mldsa65-jcs-2024` and `mldsa87-jcs-2024`: an Ed25519 + ML-DSA-65 + ML-DSA-87 proof set
/// verifies, a tampered credential is refused, and a proof whose cryptosuite is not its key's
/// is refused, whether the resolver names the key's algorithm or knows only its bytes.
#[tokio::test]
async fn mldsa65_and_mldsa87_proofs_verify_and_the_key_fixes_the_suite() {
    let ed = Secret::generate_ed25519(Some(&format!("{DID}#key-0")), Some(&[5; 32]));
    let pq65 = Secret::generate_ml_dsa_65(Some(&format!("{DID}#key-65")), Some(&[6; 32]));
    let pq87 = Secret::generate_ml_dsa_87(Some(&format!("{DID}#key-87")), Some(&[7; 32]));
    let typed_keys = TypedKeys(HashMap::from([typed(&ed), typed(&pq65), typed(&pq87)]));
    let byte_keys = Keys::of(&[&ed, &pq65, &pq87]);

    let all = signed_with(&[&ed, &pq65, &pq87], "assertionMethod").await;
    assert_eq!(all["proof"][1]["cryptosuite"], "mldsa65-jcs-2024");
    assert_eq!(all["proof"][2]["cryptosuite"], "mldsa87-jcs-2024");
    let resolvers: [&dyn KeyResolver; 2] = [&typed_keys, &byte_keys];
    for keys in resolvers {
        verify_signed_by(&all, DID, keys, SystemTime::now())
            .await
            .unwrap();

        let mut tampered = all.clone();
        tampered["credentialSubject"]["id"] = serde_json::json!("did:example:mallory");
        assert!(
            verify_signed_by(&tampered, DID, keys, SystemTime::now())
                .await
                .is_err()
        );

        for (index, other) in [
            (1, "mldsa87-jcs-2024"),
            (1, "mldsa44-jcs-2024"),
            (1, "eddsa-jcs-2022"),
            (2, "mldsa65-jcs-2024"),
            (0, "mldsa65-jcs-2024"),
        ] {
            let mut renamed = all.clone();
            renamed["proof"][index]["cryptosuite"] = serde_json::json!(other);
            assert!(
                verify_signed_by(&renamed, DID, keys, SystemTime::now())
                    .await
                    .is_err(),
                "proof {index} renamed {other}"
            );
        }
    }

    // With the algorithm known, the mismatch is refused by name.
    let mut renamed = all.clone();
    renamed["proof"][1]["cryptosuite"] = serde_json::json!("mldsa87-jcs-2024");
    let err = verify_signed_by(&renamed, DID, &typed_keys, SystemTime::now())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not sign"), "{err}");
}

/// VTI-KEY-222 on the network path: an issuer publishing an Ed25519 and an ML-DSA attestation
/// key must sign with both. Either proof stripped from the hybrid set is refused, whichever the
/// resolver; a single proof from an issuer publishing one key still verifies.
#[tokio::test]
async fn vti_key_222_a_proof_stripped_from_a_hybrid_set_is_refused() {
    let ed = Secret::generate_ed25519(Some(&format!("{DID}#key-0")), Some(&[8; 32]));
    let pq = Secret::generate_ml_dsa_44(Some(&format!("{DID}#key-2")), Some(&[9; 32]));
    let typed_keys = TypedKeys(HashMap::from([typed(&ed), typed(&pq)]));
    let byte_keys = Keys::of(&[&ed, &pq]);
    let both = signed_with(&[&ed, &pq], "assertionMethod").await;

    let resolvers: [&dyn KeyResolver; 2] = [&typed_keys, &byte_keys];
    for keys in resolvers {
        verify_signed_by(&both, DID, keys, SystemTime::now())
            .await
            .unwrap();
        for kept in [0, 1] {
            let mut stripped = both.clone();
            stripped["proof"] = both["proof"][kept].clone();
            let err = verify_signed_by(&stripped, DID, keys, SystemTime::now())
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("VTI-KEY-222"),
                "kept {kept}: {err}"
            );
        }
    }

    // An issuer publishing only its Ed25519 key: one proof is the whole set.
    let ed_only = signed_with(&[&ed], "assertionMethod").await;
    verify_signed_by(&ed_only, DID, &Keys::of(&[&ed]), SystemTime::now())
        .await
        .unwrap();
}

/// VTI-KEY-102 on the network path, as on the SDK's: a set carrying an `eddsa-jcs-2022` and an
/// `eddsa-rdfc-2022` proof verifies on the JCS proof, the RDFC one not evaluated; the RDFC proof
/// alone is refused, as nothing is left to check.
#[tokio::test]
async fn a_jcs_and_rdfc_set_verifies_on_the_jcs_proof() {
    use affinidi_data_integrity::crypto_suites::CryptoSuite;
    const VC_V2: &str = "https://www.w3.org/ns/credentials/v2";
    const VC_EXAMPLES: &str = "https://www.w3.org/ns/credentials/examples/v2";

    let ed = Secret::generate_ed25519(Some(&format!("{DID}#key-0")), Some(&[10; 32]));
    let keys = Keys::of(&[&ed]);
    let doc = serde_json::json!({
        "@context": [VC_V2, VC_EXAMPLES],
        "type": ["VerifiableCredential"],
        "issuer": DID,
        "credentialSubject": { "id": "did:example:member" },
    });
    let mut proofs = Vec::new();
    for suite in [CryptoSuite::EddsaJcs2022, CryptoSuite::EddsaRdfc2022] {
        proofs.push(
            DataIntegrityProof::sign(
                &doc,
                &ed,
                SignOptions::new()
                    .with_cryptosuite(suite)
                    .with_context(vec![VC_V2.to_string(), VC_EXAMPLES.to_string()])
                    .with_proof_purpose("assertionMethod"),
            )
            .await
            .unwrap(),
        );
    }
    let mut both = doc.clone();
    both["proof"] = serde_json::to_value(&proofs).unwrap();
    vti_vtn::verify::verify_document(&both, DID, "assertionMethod", &keys)
        .await
        .unwrap();

    let mut rdfc_only = doc.clone();
    rdfc_only["proof"] = serde_json::to_value(&proofs[1]).unwrap();
    let err = vti_vtn::verify::verify_document(&rdfc_only, DID, "assertionMethod", &keys)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("accepts"), "{err}");
}
