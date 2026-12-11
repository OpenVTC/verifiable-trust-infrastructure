//! The ML-DSA Data Integrity suites VTI accepts, checked against reference
//! vectors through VTI's own verifier ([`verify_proof_set`]):
//!
//! - W3C Quantum-Resistant Cryptosuites v1.0's `mldsa65-jcs-2024` credential,
//!   which verifies, and its `mldsa65-rdfc-2024` one, which VTI does not
//!   evaluate (an RDFC suite);
//! - `affinidi-data-integrity`'s `mldsa87-jcs-2024` reference vector, which
//!   `vta-signing` (which makes the VTA's `keys/sign-document/0.3` proofs)
//!   reproduces byte for byte: the two implementations agree, and each
//!   verifies what the other makes.
//!
//! The fixtures and their provenance are in `tests/fixtures/`.

use affinidi_data_integrity::{
    DataIntegrityError, DataIntegrityProof, ResolvedKey, SignOptions, crypto_suites::CryptoSuite,
    prepare_sign_input,
};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use serde_json::{Value, json};

use super::proof_set::{ProofSetError, verify_proof_set};
use super::purpose::{ProofPurpose, PurposeVmResolver};
use crate::data_integrity_suites;

const KEYS: &str = include_str!("../../tests/fixtures/vc-di-quantum-resistant/KeysMLDSA.json");
const HASHES: &str =
    include_str!("../../tests/fixtures/vc-di-quantum-resistant/hashing-combined.json");
const SIGNED_65_JCS: &str =
    include_str!("../../tests/fixtures/vc-di-quantum-resistant/signed-mldsa65-jcs-2024.json");
const SIGNED_65_RDFC: &str =
    include_str!("../../tests/fixtures/vc-di-quantum-resistant/signed-mldsa65-rdfc-2024.json");
const MLDSA87_VECTOR: &str = include_str!("../../tests/fixtures/mldsa87-jcs-2024.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The specification's ML-DSA-65 public key.
fn spec_mldsa65_public() -> Vec<u8> {
    let keys: Value = serde_json::from_str(KEYS).unwrap();
    unhex(keys["mldsa65"]["publicKeyHex"].as_str().unwrap())
}

/// Resolves exactly one verification method, to the key given, for any
/// purpose — a signer's DID document with one method and no network.
struct OneKey {
    vm: String,
    key: ResolvedKey,
}

#[async_trait::async_trait]
impl PurposeVmResolver for OneKey {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        _purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        if vm == self.vm {
            Ok(self.key.clone())
        } else {
            Err(DataIntegrityError::Resolver(format!("unknown method {vm}")))
        }
    }

    async fn published_key_types(
        &self,
        _did: &str,
        _purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        Ok(vec![self.key.key_type])
    }
}

fn vm_of(signed: &Value) -> String {
    signed["proof"]["verificationMethod"]
        .as_str()
        .unwrap()
        .to_string()
}

/// W3C `mldsa65-jcs-2024`: the hash data is the specification's (two SHA-384
/// digests), and the specification's credential verifies through VTI's
/// verifier under the ML-DSA-65 key it was made with. Changed, or with the
/// method resolving to a key of another parameter set, it is refused.
#[tokio::test]
async fn w3c_mldsa65_jcs_2024_vector_verifies() {
    let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let signed: Value = serde_json::from_str(SIGNED_65_JCS).unwrap();
    let mut unsigned = signed.clone();
    let proof_json = unsigned.as_object_mut().unwrap().remove("proof").unwrap();
    let mut config = proof_json.clone();
    config.as_object_mut().unwrap().remove("proofValue");
    let config: DataIntegrityProof = serde_json::from_value(config).unwrap();
    let hashes: Value = serde_json::from_str(HASHES).unwrap();
    let input = prepare_sign_input(&unsigned, &config, CryptoSuite::MlDsa65Jcs2024).unwrap();
    assert_eq!(input.len(), 96, "two SHA-384 digests");
    assert_eq!(hex(&input), hashes["mldsa65-jcs-2024"].as_str().unwrap());

    let right = OneKey {
        vm: vm_of(&signed),
        key: ResolvedKey::new(KeyType::MlDsa65, spec_mldsa65_public()),
    };
    let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &right)
        .await
        .expect("the specification's mldsa65-jcs-2024 credential verifies");
    assert_eq!(
        verified.proofs()[0].cryptosuite,
        CryptoSuite::MlDsa65Jcs2024
    );

    let mut tampered = signed.clone();
    tampered["name"] = json!("Forged");
    assert!(
        verify_proof_set(&tampered, ProofPurpose::AssertionMethod, &right)
            .await
            .is_err()
    );

    // The same bytes declared as another parameter set's key: the key fixes
    // the suite, so the proof is refused before any signature is checked.
    for key_type in [KeyType::MlDsa44, KeyType::MlDsa87, KeyType::Ed25519] {
        let wrong = OneKey {
            vm: vm_of(&signed),
            key: ResolvedKey::new(key_type, spec_mldsa65_public()),
        };
        assert!(
            matches!(
                verify_proof_set(&signed, ProofPurpose::AssertionMethod, &wrong).await,
                Err(ProofSetError::NotVerified(_))
            ),
            "{key_type:?}"
        );
    }
}

/// W3C `mldsa65-rdfc-2024`: a suite VTI does not accept, so even under the
/// right key the specification's credential is not evaluated, and with
/// nothing else to check it is refused.
#[tokio::test]
async fn w3c_mldsa65_rdfc_2024_vector_is_not_evaluated() {
    let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let signed: Value = serde_json::from_str(SIGNED_65_RDFC).unwrap();
    assert_eq!(signed["proof"]["cryptosuite"], "mldsa65-rdfc-2024");
    let right = OneKey {
        vm: vm_of(&signed),
        key: ResolvedKey::new(KeyType::MlDsa65, spec_mldsa65_public()),
    };
    assert!(matches!(
        verify_proof_set(&signed, ProofPurpose::AssertionMethod, &right).await,
        Err(ProofSetError::Unreadable(_))
    ));
}

/// The `mldsa87-jcs-2024` reference vector: `affinidi-data-integrity` and
/// `vta-signing` derive the same key from its seed and make its proof byte for
/// byte, the vector verifies through VTI's verifier, and each implementation
/// verifies a proof the other makes over a document of its own.
#[tokio::test]
async fn the_mldsa87_jcs_2024_vector_agrees_across_implementations() {
    use vta_signing::Signer as _;

    let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let vector: Value = serde_json::from_str(MLDSA87_VECTOR).unwrap();
    let seed: [u8; 32] = unhex(vector["seed_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let kid = vector["kid"].as_str().unwrap();
    let created = vector["created"].as_str().unwrap();
    let document = vector["document"].clone();
    let expected = vector["expected_proof"].clone();

    let tdk = Secret::generate_ml_dsa_87(Some(kid), Some(&seed));
    let vti = vta_signing::SigningSecret::ml_dsa_from_seed(vta_signing::Algorithm::MlDsa87, &seed)
        .unwrap();
    assert_eq!(tdk.get_public_bytes(), vti.public_key().as_bytes());

    // Both make the vector's proof.
    let tdk_proof = DataIntegrityProof::sign(
        &document,
        &tdk,
        SignOptions::new()
            .with_cryptosuite(CryptoSuite::MlDsa87Jcs2024)
            .with_created(created.parse().unwrap())
            .with_proof_purpose(vector["proof_purpose"].as_str().unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(serde_json::to_value(&tdk_proof).unwrap(), expected);
    let mut config = expected.clone();
    config.as_object_mut().unwrap().remove("proofValue");
    let hash_data = vta_signing::di::hash_data(
        vta_signing::di::Cryptosuite::MlDsa87Jcs2024,
        &document,
        &config,
    )
    .unwrap();
    assert_eq!(
        vta_signing::di::finish_proof(config, &vti.sign(&hash_data).unwrap()),
        expected
    );

    // The vector verifies through VTI's verifier, and refuses another
    // parameter set's key.
    let mut signed = document.clone();
    signed["proof"] = expected.clone();
    let right = OneKey {
        vm: kid.to_string(),
        key: ResolvedKey::new(KeyType::MlDsa87, tdk.get_public_bytes().to_vec()),
    };
    verify_proof_set(&signed, ProofPurpose::AssertionMethod, &right)
        .await
        .expect("the mldsa87-jcs-2024 vector verifies");
    let wrong = OneKey {
        vm: kid.to_string(),
        key: ResolvedKey::new(KeyType::MlDsa65, tdk.get_public_bytes().to_vec()),
    };
    assert!(
        verify_proof_set(&signed, ProofPurpose::AssertionMethod, &wrong)
            .await
            .is_err()
    );

    // Each verifies what the other makes over a fresh document.
    let fresh = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "credentialSubject": { "id": "did:example:subject" },
    });
    let made_by_vti = vta_signing::di::sign_document(
        &vti,
        &fresh,
        kid,
        "assertionMethod",
        "2026-12-11T00:00:00Z",
        None,
        None,
    )
    .unwrap();
    verify_proof_set(&made_by_vti.document, ProofPurpose::AssertionMethod, &right)
        .await
        .expect("affinidi-data-integrity verifies vta-signing's proof");
    let made_by_tdk = DataIntegrityProof::sign(
        &fresh,
        &tdk,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    assert_eq!(made_by_tdk.cryptosuite, CryptoSuite::MlDsa87Jcs2024);
    let mut secured = fresh.clone();
    secured["proof"] = serde_json::to_value(&made_by_tdk).unwrap();
    vta_signing::di::verify_document(&secured, &vti.public_key())
        .expect("vta-signing verifies affinidi-data-integrity's proof");
}
