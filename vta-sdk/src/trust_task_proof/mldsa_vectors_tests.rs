//! The ML-DSA Data Integrity suites VTI accepts, checked against reference
//! vectors through VTI's own verifier ([`verify_proof_set`]):
//!
//! - W3C Quantum-Resistant Cryptosuites v1.0's `mldsa65-jcs-2024` credential,
//!   which verifies, and its `mldsa65-rdfc-2024` one, which VTI does not
//!   evaluate (an RDFC suite);
//! - `affinidi-data-integrity`'s `mldsa87-jcs-2024` reference vector, which
//!   `vta-signing` (which makes the VTA's `keys/sign-document/0.3` proofs)
//!   reproduces byte for byte: the two implementations agree, and each
//!   verifies what the other makes;
//! - the W3C `mldsa44-jcs-2024` and `mldsa65-jcs-2024` suites the VTA makes for
//!   `keys/sign-document/0.4`: `vta-signing` builds W3C's `mldsa65-jcs-2024`
//!   hash data and verifies its proof, signs what `affinidi-data-integrity`
//!   signs for both suites, and VTI's verifier accepts its base64url proofs.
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
const SIGNED_44_JCS: &str =
    include_str!("../../tests/fixtures/vc-di-quantum-resistant/signed-mldsa44-jcs-2024.json");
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

/// The specification's ML-DSA-44 public key.
fn spec_mldsa44_public() -> Vec<u8> {
    let keys: Value = serde_json::from_str(KEYS).unwrap();
    unhex(keys["mldsa44"]["publicKeyHex"].as_str().unwrap())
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
        vta_signing::di::DocumentSuites::From0_4,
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

/// `keys/sign-document/0.4`'s `mldsa65-jcs-2024`, against W3C's own vector:
/// `vta-signing` builds the specification's hash data (two SHA-384 digests)
/// from the specification's credential and proof configuration, and verifies
/// the specification's proof — whose `proofValue` is base64url (`u`) — under
/// the specification's key. Re-encoded base58btc, the same signature is
/// refused.
#[test]
fn vta_signing_reproduces_and_verifies_the_w3c_mldsa65_jcs_2024_vector() {
    let signed: Value = serde_json::from_str(SIGNED_65_JCS).unwrap();
    let mut unsigned = signed.clone();
    let proof = unsigned.as_object_mut().unwrap().remove("proof").unwrap();
    let mut config = proof.clone();
    config.as_object_mut().unwrap().remove("proofValue");
    let hashes: Value = serde_json::from_str(HASHES).unwrap();

    let hash_data = vta_signing::di::hash_data(
        vta_signing::di::Cryptosuite::MlDsa65Jcs2024,
        &unsigned,
        &config,
    )
    .unwrap();
    assert_eq!(hash_data.len(), 96);
    assert_eq!(
        hex(&hash_data),
        hashes["mldsa65-jcs-2024"].as_str().unwrap()
    );

    let key =
        vta_signing::PublicKey::ml_dsa(vta_signing::Algorithm::MlDsa65, &spec_mldsa65_public())
            .unwrap();
    assert!(proof["proofValue"].as_str().unwrap().starts_with('u'));
    vta_signing::di::verify_document(&signed, &key).expect("the W3C vector verifies");

    let (_, signature) = multibase::decode(proof["proofValue"].as_str().unwrap()).unwrap();
    let mut rebased = signed.clone();
    rebased["proof"]["proofValue"] =
        multibase::encode(multibase::Base::Base58Btc, &signature).into();
    assert!(matches!(
        vta_signing::di::verify_document(&rebased, &key),
        Err(vta_signing::VerifyError::Malformed(_))
    ));
}

/// `keys/sign-document/0.4`'s W3C ML-DSA suites across implementations: from
/// one seed, `vta-signing` and `affinidi-data-integrity` derive the same
/// ML-DSA-44 / -65 key and make the same signature over the same proof
/// configuration (FIPS 204 deterministic signing), and VTI's verifier accepts
/// the proof `vta-signing` makes, `proofValue` base64url.
///
/// `affinidi-data-integrity` 0.10.1 writes an `mldsa44-*` `proofValue`
/// base58btc (fixed in 0.10.2, affinidi-tdk-rs #1231), so the signatures are
/// compared decoded; its `mldsa65-*` already writes base64url, so that proof is
/// compared whole.
#[tokio::test]
async fn the_w3c_ml_dsa_suites_agree_across_implementations() {
    use vta_signing::Signer as _;

    let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let seed = [0x09u8; 32];
    let document = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:example:issuer",
        "credentialSubject": { "id": "did:example:subject" },
    });
    for (algorithm, suite, tdk_suite, key_type) in [
        (
            vta_signing::Algorithm::MlDsa44,
            vta_signing::di::Cryptosuite::MlDsa44Jcs2024,
            CryptoSuite::MlDsa44Jcs2024,
            KeyType::MlDsa44,
        ),
        (
            vta_signing::Algorithm::MlDsa65,
            vta_signing::di::Cryptosuite::MlDsa65Jcs2024,
            CryptoSuite::MlDsa65Jcs2024,
            KeyType::MlDsa65,
        ),
    ] {
        let kid = format!("did:example:issuer#{}", suite.name());
        let tdk = match key_type {
            KeyType::MlDsa44 => Secret::generate_ml_dsa_44(Some(&kid), Some(&seed)),
            _ => Secret::generate_ml_dsa_65(Some(&kid), Some(&seed)),
        };
        let vti = vta_signing::SigningSecret::ml_dsa_from_seed(algorithm, &seed).unwrap();
        assert_eq!(tdk.get_public_bytes(), vti.public_key().as_bytes());

        let made_by_vti = vta_signing::di::sign_document(
            vta_signing::di::DocumentSuites::From0_4,
            &vti,
            &document,
            &kid,
            "assertionMethod",
            "2026-12-11T00:00:00Z",
            None,
            None,
        )
        .unwrap();
        let vti_value = made_by_vti.proof["proofValue"].as_str().unwrap();
        assert!(vti_value.starts_with('u'), "{suite:?}");

        let made_by_tdk = DataIntegrityProof::sign(
            &document,
            &tdk,
            SignOptions::new()
                .with_cryptosuite(tdk_suite)
                .with_created("2026-12-11T00:00:00Z".parse().unwrap())
                .with_proof_purpose("assertionMethod"),
        )
        .await
        .unwrap();
        // Over the proof configuration affinidi-data-integrity built, which
        // differs from vta-signing's only in that vta-signing copies the
        // document's `@context` into it, `vta-signing`'s hash data and
        // signature are the same bytes.
        let tdk_proof = serde_json::to_value(&made_by_tdk).unwrap();
        let tdk_value = tdk_proof["proofValue"].as_str().unwrap();
        let mut tdk_config = tdk_proof.clone();
        tdk_config.as_object_mut().unwrap().remove("proofValue");
        let hash_data = vta_signing::di::hash_data(suite, &document, &tdk_config).unwrap();
        let rebuilt = vta_signing::di::finish_proof(tdk_config, &vti.sign(&hash_data).unwrap());
        let rebuilt_value = rebuilt["proofValue"].as_str().unwrap();
        assert!(rebuilt_value.starts_with('u'), "{suite:?}");
        assert_eq!(
            multibase::decode(tdk_value).unwrap().1,
            multibase::decode(rebuilt_value).unwrap().1,
            "{suite:?}: the same signature over the same hash data"
        );
        if tdk_value.starts_with('u') {
            assert_eq!(tdk_proof, rebuilt, "{suite:?}");
        }

        let resolver = OneKey {
            vm: kid.clone(),
            key: ResolvedKey::new(key_type, tdk.get_public_bytes().to_vec()),
        };
        let verified = verify_proof_set(
            &made_by_vti.document,
            ProofPurpose::AssertionMethod,
            &resolver,
        )
        .await
        .unwrap_or_else(|e| panic!("VTI's verifier accepts vta-signing's {suite:?}: {e:?}"));
        assert_eq!(verified.proofs()[0].cryptosuite, tdk_suite);
    }
}

/// `keys/sign-document/0.4`'s `mldsa44-jcs-2024`, against W3C's own vector:
/// `vta-signing` builds the same proof configuration from the specification's
/// credential — the document's `@context` copied into it — and the
/// specification's hash data (two SHA-256 digests); the specification's proof,
/// `proofValue` base64url (`u`), verifies under the specification's key
/// through `vta-signing` and through VTI's verifier. Re-encoded base58btc, the
/// same signature is refused.
#[tokio::test]
async fn the_w3c_mldsa44_jcs_2024_vector_verifies() {
    let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let signed: Value = serde_json::from_str(SIGNED_44_JCS).unwrap();
    let mut unsigned = signed.clone();
    let proof = unsigned.as_object_mut().unwrap().remove("proof").unwrap();
    let mut config = proof.clone();
    config.as_object_mut().unwrap().remove("proofValue");
    let suite = vta_signing::di::Cryptosuite::MlDsa44Jcs2024;

    let built = vta_signing::di::proof_config(
        suite,
        &unsigned,
        proof["verificationMethod"].as_str().unwrap(),
        proof["proofPurpose"].as_str().unwrap(),
        proof["created"].as_str().unwrap(),
        None,
        None,
    );
    assert_eq!(
        built, config,
        "vta-signing builds the specification's configuration"
    );

    let hashes: Value = serde_json::from_str(HASHES).unwrap();
    let hash_data = vta_signing::di::hash_data(suite, &unsigned, &config).unwrap();
    assert_eq!(hash_data.len(), 64, "two SHA-256 digests");
    assert_eq!(
        hex(&hash_data),
        hashes["mldsa44-jcs-2024"].as_str().unwrap()
    );

    let key =
        vta_signing::PublicKey::ml_dsa(vta_signing::Algorithm::MlDsa44, &spec_mldsa44_public())
            .unwrap();
    assert!(proof["proofValue"].as_str().unwrap().starts_with('u'));
    vta_signing::di::verify_document(&signed, &key).expect("the W3C vector verifies");

    let right = OneKey {
        vm: vm_of(&signed),
        key: ResolvedKey::new(KeyType::MlDsa44, spec_mldsa44_public()),
    };
    let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &right)
        .await
        .expect("VTI's verifier accepts the specification's mldsa44-jcs-2024 credential");
    assert_eq!(
        verified.proofs()[0].cryptosuite,
        CryptoSuite::MlDsa44Jcs2024
    );

    let (_, signature) = multibase::decode(proof["proofValue"].as_str().unwrap()).unwrap();
    let mut rebased = signed.clone();
    rebased["proof"]["proofValue"] =
        multibase::encode(multibase::Base::Base58Btc, &signature).into();
    assert!(matches!(
        vta_signing::di::verify_document(&rebased, &key),
        Err(vta_signing::VerifyError::Malformed(_))
    ));
}
