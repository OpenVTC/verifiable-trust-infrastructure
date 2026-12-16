//! VTI-KEY-013 on the network path: a cryptosuite the operator retires (`[crypto]
//! retired_cryptosuites`, applied at boot through `vta_sdk::data_integrity_suites::retire`)
//! is retired for `vti_vtn::verify` too. Its own test binary, because retirement is
//! process-wide and every other test here assumes the full accepted set.

use affinidi_data_integrity::signer::Signer;
use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use dtg_credentials::DTGCredential;
use std::time::{Duration, SystemTime};
use vti_vtn::VtnError;
use vti_vtn::verify::{KeyFuture, KeyResolver, PublishedKeysFuture, verify_signed_by};

const DID: &str = "did:example:network";

/// The network's DID publishes an Ed25519 and an ML-DSA-44 attestation key.
struct Network {
    ed: Secret,
    pq: Secret,
}

impl KeyResolver for Network {
    fn resolve<'a>(&'a self, vm: &'a str, _purpose: &'a str) -> KeyFuture<'a> {
        Box::pin(async move {
            [&self.ed, &self.pq]
                .into_iter()
                .find(|s| s.id == vm)
                .map(|s| s.get_public_bytes().to_vec())
                .ok_or_else(|| VtnError::Rejected(format!("unknown key {vm}")))
        })
    }

    fn published_key_types<'a>(
        &'a self,
        _did: &'a str,
        _purpose: &'a str,
    ) -> PublishedKeysFuture<'a> {
        Box::pin(async { Ok(vec![KeyType::Ed25519, KeyType::MlDsa44]) })
    }
}

async fn grant(secrets: &[&Secret]) -> serde_json::Value {
    let vmc = DTGCredential::new_vmc(
        DID.into(),
        dtg_credentials::IssuerScope::Public,
        "did:example:community".into(),
        // dtg-credentials takes chrono's `DateTime<Utc>`.
        chrono::DateTime::<chrono::Utc>::from(SystemTime::now() - Duration::from_secs(5)),
        None,
        false,
    )
    .with_id("urn:uuid:00000000-0000-4000-8000-000000000002");
    let mut doc = serde_json::to_value(&vmc).unwrap();
    let signers: Vec<&dyn Signer> = secrets.iter().map(|s| *s as &dyn Signer).collect();
    let proofs = DataIntegrityProof::sign_multi(
        &doc,
        &signers,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    doc["proof"] = serde_json::to_value(proofs).unwrap();
    doc
}

/// Undo the retirement however the test ends.
struct Unretire;
impl Drop for Unretire {
    fn drop(&mut self) {
        vta_sdk::data_integrity_suites::retire(&[]).expect("accept every suite again");
    }
}

/// With `mldsa44-jcs-2024` retired, a grant carrying only an ML-DSA-44 proof — what an
/// attacker able to forge ML-DSA-44 sends, having stripped the Ed25519 proof — is refused;
/// the Ed25519 proof alone now verifies (a retired suite is not demanded by VTI-KEY-222); and
/// the full set verifies on its Ed25519 proof, the ML-DSA-44 one not evaluated.
#[tokio::test]
async fn vti_key_013_a_retired_suite_is_refused_on_the_network_path() {
    let network = Network {
        ed: Secret::generate_ed25519(Some(&format!("{DID}#key-0")), Some(&[1; 32])),
        pq: Secret::generate_ml_dsa_44(Some(&format!("{DID}#key-1")), Some(&[2; 32])),
    };
    let both = grant(&[&network.ed, &network.pq]).await;
    let mut pq_only = both.clone();
    pq_only["proof"] = both["proof"][1].clone();
    let mut ed_only = both.clone();
    ed_only["proof"] = both["proof"][0].clone();

    // Before retirement: the full set verifies, and either proof alone is a stripped set.
    verify_signed_by(&both, DID, &network, SystemTime::now())
        .await
        .unwrap();
    for stripped in [&pq_only, &ed_only] {
        let err = verify_signed_by(stripped, DID, &network, SystemTime::now())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("VTI-KEY-222"), "{err}");
    }

    vta_sdk::data_integrity_suites::retire(&["mldsa44-jcs-2024".into()]).expect("retire");
    let _unretire = Unretire;

    let err = verify_signed_by(&pq_only, DID, &network, SystemTime::now())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("accepts"), "{err}");
    verify_signed_by(&ed_only, DID, &network, SystemTime::now())
        .await
        .unwrap();
    verify_signed_by(&both, DID, &network, SystemTime::now())
        .await
        .unwrap();
}
