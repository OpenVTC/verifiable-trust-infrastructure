//! An issuer of bbs-2023 credentials, and the derived proof a holder of one
//! presents, for the suites that check whom such a proof stands for.

use affinidi_bbs as bbs;
use affinidi_data_integrity::bbs_2023_transform as tx;
use serde_json::{Value, json};

/// Which derived proof a presentation carries.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Basic,
    Pseudonym,
}

pub const KINDS: [Kind; 2] = [Kind::Basic, Kind::Pseudonym];

pub struct Issuer {
    /// Its G2 `did:key`.
    pub did: String,
    sk: bbs::SecretKey,
    pk: bbs::PublicKey,
}

impl Issuer {
    pub fn new() -> Self {
        let sk = bbs::keygen(b"vtc-bbs-integration-key-material", b"").unwrap();
        let pk = bbs::sk_to_pk(&sk);
        Self {
            did: affinidi_crypto::bls12381::g2_pub_to_did_key(&pk.to_bytes()),
            sk,
            pk,
        }
    }

    /// A membership credential about `subject`, presented by a `kind` proof bound
    /// to `nonce` and, for a pseudonym, to `verifier`.
    pub fn membership(&self, kind: Kind, subject: &str, nonce: &str, verifier: &str) -> Value {
        self.presented(
            kind,
            json!({
                "@context": [
                    "https://www.w3.org/ns/credentials/v2",
                    "https://www.w3.org/ns/credentials/examples/v2"
                ],
                "type": ["VerifiableCredential", "MembershipCredential"],
                "credentialSubject": { "id": subject, "memberLevel": "gold" },
            }),
            nonce,
            verifier,
        )
    }

    /// `vc`, issued by this issuer and presented whole.
    pub fn presented(&self, kind: Kind, mut vc: Value, nonce: &str, verifier: &str) -> Value {
        vc["issuer"] = json!(self.did);
        vc["validFrom"] = json!("2020-01-01T00:00:00Z");
        vc["validUntil"] = json!("2100-01-01T00:00:00Z");
        let mut mandatory = vec!["/credentialSubject/id".to_string()];
        mandatory.extend(
            vc.as_object()
                .unwrap()
                .keys()
                .filter(|k| *k != "credentialSubject")
                .map(|k| format!("/{k}")),
        );
        let mandatory: Vec<&str> = mandatory.iter().map(String::as_str).collect();
        let disclosed: Vec<String> = vc["credentialSubject"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| *k != "id")
            .map(|k| format!("/credentialSubject/{k}"))
            .collect();
        let disclosed: Vec<&str> = disclosed.iter().map(String::as_str).collect();
        let method = format!("{}#{}", self.did, self.did.trim_start_matches("did:key:"));
        const CREATED: &str = "2020-01-01T00:00:00Z";
        const HMAC: &[u8] = b"vtc-bbs-test-hmac-key-32-bytes!!";

        if kind == Kind::Basic {
            let base =
                tx::sign_base_document(&vc, &mandatory, &method, CREATED, &self.sk, &self.pk, HMAC)
                    .unwrap();
            return tx::create_derived_proof(&base, &disclosed, nonce.as_bytes(), &self.pk)
                .unwrap();
        }
        let nym = [0x11u8; 32];
        let (commitment, blind) = bbs::nym_commit(
            bbs::hash::scalar_from_bytes(&nym).unwrap(),
            &[],
            bbs::Ciphersuite::default(),
        )
        .unwrap();
        let mut proof = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "bbs-2023",
            "created": CREATED,
            "verificationMethod": method,
            "proofPurpose": "assertionMethod",
            "@context": vc["@context"],
        });
        let value = tx::create_pseudonym_base_proof_value(
            &vc,
            &proof,
            &mandatory,
            &self.sk,
            &self.pk,
            HMAC,
            &commitment,
            &[0x22u8; 32],
        )
        .unwrap();
        proof.as_object_mut().unwrap().remove("@context");
        proof["proofValue"] = json!(value);
        vc["proof"] = proof;
        tx::create_pseudonym_derived_proof(
            &vc,
            &disclosed,
            nonce.as_bytes(),
            &self.pk,
            &nym,
            &bbs::hash::scalar_to_bytes(&blind),
            verifier,
        )
        .unwrap()
    }
}
