//! A community that signs its replies, for tests of what this client does with
//! them.
//!
//! Compiled for this crate's own tests and, behind the `test-support` feature,
//! for the tests of crates that stand a fake community up on a loopback port: a
//! client now believes an HTTPS answer only when it is signed as the community
//! (see the crate's `reply` module), so such a fake has to sign.
//!
//! Two shapes, as a deployment has them: a classical community, whose DID is a
//! `did:key` and whose one key signs `eddsa-jcs-2022`; and a hybrid one, whose DID
//! document lists an Ed25519 and an ML-DSA-44 key under `authentication` and which
//! signs a proof set of the two (`eddsa-jcs-2022` + `mldsa44-jcs-2024`).
//!
//! And a third, a community at key assurance level 2 ([`FakeVtc::level_2`]):
//! its DID document declares `keyAssurance` 2 and binds `keyRoles`, an
//! `attestation` key (`assertionMethod` only) and an `operational` key
//! (`authentication`), and it replies with the operational key.

use affinidi_data_integrity::signer::Signer;
use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;

use crate::VtcClient;

/// The DID of [`FakeVtc::classical`]: a `did:key`, so a client checks it with no
/// resolver at all. A test that fixes its community's DID as a constant uses this.
pub const CLASSICAL_DID: &str = "did:key:z6MkuEUybFgDhSyrmvPMUbezRNH8hHdv8PYpg6PsTcrLXswS";

/// A community with a key of its own, and the resolver that knows its DID.
pub struct FakeVtc {
    /// The community's DID.
    pub did: String,
    ed: Secret,
    pq: Option<Secret>,
    /// The `attestation` key of a level-2 community, which signs no reply.
    attestation: Option<Secret>,
    /// Resolves the community's DID, and nothing else.
    pub resolver: TrustTaskVmResolver,
}

impl FakeVtc {
    /// A community whose DID is a `did:key`: resolves with no network.
    pub async fn classical() -> Self {
        Self::classical_seeded(0x41).await
    }

    /// [`classical`](Self::classical) with another key: a different community.
    pub async fn classical_seeded(seed: u8) -> Self {
        let mut ed = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let public: [u8; 32] = ed.get_public_bytes().try_into().expect("32 bytes");
        let key = vta_sdk::did_key::ed25519_multibase_pubkey(&public);
        let did = format!("did:key:{key}");
        ed.id = format!("{did}#{key}");
        Self {
            did,
            ed,
            pq: None,
            attestation: None,
            resolver: TrustTaskVmResolver::did_key_only(),
        }
    }

    /// A community with the DID `did` — any method — whose one Ed25519 key is
    /// listed under `authentication` in a document seeded into the resolver.
    pub async fn published(did: &str) -> Self {
        let ed = Secret::generate_ed25519(Some(&format!("{did}#key-0")), Some(&[0x44; 32]));
        let resolver = seeded_resolver(did, &[&ed]).await;
        Self {
            did: did.to_string(),
            ed,
            pq: None,
            attestation: None,
            resolver,
        }
    }

    /// A community on a hybrid posture: `did:web:fake-vtc.test`, its document
    /// seeded into a resolver so nothing is fetched.
    pub async fn hybrid() -> Self {
        let did = "did:web:fake-vtc.test".to_string();
        let ed = Secret::generate_ed25519(Some(&format!("{did}#key-0")), Some(&[0x42; 32]));
        let pq = Secret::generate_ml_dsa_44(Some(&format!("{did}#key-1")), Some(&[0x43; 32]));
        let resolver = seeded_resolver(&did, &[&ed, &pq]).await;
        Self {
            did,
            ed,
            pq: Some(pq),
            attestation: None,
            resolver,
        }
    }

    /// A community at key assurance level 2, as `vtc setup` makes one:
    /// `did:web:fake-level-2-vtc.test`, whose `#attestation-0` key is listed
    /// under `assertionMethod` only and whose `#operational-0` key is listed
    /// under `authentication`, the roles bound in `keyRoles`. The attestation
    /// key is listed **first**, so that a reader that takes the first Ed25519
    /// key, or the one called `#key-0`, takes the wrong one.
    pub async fn level_2() -> Self {
        Self::level_2_shaped(Level2Document::Conformant).await
    }

    /// A level-2 community whose document is shaped as `shape` says: the
    /// non-conforming shapes are what a verifier's role check exists for.
    pub async fn level_2_shaped(shape: Level2Document) -> Self {
        let did = "did:web:fake-level-2-vtc.test".to_string();
        let attestation =
            Secret::generate_ed25519(Some(&format!("{did}#attestation-0")), Some(&[0x51; 32]));
        let ed = Secret::generate_ed25519(Some(&format!("{did}#operational-0")), Some(&[0x52; 32]));
        let document = level_2_document(&did, &attestation, &ed, shape);
        let resolver = resolver_with(&did, document).await;
        Self {
            did,
            ed,
            pq: None,
            attestation: Some(attestation),
            resolver,
        }
    }

    /// A community whose DID document is exactly `document` (any shape: a
    /// test's own level-2 document), replying with the Ed25519 key `signer`,
    /// which `document` is expected to list.
    pub async fn with_document(did: &str, signer: Secret, document: Value) -> Self {
        let resolver = resolver_with(did, document).await;
        Self {
            did: did.to_string(),
            ed: signer,
            pq: None,
            attestation: None,
            resolver,
        }
    }

    /// The id of this community's `attestation` key (level 2 only).
    pub fn attestation_method(&self) -> Option<&str> {
        self.attestation.as_ref().map(|s| s.id.as_str())
    }

    /// `doc` signed for `purpose` with the community's **attestation** key
    /// instead of the key it replies with (level 2 only).
    pub async fn sign_as_attestation(&self, doc: Value, purpose: &str) -> Value {
        let key = self.attestation.as_ref().expect("a level-2 community");
        let mut signed = doc.clone();
        signed["proof"] = serde_json::to_value(
            DataIntegrityProof::sign(&doc, key, SignOptions::new().with_proof_purpose(purpose))
                .await
                .expect("sign"),
        )
        .unwrap();
        signed
    }

    /// An unsigned `#response` document answering the request `thread`.
    pub fn reply(&self, request_type: &str, thread: &str, payload: Value) -> Value {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "threadId": thread,
            "type": format!("{request_type}#response"),
            "issuer": self.did,
            "issuedAt": "2026-12-22T00:00:00Z",
            "payload": payload,
        })
    }

    /// `doc` signed as this community for `purpose`: one proof object when
    /// classical, the Ed25519 and ML-DSA-44 proofs as an array when hybrid.
    pub async fn sign_for(&self, doc: Value, purpose: &str) -> Value {
        let options = || SignOptions::new().with_proof_purpose(purpose);
        let mut signed = doc.clone();
        signed["proof"] = match &self.pq {
            None => serde_json::to_value(
                DataIntegrityProof::sign(&doc, &self.ed, options())
                    .await
                    .expect("sign"),
            )
            .unwrap(),
            Some(pq) => {
                let signers: Vec<&dyn Signer> = vec![&self.ed, pq];
                serde_json::to_value(
                    DataIntegrityProof::sign_multi(&doc, &signers, options())
                        .await
                        .expect("sign set"),
                )
                .unwrap()
            }
        };
        signed
    }

    /// `doc` signed the way a VTC signs every answer: for `authentication`.
    pub async fn sign(&self, doc: Value) -> Value {
        self.sign_for(doc, "authentication").await
    }

    /// A signed answer to `thread`.
    pub async fn answer(&self, request_type: &str, thread: &str, payload: Value) -> Value {
        self.sign(self.reply(request_type, thread, payload)).await
    }

    /// `client`, told to check replies against this community's own keys.
    pub fn trusted_by(&self, client: VtcClient) -> VtcClient {
        client.with_reply_resolver(self.resolver.clone())
    }
}

impl FakeVtc {
    /// `body`, a reply a fake server was about to write, as this community
    /// would have sent it: threaded to the request in `request` and signed.
    ///
    /// A body that is not a Trust Task document (a plain status page) is
    /// returned as it is, which is what a client reads those as.
    pub async fn seal(&self, request: &[u8], body: &str) -> String {
        let Ok(mut doc) = serde_json::from_str::<Value>(body) else {
            return body.to_string();
        };
        let Some(object) = doc.as_object_mut() else {
            return body.to_string();
        };
        if !["type", "payload", "code"]
            .iter()
            .any(|member| object.contains_key(*member))
        {
            return body.to_string();
        }
        object.remove("proof");
        if let Some(id) = serde_json::from_slice::<Value>(request)
            .ok()
            .and_then(|r| r.get("id").and_then(Value::as_str).map(str::to_string))
        {
            object.insert("threadId".into(), json!(id));
        }
        self.sign(doc).await.to_string()
    }
}

/// How a [`FakeVtc::level_2_shaped`] document is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Level2Document {
    /// What VTI-KEY-091 and VTI-KEY-092 require: `attestation` listed under
    /// `assertionMethod` only, `operational` under `authentication` only.
    Conformant,
    /// The attestation key is also listed under `authentication`, so a proof
    /// made with it for `authentication` resolves (VTI-KEY-022) though no role
    /// allows it.
    AttestationAuthenticates,
    /// The document declares level 2 and lists its keys, but binds no
    /// `keyRoles`: a role that cannot be judged is not waived.
    NoRoles,
}

/// A level-2 DID document with the two keys, the attestation key first.
fn level_2_document(
    did: &str,
    attestation: &Secret,
    operational: &Secret,
    shape: Level2Document,
) -> Value {
    let method = |secret: &Secret| {
        json!({
            "id": secret.id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": secret.get_public_keymultibase().expect("multibase"),
        })
    };
    let authentication = match shape {
        Level2Document::AttestationAuthenticates => {
            vec![attestation.id.clone(), operational.id.clone()]
        }
        _ => vec![operational.id.clone()],
    };
    let mut document = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "keyAssurance": { "level": 2 },
        "verificationMethod": [method(attestation), method(operational)],
        "authentication": authentication,
        "assertionMethod": [attestation.id],
    });
    if shape != Level2Document::NoRoles {
        document["keyRoles"] = json!({
            "attestation": [attestation.id],
            "operational": [operational.id],
        });
    }
    document
}

/// A resolver whose only DID is `did`, answering with `document`.
async fn resolver_with(did: &str, document: Value) -> TrustTaskVmResolver {
    let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("a resolver");
    cache
        .add_did_document(
            did,
            serde_json::from_value(document).expect("a DID document"),
        )
        .await;
    TrustTaskVmResolver::new(cache)
}

/// A resolver whose only DID is `did`, its document listing each of `keys`
/// (named by their ids) under `authentication`.
async fn seeded_resolver(did: &str, keys: &[&Secret]) -> TrustTaskVmResolver {
    let methods: Vec<Value> = keys
        .iter()
        .map(|secret| {
            json!({
                "id": secret.id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": secret.get_public_keymultibase().expect("multibase"),
            })
        })
        .collect();
    let ids: Vec<&str> = keys.iter().map(|s| s.id.as_str()).collect();
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": methods,
        "authentication": ids,
        "assertionMethod": ids,
    });
    let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("a resolver");
    cache
        .add_did_document(
            did,
            serde_json::from_value(document).expect("a DID document"),
        )
        .await;
    TrustTaskVmResolver::new(cache)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_classical_did_constant_is_the_classical_community() {
        assert_eq!(FakeVtc::classical().await.did, CLASSICAL_DID);
    }
}
