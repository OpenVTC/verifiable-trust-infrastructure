//! `dids_attest`: the request a link caller builds and the rules its answer is
//! held to, over a key-role identity's published DID document.

use super::*;
use affinidi_data_integrity::{DataIntegrityError, DataIntegrityProof, ResolvedKey, SignOptions};
use affinidi_did_common::Document;
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use serde_json::json;

const DID: &str = "did:webvh:QmAttestScid:vtc.example";

/// A level-2 identity: two `attestation` keys (Ed25519 and ML-DSA-44) under
/// `assertionMethod`, and an `operational` key under `authentication` only.
struct Identity {
    ed: Secret,
    pq: Secret,
    op: Secret,
}

fn identity() -> Identity {
    Identity {
        ed: Secret::generate_ed25519(Some(&format!("{DID}#attestation-0")), Some(&[0x51; 32])),
        pq: Secret::generate_ml_dsa_44(Some(&format!("{DID}#attestation-1")), Some(&[0x52; 32])),
        op: Secret::generate_ed25519(Some(&format!("{DID}#operational-0")), Some(&[0x53; 32])),
    }
}

fn method(s: &Secret) -> Value {
    json!({
        "id": s.id,
        "type": "Multikey",
        "controller": DID,
        "publicKeyMultibase": s.get_public_keymultibase().expect("multibase"),
    })
}

/// The identity's DID document, listing `attestation` as its assertion methods.
fn document_of(id: &Identity, attestation: &[&Secret]) -> Document {
    serde_json::from_value(json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": DID,
        "verificationMethod": [method(&id.ed), method(&id.pq), method(&id.op)],
        "assertionMethod": attestation.iter().map(|s| s.id.clone()).collect::<Vec<_>>(),
        "authentication": [id.op.id.clone()],
    }))
    .expect("a DID document")
}

/// Resolves through the published document: a method resolves for a purpose
/// only when that relationship lists it (`authorised_method`), and the
/// published algorithms are read off the same document.
///
/// It holds one fixed document and caches nothing, so it reports
/// `can_refresh() == true` and keeps the default `refresh_document`, which
/// drops nothing: honest for a resolver whose copy is the current one by
/// construction.
struct Published {
    doc: Document,
    keys: Vec<(String, ResolvedKey)>,
}

impl Published {
    fn new(id: &Identity, attestation: &[&Secret]) -> Self {
        Self {
            doc: document_of(id, attestation),
            keys: [&id.ed, &id.pq, &id.op]
                .iter()
                .map(|s| {
                    (
                        s.id.clone(),
                        ResolvedKey::new(s.get_key_type(), s.get_public_bytes().to_vec()),
                    )
                })
                .collect(),
        }
    }
}

#[async_trait::async_trait]
impl PurposeVmResolver for Published {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        crate::trust_task_proof::purpose::authorised_method(&self.doc, DID, vm, purpose)?;
        self.keys
            .iter()
            .find(|(id, _)| id == vm)
            .map(|(_, k)| k.clone())
            .ok_or_else(|| DataIntegrityError::Resolver("unknown method".into()))
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        Ok(crate::trust_task_proof::purpose::published_key_types(
            &self.doc, did, purpose,
        ))
    }

    fn can_refresh(&self) -> bool {
        true
    }
}

fn credential() -> Map<String, Value> {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "VerifiableCommunityGroupCredential"],
        "issuer": DID,
        "validFrom": "2026-12-16T00:00:00Z",
        "credentialSubject": { "id": "did:key:z6MkMember", "group": "stewards" },
    })
    .as_object()
    .cloned()
    .expect("an object")
}

/// What the VTA answers: the document with the proof set added, and the
/// summary of each member.
async fn answer(submitted: &Payload, signers: &[&Secret], purpose: &str) -> Value {
    answer_as(DID, submitted, signers, purpose).await
}

/// [`answer`], as the identity `did`.
async fn answer_as(did: &str, submitted: &Payload, signers: &[&Secret], purpose: &str) -> Value {
    let doc = Value::Object(submitted.document.clone());
    let signers: Vec<&dyn affinidi_data_integrity::signer::Signer> = signers
        .iter()
        .map(|s| *s as &dyn affinidi_data_integrity::signer::Signer)
        .collect();
    let proofs: Vec<DataIntegrityProof> = DataIntegrityProof::sign_multi(
        &doc,
        &signers,
        SignOptions::new().with_proof_purpose(purpose),
    )
    .await
    .expect("sign_multi");
    let proof_json = serde_json::to_value(&proofs).expect("proofs");
    let mut document = submitted.document.clone();
    document.insert(
        "proof".into(),
        if proofs.len() == 1 {
            proof_json[0].clone()
        } else {
            proof_json.clone()
        },
    );
    let summary: Vec<Value> = proof_json
        .as_array()
        .expect("array")
        .iter()
        .map(|p| {
            json!({
                "verificationMethod": p["verificationMethod"],
                "cryptosuite": p["cryptosuite"],
            })
        })
        .collect();
    json!({
        "did": did,
        "kind": "credential",
        "document": document,
        "proofs": summary,
        "created": "2026-12-16T00:00:01Z",
    })
}

fn submitted() -> Payload {
    attest_payload(DID, ArtefactKind::Credential, credential()).expect("payload builds")
}

#[test]
fn the_payload_is_the_generated_type_and_refuses_what_the_vta_would() {
    let p = submitted();
    let wire = serde_json::to_value(&p).expect("serialises");
    assert_eq!(wire["did"], DID);
    assert_eq!(wire["kind"], "credential");
    assert_eq!(wire["document"]["issuer"], DID);
    assert_eq!(TYPE_URI, crate::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1);

    let mut signed = credential();
    signed.insert("proof".into(), json!({}));
    assert_eq!(
        attest_payload(DID, ArtefactKind::Credential, signed).unwrap_err(),
        AttestError::ProofPresent
    );
    let mut other = credential();
    other.insert("issuer".into(), json!({ "id": "did:web:someone.else" }));
    assert_eq!(
        attest_payload(DID, ArtefactKind::Credential, other).unwrap_err(),
        AttestError::IssuerMismatch
    );
    let mut object_issuer = credential();
    object_issuer.insert("issuer".into(), json!({ "id": DID, "name": "Community" }));
    attest_payload(DID, ArtefactKind::Credential, object_issuer).expect("issuer object");
}

/// A key-role identity's two-member set (Ed25519 + ML-DSA-44) passes, and
/// the verified form hands back the document exactly as returned.
#[tokio::test]
async fn a_two_member_set_from_a_key_role_identity_is_accepted() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let resolver = Published::new(&id, &[&id.ed, &id.pq]);
    let p = submitted();
    let reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;

    let verified = verify_attest_reply(&p, &reply, &resolver)
        .await
        .expect("a whole, well-formed answer");
    assert_eq!(verified.did(), DID);
    assert_eq!(verified.kind(), ArtefactKind::Credential);
    assert_eq!(verified.proofs().len(), 2);
    assert_eq!(
        Value::Object(verified.document().clone()),
        reply["document"],
        "the published document is the one returned"
    );
}

/// A document changed beyond `proof` is refused, even one whose proofs were
/// made over the change.
#[tokio::test]
async fn an_altered_document_is_refused() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let resolver = Published::new(&id, &[&id.ed, &id.pq]);
    let p = submitted();

    // Edited after signing.
    let mut reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;
    reply["document"]["credentialSubject"]["group"] = json!("admins");
    assert_eq!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::DocumentAltered
    );

    // Signed over a different document altogether.
    let mut changed = p.clone();
    changed
        .document
        .insert("validUntil".into(), json!("2030-01-01T00:00:00Z"));
    let reply = answer(&changed, &[&id.ed, &id.pq], "assertionMethod").await;
    assert_eq!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::DocumentAltered
    );
}

/// A member made by the identity's operational key — listed under
/// `authentication`, not `assertionMethod` — is refused, even claiming
/// `assertionMethod`.
#[tokio::test]
async fn a_member_signed_by_a_non_attestation_key_is_refused() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let resolver = Published::new(&id, &[&id.ed, &id.pq]);
    let p = submitted();
    let reply = answer(&p, &[&id.ed, &id.pq, &id.op], "assertionMethod").await;
    let err = verify_attest_reply(&p, &reply, &resolver)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, AttestError::NotAttestationMethod { index: 2, .. }),
        "{err:?}"
    );

    // A member of another DID altogether.
    let stranger = Secret::generate_ed25519(Some("did:web:stranger.example#k"), Some(&[0x54; 32]));
    let reply = answer(&p, &[&id.ed, &id.pq, &stranger], "assertionMethod").await;
    assert!(matches!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::NotAttestationMethod { index: 2, .. }
    ));

    // An attestation key's proof declaring another purpose.
    let reply = answer(&p, &[&id.ed, &id.pq], "authentication").await;
    assert!(matches!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::NotAttestationMethod { index: 0, .. }
    ));
}

/// VTI-KEY-222: where the identity publishes an ML-DSA attestation key, an
/// answer carrying the classical proof alone is refused although it verifies.
#[tokio::test]
async fn a_missing_ml_dsa_member_is_refused_when_one_is_published() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let resolver = Published::new(&id, &[&id.ed, &id.pq]);
    let p = submitted();
    let reply = answer(&p, &[&id.ed], "assertionMethod").await;
    let err = verify_attest_reply(&p, &reply, &resolver)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, AttestError::NotVerified(d) if d.contains("VTI-KEY-222")),
        "{err:?}"
    );

    // An identity publishing one attestation algorithm: its one proof stands.
    let classical = Published::new(&id, &[&id.ed]);
    verify_attest_reply(&p, &reply, &classical)
        .await
        .expect("one algorithm published, one proof");
}

/// The kind and the identity must be the ones asked for.
#[tokio::test]
async fn a_wrong_kind_or_identity_is_refused() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let resolver = Published::new(&id, &[&id.ed, &id.pq]);
    let p = submitted();
    let mut reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;
    reply["kind"] = json!("statusList");
    assert_eq!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::KindMismatch
    );

    let mut reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;
    reply["did"] = json!("did:webvh:QmOther:vtc.example");
    assert_eq!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::DidMismatch
    );
}

/// A proof stripped of everything, a summary that does not describe the
/// proofs, and an answer outside the schema are refused.
#[tokio::test]
async fn an_unsigned_answer_or_a_false_summary_is_refused() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let resolver = Published::new(&id, &[&id.ed, &id.pq]);
    let p = submitted();

    let mut reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;
    reply["document"]
        .as_object_mut()
        .expect("object")
        .remove("proof");
    assert_eq!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::ProofMissing
    );

    let mut reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;
    let first = reply["proofs"][0].clone();
    reply["proofs"] = json!([first]);
    assert_eq!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::SummaryMismatch
    );

    let mut reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;
    reply.as_object_mut().expect("object").remove("created");
    assert!(matches!(
        verify_attest_reply(&p, &reply, &resolver)
            .await
            .unwrap_err(),
        AttestError::Malformed(_)
    ));
}

/// A caching resolver: serves `stale` until asked for a fresh document of the
/// identity, then `fresh` (#3358 review L1).
struct Cached {
    stale: Published,
    fresh: Published,
    refreshed: std::sync::atomic::AtomicBool,
}

impl Cached {
    fn new(stale: Published, fresh: Published) -> Self {
        Self {
            stale,
            fresh,
            refreshed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn current(&self) -> &Published {
        if self.refreshed.load(std::sync::atomic::Ordering::SeqCst) {
            &self.fresh
        } else {
            &self.stale
        }
    }
}

#[async_trait::async_trait]
impl PurposeVmResolver for Cached {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        self.current().resolve_vm_for_purpose(vm, purpose).await
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        self.current().published_key_types(did, purpose).await
    }

    async fn refresh_document(&self, did: &str) -> bool {
        if did != DID {
            return false;
        }
        !self
            .refreshed
            .swap(true, std::sync::atomic::Ordering::SeqCst)
    }

    fn can_refresh(&self) -> bool {
        true
    }
}

/// A cached document from before the identity retired its Ed25519 attestation
/// key would accept a proof that key made; the verifier asks for the current
/// document first, which no longer lists it, and refuses.
#[tokio::test]
async fn a_stale_cached_document_does_not_admit_a_retired_attestation_key() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let p = submitted();
    let reply = answer(&p, &[&id.ed], "assertionMethod").await;

    // Against the stale document alone, the answer would pass: the test is
    // sensitive to the refresh, not to something else.
    verify_attest_reply(&p, &reply, &Published::new(&id, &[&id.ed]))
        .await
        .expect("the stale document lists the retired key");

    let cached = Cached::new(
        Published::new(&id, &[&id.ed]),
        Published::new(&id, &[&id.pq]),
    );
    let err = verify_attest_reply(&p, &reply, &cached).await.unwrap_err();
    assert!(
        matches!(&err, AttestError::NotAttestationMethod { index: 0, .. }),
        "{err:?}"
    );
    assert!(cached.refreshed.load(std::sync::atomic::Ordering::SeqCst));
}

/// A cached document from before the ML-DSA attestation key was added
/// publishes one algorithm; judged against it, a classical proof alone would
/// pass. The current document publishes two, so VTI-KEY-222 refuses it.
#[tokio::test]
async fn a_stale_cached_document_does_not_waive_the_ml_dsa_member() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let p = submitted();
    let reply = answer(&p, &[&id.ed], "assertionMethod").await;
    let cached = Cached::new(
        Published::new(&id, &[&id.ed]),
        Published::new(&id, &[&id.ed, &id.pq]),
    );
    let err = verify_attest_reply(&p, &reply, &cached).await.unwrap_err();
    assert!(
        matches!(&err, AttestError::NotVerified(d) if d.contains("VTI-KEY-222")),
        "{err:?}"
    );

    // And a whole set passes against the current document.
    let whole = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;
    let cached = Cached::new(
        Published::new(&id, &[&id.ed]),
        Published::new(&id, &[&id.ed, &id.pq]),
    );
    verify_attest_reply(&p, &whole, &cached)
        .await
        .expect("the set the current document asks for");
}

/// A resolver that keeps the trait's defaults: it cannot refresh, so whatever
/// copy it holds is what it judges against (#3368 review L1).
struct NoRefresh(Published);

#[async_trait::async_trait]
impl PurposeVmResolver for NoRefresh {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        self.0.resolve_vm_for_purpose(vm, purpose).await
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        self.0.published_key_types(did, purpose).await
    }
}

/// A resolver that cannot refresh is refused for a `did:webvh` identity, even
/// when the copy it holds would pass: fail closed, since the verifier cannot
/// tell a fixed copy from a stale one. A `did:key` identity, whose document
/// never changes, is accepted through a resolver that cannot refresh.
#[tokio::test]
async fn a_resolver_that_cannot_refresh_is_refused_unless_the_identity_is_self_certifying() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    let id = identity();
    let p = submitted();
    let reply = answer(&p, &[&id.ed, &id.pq], "assertionMethod").await;

    // The same answer passes through a resolver that can refresh.
    verify_attest_reply(&p, &reply, &Published::new(&id, &[&id.ed, &id.pq]))
        .await
        .expect("a resolver that can refresh");

    let frozen = NoRefresh(Published::new(&id, &[&id.ed, &id.pq]));
    assert!(!frozen.can_refresh());
    assert_eq!(
        verify_attest_reply(&p, &reply, &frozen).await.unwrap_err(),
        AttestError::ResolverCannotRefresh(DID.to_string())
    );

    // A did:key identity through the did:key-only resolver, which cannot
    // refresh (it resolves nothing over the network) and need not.
    let probe = Secret::generate_ed25519(None, Some(&[0x54; 32]));
    let multibase = probe.get_public_keymultibase().expect("multibase");
    let key_did = format!("did:key:{multibase}");
    let signer =
        Secret::generate_ed25519(Some(&format!("{key_did}#{multibase}")), Some(&[0x54; 32]));
    let mut document = credential();
    document.insert("issuer".into(), json!(key_did));
    let p = attest_payload(&key_did, ArtefactKind::Credential, document).expect("payload builds");
    let reply = answer_as(&key_did, &p, &[&signer], "assertionMethod").await;
    let resolver = crate::trust_task_proof::TrustTaskVmResolver::did_key_only();
    assert!(!resolver.can_refresh());
    let verified = verify_attest_reply(&p, &reply, &resolver)
        .await
        .expect("a did:key identity needs no refresh");
    assert_eq!(verified.did(), key_did);
}

/// An identity `did`, whose document is resolved through a real cache over a
/// host the test controls. The cache holds the document that still lists the
/// Ed25519 key as an attestation key; the answer returned is made by that key,
/// whose `verificationMethod` names the identity as `named`. The host now
/// serves the document that has retired it.
#[cfg(feature = "client")]
async fn an_answer_by_a_retired_key(
    did: &str,
    named: &str,
) -> (
    Payload,
    Value,
    crate::trust_task_proof::TrustTaskVmResolver,
    crate::did_refresh::scripted_host::ScriptedHost,
) {
    let under = |as_: &str, seed: u8, name: &str| {
        Secret::generate_ed25519(Some(&format!("{as_}#{name}")), Some(&[seed; 32]))
    };
    let document = |attestation: &str| -> Document {
        let method = |s: &Secret| {
            json!({
                "id": s.id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": s.get_public_keymultibase().expect("multibase"),
            })
        };
        serde_json::from_value(json!({
            "id": did,
            "verificationMethod": [
                method(&under(did, 0x61, "attestation-0")),
                method(&under(did, 0x62, "attestation-1")),
            ],
            "assertionMethod": [format!("{did}#{attestation}")],
        }))
        .expect("a DID document")
    };

    let host = crate::did_refresh::scripted_host::ScriptedHost::default();
    let cache = host.client().await;
    host.serve(Some(document("attestation-0")));
    cache
        .scid_sources()
        .add_source(&format!("{did}?src=home.example/vtc"));
    cache.resolve(did).await.expect("cached");
    host.serve(Some(document("attestation-1")));

    let mut credential = credential();
    credential.insert("issuer".into(), json!(did));
    let submitted =
        attest_payload(did, ArtefactKind::Credential, credential).expect("payload builds");
    let retired = under(named, 0x61, "attestation-0");
    let reply = answer_as(did, &submitted, &[&retired], "assertionMethod").await;
    let resolver = crate::trust_task_proof::TrustTaskVmResolver::new(cache);
    (submitted, reply, resolver, host)
}

/// The identity's current document is asked for however a proof names it:
/// a `did:scid` with its `?src=` is the same identity (VTI-KEY-160).
#[cfg(feature = "client")]
#[tokio::test]
async fn a_retired_key_is_refused_however_the_proof_names_the_identity() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    for (i, src) in ["", "?src=home.example/vtc"].into_iter().enumerate() {
        let did = format!("did:scid:vh:1:QmRetired{i}");
        let (submitted, reply, resolver, _host) =
            an_answer_by_a_retired_key(&did, &format!("{did}{src}")).await;
        let refused = verify_attest_reply(&submitted, &reply, &resolver).await;
        assert!(
            matches!(
                &refused,
                Err(AttestError::NotAttestationMethod { index: 0, .. })
            ),
            "{did}{src}: {refused:?}"
        );
    }
}

/// While the current document cannot be fetched, the answer is refused: the
/// cached copy, kept for everybody else, is not one this check may rest on.
/// Nor may a failed refresh that somebody else caused moments before make it
/// pass for a fresh one.
#[cfg(feature = "client")]
#[tokio::test]
async fn an_answer_is_refused_while_the_current_document_cannot_be_fetched() {
    let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
    for (did, provoked) in [
        ("did:web:attest-down.example", false),
        ("did:web:attest-down-provoked.example", true),
        ("did:scid:vh:1:QmAttestDown", false),
        ("did:scid:vh:1:QmAttestDownProvoked", true),
    ] {
        let (submitted, reply, resolver, host) = an_answer_by_a_retired_key(did, did).await;
        host.serve(None);
        if provoked {
            resolver
                .resolve_vm_for_purpose(&format!("{did}#made-up"), ProofPurpose::AssertionMethod)
                .await
                .expect_err("the host is down");
        }
        let refused = verify_attest_reply(&submitted, &reply, &resolver).await;
        assert!(
            matches!(&refused, Err(AttestError::NotAttestationMethod { index: 0, reason })
                if reason.contains("could not be retrieved")),
            "{did}: {refused:?}"
        );
    }
}
