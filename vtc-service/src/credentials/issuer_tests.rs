//! `Issuer`: level 1 signs exactly as before; level 2 signs every attestation
//! artefact through `vta/dids/attest` (invitation credentials included) and
//! nothing locally, checkpoints with the operational key (VTI-KEY-080, VTI-KEY-081,
//! VTI-KEY-087, VTI-KEY-110, VTI-KEY-111).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use affinidi_data_integrity::{DataIntegrityError, DataIntegrityProof, ResolvedKey, SignOptions};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use affinidi_tdk::did_common::Document;
use async_trait::async_trait;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::trust_task_proof::{ProofPurpose, PurposeVmResolver};

use super::*;
use crate::outbound::PeerError;
use crate::rooms::vta_storage::VtaChannel;

pub(crate) const L2_DID: &str = "did:webvh:QmIssuerScid:vtc.example";

/// A level-2 community: its VTA holds the `attestation` key; the service
/// holds only the `operational` key (the bundle a level-2 provisioning
/// delivers, slice 2).
pub(crate) struct Level2 {
    pub attestation: Secret,
    pub operational_seed: [u8; 32],
    pub operational: Secret,
}

impl Level2 {
    pub(crate) fn new() -> Self {
        let operational_seed = [0x62; 32];
        Self {
            attestation: Secret::generate_ed25519(
                Some(&format!("{L2_DID}#attestation-0")),
                Some(&[0x61; 32]),
            ),
            operational_seed,
            operational: Secret::generate_ed25519(
                Some(&format!("{L2_DID}#operational-0")),
                Some(&operational_seed),
            ),
        }
    }

    /// The service's local signer: the operational key is all it holds.
    pub(crate) fn signer(&self) -> Arc<LocalSigner> {
        Arc::new(LocalSigner::from_ed25519_seed_as(
            L2_DID.into(),
            &self.operational.id,
            &self.operational_seed,
        ))
    }

    fn document(&self) -> Document {
        let method = |s: &Secret| {
            json!({
                "id": s.id,
                "type": "Multikey",
                "controller": L2_DID,
                "publicKeyMultibase": s.get_public_keymultibase().unwrap(),
            })
        };
        serde_json::from_value(json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": L2_DID,
            "verificationMethod": [method(&self.attestation), method(&self.operational)],
            "assertionMethod": [self.attestation.id],
            "authentication": [self.operational.id],
            "keyAssurance": { "level": 2 },
        }))
        .unwrap()
    }

    pub(crate) fn resolver(&self) -> Arc<dyn PurposeVmResolver> {
        Arc::new(Published {
            doc: self.document(),
            keys: [&self.attestation, &self.operational]
                .iter()
                .map(|s| {
                    (
                        s.id.clone(),
                        ResolvedKey::new(s.get_key_type(), s.get_public_bytes().to_vec()),
                    )
                })
                .collect(),
        })
    }
}

/// The level-2 identity's published document; holds one fixed copy, so it is
/// current by construction.
struct Published {
    doc: Document,
    keys: Vec<(String, ResolvedKey)>,
}

#[async_trait]
impl PurposeVmResolver for Published {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        vta_sdk::trust_task_proof::purpose::authorised_method(&self.doc, L2_DID, vm, purpose)?;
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
        Ok(vta_sdk::trust_task_proof::purpose::published_key_types(
            &self.doc, did, purpose,
        ))
    }

    fn can_refresh(&self) -> bool {
        true
    }
}

/// How the stand-in VTA answers `vta/dids/attest`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// With the attestation key, as a VTA does.
    Attest,
    /// Unreachable.
    Down,
    /// With a key the identity does not list for `assertionMethod`.
    WrongKey,
    /// Not until [`FakeVta::unstall`], then unreachable: a VTA that hangs.
    Stall,
    /// With a `trust-task-error`: a definitive refusal.
    Refuse,
}

/// The community's VTA, scripted.
pub(crate) struct FakeVta {
    pub calls: Mutex<Vec<(String, Value)>>,
    pub answer: Mutex<Answer>,
    attestation: Secret,
    wrong: Secret,
    unstalled: tokio::sync::Notify,
}

impl FakeVta {
    pub(crate) fn new(l2: &Level2, answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            answer: Mutex::new(answer),
            attestation: l2.attestation.clone(),
            wrong: l2.operational.clone(),
            unstalled: tokio::sync::Notify::new(),
        })
    }

    pub(crate) fn calls_to(&self, slug: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(t, _)| t.contains(slug))
            .count()
    }

    pub(crate) fn set(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    /// Let a stalled request go (it then fails as unreachable).
    pub(crate) fn unstall(&self) {
        self.unstalled.notify_one();
    }
}

fn reply(type_uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "threadId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "issuer": "did:example:community-vta",
        "recipient": L2_DID,
        "issuedAt": "2026-12-17T00:00:00Z",
        "payload": payload,
    }))
    .unwrap()
}

#[async_trait]
impl VtaChannel for FakeVta {
    async fn exchange(
        &self,
        type_uri: &str,
        payload: &Value,
        _timeout: Duration,
    ) -> Result<TrustTask<Value>, PeerError> {
        self.calls
            .lock()
            .unwrap()
            .push((type_uri.to_string(), payload.clone()));
        let answer = *self.answer.lock().unwrap();
        if answer == Answer::Stall {
            self.unstalled.notified().await;
            return Err(PeerError::Transient("no answer within the timeout".into()));
        }
        if answer == Answer::Down {
            return Err(PeerError::Transient("no answer within the timeout".into()));
        }
        if answer == Answer::Refuse {
            return Ok(reply(
                "https://trusttasks.org/spec/trust-task-error/0.6",
                json!({ "code": "permissionDenied", "message": "no sign-attestation grant" }),
            ));
        }
        if type_uri.contains("keys/sign-document") {
            // A level-1 VTA signing with the identity's one key.
            let mut doc = payload["document"].clone();
            let proof = DataIntegrityProof::sign(&doc, &self.attestation, SignOptions::new())
                .await
                .unwrap();
            doc["proof"] = serde_json::to_value(proof).unwrap();
            return Ok(reply(
                &format!("{type_uri}#response"),
                json!({ "proof": doc["proof"].clone(), "document": doc, "keyId": payload["keyId"], "signerDid": payload["document"]["issuer"] }),
            ));
        }
        assert!(
            type_uri.contains("vta/dids/attest"),
            "unexpected {type_uri}"
        );
        let key = if answer == Answer::WrongKey {
            &self.wrong
        } else {
            &self.attestation
        };
        let mut doc = payload["document"].clone();
        let proof = DataIntegrityProof::sign(
            &doc,
            key,
            SignOptions::new().with_proof_purpose("assertionMethod"),
        )
        .await
        .unwrap();
        let proof = serde_json::to_value(proof).unwrap();
        doc["proof"] = proof.clone();
        Ok(reply(
            &format!("{type_uri}#response"),
            json!({
                "did": payload["did"],
                "kind": payload["kind"],
                "document": doc,
                "proofs": [{
                    "verificationMethod": proof["verificationMethod"],
                    "cryptosuite": proof["cryptosuite"],
                }],
                "created": "2026-12-17T00:00:01Z",
            }),
        ))
    }
}

pub(crate) fn holder(vta: Arc<FakeVta>) -> KeyHolder {
    let ks_dir = tempfile::tempdir().unwrap();
    let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
        data_dir: ks_dir.path().to_path_buf(),
    })
    .unwrap();
    let rooms = crate::rooms::community::CommunityRooms::new(
        store.keyspace("community_rooms").unwrap(),
        Some(vta as Arc<dyn VtaChannel>),
    );
    // The tempdir may go: the holder never touches the keyspace.
    std::mem::forget(ks_dir);
    rooms.key_holder().unwrap()
}

fn credential(issuer: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:issuer-probe",
        "type": ["VerifiableCredential", "VerifiableMembershipCredential"],
        "issuer": issuer,
        "validFrom": "2026-12-17T00:00:00Z",
        "credentialSubject": { "id": "did:key:z6MkMember" },
    })
}

const L1_DID: &str = "did:webvh:QmLevelOne:vtc.example";

/// Sign twice and keep the pair only when both proofs carry the same
/// `created` (whole seconds): Ed25519 is deterministic, so the bytes then
/// differ only if the signing did.
async fn same_second<F, Fut>(mut f: F) -> (Value, Value)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = (Value, Value)>,
{
    for _ in 0..5 {
        let (a, b) = f().await;
        if a["proof"]["created"] == b["proof"]["created"] {
            return (a, b);
        }
    }
    panic!("could not sign twice within one second");
}

/// **Level 1 is byte-identical.** The issuer's credential is exactly what
/// `LocalSigner::sign_doc` has always produced.
#[tokio::test]
async fn level_1_credentials_are_byte_identical_to_the_local_signer() {
    let signer = Arc::new(LocalSigner::from_ed25519_seed(L1_DID.into(), &[0x11; 32]));
    let issuer = Issuer::local(signer.clone());
    let (via_issuer, direct) = same_second(|| {
        let (issuer, signer) = (issuer.clone(), signer.clone());
        async move {
            let mut a = credential(L1_DID);
            issuer
                .attest(ArtefactKind::Credential, &mut a)
                .await
                .unwrap();
            let mut b = credential(L1_DID);
            signer.sign_doc(&mut b).await.unwrap();
            (a, b)
        }
    })
    .await;
    assert_eq!(
        serde_json::to_vec(&via_issuer).unwrap(),
        serde_json::to_vec(&direct).unwrap()
    );
}

/// The status list's level-1 bytes: `attest_typed` is the typed sign and
/// serialise the route always did.
#[tokio::test]
async fn level_1_typed_credentials_are_byte_identical() {
    let signer = Arc::new(LocalSigner::from_ed25519_seed(L1_DID.into(), &[0x11; 32]));
    let issuer = Issuer::local(signer.clone());
    let (a, b) = same_second(|| {
        let (issuer, signer) = (issuer.clone(), signer.clone());
        async move {
            let vc: VerifiableCredential = serde_json::from_value(credential(L1_DID)).unwrap();
            let a = issuer
                .attest_typed(ArtefactKind::StatusList, vc.clone())
                .await
                .unwrap();
            let mut vc = vc;
            signer.sign(&mut vc).await.unwrap();
            (a, serde_json::to_value(&vc).unwrap())
        }
    })
    .await;
    assert_eq!(
        serde_json::to_vec(&a).unwrap(),
        serde_json::to_vec(&b).unwrap()
    );
}

/// Level 1's checkpoint key is the one key, under its `#key-0` method, as
/// the emitter always used.
#[test]
fn level_1_checkpoints_keep_the_one_key() {
    let signer = Arc::new(LocalSigner::from_ed25519_seed(L1_DID.into(), &[0x11; 32]));
    let (key, vm) = Issuer::local(signer.clone()).checkpoint_key().unwrap();
    assert_eq!(
        key.to_bytes(),
        signer.ed25519_signing_key().unwrap().to_bytes()
    );
    assert_eq!(vm, signer.assertion_method_id());
}

/// **Level 2: every credential through `vta/dids/attest`** (VTI-KEY-080,
/// VTI-KEY-111), signed by the attestation key, with the VTA's document
/// published as returned and the local (operational) key never used.
#[tokio::test]
async fn level_2_attests_through_the_vta_with_the_attestation_key() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta.clone()),
        l2.resolver(),
    );
    let mut doc = credential(L2_DID);
    doc["proof"] = json!({ "stale": true });
    issuer
        .attest(ArtefactKind::Credential, &mut doc)
        .await
        .unwrap();

    assert_eq!(vta.calls_to("vta/dids/attest"), 1);
    assert_eq!(vta.calls_to("keys/sign-document"), 0);
    let sent = &vta.calls.lock().unwrap()[0].1;
    assert_eq!(sent["did"], L2_DID);
    assert_eq!(sent["kind"], "credential");
    assert!(
        sent["document"].get("proof").is_none(),
        "the VTA attests an unsigned artefact"
    );
    assert_eq!(doc["proof"]["verificationMethod"], l2.attestation.id);
    assert_eq!(doc["proof"]["proofPurpose"], "assertionMethod");
    assert_ne!(doc["proof"]["verificationMethod"], l2.operational.id);
}

/// A status list is attested as `statusList` (VTI-KEY-080 item 4).
#[tokio::test]
async fn level_2_status_lists_are_attested_as_status_lists() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta.clone()),
        l2.resolver(),
    );
    let vc: VerifiableCredential = serde_json::from_value(credential(L2_DID)).unwrap();
    let out = issuer
        .attest_typed(ArtefactKind::StatusList, vc)
        .await
        .unwrap();
    assert_eq!(vta.calls.lock().unwrap()[0].1["kind"], "statusList");
    assert_eq!(out["proof"]["verificationMethod"], l2.attestation.id);
}

/// **No fallback** (decision D2): a VTA that does not answer gets the
/// caller an error, and the document no proof — never a local signature.
#[tokio::test]
async fn level_2_fails_closed_when_the_vta_is_down() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Down);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta.clone()),
        l2.resolver(),
    );
    let mut doc = credential(L2_DID);
    let before = doc.clone();
    let err = issuer
        .attest(ArtefactKind::Credential, &mut doc)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("could not be reached"), "{err}");
    assert_eq!(doc, before, "nothing signed it");
    assert_eq!(vta.calls_to("keys/sign-document"), 0);
}

/// An answer signed by a key the identity does not list for `assertionMethod`
/// — its operational key — is refused, never published (VTI-KEY-083).
#[tokio::test]
async fn level_2_refuses_an_attestation_by_the_wrong_role() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::WrongKey);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta),
        l2.resolver(),
    );
    let mut doc = credential(L2_DID);
    let err = issuer
        .attest(ArtefactKind::Credential, &mut doc)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not verify"), "{err}");
    assert!(doc.get("proof").is_none());
}

/// **An invitation credential is attested** (VTI-KEY-080 item 5, as vti-spec
/// #195 amended it): at level 2 it goes to the VTA as a `credential` and comes
/// back signed by the attestation key for `assertionMethod`, never by the
/// operational key.
#[tokio::test]
async fn level_2_invitations_are_attested_through_the_vta() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta.clone()),
        l2.resolver(),
    );
    let vic = crate::credentials::dtg::issue_invitation(
        &issuer,
        "did:key:z6MkInvitee",
        Some("urn:uuid:vic"),
        None,
        std::time::Duration::from_secs(3600),
        &[],
    )
    .await
    .unwrap();

    assert_eq!(vta.calls_to("vta/dids/attest"), 1);
    let sent = &vta.calls.lock().unwrap()[0].1;
    assert_eq!(sent["kind"], "credential");
    assert!(
        sent["document"]["type"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t.as_str().is_some_and(|t| t.contains("Invitation"))),
        "the VTA was asked to attest the invitation: {sent}"
    );
    assert_eq!(vic["proof"]["verificationMethod"], l2.attestation.id);
    assert_eq!(vic["proof"]["proofPurpose"], "assertionMethod");
}

/// The divergence the change closes (Appendix F, VTI-KEY-080): the community's
/// own invitation check — `proof_set::verify_issued`, under `assertionMethod` —
/// accepts a level-2 invitation now that it is attested, and still refuses one
/// signed with the operational key, as every invitation used to be.
#[tokio::test]
async fn a_level_2_invitation_passes_the_communitys_own_invitation_check() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta.clone()),
        l2.resolver(),
    );
    let resolver = l2.resolver();
    let vic = crate::credentials::dtg::issue_invitation(
        &issuer,
        "did:key:z6MkInvitee",
        Some("urn:uuid:vic"),
        None,
        std::time::Duration::from_secs(3600),
        &[],
    )
    .await
    .unwrap();
    crate::credentials::proof_set::verify_issued(&vic, L2_DID, resolver.as_ref())
        .await
        .expect("an attested invitation verifies under assertionMethod");

    let mut operational = vic.clone();
    operational.as_object_mut().unwrap().remove("proof");
    l2.signer()
        .sign_authentication_doc(&mut operational)
        .await
        .unwrap();
    assert!(
        crate::credentials::proof_set::verify_issued(&operational, L2_DID, resolver.as_ref())
            .await
            .is_err(),
        "an invitation on the operational key is refused"
    );
}

/// VTI-KEY-087: no `assertionMethod` sign-in response at level 2.
#[tokio::test]
async fn level_2_refuses_an_assertion_method_sign_in_response() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta.clone()),
        l2.resolver(),
    );
    let mut doc = json!({ "id": "urn:uuid:x", "type": "https://trusttasks.org/spec/auth/oob/claim/0.3#response", "payload": {} });
    let err = issuer.sign_attested_response(&mut doc).await.unwrap_err();
    assert!(err.to_string().contains("VTI-KEY-087"), "{err}");
    assert!(doc.get("proof").is_none());
    assert!(vta.calls.lock().unwrap().is_empty());
}

/// **Checkpoints use the operational key at level 2** (VTI-KEY-081).
#[test]
fn level_2_checkpoints_use_the_operational_key() {
    let l2 = Level2::new();
    let signer = l2.signer();
    let (key, vm) = checkpoint_key_at(&signer, KeyAssuranceLevel::RoleSeparated).unwrap();
    assert_eq!(vm, l2.operational.id);
    assert_eq!(
        key.verifying_key().to_bytes().as_slice(),
        l2.operational.get_public_bytes()
    );
}

/// A pushed document re-signed at level 2 is operational (VTI-KEY-081).
#[tokio::test]
async fn level_2_resigns_a_pushed_document_with_the_operational_key() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let issuer = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta.clone()),
        l2.resolver(),
    );
    let mut doc = json!({
        "id": "urn:uuid:00000000-0000-4000-8000-00000000000a",
        "type": "https://example.org/test/pushed/0.1",
        "issuer": L2_DID,
        "recipient": "did:key:z6MkMember",
        "issuedAt": "2026-12-17T00:00:00Z",
        "payload": {},
    });
    issuer.resign_pushed(&mut doc).await.unwrap();
    assert_eq!(doc["proof"]["proofPurpose"], "authentication");
    assert_eq!(doc["proof"]["verificationMethod"], l2.operational.id);
    assert!(vta.calls.lock().unwrap().is_empty());
}

/// [`sign_held`] by the signing identity's level: `keys/sign-document` at
/// level 1, as before; `vta/dids/attest` at level 2, where the VTA's
/// GeneralSigning gate refuses `keys/sign-document` (VTI-KEY-110).
#[tokio::test]
async fn held_identities_sign_by_their_level() {
    let l2 = Level2::new();

    let vta = FakeVta::new(&l2, Answer::Attest);
    let tv = crate::test_support::TestVtc::builder()
        .vtc_did(L2_DID)
        .with_issuance(IssuanceContext::fixed(KeyAssuranceLevel::SingleKey))
        .build()
        .await;
    let signed = sign_held(
        &tv.state,
        &holder(vta.clone()),
        L2_DID,
        "key-1",
        credential(L2_DID),
    )
    .await
    .unwrap();
    assert!(signed.get("proof").is_some());
    assert_eq!(vta.calls_to("keys/sign-document"), 1);
    assert_eq!(vta.calls_to("vta/dids/attest"), 0);

    let vta = FakeVta::new(&l2, Answer::Attest);
    let tv = crate::test_support::TestVtc::builder()
        .vtc_did(L2_DID)
        .with_issuance(IssuanceContext::fixed_with_resolver(
            KeyAssuranceLevel::RoleSeparated,
            l2.resolver(),
        ))
        .build()
        .await;
    let signed = sign_held(
        &tv.state,
        &holder(vta.clone()),
        L2_DID,
        "key-1",
        credential(L2_DID),
    )
    .await
    .unwrap();
    assert_eq!(signed["proof"]["verificationMethod"], l2.attestation.id);
    assert_eq!(vta.calls_to("keys/sign-document"), 0);
    assert_eq!(vta.calls_to("vta/dids/attest"), 1);

    // And at level 2 a VTA that is down is a failure, never a fallback to
    // `keys/sign-document`.
    vta.set(Answer::Down);
    let err = sign_held(
        &tv.state,
        &holder(vta.clone()),
        L2_DID,
        "key-1",
        credential(L2_DID),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HolderError::NoAnswer(_)), "{err:?}");
    assert_eq!(vta.calls_to("keys/sign-document"), 0);
}

/// The level is read from the identity's own DID document: a `did:webvh`
/// log's last entry declaring `keyAssurance.level` 2.
#[test]
fn the_level_comes_from_the_documents_declaration() {
    let log = format!(
        "{}\n{}\n",
        json!({ "versionId": "1-x", "state": { "id": L2_DID } }),
        json!({ "versionId": "2-y", "state": { "id": L2_DID, "keyAssurance": { "level": 2 } } }),
    );
    let doc = last_log_state(&log).unwrap();
    assert_eq!(
        read_declaration(&doc).unwrap().level,
        KeyAssuranceLevel::RoleSeparated
    );
}

/// `Issuer::of` reads the level, and a level-2 community without a VTA link
/// gets no issuer at all — not a local one.
#[tokio::test]
async fn a_level_2_community_without_a_vta_link_gets_no_issuer() {
    let l2 = Level2::new();
    let tv = crate::test_support::TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(l2.signer())
        .with_issuance(IssuanceContext::fixed_with_resolver(
            KeyAssuranceLevel::RoleSeparated,
            l2.resolver(),
        ))
        .build()
        .await;
    let err = Issuer::of(&tv.state).await.unwrap_err();
    assert!(err.to_string().contains("no link"), "{err}");

    let vta = FakeVta::new(&l2, Answer::Attest);
    tv.state
        .community_rooms
        .set_key_holder(vta.clone() as Arc<dyn VtaChannel>);
    let issuer = Issuer::of(&tv.state).await.unwrap();
    assert_eq!(issuer.level(), KeyAssuranceLevel::RoleSeparated);
}

// ---------------------------------------------------------------------------
// S1: the level never goes down
// ---------------------------------------------------------------------------

/// A resolver whose answer each test sets: a document, or a failure.
pub(crate) struct Scripted {
    doc: Mutex<Option<Value>>,
}

impl Scripted {
    pub(crate) fn new(doc: Option<Value>) -> Arc<Self> {
        Arc::new(Self {
            doc: Mutex::new(doc),
        })
    }

    pub(crate) fn set(&self, doc: Option<Value>) {
        *self.doc.lock().unwrap() = doc;
    }
}

#[async_trait]
impl DocumentSource for Scripted {
    async fn resolve(&self, did: &str) -> Result<Value, String> {
        self.doc
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| format!("{did} did not resolve"))
    }
}

/// The level-2 identity's document at `level` (1: no `keyAssurance`, as a
/// level-1 log entry before the raise reads).
pub(crate) fn document_at(level: u8) -> Value {
    let mut doc = json!({
        "id": L2_DID,
        "verificationMethod": [{
            "id": format!("{L2_DID}#attestation-0"),
            "type": "Multikey",
            "controller": L2_DID,
            "publicKeyMultibase": "z6MkAttestation",
        }],
        "assertionMethod": [format!("{L2_DID}#attestation-0")],
    });
    if level > 1 {
        doc["keyAssurance"] = json!({ "level": level });
    }
    doc
}

/// Write the community's local `did.jsonl` as these states, in order.
pub(crate) fn write_local_log(tv: &crate::test_support::TestVtc, states: &[Value]) {
    let dir = tv.data_dir().join("did");
    std::fs::create_dir_all(&dir).unwrap();
    let log: String = states
        .iter()
        .enumerate()
        .map(|(i, s)| {
            format!(
                "{}\n",
                json!({ "versionId": format!("{}-x", i + 1), "state": s })
            )
        })
        .collect();
    let label = crate::routes::did_log::did_log_label(L2_DID).unwrap();
    std::fs::write(dir.join(format!("{label}.jsonl")), log).unwrap();
}

async fn level_2_community(issuance: IssuanceContext) -> crate::test_support::TestVtc {
    crate::test_support::TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(Level2::new().signer())
        .with_issuance(issuance)
        .build()
        .await
}

/// Local signing is refused: the issuer is not level 1 (this community has
/// no VTA link, so a level-2 issuer cannot be built at all).
async fn assert_refuses_local(state: &AppState) {
    let err = Issuer::of(state)
        .await
        .expect_err("a level-2 identity never gets a local issuer");
    assert!(err.to_string().contains("no link"), "{err}");
}

/// **A truncated log cannot downgrade** (S1 (b)): a resolver serving a log
/// prefix from before the raise reads level 1, the local log reads level 2,
/// and the higher wins.
#[tokio::test]
async fn a_truncated_log_does_not_downgrade_the_level() {
    let resolver = Scripted::new(Some(document_at(1)));
    let tv = level_2_community(IssuanceContext::detect_from(
        resolver.clone(),
        LEVEL_CACHE_TTL,
    ))
    .await;
    write_local_log(&tv, &[document_at(1), document_at(2)]);
    assert_eq!(
        tv.state.issuance.level_of(&tv.state, L2_DID).await.unwrap(),
        KeyAssuranceLevel::RoleSeparated
    );
    assert_refuses_local(&tv.state).await;
    assert_eq!(
        recorded_floor(&tv.state, L2_DID).await.unwrap(),
        Some(KeyAssuranceLevel::RoleSeparated)
    );
}

/// **A failing resolver and a stale local log cannot downgrade** (S1 (c)):
/// once level 2 has been read, an attacker who makes resolution fail and
/// leaves a local log from before the raise still gets level 2 — in this
/// process and in the next one (a new context over the same store).
#[tokio::test]
async fn a_failing_resolver_with_a_stale_local_log_does_not_downgrade() {
    let resolver = Scripted::new(Some(document_at(2)));
    let tv = level_2_community(IssuanceContext::detect_from(
        resolver.clone(),
        Duration::ZERO,
    ))
    .await;
    assert_refuses_local(&tv.state).await;

    resolver.set(None);
    write_local_log(&tv, &[document_at(1)]);
    assert_eq!(
        tv.state.issuance.level_of(&tv.state, L2_DID).await.unwrap(),
        KeyAssuranceLevel::RoleSeparated
    );
    assert_refuses_local(&tv.state).await;

    // A restart: a fresh cache, the same recorded floor.
    let mut state = tv.state.clone();
    state.issuance = IssuanceContext::detect_from(resolver.clone(), LEVEL_CACHE_TTL);
    assert_refuses_local(&state).await;
    // And a resolver now answering the old document does not move it either.
    resolver.set(Some(document_at(1)));
    state.issuance.forget(L2_DID);
    assert_refuses_local(&state).await;
}

/// **A level 1 cached before a raise does not outlive it** (S1 (a)): the
/// raise's `refresh` re-reads at once, and without it the TTL bounds how long
/// the old level is used.
#[tokio::test]
async fn a_cached_level_1_does_not_survive_a_raise() {
    let resolver = Scripted::new(Some(document_at(1)));
    let tv = level_2_community(IssuanceContext::detect_from(
        resolver.clone(),
        LEVEL_CACHE_TTL,
    ))
    .await;
    assert_eq!(
        Issuer::of(&tv.state).await.unwrap().level(),
        KeyAssuranceLevel::SingleKey
    );

    // The raise publishes a level-2 document; within the TTL the cache would
    // still say level 1, so the raise refreshes.
    resolver.set(Some(document_at(2)));
    assert_eq!(
        Issuer::of(&tv.state).await.unwrap().level(),
        KeyAssuranceLevel::SingleKey,
        "cached: what `refresh` exists for"
    );
    assert_eq!(
        tv.state.issuance.refresh(&tv.state, L2_DID).await.unwrap(),
        KeyAssuranceLevel::RoleSeparated
    );
    assert_refuses_local(&tv.state).await;

    // Without a refresh, an expired read is read again.
    let resolver = Scripted::new(Some(document_at(1)));
    let tv = level_2_community(IssuanceContext::detect_from(
        resolver.clone(),
        Duration::ZERO,
    ))
    .await;
    assert!(Issuer::of(&tv.state).await.is_ok());
    resolver.set(Some(document_at(2)));
    assert_refuses_local(&tv.state).await;
}

/// The issuer's binding names its DID, level and attestation keys: the local
/// keys at level 1, the document's `assertionMethod` keys at level 2 (S2).
#[tokio::test]
async fn the_binding_follows_the_signing_keys_and_level() {
    let one = Arc::new(LocalSigner::from_ed25519_seed(L1_DID.into(), &[0x11; 32]));
    let two = Arc::new(LocalSigner::from_ed25519_seed(L1_DID.into(), &[0x12; 32]));
    assert_ne!(
        Issuer::local(one.clone()).binding(),
        Issuer::local(two).binding(),
        "a rotation changes the binding"
    );
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let raised = Issuer::through_vta(
        l2.signer(),
        KeyAssuranceLevel::RoleSeparated,
        holder(vta),
        l2.resolver(),
    );
    assert!(raised.binding().contains(&"level 2".to_string()));
    assert!(
        Issuer::local(one)
            .binding()
            .contains(&"level 1".to_string())
    );

    let resolver = Scripted::new(Some(document_at(2)));
    let tv = level_2_community(IssuanceContext::detect_from(resolver, LEVEL_CACHE_TTL)).await;
    let observed = tv.state.issuance.observe(&tv.state, L2_DID).await.unwrap();
    assert_eq!(
        observed.attestation_keys,
        vec![format!("{L2_DID}#attestation-0 z6MkAttestation")]
    );
}

// ---------------------------------------------------------------------------
// S3: no VTA round trip under the status-list lock
// ---------------------------------------------------------------------------

/// **A revocation is not held up by an admission being signed** (S3): with
/// the VTA hanging on the admission's VMC, a revocation takes the status-list
/// lock at once; the admission's slot is reserved meanwhile and released when
/// its signing fails.
#[tokio::test]
async fn a_revocation_is_not_held_up_by_an_admission_being_signed() {
    use crate::status_list::{StatusPurpose, ensure_initial, get_state, with_locked};

    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Stall);
    let tv = crate::test_support::TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(l2.signer())
        .with_community_key_holder(vta.clone() as Arc<dyn VtaChannel>)
        .with_issuance(IssuanceContext::fixed_with_resolver(
            KeyAssuranceLevel::RoleSeparated,
            l2.resolver(),
        ))
        .build()
        .await;
    let ks = tv.state.status_lists_ks.clone();
    ensure_initial(
        &ks,
        StatusPurpose::Revocation,
        "https://vtc.example/v1/status-lists/revocation".into(),
    )
    .await
    .unwrap();
    let assigned = || async {
        get_state(&ks, StatusPurpose::Revocation)
            .await
            .unwrap()
            .unwrap()
            .count_assigned()
    };
    let before = assigned().await;

    let state = tv.state.clone();
    let admission = tokio::spawn(async move {
        crate::ceremony::execute::issue_member_credentials(
            &state,
            "did:key:z6MkAdmitted",
            crate::acl::VtcRole::Member,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while vta.calls_to("vta/dids/attest") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the admission asks the VTA");
    assert_eq!(assigned().await, before + 1, "the slot is reserved");

    // The revocation: another member's slot, flipped while the VTA hangs.
    let revoked = tokio::time::timeout(
        Duration::from_secs(2),
        with_locked(&ks, StatusPurpose::Revocation, |row| {
            let i = (0..row.capacity)
                .find(|&i| !row.assigned[i] && !row.is_set(i))
                .unwrap();
            crate::status_list::flip(row, i as u32, true).unwrap();
            Ok(i)
        }),
    )
    .await;
    assert!(
        revoked.is_ok(),
        "a revocation must not queue behind a VTA round trip"
    );
    revoked.unwrap().unwrap();

    vta.unstall();
    let err = admission
        .await
        .unwrap()
        .expect_err("the VTA did not answer");
    assert!(err.to_string().contains("could not be reached"), "{err}");
    // The VTA timed out after the request left: it may have signed a VMC
    // naming the slot, so the slot is kept, never handed to another (L-A).
    assert_eq!(
        assigned().await,
        before + 1,
        "an ambiguous failure keeps the slot"
    );
}

/// **Only a definitive failure gives the slot back** (L-A): a VTA that
/// refuses signed nothing, so the admission's slot is released and the next
/// admission may take it; one that times out, or answers with an attestation
/// that does not verify, may have signed a VMC naming the slot, which stays
/// reserved and is never reused.
#[tokio::test]
async fn an_ambiguous_attest_failure_keeps_the_status_list_slot() {
    use crate::status_list::{StatusPurpose, ensure_initial, get_state};

    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Refuse);
    let tv = crate::test_support::TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(l2.signer())
        .with_community_key_holder(vta.clone() as Arc<dyn VtaChannel>)
        .with_issuance(IssuanceContext::fixed_with_resolver(
            KeyAssuranceLevel::RoleSeparated,
            l2.resolver(),
        ))
        .build()
        .await;
    let ks = tv.state.status_lists_ks.clone();
    ensure_initial(
        &ks,
        StatusPurpose::Revocation,
        "https://vtc.example/v1/status-lists/revocation".into(),
    )
    .await
    .unwrap();
    let assigned = || async {
        get_state(&ks, StatusPurpose::Revocation)
            .await
            .unwrap()
            .unwrap()
            .count_assigned()
    };
    let admit = || async {
        crate::ceremony::execute::issue_member_credentials(
            &tv.state,
            "did:key:z6MkAdmitted",
            crate::acl::VtcRole::Member,
        )
        .await
    };
    // (bits set, slots kept): a kept slot is revoked and counted (L1).
    let kept = || async {
        let row = get_state(&ks, StatusPurpose::Revocation)
            .await
            .unwrap()
            .unwrap();
        (row.count_set(), row.kept_slots)
    };
    let before = assigned().await;
    let (set_before, _) = kept().await;

    let err = admit().await.expect_err("refused");
    assert!(err.to_string().contains("refused"), "{err}");
    assert_eq!(assigned().await, before, "a refusal releases the slot");
    assert_eq!(kept().await, (set_before, 0), "and revokes nothing");

    vta.set(Answer::Down);
    admit().await.expect_err("unreachable");
    assert_eq!(assigned().await, before + 1, "a timeout keeps the slot");
    assert_eq!(
        kept().await,
        (set_before + 1, 1),
        "a kept slot has its bit set and is counted"
    );

    vta.set(Answer::WrongKey);
    admit().await.expect_err("does not verify");
    assert_eq!(
        assigned().await,
        before + 2,
        "an answer that does not verify keeps the slot"
    );
    assert_eq!(kept().await, (set_before + 2, 2));
}

// ---------------------------------------------------------------------------
// Level-1 availability: the community's own unreadable document
// ---------------------------------------------------------------------------

/// A community whose bundle has no key roles and which was never read above
/// level 1 keeps signing with its one key while nothing can read its document
/// (no local log, the resolver down), and is read again once it answers.
#[tokio::test]
async fn an_unreadable_document_of_a_role_less_community_is_level_1() {
    let resolver = Scripted::new(None);
    let tv = level_2_community(IssuanceContext::detect_from(
        resolver.clone(),
        Duration::ZERO,
    ))
    .await;
    let issuer = Issuer::of(&tv.state).await.expect("assumed level 1");
    assert_eq!(issuer.level(), KeyAssuranceLevel::SingleKey);
    assert!(
        community_checkpoint_key(&tv.state).await.unwrap().is_some(),
        "the checkpoint emitter is not stopped either"
    );
    // Nothing recorded: the assumption is no read.
    assert_eq!(recorded_floor(&tv.state, L2_DID).await.unwrap(), None);
    // Strict readers are unchanged.
    assert!(tv.state.issuance.level_of(&tv.state, L2_DID).await.is_err());

    // The document answers level 2: refused from then on, even once it is
    // unreadable again (the recorded floor).
    resolver.set(Some(document_at(2)));
    assert_refuses_local(&tv.state).await;
    resolver.set(None);
    let err = Issuer::of(&tv.state)
        .await
        .expect_err("a community once read at level 2 is never assumed level 1");
    assert!(
        err.to_string().contains("last read at key assurance"),
        "{err}"
    );
}

/// A bundle with key roles is never assumed to be level 1.
#[tokio::test]
async fn an_unreadable_document_of_a_key_role_community_fails_closed() {
    let l2 = Level2::new();
    let signer = LocalSigner::from_ed25519_seed(L2_DID.into(), &[0x5A; 32])
        .with_authentication_key(l2.operational.clone());
    assert!(signer.has_key_roles());
    let tv = crate::test_support::TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(Arc::new(signer))
        .with_issuance(IssuanceContext::detect_from(
            Scripted::new(None),
            Duration::ZERO,
        ))
        .build()
        .await;
    let err = Issuer::of(&tv.state)
        .await
        .expect_err("a key-role bundle fails closed");
    assert!(err.to_string().contains("key roles"), "{err}");
    assert!(community_checkpoint_key(&tv.state).await.is_err());
}

/// A document that answers but cannot be used is not "unreadable": no
/// assumption.
#[tokio::test]
async fn an_unusable_document_is_not_assumed_level_1() {
    let mut doc = document_at(2);
    doc["keyAssurance"] = json!({ "level": 9 });
    let tv = level_2_community(IssuanceContext::detect_from(
        Scripted::new(Some(doc)),
        Duration::ZERO,
    ))
    .await;
    assert!(Issuer::of(&tv.state).await.is_err());
}

// ---------------------------------------------------------------------------
// L-D, L-E, L-F: where a floor comes from
// ---------------------------------------------------------------------------

/// **No floor for an unauthenticated method** (L-F, VTI-KEY-197): a `did:web`
/// identity's host serving a level-2 document records nothing, and once it
/// serves a level-1 one the identity is read at level 1 again — never pinned.
/// A `did:webvh` identity that is not the community's own is still recorded:
/// its resolution verifies its history.
#[tokio::test]
async fn floors_are_recorded_only_for_authenticated_methods() {
    const WEB_DID: &str = "did:web:groups.example";
    let resolver = Scripted::new(Some(document_at(2)));
    let tv = level_2_community(IssuanceContext::detect_from(
        resolver.clone(),
        Duration::ZERO,
    ))
    .await;
    let issuance = &tv.state.issuance;

    assert_eq!(
        issuance.level_of(&tv.state, WEB_DID).await.unwrap(),
        KeyAssuranceLevel::RoleSeparated
    );
    assert_eq!(recorded_floor(&tv.state, WEB_DID).await.unwrap(), None);
    resolver.set(Some(document_at(1)));
    assert_eq!(
        issuance.level_of(&tv.state, WEB_DID).await.unwrap(),
        KeyAssuranceLevel::SingleKey,
        "a did:web identity is never pinned at a level its host once declared"
    );

    // A row from before this rule is not honoured either.
    tv.state
        .community_ks
        .insert(format!("{FLOOR_PREFIX}{WEB_DID}"), &2u64)
        .await
        .unwrap();
    assert_eq!(
        issuance.level_of(&tv.state, WEB_DID).await.unwrap(),
        KeyAssuranceLevel::SingleKey
    );

    const HELD_DID: &str = "did:webvh:QmGroupScid:vtc.example:groups:g1";
    resolver.set(Some(document_at(2)));
    issuance.level_of(&tv.state, HELD_DID).await.unwrap();
    assert_eq!(
        recorded_floor(&tv.state, HELD_DID).await.unwrap(),
        Some(KeyAssuranceLevel::RoleSeparated)
    );
    resolver.set(Some(document_at(1)));
    assert_eq!(
        issuance.level_of(&tv.state, HELD_DID).await.unwrap(),
        KeyAssuranceLevel::RoleSeparated,
        "a verified-history identity keeps its floor"
    );

    assert!(history_verified("did:webs:host.example:Eabc"));
    assert!(history_verified("did:scid:vh:1:Qm"));
    assert!(!history_verified("did:web:host.example"));
    assert!(!history_verified("did:key:z6Mk"));
}

/// **Setup seeds the floor, a restore never lowers it** (L-D, L-E): a seeded
/// level is the floor; a lower restored row keeps it, an unreadable one
/// changes nothing, a higher one raises it.
#[tokio::test]
async fn seeded_and_restored_floors_only_go_up() {
    let tv = level_2_community(IssuanceContext::fixed(KeyAssuranceLevel::SingleKey)).await;
    let ks = &tv.state.community_ks;
    assert_eq!(
        seed_floor(ks, L2_DID, KeyAssuranceLevel::RoleSeparated)
            .await
            .unwrap(),
        KeyAssuranceLevel::RoleSeparated
    );
    assert_eq!(
        seed_floor(ks, L2_DID, KeyAssuranceLevel::SingleKey)
            .await
            .unwrap(),
        KeyAssuranceLevel::RoleSeparated,
        "never lowered"
    );

    let key = format!("{FLOOR_PREFIX}{L2_DID}").into_bytes();
    merge_restored_floor(ks, &key, b"1").await.unwrap();
    assert_eq!(
        recorded_floor(&tv.state, L2_DID).await.unwrap(),
        Some(KeyAssuranceLevel::RoleSeparated)
    );
    merge_restored_floor(ks, &key, b"not a level")
        .await
        .unwrap();
    assert_eq!(
        recorded_floor(&tv.state, L2_DID).await.unwrap(),
        Some(KeyAssuranceLevel::RoleSeparated)
    );
    merge_restored_floor(ks, &key, b"3").await.unwrap();
    assert_eq!(
        recorded_floor(&tv.state, L2_DID)
            .await
            .unwrap()
            .map(|l| l.number()),
        Some(3)
    );
}

/// L-A, invariant 2: a request the VTA's transport gave no answer to may still have been
/// signed, so the slot it named is kept, never handed out again; only a refusal, or a
/// request never sent, is definitive.
#[test]
fn no_answer_may_have_signed() {
    assert!(HolderError::NoAnswer("timeout".into()).may_have_signed());
    assert!(HolderError::Unavailable("unreadable".into()).may_have_signed());
    assert!(
        !HolderError::Refused {
            code: "forbidden".into(),
            message: String::new()
        }
        .may_have_signed()
    );
    assert!(AttestFailure::NoAnswer("timeout".into()).may_have_signed());
    assert!(!AttestFailure::NotAsked("bad".into()).may_have_signed());
    assert!(matches!(
        HolderError::from(AttestFailure::NoAnswer("timeout".into())),
        HolderError::NoAnswer(_)
    ));
}
