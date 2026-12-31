//! Real logs and real witness signatures; only the way to the service is a test's.

use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::parameters::Parameters;
use didwebvh_rs::prelude::Multibase;
use didwebvh_rs::witness::{Witness, Witnesses};
use serde_json::{Value, json};

use super::proof::add_proofs;
use super::*;
use crate::operations::did_webvh::stored_state;
use crate::test_support::{admin_claims_for_context, open_test_store, super_admin_claims};

/// A witness with its own key.
struct Signer {
    did: String,
    secret: Secret,
}

impl Signer {
    fn new() -> Self {
        let mut secret = Secret::generate_ed25519(None, None);
        let key = secret.get_public_keymultibase().unwrap();
        secret.id = format!("did:key:{key}#{key}");
        Self {
            did: format!("did:key:{key}"),
            secret,
        }
    }

    async fn proof(&self, version_id: &str) -> Value {
        let proof = DataIntegrityProof::sign(
            &json!({ "versionId": version_id }),
            &self.secret,
            SignOptions::new(),
        )
        .await
        .unwrap();
        serde_json::to_value(&proof).unwrap()
    }
}

/// A DID's log, made with a key of its own.
struct Log {
    state: DIDWebVHState,
    controller: Secret,
    at: SystemTime,
}

impl Log {
    async fn new() -> Self {
        let mut controller = Secret::generate_ed25519(None, None);
        let key = controller.get_public_keymultibase().unwrap();
        controller.id = format!("did:key:{key}#{key}");
        let mut log = Self {
            state: DIDWebVHState::default(),
            controller,
            at: SystemTime::now() - Duration::from_secs(1000),
        };
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:webvh:{SCID}:host.example",
        });
        let parameters = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(key)])),
            portable: Some(false),
            ..Default::default()
        };
        log.append(&document, parameters).await;
        log
    }

    async fn append(&mut self, document: &Value, parameters: Parameters) {
        self.at += Duration::from_secs(1);
        self.state
            .create_log_entry(Some(self.at), document, &parameters, &self.controller)
            .await
            .unwrap();
    }

    /// Add an entry, one that sets the witnesses when `witnesses` is given.
    async fn next(&mut self, witnesses: Option<Witnesses>) {
        let document = self.state.log_entries().last().unwrap().get_state().clone();
        let parameters = Parameters {
            witness: witnesses.map(Arc::new),
            ..Default::default()
        };
        self.append(&document, parameters).await;
    }

    fn did(&self) -> String {
        let entry = self.state.log_entries().last().unwrap();
        entry.get_state()["id"].as_str().unwrap().to_string()
    }

    fn head(&self) -> EntryWitnessing<'_> {
        EntryWitnessing::of(self.state.log_entries().last().unwrap())
            .unwrap()
            .expect("the last entry has witnesses in force")
    }

    fn text(&self) -> String {
        self.state
            .log_entries()
            .iter()
            .map(|e| serde_json::to_string(&e.log_entry).unwrap() + "\n")
            .collect()
    }
}

fn of(threshold: u32, signers: &[&Signer]) -> Option<Witnesses> {
    Some(Witnesses::Value {
        threshold,
        witnesses: signers.iter().map(|s| Witness::new(&*s.did)).collect(),
    })
}

/// A log whose second entry names `signers`, and whose third is the first that
/// needs their proofs.
async fn witnessed(threshold: u32, signers: &[&Signer]) -> Log {
    let mut log = Log::new().await;
    log.next(of(threshold, signers)).await;
    log.next(None).await;
    log
}

#[tokio::test]
async fn the_entry_that_first_names_witnesses_needs_none() {
    let a = Signer::new();
    let mut log = Log::new().await;
    log.next(of(1, &[&a])).await;
    let entry = log.state.log_entries().last().unwrap();
    assert!(EntryWitnessing::of(entry).unwrap().is_none());
}

#[tokio::test]
async fn enough_witnesses_must_sign_and_each_counts_once() {
    let (a, b, c) = (Signer::new(), Signer::new(), Signer::new());
    let log = witnessed(2, &[&a, &b, &c]).await;
    let mut head = log.head();
    let version = head.version_id().to_string();
    assert_eq!(head.threshold(), 2);

    let first = head.verify(&a.proof(&version).await).unwrap();
    assert_eq!(first.witness_did(), a.did);
    assert!(head.count(first.clone()));
    assert!(!head.count(first), "the same proof again");
    let another = head.verify(&a.proof(&version).await).unwrap();
    assert!(!head.count(another), "another proof by the same witness");
    assert!(!head.is_met());
    assert_eq!(head.missing().count(), 2);
    assert!(head.missing().all(|w| w != a.did));

    let second = head.verify(&b.proof(&version).await).unwrap();
    assert!(head.count(second));
    assert!(head.is_met());
    assert_eq!(head.held().count(), 2);
}

#[tokio::test]
async fn a_proof_for_something_else_is_refused() {
    let (a, stranger) = (Signer::new(), Signer::new());
    let log = witnessed(1, &[&a]).await;
    // The same witness, for a DID of its own.
    let other = witnessed(1, &[&a]).await;
    let head = log.head();
    let version = head.version_id().to_string();
    let earlier = log.state.log_entries()[1].get_version_id().to_string();

    for (what, signed) in [
        ("another DID", other.head().version_id().to_string()),
        ("an earlier version", earlier),
        ("another entry of the version", "3-QmSomethingElse".into()),
    ] {
        let refused = head.verify(&a.proof(&signed).await);
        assert!(
            matches!(refused, Err(ProofRefused::Invalid(_))),
            "{what}: {refused:?}"
        );
    }
    let refused = head.verify(&stranger.proof(&version).await);
    assert!(matches!(refused, Err(ProofRefused::NotAWitness)));

    // Another's signature under the witness's name.
    let mut forged = stranger.proof(&version).await;
    forged["verificationMethod"] = a.secret.id.clone().into();
    assert!(matches!(
        head.verify(&forged),
        Err(ProofRefused::Invalid(_))
    ));

    let mut purpose = a.proof(&version).await;
    purpose["proofPurpose"] = "authentication".into();
    assert!(head.verify(&purpose).is_err());

    let mut long = a.proof(&version).await;
    long["nonce"] = "n".repeat(10_000).into();
    assert!(matches!(
        head.verify(&long),
        Err(ProofRefused::Malformed(_))
    ));
    assert!(head.verify(&json!("proof")).is_err());
}

/// The proof of one entry isn't counted for another, even by the same witness.
#[tokio::test]
async fn a_checked_proof_counts_only_for_its_entry() {
    let a = Signer::new();
    let mut log = witnessed(1, &[&a]).await;
    let old = log
        .head()
        .verify(&a.proof(log.head().version_id()).await)
        .unwrap();
    log.next(None).await;
    let mut head = log.head();
    assert!(!head.count(old));
    assert!(!head.is_met());
}

/// The entry that replaces the witnesses, and the one that removes them, need the
/// old ones' proofs.
#[tokio::test]
async fn replacing_and_removing_witnesses_needs_the_old_ones() {
    let (old, new) = (Signer::new(), Signer::new());
    for change in [of(1, &[&new]), Some(Witnesses::Empty {})] {
        let mut log = Log::new().await;
        log.next(of(1, &[&old])).await;
        log.next(change).await;
        let head = log.head();
        let version = head.version_id().to_string();
        assert!(matches!(
            head.verify(&new.proof(&version).await),
            Err(ProofRefused::NotAWitness)
        ));
        assert!(head.verify(&old.proof(&version).await).is_ok());
    }
}

/// A log is read back with its proofs, and not without them, with too few, or with
/// another log's.
#[tokio::test]
async fn a_stored_log_is_read_with_its_proofs() {
    let ts = open_test_store().await;
    let (a, b) = (Signer::new(), Signer::new());
    let log = witnessed(2, &[&a, &b]).await;
    let did = log.did();
    let ks = &ts.webvh_ks;
    assert!(stored_state(ks, &did).await.unwrap().is_none());
    crate::webvh_store::store_did_log(ks, &did, &log.text())
        .await
        .unwrap();
    assert!(stored_state(ks, &did).await.is_err(), "no proofs");

    let head = log.head();
    let version = head.version_id().to_string();
    let by_a = head.verify(&a.proof(&version).await).unwrap();
    let by_b = head.verify(&b.proof(&version).await).unwrap();
    let one = add_proofs(None, [&by_a]).unwrap();
    witness_store::store_proofs(ks, &did, &one).await.unwrap();
    assert!(stored_state(ks, &did).await.is_err(), "one of two");

    let other = witnessed(2, &[&a, &b]).await;
    let theirs = other.head();
    let theirs = [
        theirs.verify(&a.proof(theirs.version_id()).await).unwrap(),
        theirs.verify(&b.proof(theirs.version_id()).await).unwrap(),
    ];
    let theirs = add_proofs(None, &theirs).unwrap();
    witness_store::store_proofs(ks, &did, &theirs)
        .await
        .unwrap();
    assert!(stored_state(ks, &did).await.is_err(), "another log's");

    let both = add_proofs(Some(&one), [&by_b]).unwrap();
    witness_store::store_proofs(ks, &did, &both).await.unwrap();
    let state = stored_state(ks, &did).await.unwrap().expect("the log");
    assert_eq!(
        state.log_entries().last().unwrap().get_version_id(),
        version
    );

    witness_store::store_proofs(ks, &did, "not proofs")
        .await
        .unwrap();
    assert!(stored_state(ks, &did).await.is_err(), "damaged proofs");
}

/// A proof stands for its entry and the earlier ones, so a late one for an older
/// entry changes nothing, and a newer one replaces it.
#[tokio::test]
async fn only_the_latest_proof_of_a_witness_is_kept() {
    let a = Signer::new();
    let mut log = witnessed(1, &[&a]).await;
    let proof_of_head = async |log: &Log| {
        let head = log.head();
        head.verify(&a.proof(head.version_id()).await).unwrap()
    };
    let older = proof_of_head(&log).await;
    log.next(None).await;
    let newer = proof_of_head(&log).await;

    let kept = add_proofs(None, [&older]).unwrap();
    let kept = add_proofs(Some(&kept), [&newer]).unwrap();
    assert_eq!(add_proofs(Some(&kept), [&older]).unwrap(), kept);
    assert_eq!(add_proofs(Some(&kept), [&newer]).unwrap(), kept);
    let records: Value = serde_json::from_str(&kept).unwrap();
    assert_eq!(records.as_array().unwrap().len(), 1);
    assert_eq!(records[0]["versionId"], newer.version_id());

    let ts = open_test_store().await;
    let did = log.did();
    crate::webvh_store::store_did_log(&ts.webvh_ks, &did, &log.text())
        .await
        .unwrap();
    witness_store::store_proofs(&ts.webvh_ks, &did, &kept)
        .await
        .unwrap();
    assert!(stored_state(&ts.webvh_ks, &did).await.unwrap().is_some());
}

/// A service that answers as it is told, and keeps what it was asked.
struct Service {
    answer: Box<dyn Fn() -> Result<Answer<sign::Response>, AppError> + Send + Sync>,
    asked: Mutex<Vec<Value>>,
}

impl Service {
    fn new(
        answer: impl Fn() -> Result<Answer<sign::Response>, AppError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            answer: Box::new(answer),
            asked: Mutex::default(),
        }
    }

    fn refusing(code: &'static str) -> Self {
        Self::new(move || {
            Ok(Answer::Refused {
                code: code.into(),
                message: "no".into(),
            })
        })
    }

    /// One that lets this VTA ask, and checks what it signs.
    fn ready() -> Self {
        Self::refusing("webvh/witness/sign:invalidLog")
    }

    fn signing(witness: &Signer, version_id: &str, proof: &Value) -> Self {
        let response = json!({
            "witnessId": witness.did.trim_start_matches("did:key:"),
            "versionId": version_id,
            "proof": proof,
        });
        Self::new(move || {
            Ok(Answer::Done(
                serde_json::from_value(response.clone()).unwrap(),
            ))
        })
    }

    fn asked(&self) -> Vec<Value> {
        self.asked.lock().unwrap().clone()
    }
}

impl AskWitness for Service {
    async fn sign(&self, request: &sign::Payload) -> Result<Answer<sign::Response>, AppError> {
        self.asked
            .lock()
            .unwrap()
            .push(serde_json::to_value(request).unwrap());
        (self.answer)()
    }
}

#[tokio::test]
async fn a_witness_is_asked_with_the_log_and_its_proof_is_checked() {
    let (a, b) = (Signer::new(), Signer::new());
    let log = witnessed(1, &[&a, &b]).await;
    let version = log.head().version_id().to_string();
    let good = a.proof(&version).await;

    let service = Service::signing(&a, &version, &good);
    let proof = ask_for_proof(&service, &a.did, &log.state, &log.text())
        .await
        .unwrap();
    assert_eq!(proof.version_id(), version);
    assert_eq!(
        service.asked(),
        [json!({
            "witnessId": a.did.trim_start_matches("did:key:"),
            "versionId": version,
            "logContent": log.text(),
        })]
    );

    // The proof of another witness of the log, and one for another entry.
    for wrong in [b.proof(&version).await, a.proof("3-QmOther").await] {
        let service = Service::signing(&a, &version, &wrong);
        let refused = ask_for_proof(&service, &a.did, &log.state, &log.text()).await;
        assert!(matches!(refused, Err(WitnessError::BadProof(_))));
    }
    let down = Service::new(|| Err(bad_gateway_error("timed out")));
    let refused = ask_for_proof(&down, &a.did, &log.state, &log.text()).await;
    assert!(matches!(refused, Err(WitnessError::NoAnswer(_))));
}

async fn add(
    ts: &crate::test_support::TestStore,
    auth: &AuthClaims,
    name: &str,
    key: &str,
    service: &Service,
) -> Result<WitnessService, AppError> {
    let did = "did:webvh:QmService:witness.example";
    add_witness(&ts.webvh_ks, auth, name, did, key, service, "test").await
}

#[tokio::test]
async fn a_witness_is_added_once_its_service_lets_this_vta_ask() {
    let ts = open_test_store().await;
    let auth = super_admin_claims();
    let a = Signer::new();
    let service = Service::ready();
    let added = add(
        &ts,
        &auth,
        "north",
        a.did.trim_start_matches("did:key:"),
        &service,
    )
    .await
    .unwrap();
    assert_eq!(added.witness_did, a.did);
    assert_eq!(
        list_witnesses(&ts.webvh_ks, &auth, "test").await.unwrap(),
        std::slice::from_ref(&added)
    );
    // It was asked about that witness, with nothing it could sign.
    let asked = service.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["logContent"], NOT_A_LOG);
    assert!(
        crate::operations::did_webvh::state_from_jsonl_pub(NOT_A_LOG).is_err(),
        "it is no log"
    );

    // Neither the name nor the key can be listed twice, and nobody is asked.
    let service = Service::ready();
    for (name, key) in [("north", &Signer::new().did), ("south", &a.did)] {
        let refused = add(&ts, &auth, name, key, &service).await;
        assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
    }
    assert!(service.asked().is_empty());

    let removed = remove_witness(&ts.webvh_ks, &auth, "north", "test")
        .await
        .unwrap();
    assert_eq!(removed, added);
    assert!(matches!(
        remove_witness(&ts.webvh_ks, &auth, "north", "test").await,
        Err(AppError::NotFound(_))
    ));
}

#[tokio::test]
async fn a_witness_that_is_not_ready_is_not_added() {
    let ts = open_test_store().await;
    let auth = super_admin_claims();
    let a = Signer::new();
    let signs_anything = Service::signing(&a, NOT_A_VERSION, &a.proof(NOT_A_VERSION).await);
    for (service, forbidden) in [
        (Service::refusing("permissionDenied"), true),
        (Service::refusing("webvh/witness/sign:notFound"), false),
        // Another task's code, or a bare one, is not the answer waited for.
        (
            Service::refusing("did-management/did/register:invalidLog"),
            false,
        ),
        (Service::refusing("invalidLog"), false),
        (Service::refusing("unavailable"), false),
        (Service::new(|| Err(bad_gateway_error("down"))), false),
        (signs_anything, false),
    ] {
        let refused = add(&ts, &auth, "north", &a.did, &service)
            .await
            .unwrap_err();
        assert_eq!(
            matches!(refused, AppError::Forbidden(_)),
            forbidden,
            "{refused:?}"
        );
    }
    for (name, key) in [
        ("", a.did.as_str()),
        ("Two words", &a.did),
        ("north\u{1b}[2J", &a.did),
        ("north", "did:web:witness.example"),
        ("north", "did:key:zNotAKey"),
    ] {
        let refused = add(&ts, &auth, name, key, &Service::ready()).await;
        assert!(
            matches!(refused, Err(AppError::Validation(_))),
            "{name:?} {key}: {refused:?}"
        );
    }
    assert!(
        list_witnesses(&ts.webvh_ks, &auth, "test")
            .await
            .unwrap()
            .is_empty()
    );
}

/// Only a super administrator changes the list, and no service is asked for
/// anyone else.
#[tokio::test]
async fn only_a_super_administrator_changes_the_list() {
    let ts = open_test_store().await;
    let a = Signer::new();
    let admin = admin_claims_for_context("acme");
    let service = Service::ready();
    let refused = add(&ts, &admin, "north", &a.did, &service).await;
    assert!(matches!(refused, Err(AppError::Forbidden(_))));
    assert!(service.asked().is_empty());

    add(&ts, &super_admin_claims(), "north", &a.did, &service)
        .await
        .unwrap();
    let refused = remove_witness(&ts.webvh_ks, &admin, "north", "test").await;
    assert!(matches!(refused, Err(AppError::Forbidden(_))));
    let left = list_witnesses(&ts.webvh_ks, &admin, "test").await.unwrap();
    assert_eq!(left.len(), 1);
}
