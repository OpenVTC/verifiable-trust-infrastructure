//! The connect scan: the link and number vectors, the signed answer, and what
//! the site refuses to act on. Acceptance of plan step 3.

use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::HolderKey;

use super::*;
use crate::wire::HcpWire;

const VECTORS: &str = include_str!("../../tests/vectors/connect-scan.json");
const SITE: &str = "did:peer:2.Vz6Mkf8TtQJcu4yRGkPeMGACtwMBPN2dbKgK48adQ2jWAE13B.Ez6LSjXk7cZuKujKSHp3KraSJCeUZAeyTKK6BfLK2ab5MnNCt.SeyJ0IjoidHNwIiwicyI6ImRpZDp3ZWI6bWVkaWF0b3IuZXhhbXBsZS5vcmcifQ";
const NOW: i64 = 1_800_000_000;

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn at(secs: i64) -> SystemTime {
    affinidi_time::from_unix_seconds(secs).unwrap()
}

// ─── The link and number vectors ──────────────────────────────────────────

/// The match numbers are Keyring's, and this crate's computation gives each.
#[test]
fn the_match_number_vectors_hold() {
    let v = vectors();
    let cases = v["numbers"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        assert_eq!(
            match_number(
                c["threadId"].as_str().unwrap(),
                c["clientVid"].as_str().unwrap()
            ),
            c["number"].as_str().unwrap(),
            "{c}"
        );
    }
    // Control: one byte of the thread changed gives another number.
    let c = &cases[0];
    let changed = format!(
        "{}2",
        &c["threadId"].as_str().unwrap()[..c["threadId"].as_str().unwrap().len() - 1]
    );
    assert_ne!(
        match_number(&changed, c["clientVid"].as_str().unwrap()),
        c["number"].as_str().unwrap()
    );
}

#[test]
fn the_hcp_connect_vectors_are_read_and_refused_as_stated() {
    let v = vectors();
    for c in v["hcpConnect"]["accepted"].as_array().unwrap() {
        let read =
            read_hcp_connect(c["link"].as_str().unwrap()).unwrap_or_else(|e| panic!("{c}: {e}"));
        assert_eq!(read.client_vid, c["clientVid"].as_str().unwrap());
        assert_eq!(read.uuid, c["uuid"].as_str().unwrap());
        assert_eq!(read.thread_id, c["threadId"].as_str().unwrap());
    }
    for c in v["hcpConnect"]["refused"].as_array().unwrap() {
        let err =
            read_hcp_connect(c["link"].as_str().unwrap()).expect_err(c["name"].as_str().unwrap());
        assert_eq!(err.as_str(), c["reason"].as_str().unwrap(), "{}", c["name"]);
    }
}

#[test]
fn the_vta_ask_vectors_are_read_and_refused_as_stated() {
    let v = vectors();
    let now = v["now"].as_i64().unwrap();
    assert_eq!(now, NOW);
    for c in v["vtaAsk"]["accepted"].as_array().unwrap() {
        let read =
            read_vta_ask(c["link"].as_str().unwrap(), now).unwrap_or_else(|e| panic!("{c}: {e}"));
        assert_eq!(read.site_did, c["siteDid"].as_str().unwrap());
        assert_eq!(read.request_id, c["requestId"].as_str().unwrap());
        assert_eq!(read.expires_at, c["expiresAt"].as_i64().unwrap());
        assert_eq!(read.label, c["label"].as_str().unwrap());
        assert_eq!(read.from_site, c["fromSite"].as_bool().unwrap());
        assert_eq!(read.agent.as_deref(), c["agent"].as_str());
    }
    for c in v["vtaAsk"]["refused"].as_array().unwrap() {
        let err =
            read_vta_ask(c["link"].as_str().unwrap(), now).expect_err(c["name"].as_str().unwrap());
        assert_eq!(err.as_str(), c["reason"].as_str().unwrap(), "{}", c["name"]);
    }
}

/// What the writers make, the readers read back, and the first vector's link is
/// the one the wallet's own tests hold: 166 bytes, number 2644.
#[test]
fn a_scan_writes_links_its_readers_read_back() {
    let v = vectors();
    let first = &v["numbers"][0];
    let uuid = &first["threadId"].as_str().unwrap()["urn:uuid:".len()..];
    // The Ed25519 key behind the vector's did:key is not known; any did:key
    // the writer takes will do for the shape.
    let scan = ConnectScan::new(SITE, "  Test\n site ", at(NOW), Duration::from_secs(600))
        .unwrap()
        .shown_on_site();
    let ask = scan.vta_ask_link().unwrap();
    let read = read_vta_ask(&ask, NOW).unwrap();
    assert_eq!(read.site_did, SITE);
    assert_eq!(read.request_id, scan.request_id());
    assert_eq!(read.expires_at, NOW + 600);
    assert_eq!(read.label, "Test site");
    assert!(read.from_site);
    assert_eq!(read.agent.as_deref(), Some(scan.client_did()));
    assert!(ask.len() <= VTA_ASK_MAX_LINK_BYTES);

    let connect = scan.connect_link();
    let c = read_hcp_connect(&connect).unwrap();
    assert_eq!(c.client_vid, scan.client_did());
    assert_eq!(c.thread_id, scan.thread_id());
    assert_eq!(connect.len(), 166, "the vectors' 166-byte link");
    assert_eq!(scan.match_number().len(), 4);

    // A request id the vector gives goes through the same writer.
    let pinned = ConnectScan::with_request_id(
        SITE,
        ClientSecrets::mint().unwrap(),
        uuid,
        "",
        at(NOW),
        Duration::from_secs(99_999),
    )
    .unwrap();
    assert_eq!(pinned.request_id(), uuid);
    assert_eq!(
        pinned.expires_at(),
        NOW + 600,
        "the lifetime is capped at ten minutes"
    );
    assert!(!pinned.vta_ask_link().unwrap().contains("_label"));
}

#[test]
fn a_scan_refuses_what_a_wallet_would_refuse() {
    let mint = || ClientSecrets::mint().unwrap();
    let id = "7c2a9e41-5b3d-4f6a-8e1c-0a9b8d7c6e51";
    let life = Duration::from_secs(60);
    assert!(
        ConnectScan::with_request_id("did:web:site.example.org", mint(), id, "", at(NOW), life)
            .is_err()
    );
    assert!(
        ConnectScan::with_request_id(SITE, mint(), "U3Zq7Xb1Kc9VmT2pNw4Lr8", "", at(NOW), life)
            .is_err()
    );
    assert!(
        ConnectScan::with_request_id(SITE, mint(), &id.to_uppercase(), "", at(NOW), life).is_err()
    );
    let not_did_key = ClientSecrets::did_key(
        "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169",
        "z",
    );
    assert!(ConnectScan::with_request_id(SITE, not_did_key, id, "", at(NOW), life).is_err());
    assert!(
        ConnectScan::with_request_id(
            SITE,
            ClientSecrets::mint_site("did:web:m.example.org").unwrap(),
            id,
            "",
            at(NOW),
            life
        )
        .is_err()
    );
}

// ─── The signed answer ────────────────────────────────────────────────────

fn did_key() -> (String, HolderKey) {
    let (did, secret, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let key = HolderKey::from_did_key(&did, secret).unwrap();
    (did, key)
}

async fn sign(doc: Value, key: &HolderKey) -> Value {
    let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, key)
        .await
        .unwrap();
    serde_json::to_value(&typed).unwrap()
}

/// An answer to `scan`, unsigned.
fn answer(scan: &ConnectScan, vta: &str, issued: i64) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": VTA_ANSWER,
        "issuer": vta,
        "recipient": scan.site_did(),
        "issuedAt": crate::one_scan::rfc3339_secs(at(issued)),
        "payload": { "requestId": scan.request_id() },
    })
}

/// DID documents by DID, counting the questions asked.
#[derive(Default)]
struct Docs {
    by_did: HashMap<String, Value>,
    asked: AtomicUsize,
}

#[async_trait::async_trait]
impl DidDocuments for Docs {
    async fn document(&self, did: &str) -> Option<Value> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.by_did.get(did).cloned()
    }
}

fn vta_document(services: Value) -> Value {
    json!({ "service": services })
}

fn tsp_via(mediator: &str) -> Value {
    json!([{ "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": mediator }])
}

fn docs_for(vta: &str, document: Value) -> Docs {
    let mut docs = Docs::default();
    docs.by_did.insert(vta.to_string(), document);
    docs
}

fn good_docs(vta: &str) -> Docs {
    let mut docs = docs_for(vta, vta_document(tsp_via("did:web:mediator.example.org")));
    docs.by_did.insert(
        "did:web:mediator.example.org".into(),
        json!({ "service": [{ "type": "DIDCommMessaging", "serviceEndpoint": "wss://mediator.example.org/ws" }] }),
    );
    docs
}

fn scan() -> ConnectScan {
    ConnectScan::new(SITE, "Test site", at(NOW), Duration::from_secs(600)).unwrap()
}

fn resolver() -> TrustTaskVmResolver {
    TrustTaskVmResolver::did_key_only()
}

/// The VTA's answer is the first, and the VTA is the one that answered.
#[tokio::test]
async fn a_signed_answer_is_taken() {
    let scan = scan();
    let (vta, key) = did_key();
    let docs = good_docs(&vta);
    let doc = sign(answer(&scan, &vta, NOW + 5), &key).await;
    assert_eq!(scan.answered_by().await, None);
    let verdict = scan.accept(&doc, at(NOW + 6), &resolver(), &docs).await;
    assert_eq!(
        verdict,
        Verdict::Accepted {
            vta_did: vta.clone()
        }
    );
    assert_eq!(scan.answered_by().await, Some(vta));
}

/// Plan step 3: a second answer to one code changes nothing, whether from the
/// same VTA again or from another that also proves itself.
#[tokio::test]
async fn a_second_answer_changes_nothing() {
    let scan = scan();
    let (first, first_key) = did_key();
    let (second, second_key) = did_key();
    let (resolver, docs) = (resolver(), {
        let mut d = good_docs(&first);
        d.by_did.insert(
            second.clone(),
            vta_document(tsp_via("did:web:mediator.example.org")),
        );
        d
    });
    let a = sign(answer(&scan, &first, NOW + 5), &first_key).await;
    let b = sign(answer(&scan, &second, NOW + 6), &second_key).await;
    assert!(matches!(
        scan.accept(&a, at(NOW + 7), &resolver, &docs).await,
        Verdict::Accepted { .. }
    ));
    assert!(matches!(
        scan.accept(&b, at(NOW + 8), &resolver, &docs).await,
        Verdict::Ignored(_)
    ));
    assert!(matches!(
        scan.accept(&a, at(NOW + 9), &resolver, &docs).await,
        Verdict::Ignored(_)
    ));
    assert_eq!(scan.answered_by().await.as_deref(), Some(first.as_str()));
    // The ignored answers cost no resolution: the answer was already taken.
    assert_eq!(
        docs.asked.load(Ordering::SeqCst),
        2,
        "only the first answer's documents were read"
    );
}

/// Two answers that arrive together: one wins, the other is ignored.
#[tokio::test]
async fn two_answers_at_once_give_one_winner() {
    let scan = Arc::new(scan());
    let (a_did, a_key) = did_key();
    let (b_did, b_key) = did_key();
    let mut docs = good_docs(&a_did);
    docs.by_did.insert(
        b_did.clone(),
        vta_document(tsp_via("did:web:mediator.example.org")),
    );
    let docs = Arc::new(docs);
    let a = sign(answer(&scan, &a_did, NOW + 5), &a_key).await;
    let b = sign(answer(&scan, &b_did, NOW + 5), &b_key).await;
    let run = |doc: Value| {
        let (scan, docs) = (scan.clone(), docs.clone());
        tokio::spawn(async move { scan.accept(&doc, at(NOW + 6), &resolver(), &*docs).await })
    };
    let (x, y) = tokio::join!(run(a), run(b));
    let verdicts = [x.unwrap(), y.unwrap()];
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| matches!(v, Verdict::Accepted { .. }))
            .count(),
        1
    );
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| matches!(v, Verdict::Ignored(_)))
            .count(),
        1
    );
}

/// Plan step 3: an answer with no proof, or a proof that does not verify, is
/// ignored, and does not count as the first: a good answer after it is taken.
#[tokio::test]
async fn an_answer_with_no_proof_or_a_bad_one_is_ignored() {
    let scan = scan();
    let (vta, key) = did_key();
    let (other, other_key) = did_key();
    let docs = good_docs(&vta);
    let resolver = resolver();
    let unsigned = answer(&scan, &vta, NOW + 5);
    // Signed by a key that is not the issuer's.
    let wrong_key = sign(answer(&scan, &vta, NOW + 5), &other_key).await;
    // Altered after signing.
    let mut altered = sign(answer(&scan, &vta, NOW + 5), &key).await;
    altered["issuedAt"] = json!(crate::one_scan::rfc3339_secs(at(NOW + 6)));
    // A proof of a purpose that is not `authentication`.
    let mut purpose = sign(answer(&scan, &vta, NOW + 5), &key).await;
    purpose["proof"]["proofPurpose"] = json!("assertionMethod");
    // Issuer named as one DID, signed as another.
    let mut claims_other = sign(answer(&scan, &other, NOW + 5), &other_key).await;
    claims_other["issuer"] = json!(vta);
    for (name, doc) in [
        ("no proof", unsigned),
        ("a proof by another key", wrong_key),
        ("an altered document", altered),
        ("a proof of another purpose", purpose),
        ("a proof as another issuer", claims_other),
    ] {
        let verdict = scan.accept(&doc, at(NOW + 7), &resolver, &docs).await;
        assert!(
            matches!(verdict, Verdict::Ignored(_)),
            "{name}: {verdict:?}"
        );
    }
    assert_eq!(scan.answered_by().await, None, "none of them counted");
    assert_eq!(
        docs.asked.load(Ordering::SeqCst),
        0,
        "nothing was resolved for an unproven answer"
    );
    // Control: the good one is taken after all that.
    let good = sign(answer(&scan, &vta, NOW + 5), &key).await;
    assert!(matches!(
        scan.accept(&good, at(NOW + 8), &resolver, &docs).await,
        Verdict::Accepted { .. }
    ));
}

/// Plan step 3: an answered VTA DID, or a mediator, that breaks VTI-LNK-060 is
/// not contacted: nothing is resolved for the DID, nothing is sent to it, and
/// it does not count as the first answer.
#[tokio::test]
async fn an_answered_vta_or_mediator_that_breaks_the_host_rules_is_not_contacted() {
    let resolver = resolver();

    // The DID itself: checked on its text, before it is resolved.
    for did in [
        "did:web:localhost",
        "did:web:vta.example.org%3A8443",
        "did:web:10.0.0.7",
        "did:webvh:QmScid:printer.local",
    ] {
        let scan = scan();
        let (_, key) = did_key();
        // Its proof cannot verify here (the resolver is did:key only); the host
        // rule comes first, so the answer is ignored for the host and the
        // resolver is never asked.
        let doc = sign(answer(&scan, did, NOW + 5), &key).await;
        let docs = good_docs(did);
        let verdict = scan.accept(&doc, at(NOW + 6), &resolver, &docs).await;
        assert_eq!(
            verdict,
            Verdict::Ignored("the VTA's DID breaks the host rules"),
            "{did}"
        );
        assert_eq!(
            docs.asked.load(Ordering::SeqCst),
            0,
            "{did} was not resolved"
        );
        assert_eq!(scan.answered_by().await, None);
    }

    // A mediator the VTA's document names, or an endpoint it lists.
    let cases = [
        (
            "a mediator on localhost",
            vta_document(tsp_via("did:web:localhost")),
        ),
        (
            "a mediator with a port",
            vta_document(tsp_via("did:web:mediator.example.org%3A8443")),
        ),
        (
            "a mediator at an IP address",
            vta_document(tsp_via("did:web:192.168.1.5")),
        ),
        (
            "a REST endpoint at a private address",
            vta_document(json!([
                { "type": "TSPTransport", "serviceEndpoint": "did:web:mediator.example.org" },
                { "type": "VTARest", "serviceEndpoint": "https://127.0.0.1:3000" },
            ])),
        ),
        (
            "neither TSP nor DIDComm",
            vta_document(
                json!([{ "type": "VTARest", "serviceEndpoint": "https://vta.example.org" }]),
            ),
        ),
    ];
    for (name, document) in cases {
        let scan = scan();
        let (vta, key) = did_key();
        let doc = sign(answer(&scan, &vta, NOW + 5), &key).await;
        let docs = docs_for(&vta, document);
        let verdict = scan.accept(&doc, at(NOW + 6), &resolver, &docs).await;
        assert!(
            matches!(verdict, Verdict::Ignored(_)),
            "{name}: {verdict:?}"
        );
        assert_eq!(scan.answered_by().await, None, "{name}");
    }

    // A mediator that is fine by its name but whose own document lists a
    // private endpoint is not contacted either.
    let scan = scan();
    let (vta, key) = did_key();
    let doc = sign(answer(&scan, &vta, NOW + 5), &key).await;
    let mut docs = docs_for(&vta, vta_document(tsp_via("did:web:mediator.example.org")));
    docs.by_did.insert(
        "did:web:mediator.example.org".into(),
        json!({ "service": [{ "type": "DIDCommMessaging", "serviceEndpoint": "wss://localhost/ws" }] }),
    );
    assert!(matches!(
        scan.accept(&doc, at(NOW + 6), &resolver, &docs).await,
        Verdict::Ignored(_)
    ));

    // Nothing is sent: with no VTA taken, the request goes nowhere.
    let wire = RecordingWire::new();
    let client = HcpClient::with_wire(scan.config_for(&vta), wire.clone()).unwrap();
    let err = scan
        .request_access_via(&client, json!({ "access": [] }))
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::Identity(_)), "{err}");
    assert!(
        wire.sent().is_empty(),
        "no request was sent to a VTA that was never taken"
    );
}

/// Every other way an answer is not for this code, this site or this moment.
#[tokio::test]
async fn an_answer_that_is_not_for_this_code_is_ignored() {
    let (vta, key) = did_key();
    let docs = good_docs(&vta);
    let resolver = resolver();
    let scan = scan();
    let base = || answer(&scan, &vta, NOW + 5);
    let mut cases: Vec<(&str, Value, i64)> = Vec::new();
    cases.push((
        "another task",
        {
            let mut d = base();
            d["type"] = json!("https://trusttasks.org/spec/hcp/grants/issued/0.1");
            d
        },
        NOW + 6,
    ));
    cases.push((
        "another recipient",
        {
            let mut d = base();
            d["recipient"] = json!("did:peer:2.Vz6Mkother.Ez6LSother.SeyJ0IjoidHNwIn0");
            d
        },
        NOW + 6,
    ));
    cases.push((
        "another request id",
        {
            let mut d = base();
            d["payload"]["requestId"] = json!("7c2a9e41-5b3d-4f6a-8e1c-0a9b8d7c6e51");
            d
        },
        NOW + 6,
    ));
    cases.push((
        "an extra payload member",
        {
            let mut d = base();
            d["payload"]["vtaDid"] = json!(vta.clone());
            d
        },
        NOW + 6,
    ));
    cases.push((
        "a decline in the payload",
        {
            let mut d = base();
            d["payload"] = json!({ "requestId": scan.request_id(), "decision": "no" });
            d
        },
        NOW + 6,
    ));
    cases.push((
        "no issuedAt",
        {
            let mut d = base();
            d.as_object_mut().unwrap().remove("issuedAt");
            d
        },
        NOW + 6,
    ));
    cases.push((
        "issued in the future",
        answer(&scan, &vta, NOW + 3600),
        NOW + 6,
    ));
    cases.push((
        "issued before the code was made",
        answer(&scan, &vta, NOW - 3600),
        NOW + 6,
    ));
    cases.push(("after the code expired", base(), NOW + 600));
    cases.push((
        "an answer that itself expired",
        {
            let mut d = base();
            d["expiresAt"] = json!(crate::one_scan::rfc3339_secs(at(NOW + 6)));
            d
        },
        NOW + 7,
    ));
    cases.push((
        "the site's own DID as issuer",
        answer(&scan, SITE, NOW + 5),
        NOW + 6,
    ));
    for (name, doc, now) in cases {
        let signed = if name == "the site's own DID as issuer" {
            doc
        } else {
            sign(doc, &key).await
        };
        let verdict = scan.accept(&signed, at(now), &resolver, &docs).await;
        assert!(
            matches!(verdict, Verdict::Ignored(_)),
            "{name}: {verdict:?}"
        );
    }
    assert_eq!(scan.answered_by().await, None);
}

// ─── The request after the answer ─────────────────────────────────────────

struct RecordingWire {
    sent: StdMutex<Vec<Value>>,
}

impl RecordingWire {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            sent: StdMutex::default(),
        })
    }
    fn sent(&self) -> Vec<Value> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl HcpWire for RecordingWire {
    async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
        self.sent.lock().unwrap().push(document);
        Err(VtaError::Protocol("the test wire answers nothing".into()))
    }
    async fn send(&self, document: Value) -> Result<(), VtaError> {
        self.sent.lock().unwrap().push(document);
        Ok(())
    }
    async fn next_inbound(&self, _: u64) -> Result<Option<Value>, VtaError> {
        Ok(None)
    }
}

fn payload() -> Value {
    json!({ "access": [{
        "type": "https://hcp.example/spec/authorization/context-access",
        "actions": ["read"],
        "categories": ["preferences"],
        "purposes": [{ "code": "https://registry.trustoverip.org/dtg/purpose/task-execution/1", "description": "Book travel" }],
    }]})
}

/// After an answer the request goes to the VTA that answered, from the grant
/// client, on the thread the code names; to no other VTA, from no other
/// client.
#[tokio::test]
async fn the_request_goes_to_the_vta_that_answered_on_the_codes_thread() {
    let scan = scan();
    let (vta, key) = did_key();
    let docs = good_docs(&vta);
    let doc = sign(answer(&scan, &vta, NOW + 5), &key).await;
    assert!(matches!(
        scan.accept(&doc, at(NOW + 6), &resolver(), &docs).await,
        Verdict::Accepted { .. }
    ));

    let wire = RecordingWire::new();
    let client = HcpClient::with_wire(scan.config_for(&vta), wire.clone()).unwrap();
    // The test wire answers nothing, so the call ends as a transport failure,
    // which is returned and never resent.
    let err = scan
        .request_access_via(&client, payload())
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::NoAnswer(_)), "{err}");
    let sent = wire.sent();
    assert_eq!(sent.len(), 1, "one request, never resent");
    let req = &sent[0];
    assert_eq!(req["type"], json!(crate::uris::REQUEST));
    assert_eq!(req["threadId"], json!(scan.thread_id()));
    assert_eq!(req["issuer"], json!(scan.client_did()));
    assert_eq!(req["recipient"], json!(vta));
    assert!(req["proof"].is_object(), "signed by the grant client");
    assert_eq!(scan.thread_id(), format!("urn:uuid:{}", scan.request_id()));

    // Another VTA's client, or another identity, is refused before any send.
    let wire2 = RecordingWire::new();
    let (other_vta, _) = did_key();
    let wrong_vta = HcpClient::with_wire(scan.config_for(&other_vta), wire2.clone()).unwrap();
    assert!(
        scan.request_access_via(&wrong_vta, payload())
            .await
            .is_err()
    );
    let stranger = HcpClient::with_wire(
        HcpConfig::new(ClientSecrets::mint().unwrap(), vta.clone()),
        wire2.clone(),
    )
    .unwrap();
    assert!(scan.request_access_via(&stranger, payload()).await.is_err());
    assert!(wire2.sent().is_empty());
}

/// The answer task is a draft not yet pinned in `vti-specs`: this fails once it
/// is, as the reminder to use the generated type and URI (workspace
/// CLAUDE.md, "Trust Task wire types come from the generated crates").
#[test]
fn the_vta_answer_task_is_not_yet_pinned() {
    assert!(
        vta_sdk::specs::schema_index::schema_for(VTA_ANSWER).is_none(),
        "hcp/grants/vta-answer is pinned now: take the URI and the payload type from the generated crate"
    );
}

/// A wait on an inbox takes the first provable answer and stops, and ends with
/// nothing when the code expires or nothing arrives.
#[tokio::test]
async fn waiting_on_the_inbox_takes_the_first_answer() {
    struct Inbox(StdMutex<Vec<Value>>);
    #[async_trait::async_trait]
    impl AnswerInbox for Inbox {
        async fn next_document(&self, _: u64) -> Option<Value> {
            let mut queue = self.0.lock().unwrap();
            if queue.is_empty() {
                None
            } else {
                Some(queue.remove(0))
            }
        }
    }
    let scan = ConnectScan::new(SITE, "", affinidi_time::now(), Duration::from_secs(60)).unwrap();
    let (vta, key) = did_key();
    let docs = good_docs(&vta);
    let issued = affinidi_time::unix_seconds(affinidi_time::now());
    let good = sign(answer(&scan, &vta, issued), &key).await;
    let junk = answer(&scan, &vta, issued);
    let inbox = Inbox(StdMutex::new(vec![junk, good]));
    let got = wait_for_answer(&scan, &inbox, &resolver(), &docs, Duration::from_secs(5)).await;
    assert_eq!(got, Some(vta));

    let empty = Inbox(StdMutex::default());
    let scan2 = ConnectScan::new(SITE, "", affinidi_time::now(), Duration::from_secs(60)).unwrap();
    assert_eq!(
        wait_for_answer(&scan2, &empty, &resolver(), &docs, Duration::from_secs(1)).await,
        None
    );
}

/// VTI-LNK-145, VTI-LNK-020 step 9: an `hcp-connect` link carries no expiry,
/// so one that names `_exp` is refused with `bad-exp`, not read past.
#[test]
fn vti_lnk_145_an_hcp_connect_link_with_exp_is_refused_bad_exp() {
    let base = "https://link.trustoverip.org/t#_from=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK&_id=7c2a9e41-5b3d-4f6a-8e1c-0a9b8d7c6e51&_type=/vti/flow/hcp-connect/0.1";
    assert!(read_hcp_connect(base).is_ok());
    for exp in ["1800000000", "0", "01", "x"] {
        let err = read_hcp_connect(&format!("{base}&_exp={exp}")).expect_err(exp);
        assert_eq!(err.as_str(), "bad-exp", "_exp={exp}");
    }
}

/// VTI-LNK-020: the flow is resolved (step 8) before the flow's own length
/// bound (step 9), so an over-long link of another flow is `unknown-flow`,
/// and the general checks (step 6: `_from`) come before the flow too.
#[test]
fn vti_lnk_020_flow_resolution_comes_before_the_hcp_connect_length_bound() {
    let pad = "x".repeat(200);
    let other_flow = format!(
        "https://link.trustoverip.org/t#_from=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK&_id=7c2a9e41-5b3d-4f6a-8e1c-0a9b8d7c6e51&_type=/vti/flow/agent-connect/0.1&_label={pad}"
    );
    assert!(other_flow.len() > HCP_CONNECT_MAX_LINK_BYTES);
    assert_eq!(
        read_hcp_connect(&other_flow).unwrap_err().as_str(),
        "unknown-flow"
    );

    let no_from_bad_flow = "https://link.trustoverip.org/t#_id=7c2a9e41-5b3d-4f6a-8e1c-0a9b8d7c6e51&_type=/vti/flow/agent-connect/0.1";
    assert_eq!(
        read_hcp_connect(no_from_bad_flow).unwrap_err().as_str(),
        "missing-from"
    );

    let long_ours = format!(
        "https://link.trustoverip.org/t#_from=did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK&_id=7c2a9e41-5b3d-4f6a-8e1c-0a9b8d7c6e51&_type=/vti/flow/hcp-connect/0.1&_label={pad}"
    );
    assert_eq!(
        read_hcp_connect(&long_ours).unwrap_err().as_str(),
        "too-long"
    );
}
