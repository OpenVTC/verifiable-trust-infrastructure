//! The open one-scan offer (R4): a code made before the VTA is known, bound
//! to the first fetch that proves itself. Acceptance of plan step 10b.

use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_sign::HolderKey;

use super::*;
use crate::error::EndReason;
use crate::uris::{ISSUED, REQUEST, REVOKED};
use crate::wire::Leg;

const MEDIATOR: &str = "did:web:site-mediator.example.org";
const VTA_MEDIATOR: &str = "did:web:mediator.example.org";
const TOKEN: &str = "hcp_at_9f8e7d6c5b4a39281706f5e4d3c2b1a0";
const GRANT_ID: &str = "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f";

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

fn now_text() -> String {
    crate::one_scan::rfc3339_secs(affinidi_time::now())
}

/// A wire that records what the site sent and the peer it was bound to.
#[derive(Default)]
struct Wire {
    sent: StdMutex<Vec<Value>>,
    bound: StdMutex<Vec<(String, Leg)>>,
}

impl Wire {
    fn sent(&self) -> Vec<Value> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl HcpWire for Wire {
    async fn exchange(&self, _: Value) -> Result<Value, VtaError> {
        Err(VtaError::Protocol(
            "the open site only sends one way".into(),
        ))
    }
    async fn send(&self, document: Value) -> Result<(), VtaError> {
        self.sent.lock().unwrap().push(document);
        Ok(())
    }
    async fn next_inbound(&self, _: u64) -> Result<Option<Value>, VtaError> {
        Ok(None)
    }
    fn bind_peer(&self, vta_did: &str, leg: Leg) {
        self.bound.lock().unwrap().push((vta_did.to_string(), leg));
    }
}

/// DID documents by DID, counting the questions asked.
#[derive(Default)]
struct Docs {
    by_did: StdMutex<HashMap<String, Value>>,
    asked: AtomicUsize,
}

impl Docs {
    fn put(&self, did: &str, doc: Value) {
        self.by_did.lock().unwrap().insert(did.to_string(), doc);
    }
}

#[async_trait::async_trait]
impl DidDocuments for Docs {
    async fn document(&self, did: &str) -> Option<Value> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        self.by_did.lock().unwrap().get(did).cloned()
    }
}

fn tsp_via(mediator: &str) -> Value {
    json!({ "service": [{ "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": mediator }] })
}

fn didcomm_via(mediator: &str) -> Value {
    json!({ "service": [{ "id": "#d", "type": "DIDCommMessaging", "serviceEndpoint": mediator }] })
}

/// A VTA that is reachable: its document and its mediator's.
fn reachable(docs: &Docs, vta: &str, document: Value) {
    docs.put(vta, document);
    docs.put(
        VTA_MEDIATOR,
        json!({ "service": [{ "type": "DIDCommMessaging", "serviceEndpoint": "wss://mediator.example.org/ws" }] }),
    );
}

fn request() -> Value {
    json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences"],
            "purposes": [{
                "code": "https://registry.trustoverip.org/dtg/purpose/task-execution/1",
                "description": "Book travel the way you like it",
            }],
        }],
    })
}

struct Rig {
    offer: Arc<OpenOffer>,
    wire: Arc<Wire>,
    docs: Arc<Docs>,
}

fn rig_for(lifetime: Duration) -> Rig {
    let wire = Arc::new(Wire::default());
    let docs = Arc::new(Docs::default());
    let offer = OpenOffer::with_wire(
        ClientSecrets::mint_site(MEDIATOR).unwrap(),
        wire.clone(),
        OpenRequest::new("Test site", request(), lifetime),
        TrustTaskVmResolver::did_key_only(),
        docs.clone(),
        OpenHost::default(),
    )
    .unwrap();
    Rig { offer, wire, docs }
}

fn rig() -> Rig {
    rig_for(Duration::from_secs(600))
}

/// The fetch of `request_id` by `vta` from the offer's site, signed by `key`.
async fn fetch_of(offer: &OpenOffer, vta: &str, key: &HolderKey, request_id: &str) -> Value {
    sign(
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": FETCH_REQUEST,
            "issuer": vta,
            "recipient": offer.site_did(),
            "threadId": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "issuedAt": now_text(),
            "payload": { "requestId": request_id },
        }),
        key,
    )
    .await
}

async fn fetch(offer: &OpenOffer, vta: &str, key: &HolderKey) -> Value {
    fetch_of(offer, vta, key, &offer.code().request_id).await
}

/// The grant response to the request on `thread`, pushed by `vta`.
async fn push_of(offer: &OpenOffer, vta: &str, key: &HolderKey, thread: &str) -> Value {
    let response = sign(
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": format!("{REQUEST}#response"),
            "issuer": vta,
            "recipient": offer.site_did(),
            "threadId": thread,
            "issuedAt": now_text(),
            "payload": {
                "accessToken": TOKEN,
                "grant": {
                    "grantId": GRANT_ID,
                    "expiresAt": "2099-01-01T00:00:00Z",
                    "access": request()["access"],
                    "client": { "id": offer.site_did() },
                },
                "tokenExpiresAt": "2099-01-01T00:00:00Z",
            },
        }),
        key,
    )
    .await;
    sign(
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": ISSUED,
            "issuer": vta,
            "recipient": offer.site_did(),
            "threadId": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "issuedAt": now_text(),
            "payload": { "response": response },
        }),
        key,
    )
    .await
}

async fn revocation(offer: &OpenOffer, vta: &str, key: &HolderKey) -> Value {
    sign(
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": REVOKED,
            "issuer": vta,
            "recipient": offer.site_did(),
            "threadId": "urn:uuid:5b1e0c7a-3d2f-4e8a-9c6b-1a2b3c4d5e6f",
            "issuedAt": now_text(),
            "payload": {
                "noticeId": "urn:uuid:5b1e0c7a-3d2f-4e8a-9c6b-1a2b3c4d5e6f",
                "grantId": GRANT_ID,
                "revokedAt": now_text(),
            },
        }),
        key,
    )
    .await
}

/// The request thread the site handed over on, read from what it sent.
fn handed_thread(wire: &Wire) -> String {
    wire.sent()
        .iter()
        .find(|d| d["type"] == format!("{FETCH_REQUEST}#response"))
        .and_then(|d| d["payload"]["request"]["threadId"].as_str())
        .expect("a hand-over")
        .to_string()
}

async fn verifies_as(doc: &Value, did: &str) {
    let signer = vta_sdk::trust_task_proof::verify_trust_task_issuer(
        doc,
        &TrustTaskVmResolver::did_key_only(),
    )
    .await
    .unwrap_or_else(|e| panic!("{e}: {doc}"));
    assert_eq!(signer, did);
}

/// A bound offer with the request handed over, and its VTA.
async fn handed_over() -> (Rig, String, HolderKey) {
    let rig = rig();
    let (vta, key) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    (rig, vta, key)
}

// ─── The code, before a VTA is known ──────────────────────────────────────

/// A code is made with no VTA, names the site's own did:peer on its own
/// mediator, and nothing is sent or resolved.
#[tokio::test]
async fn a_code_is_made_before_any_vta_is_known_and_nothing_is_sent() {
    let rig = rig();
    let code = rig.offer.code();
    assert!(code.site_did.starts_with("did:peer:2."));
    assert!(code.from_site);
    let link = code.link().unwrap();
    assert_eq!(FetchCode::parse(&link).unwrap(), *code);
    assert_eq!(rig.offer.bound_vta().await, None);
    assert!(rig.wire.sent().is_empty());
    assert_eq!(rig.docs.asked.load(Ordering::SeqCst), 0);
    assert!(matches!(
        rig.offer.wait(Duration::from_millis(10)).await.unwrap(),
        OpenStatus::Unfetched { .. }
    ));
    // The site's did:peer names the site's own mediator, not any VTA's.
    let decoded = rig.offer.site_did();
    let service = decoded.split('.').next_back().unwrap();
    let json = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        service.trim_start_matches('S'),
    )
    .unwrap();
    assert!(String::from_utf8(json).unwrap().contains(MEDIATOR));
}

#[tokio::test]
async fn a_request_the_client_would_refuse_makes_no_code() {
    let site = ClientSecrets::mint_site(MEDIATOR).unwrap();
    let bad = OpenRequest::new("x", json!({ "accessToken": "t" }), Duration::from_secs(60));
    assert!(
        OpenOffer::with_wire(
            site,
            Arc::new(Wire::default()),
            bad,
            TrustTaskVmResolver::did_key_only(),
            Arc::new(Docs::default()),
            OpenHost::default()
        )
        .is_err()
    );
    let not_peer = ClientSecrets::mint().unwrap();
    assert!(
        OpenOffer::with_wire(
            not_peer,
            Arc::new(Wire::default()),
            OpenRequest::new("x", request(), Duration::from_secs(60)),
            TrustTaskVmResolver::did_key_only(),
            Arc::new(Docs::default()),
            OpenHost::default()
        )
        .is_err()
    );
}

// ─── The first fetch that proves itself ───────────────────────────────────

/// A fetch that proves itself as the VTA it names binds the offer to it, on
/// TSP when its document advertises it, and the request goes to that VTA,
/// signed by the site.
#[tokio::test]
async fn the_first_provable_fetch_binds_the_offer_and_gets_the_request_over_tsp() {
    let (rig, vta, _) = handed_over().await;
    assert_eq!(rig.offer.bound_vta().await.as_deref(), Some(vta.as_str()));
    assert_eq!(
        *rig.wire.bound.lock().unwrap(),
        vec![(vta.clone(), Leg::Tsp)]
    );
    let sent = rig.wire.sent();
    assert_eq!(sent.len(), 1);
    let answer = &sent[0];
    verifies_as(answer, rig.offer.site_did()).await;
    assert_eq!(answer["type"], format!("{FETCH_REQUEST}#response"));
    assert_eq!(answer["recipient"], json!(vta));
    let request_doc = &answer["payload"]["request"];
    verifies_as(request_doc, rig.offer.site_did()).await;
    assert_eq!(request_doc["type"], REQUEST);
    assert_eq!(
        request_doc["recipient"],
        json!(vta),
        "the request is good only at the VTA that fetched"
    );
    assert_eq!(request_doc["payload"], request());
    let status = rig.offer.wait(Duration::from_millis(10)).await.unwrap();
    assert!(
        matches!(
            &status,
            OpenStatus::Bound { vta_did, status: GrantStatus::Offered { fetched: true, .. } }
                if *vta_did == vta
        ),
        "{status:?}"
    );
}

/// A VTA that advertises only DIDComm is bound on DIDComm.
#[tokio::test]
async fn a_didcomm_only_vta_is_bound_on_didcomm() {
    let rig = rig();
    let (vta, key) = did_key();
    reachable(&rig.docs, &vta, didcomm_via(VTA_MEDIATOR));
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    assert_eq!(*rig.wire.bound.lock().unwrap(), vec![(vta, Leg::Didcomm)]);
    assert_eq!(rig.wire.sent().len(), 1);
}

/// A VTA that advertises neither is not contacted.
#[tokio::test]
async fn a_vta_that_speaks_neither_transport_is_not_bound() {
    let rig = rig();
    let (vta, key) = did_key();
    reachable(
        &rig.docs,
        &vta,
        json!({ "service": [{ "type": "VTARest", "serviceEndpoint": "https://vta.example.org/api" }] }),
    );
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    assert_eq!(rig.offer.bound_vta().await, None);
    assert!(rig.wire.sent().is_empty() && rig.wire.bound.lock().unwrap().is_empty());
}

/// An unsigned fetch, one signed by another key under the VTA's name, one for
/// another request, and one for another site are ignored, send nothing, and
/// do not use up the code: the next proven fetch binds.
#[tokio::test]
async fn a_fetch_that_does_not_prove_itself_is_ignored_and_does_not_count() {
    let rig = rig();
    let (vta, key) = did_key();
    let (_, stranger) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));

    let mut unsigned = fetch(&rig.offer, &vta, &key).await;
    unsigned.as_object_mut().unwrap().remove("proof");
    let forged = fetch(&rig.offer, &vta, &stranger).await;
    let other_request = fetch_of(&rig.offer, &vta, &key, "AAAAAAAAAAAAAAAAAAAAAAAA").await;
    let mut other_site = fetch(&rig.offer, &vta, &key).await;
    other_site["recipient"] = json!("did:peer:2.Vz6MkOther.Ez6LSOther");
    let mut extra = fetch(&rig.offer, &vta, &key).await;
    extra["payload"]["more"] = json!(1);
    for doc in [unsigned, forged, other_request, other_site, extra] {
        rig.offer.handle_inbound(doc).await;
        assert_eq!(rig.offer.bound_vta().await, None);
        assert!(rig.wire.sent().is_empty());
    }
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    assert_eq!(rig.offer.bound_vta().await.as_deref(), Some(vta.as_str()));
}

/// A fetch made before the code could exist, or long after it, is ignored.
#[tokio::test]
async fn a_stale_fetch_or_an_expired_code_binds_nothing() {
    let rig = rig();
    let (vta, key) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));
    let doc = fetch(&rig.offer, &vta, &key).await;
    let later = affinidi_time::now() + Duration::from_secs(700);
    rig.offer.handle_inbound_as_of(doc.clone(), later).await;
    assert_eq!(rig.offer.bound_vta().await, None);
    assert!(rig.wire.sent().is_empty());
    let much_later = affinidi_time::now() + Duration::from_secs(5);
    let stale = {
        let mut d = doc;
        d["issuedAt"] = json!("2020-01-01T00:00:00Z");
        d
    };
    rig.offer.handle_inbound_as_of(stale, much_later).await;
    assert_eq!(rig.offer.bound_vta().await, None);
}

// ─── VTI-LNK-060 before the site contacts it ──────────────────────────────

/// A VTA whose DID text breaks the host rules is never resolved, so a
/// `did:web` of a private address costs no contact; a VTA whose document or
/// mediator breaks them is never sent to. None of these uses up the code.
#[tokio::test]
async fn a_vta_or_mediator_that_breaks_the_host_rules_is_not_contacted() {
    let rig = rig();
    let (_, key) = did_key();
    for bad in [
        "did:web:localhost",
        "did:web:10.0.0.1",
        "did:web:vta.example.org%3A8443",
        "did:webvh:QmScid:printer.local",
    ] {
        let doc = fetch(&rig.offer, bad, &key).await;
        rig.offer.handle_inbound(doc).await;
    }
    assert_eq!(
        rig.docs.asked.load(Ordering::SeqCst),
        0,
        "no document of a bad DID was resolved"
    );
    assert!(rig.wire.sent().is_empty());

    // A did:key VTA whose document names a private endpoint, a bad mediator,
    // or a mediator whose own document names a private endpoint.
    let cases = [
        json!({ "service": [
            { "type": "TSPTransport", "serviceEndpoint": VTA_MEDIATOR },
            { "type": "VTARest", "serviceEndpoint": "https://127.0.0.1/api" },
        ]}),
        tsp_via("did:web:localhost"),
        tsp_via("did:web:mediator-private.example.org"),
    ];
    for document in cases {
        let (vta, key) = did_key();
        reachable(&rig.docs, &vta, document);
        rig.docs.put(
            "did:web:mediator-private.example.org",
            json!({ "service": [{ "type": "DIDCommMessaging", "serviceEndpoint": "https://192.168.1.5/ws" }] }),
        );
        rig.offer
            .handle_inbound(fetch(&rig.offer, &vta, &key).await)
            .await;
        assert_eq!(rig.offer.bound_vta().await, None, "{vta}");
        assert!(rig.wire.sent().is_empty());
        assert!(rig.wire.bound.lock().unwrap().is_empty());
    }

    // The code is still open: a good VTA binds.
    let (vta, key) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    assert_eq!(rig.offer.bound_vta().await.as_deref(), Some(vta.as_str()));
}

// ─── One VTA, once ────────────────────────────────────────────────────────

/// A second fetch of one code, from another VTA that also proves itself, gets
/// nothing: no answer, no binding, and no document of it is even read.
#[tokio::test]
async fn a_second_fetch_of_one_code_from_another_sender_gets_nothing() {
    let (rig, first, _) = handed_over().await;
    let (second, second_key) = did_key();
    reachable(&rig.docs, &second, tsp_via(VTA_MEDIATOR));
    let asked = rig.docs.asked.load(Ordering::SeqCst);
    rig.offer
        .handle_inbound(fetch(&rig.offer, &second, &second_key).await)
        .await;
    assert_eq!(rig.offer.bound_vta().await.as_deref(), Some(first.as_str()));
    assert_eq!(rig.wire.sent().len(), 1, "only the first VTA was answered");
    assert_eq!(rig.docs.asked.load(Ordering::SeqCst), asked);
    assert_eq!(rig.wire.bound.lock().unwrap().len(), 1);
}

/// Two fetches that arrive together give one winner and one answer.
#[tokio::test]
async fn two_fetches_at_once_give_one_winner() {
    let rig = rig();
    let (a, a_key) = did_key();
    let (b, b_key) = did_key();
    reachable(&rig.docs, &a, tsp_via(VTA_MEDIATOR));
    reachable(&rig.docs, &b, tsp_via(VTA_MEDIATOR));
    let (da, db) = (
        fetch(&rig.offer, &a, &a_key).await,
        fetch(&rig.offer, &b, &b_key).await,
    );
    let run = |doc: Value| {
        let offer = rig.offer.clone();
        tokio::spawn(async move { offer.handle_inbound(doc).await })
    };
    let (x, y) = tokio::join!(run(da), run(db));
    x.unwrap();
    y.unwrap();
    assert_eq!(rig.wire.sent().len(), 1);
    assert_eq!(rig.wire.bound.lock().unwrap().len(), 1);
}

/// The push is held to the VTA that fetched: one before any fetch, and one
/// from another VTA after it, are ignored with no acknowledgement and no
/// grant.
#[tokio::test]
async fn the_push_is_held_to_the_vta_that_fetched() {
    let rig = rig();
    let (vta, key) = did_key();
    let (other, other_key) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));

    // Before any fetch there is nothing to push for.
    let early = push_of(&rig.offer, &other, &other_key, "urn:uuid:nothing").await;
    rig.offer.handle_inbound(early).await;
    assert!(rig.wire.sent().is_empty());
    assert_eq!(rig.offer.bound_vta().await, None);

    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    let thread = handed_thread(&rig.wire);
    let before = rig.wire.sent().len();
    let forged = push_of(&rig.offer, &other, &other_key, &thread).await;
    rig.offer.handle_inbound(forged).await;
    assert_eq!(rig.wire.sent().len(), before, "nothing was answered");
    assert!(rig.offer.arrived().await.is_none());

    // The bound VTA's push is taken and acknowledged.
    let real = push_of(&rig.offer, &vta, &key, &thread).await;
    rig.offer.handle_inbound(real).await;
    let sent = rig.wire.sent();
    let ack = sent.last().unwrap();
    assert_eq!(ack["type"], format!("{ISSUED}#response"));
    assert_eq!(ack["payload"], json!({ "grantId": GRANT_ID }));
    assert!(rig.offer.arrived().await.is_some());
}

// ─── Refusing, declining, expiring ────────────────────────────────────────

/// A code nobody fetches sends nothing, ever, and ends as expired.
#[tokio::test]
async fn a_code_nobody_fetches_sends_nothing_and_expires() {
    let rig = rig_for(Duration::from_secs(1));
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(
        rig.offer.wait(Duration::from_secs(5)).await.unwrap(),
        OpenStatus::Expired
    );
    assert!(rig.wire.sent().is_empty());
    assert_eq!(rig.docs.asked.load(Ordering::SeqCst), 0);
}

/// A decline pushes nothing: the request was handed over, no grant comes, and
/// the offer ends `NoPush` with no grant held and nothing to read under.
#[tokio::test]
async fn a_declined_approval_pushes_no_grant() {
    let (rig, vta, _) = handed_over().await;
    let status = rig.offer.wait(Duration::from_millis(50)).await.unwrap();
    assert!(
        matches!(
            &status,
            OpenStatus::Bound {
                status: GrantStatus::Offered { fetched: true, .. },
                ..
            }
        ),
        "{status:?}"
    );
    assert!(rig.offer.arrived().await.is_none());
    assert!(matches!(
        rig.offer.confirm().await,
        Err(HcpError::NotGranted { .. })
    ));
    let later =
        affinidi_time::now() + crate::one_scan::HANDED_OVER_LIFETIME + Duration::from_secs(1);
    rig.offer
        .handle_inbound_as_of(json!({ "type": "urn:example:nothing" }), later)
        .await;
    let status = rig.offer.wait(Duration::from_millis(50)).await.unwrap();
    assert!(
        matches!(
            &status,
            OpenStatus::Bound { vta_did, status: GrantStatus::Ended { reason: EndReason::NoPush, .. } }
                if *vta_did == vta
        ),
        "{status:?}"
    );
    assert!(rig.offer.arrived().await.is_none());
    assert!(matches!(
        rig.offer.confirmed().await,
        Err(HcpError::NotConfirmed)
    ));
    // Only the hand-over was ever sent.
    assert_eq!(rig.wire.sent().len(), 1);
}

// ─── What arrived is confirmed before it is used ──────────────────────────

/// The grant is shown, not used, until the visitor confirms; the connection
/// is listed, and the VTA's verified revocation notice ends it.
#[tokio::test]
async fn the_visitor_confirms_what_arrived_before_it_is_used_and_revoking_ends_it() {
    let (rig, vta, key) = handed_over().await;
    let thread = handed_thread(&rig.wire);
    rig.offer
        .handle_inbound(push_of(&rig.offer, &vta, &key, &thread).await)
        .await;

    let arrived = rig.offer.arrived().await.expect("a grant arrived");
    assert_eq!(arrived.vta_did, vta);
    assert!(!arrived.confirmed);
    assert_eq!(arrived.grant.grant_id(), Some(GRANT_ID));
    assert!(!format!("{arrived:?}").contains(TOKEN));
    assert!(matches!(
        rig.offer.confirmed().await,
        Err(HcpError::NotConfirmed)
    ));

    rig.offer.confirm().await.unwrap();
    assert!(rig.offer.arrived().await.unwrap().confirmed);
    let (client, handle) = rig.offer.confirmed().await.unwrap();
    assert_eq!(client.vta_did(), vta);

    // Listed, so the person can see and revoke it.
    let listed = client.grants().await;
    assert!(listed.iter().any(|g| g.handle() == handle), "{listed:?}");
    assert!(matches!(
        client.status(&handle).await,
        Some(GrantStatus::Granted(_))
    ));

    // A revocation notice from the VTA ends the reads.
    rig.offer
        .handle_inbound(revocation(&rig.offer, &vta, &key).await)
        .await;
    assert!(matches!(
        client.status(&handle).await,
        Some(GrantStatus::Ended {
            reason: EndReason::Revoked,
            ..
        })
    ));
    assert!(matches!(
        client
            .query(&handle, crate::QueryArgs::new("what do I like?", "p"))
            .await,
        Err(HcpError::NotGranted { .. }
            | HcpError::GrantEnded { .. }
            | HcpError::UnknownHandle { .. })
    ));
    assert!(rig.offer.arrived().await.is_none());
    let shown = format!("{:?}{:?}", client.grants().await, rig.wire.sent());
    assert!(!shown.contains(TOKEN), "{shown}");
}

/// A notice from anyone but the bound VTA does not end the grant.
#[tokio::test]
async fn a_revocation_notice_from_another_sender_is_ignored() {
    let (rig, vta, key) = handed_over().await;
    let thread = handed_thread(&rig.wire);
    rig.offer
        .handle_inbound(push_of(&rig.offer, &vta, &key, &thread).await)
        .await;
    let (other, other_key) = did_key();
    rig.offer
        .handle_inbound(revocation(&rig.offer, &other, &other_key).await)
        .await;
    assert!(rig.offer.arrived().await.is_some());
}

// ─── What the host supplies: a grant kept across a restart ────────────────

const SEAL: [u8; 32] = [42; 32];
const NOTICE_ID: &str = "urn:uuid:5b1e0c7a-3d2f-4e8a-9c6b-1a2b3c4d5e6f";

/// A notice log the test can read back, as a host's file-backed one would be.
#[derive(Default)]
struct HostLog {
    handled: StdMutex<Vec<(String, String)>>,
}

impl crate::observe::NoticeLog for HostLog {
    fn seen(&self, notice_id: &str) -> bool {
        self.handled
            .lock()
            .unwrap()
            .iter()
            .any(|(n, _)| n == notice_id)
    }
    fn record(&self, notice_id: &str, grant_id: &str) {
        self.handled
            .lock()
            .unwrap()
            .push((notice_id.to_string(), grant_id.to_string()));
    }
}

/// Where a restart finds the grants again: a sealed file store, built for the
/// VTA once it is known.
fn host_store(dir: &std::path::Path) -> impl Fn(&str) -> GrantStore + Send + Sync + 'static {
    let dir = dir.to_path_buf();
    move |vta: &str| {
        let records = vta_sdk::session::RecordStore::file(dir.clone())
            .with_seal_key(vta_sdk::session::SealKey::from_bytes(SEAL));
        GrantStore::new(Arc::new(records), vta)
    }
}

/// A hosted offer over `site` (a bundle the host keeps a copy of).
fn hosted(site: ClientSecrets, host: OpenHost) -> Rig {
    let wire = Arc::new(Wire::default());
    let docs = Arc::new(Docs::default());
    let offer = OpenOffer::with_wire(
        site,
        wire.clone(),
        OpenRequest::new("Test site", request(), Duration::from_secs(600)),
        TrustTaskVmResolver::did_key_only(),
        docs.clone(),
        host,
    )
    .unwrap();
    Rig { offer, wire, docs }
}

/// A VTA's side of `hcp/grants/read-own`, for a client that restarted.
struct ReadOwn {
    vta: String,
    key: HolderKey,
    asked: StdMutex<Vec<Value>>,
}

#[async_trait::async_trait]
impl HcpWire for ReadOwn {
    async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
        // A request that names no thread starts one: the answer names its id.
        let thread = document
            .get("threadId")
            .or_else(|| document.get("id"))
            .cloned()
            .unwrap_or(Value::Null);
        self.asked.lock().unwrap().push(document);
        let answer = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": format!("{}#response", crate::uris::GRANTS_READ_OWN),
            "issuer": self.vta,
            "threadId": thread,
            "issuedAt": now_text(),
            "payload": { "grant": { "grantId": GRANT_ID }, "directives": [] },
        });
        Ok(sign(answer, &self.key).await)
    }
    async fn send(&self, _: Value) -> Result<(), VtaError> {
        Ok(())
    }
    async fn next_inbound(&self, _: u64) -> Result<Option<Value>, VtaError> {
        Ok(None)
    }
}

/// A grant that arrived through an open offer is kept in the host's store: a
/// new client over the same site identity and store takes it back after the
/// offer is gone, checks it at the VTA, and has it granted.
#[tokio::test]
async fn a_grant_from_an_open_offer_survives_a_restart() {
    let dir = tempfile::Builder::new()
        .prefix("hcp-open-restart-")
        .tempdir()
        .unwrap();
    let site = ClientSecrets::mint_site(MEDIATOR).unwrap();
    // The host keeps the site's identity itself: mint_site holds it in memory.
    let ClientSecrets::Bundle(kept_identity) = &site else {
        unreachable!("a site is a bundle")
    };
    let kept_identity = kept_identity.clone();
    let rig = hosted(
        site,
        OpenHost::new().with_grant_store(host_store(dir.path())),
    );
    let (vta, key) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    let thread = handed_thread(&rig.wire);
    rig.offer
        .handle_inbound(push_of(&rig.offer, &vta, &key, &thread).await)
        .await;
    rig.offer.confirm().await.unwrap();
    let (_, handle) = rig.offer.confirmed().await.unwrap();
    let kept = host_store(dir.path())(&vta).load_all();
    assert_eq!(kept.len(), 1, "the grant was written to the host's store");

    // The restart: nothing of the offer or its client is left.
    rig.offer.shutdown().await;
    drop(rig);

    let wire = Arc::new(ReadOwn {
        vta: vta.clone(),
        key,
        asked: StdMutex::default(),
    });
    let config = HcpConfig::new(ClientSecrets::Bundle(kept_identity), vta.clone())
        .with_grant_store(host_store(dir.path())(&vta));
    let second = HcpClient::with_wire(config, wire.clone()).unwrap();
    let restored = second.restore_grants().await.unwrap();
    assert_eq!(restored.len(), 1, "{restored:?}");
    assert!(
        matches!(&restored[0], GrantStatus::Granted(i) if i.handle == handle),
        "{restored:?}"
    );
    let asked = wire.asked.lock().unwrap();
    assert_eq!(
        asked.len(),
        1,
        "checked at the VTA before it is served from"
    );
    assert_eq!(asked[0]["type"], crate::uris::GRANTS_READ_OWN);
}

/// The host's store is built only once a VTA has fetched and proved itself,
/// and for that VTA's DID: before that no VTA is known to build it for.
#[tokio::test]
async fn the_store_is_built_for_the_vta_that_fetched_and_never_before() {
    let dir = tempfile::Builder::new()
        .prefix("hcp-open-late-")
        .tempdir()
        .unwrap();
    let asked: Arc<StdMutex<Vec<String>>> = Arc::default();
    let seen = asked.clone();
    let build = host_store(dir.path());
    let rig = hosted(
        ClientSecrets::mint_site(MEDIATOR).unwrap(),
        OpenHost::new().with_grant_store(move |vta| {
            seen.lock().unwrap().push(vta.to_string());
            build(vta)
        }),
    );
    assert!(asked.lock().unwrap().is_empty(), "no VTA is known yet");
    let (vta, key) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));
    // A fetch that does not prove itself does not build one.
    let (_, stranger) = did_key();
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &stranger).await)
        .await;
    assert!(asked.lock().unwrap().is_empty());
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    assert_eq!(*asked.lock().unwrap(), vec![vta]);
}

/// The host's notice log is the one the client uses: a revocation notice the
/// open offer handles is recorded there, so a restart acknowledges its repeat
/// and does not handle it twice.
#[tokio::test]
async fn the_hosts_notice_log_records_what_an_open_offer_handles() {
    let log = Arc::new(HostLog::default());
    let rig = hosted(
        ClientSecrets::mint_site(MEDIATOR).unwrap(),
        OpenHost::new().with_notice_log(log.clone()),
    );
    let (vta, key) = did_key();
    reachable(&rig.docs, &vta, tsp_via(VTA_MEDIATOR));
    rig.offer
        .handle_inbound(fetch(&rig.offer, &vta, &key).await)
        .await;
    let thread = handed_thread(&rig.wire);
    rig.offer
        .handle_inbound(push_of(&rig.offer, &vta, &key, &thread).await)
        .await;
    rig.offer.confirm().await.unwrap();
    assert!(!log.seen(NOTICE_ID));
    rig.offer
        .handle_inbound(revocation(&rig.offer, &vta, &key).await)
        .await;
    assert_eq!(
        *log.handled.lock().unwrap(),
        vec![(NOTICE_ID.to_string(), GRANT_ID.to_string())]
    );
}
