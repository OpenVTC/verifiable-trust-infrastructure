//! Regression guard: a session whose pushes nobody reads keeps working.
//!
//! ## Why this exists
//!
//! A `DIDCommSession` used to take two delivery-layer subscribers, one per
//! protocol, each read only when its own consumer called in: the DIDComm inbox
//! by `receive_next`, the TSP leg while a TSP request was waiting. Subscribers
//! are a broadcast with a bounded buffer (256), and the delivery layer acks an
//! unsolicited frame only once **every** subscriber has taken it.
//!
//! A long-running service that holds a VTA session only to send TSP requests
//! never calls `receive_next`. Every TSP frame was broadcast into the unread
//! DIDComm inbox too, so after 256 of them it was full for good. From then on
//! each frame waited ten seconds for room, was left unacked at the mediator,
//! and was offered again on every pickup to a subscriber that could never take
//! it: the mediator's queue for the DID grew without bound, and the service's
//! own requests timed out until the client tripped `RepliesNotArriving` (seen
//! in production on a VGI bridge, 9,800 timeouts in a row).
//!
//! The session now takes one subscriber and reads it all the time, routing each
//! frame as it arrives (`vta_sdk::session_inbound`), so nothing the consumer
//! does or fails to do can hold up the acks.
//!
//! ## What this pins
//!
//! The peer answers a request with more unsolicited TSP documents than one
//! subscriber's buffer holds, then the reply. Nothing ever calls
//! `receive_next` (the DIDComm inbox). Then:
//!
//! - **the mediator holds nothing for the client** — every frame the session
//!   received was acked. Under the old shape each document past the 256th was
//!   left in the mediator's queue for good (the production symptom);
//! - the reply reached `request_tsp`, and the pushes are collectable.
//!
//! Hermetic — `TestMediator`, no network — so it runs in CI unignored.

use std::time::Duration;

use affinidi_messaging_mediator_common::did_identity::did_hash;
use affinidi_messaging_test_mediator::TestMediator;
use ed25519_dalek::SigningKey;
use vta_sdk::did_key::ed25519_multibase_pubkey;
use vta_sdk::didcomm_session::DIDCommSession;
use vta_sdk::session::TspSession;

mod common;

/// More unsolicited documents than one delivery-layer subscriber buffers
/// (`affinidi_messaging_delivery`'s `SUBSCRIBE_BUFFER`, 256).
const PUSHES: usize = 300;

fn did_key_from_seed(seed_byte: u8) -> (String, String) {
    let seed = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let did = format!("did:key:{}", ed25519_multibase_pubkey(&pk));
    let mut buf = vec![0x80, 0x26];
    buf.extend_from_slice(&seed);
    let priv_mb = multibase::encode(multibase::Base::Base58Btc, &buf);
    (did, priv_mb)
}

fn request_doc(id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "id": id,
        "type": "https://trusttasks.org/spec/messaging/ping/0.2",
        "payload": { "nonce": id },
    }))
    .expect("serialize request document")
}

fn response_doc(thread_id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "id": format!("{thread_id}-reply"),
        "type": "https://trusttasks.org/spec/messaging/ping/0.2#response",
        "threadId": thread_id,
        "payload": { "pong": true },
    }))
    .expect("serialize response document")
}

fn doc_id(json: &str) -> String {
    serde_json::from_str::<serde_json::Value>(json)
        .expect("received frame is JSON")
        .get("id")
        .and_then(|v| v.as_str())
        .expect("received document has an id")
        .to_string()
}

/// Send `doc`, backing off while the mediator refuses a burst this size: its
/// per-IP HTTP limit (429, not adjustable on the test builder), or its limit on
/// messages waiting from one sender. The client's deletes meet the same HTTP
/// limit, so the queue can fill for a moment. A client that stopped acking
/// keeps it full, and the send then fails for good.
async fn send_with_backoff(peer: &TspSession, to: &str, mediator: &str, doc: &[u8]) {
    for _ in 0..30 {
        // Flattened to a String at once: the SDK's boxed error is not `Send`,
        // and this runs on a spawned task.
        let sent = peer
            .send_document(to, mediator, doc)
            .await
            .map_err(|e| e.to_string());
        match sent {
            Ok(()) => return,
            Err(e) if e.contains("429") || e.contains("limits.queue.") => {
                tokio::time::sleep(Duration::from_secs(1)).await
            }
            Err(e) => panic!("TSP send failed: {e}"),
        }
    }
    panic!("the mediator kept refusing the send");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unread_pushes_leave_nothing_queued_at_the_mediator() {
    common::init_tracing();

    let (client_did, client_priv) = did_key_from_seed(0x91);
    let (peer_did, peer_priv) = did_key_from_seed(0x92);

    let mediator = TestMediator::builder()
        .local_did(client_did.clone())
        .local_did(peer_did.clone())
        // The §7.2.2 invite is a direct control message; the fixture default
        // refuses direct delivery.
        .local_direct_delivery(true, false)
        // The peer sends PUSHES documents back to back.
        .did_rate_limit(10_000, 10_000)
        .spawn()
        .await
        .expect("spawn test mediator");

    let session = DIDCommSession::connect(&client_did, &client_priv, &peer_did, mediator.did())
        .await
        .expect("DIDComm session connects");
    let peer = TspSession::connect(&peer_did, &peer_priv, mediator.did())
        .await
        .expect("peer TSP session connects");

    // The responder: take the request, flood the client with unsolicited
    // documents, then reply.
    let peer_mediator = mediator.did().to_string();
    let client_for_peer = client_did.clone();
    let responder = tokio::spawn(async move {
        let request = peer
            .receive_next(20)
            .await
            .expect("peer receive must not error")
            .expect("peer received the request");
        let request_id = doc_id(&request);
        let started = std::time::Instant::now();
        for n in 0..PUSHES {
            let doc = request_doc(&format!("urn:uuid:push-{n}"));
            send_with_backoff(&peer, &client_for_peer, &peer_mediator, &doc).await;
        }
        send_with_backoff(
            &peer,
            &client_for_peer,
            &peer_mediator,
            &response_doc(&request_id),
        )
        .await;
        eprintln!(
            "the peer sent {PUSHES} pushes and the reply in {:?}",
            started.elapsed()
        );
        peer
    });

    session
        .relate_tsp(&peer_did)
        .await
        .expect("form a TSP relationship with the peer");
    let request_id = "urn:uuid:request-past-a-full-inbox";
    // Long enough for 300 rate-limited sends through the test mediator; far
    // shorter than the ten seconds a stalled subscriber cost each document past
    // the 256th (44 × 10 s).
    let reply = session
        .request_tsp(&peer_did, &request_doc(request_id), Duration::from_secs(60))
        .await;
    let peer = responder.await.expect("responder task joins");

    // What the mediator still holds for the client once the session has had
    // a moment to settle what it received.
    let store = mediator.store();
    let client_hash = did_hash(&client_did);
    let mut left = u64::MAX;
    for _ in 0..20 {
        left = store
            .inbox_status(&client_hash)
            .await
            .expect("read the client's inbox status")
            .message_count;
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // Every push is still collectable, in order, up to the queue's bound.
    let mut collected = Vec::new();
    while let Some(doc) = session
        .receive_next_tsp(2)
        .await
        .expect("receive_next_tsp must not error")
    {
        collected.push(doc_id(&doc));
    }

    peer.shutdown().await;
    session.shutdown().await;
    mediator.shutdown();
    mediator.join().await.expect("mediator joins cleanly");

    assert_eq!(
        left, 0,
        "the mediator still holds {left} messages for the client: frames the session \
         received were left unacked, so its queue grows with every one (an unread \
         subscriber is holding up the session's acks again)"
    );
    let reply = reply.expect(
        "the reply never reached request_tsp: an unread subscriber is holding up the \
         session's acks again, and the mediator queue for this DID grows without bound",
    );
    assert_eq!(doc_id(&reply), format!("{request_id}-reply"));
    assert!(
        !collected.is_empty(),
        "the unsolicited documents were not queued for receive_next_tsp"
    );
    assert_eq!(
        collected.last().map(String::as_str),
        Some(format!("urn:uuid:push-{}", PUSHES - 1).as_str()),
        "the newest push must be collectable"
    );
}
