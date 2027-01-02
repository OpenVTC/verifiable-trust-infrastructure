//! A client the VTA knows is answered while documents of a sender it does not
//! know are being verified.
//!
//! Each document's proof names a key of a `did:web` whose host has not answered
//! yet. The client's ping goes over the same mediator and the same socket.

#![cfg(feature = "transport-harness")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vta_sdk::didcomm_session::DIDCommSession;
use vta_test_support::MockVta;
use vti_common::inbound_places::{Admission, InboundPlaces, UNKNOWN};

const ENVELOPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";
const PING: &str = "https://didcomm.org/trust-ping/2.0/ping";
const PONG: &str = "https://didcomm.org/trust-ping/2.0/ping-response";

/// A host whose answers are pending, and how many connections it took.
async fn pending_host() -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let taken = Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            held.push(socket);
        }
    });
    (port, taken)
}

async fn session(mock: &MockVta) -> (String, String, DIDCommSession) {
    let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
    mock.register_mediator_account(&did).await;
    let session = DIDCommSession::connect(&did, &key, mock.vta_did(), mock.mediator_did())
        .await
        .expect("a session over the test mediator");
    (did, key, session)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn documents_being_verified_leave_room_for_a_known_client() {
    // The VTA's resolver may reach the host below.
    vta_sdk::http::set_allow_private_endpoints(true);
    let mock = MockVta::start_with_transports().await;
    let (port, taken) = pending_host().await;

    let (client_did, _, client) = session(&mock).await;
    mock.ctx.mint_token(&client_did, "admin", vec![]).await;
    let (other_did, other_key, other) = session(&mock).await;

    // As many as a messaging loop handles at once, signed before the first is
    // sent, so that only the sending is timed.
    let mut documents = Vec::new();
    for i in 0..32 {
        let signer = format!("did:web:localhost%3A{port}:d{i}");
        let signed = vta_sdk::trust_task_sign::build_signed(
            vta_sdk::trust_tasks::TASK_ACL_LIST_0_4,
            json!({}),
            &other_did,
            &other_key,
            mock.vta_did(),
        )
        .await
        .unwrap();
        let mut document: Value = serde_json::from_str(&signed).unwrap();
        document["issuer"] = json!(signer);
        document["proof"]["verificationMethod"] = json!(format!("{signer}#key-0"));
        documents.push(document);
    }
    let count = documents.len();
    let sending = Instant::now();
    for document in documents {
        other
            .send_one_way(mock.vta_did(), ENVELOPE, document)
            .await
            .expect("the mediator took the message");
    }
    let took = sending.elapsed();
    println!(
        "one sender sent {count} messages in {took:?}, {:.0} a second",
        count as f64 / took.as_secs_f64()
    );
    // The VTA is at work on them: how many it began to look up, and by when.
    let mut reached = (0, sending.elapsed());
    while reached.0 < count && sending.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let now = taken.load(Ordering::SeqCst);
        if now > reached.0 {
            reached = (now, sending.elapsed());
        }
    }
    println!(
        "{} of them made the VTA look something up, the last after {:?}",
        reached.0, reached.1
    );

    let asked = Instant::now();
    let answer = client
        .send_and_wait::<Value>(PING, json!({ "response_requested": true }), PONG, 60)
        .await;
    let answered = asked.elapsed();
    println!(
        "client answered after {:?}; the host took {} connections; {:?}",
        answered,
        taken.load(Ordering::SeqCst),
        answer.as_ref().err()
    );
    assert!(taken.load(Ordering::SeqCst) > 0, "a look-up was reached");
    // What was dropped was acknowledged: it does not wait at the mediator.
    let looking = Instant::now();
    while mock.mediator_inbox_count(mock.vta_did()).await > 0
        && looking.elapsed() < Duration::from_secs(10)
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(mock.mediator_inbox_count(mock.vta_did()).await, 0);
    client.shutdown().await;
    other.shutdown().await;
    assert!(
        answer.is_ok() && answered < Duration::from_secs(8),
        "the client waited"
    );
}

/// Hold every place for senders the VTA does not know. One may still be taken
/// by the mediator's answer to the VTA's connect, which is handled like any
/// other message: wait until it is given back.
async fn hold_all(places: &InboundPlaces) -> Vec<Admission> {
    let started = Instant::now();
    let mut held = Vec::new();
    while held.len() < UNKNOWN.held.frames {
        let other = format!("did:example:{}", held.len());
        match places.admit_taken(Some(&other), false, false, 1) {
            Some(admission) => held.push(admission),
            None => {
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "no room for {other}: a place is not given back"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }
    held
}

/// A message there is no room for stays at the mediator, and is answered once
/// there is room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_left_at_the_mediator_is_answered_later() {
    let mock = MockVta::start_with_transports().await;
    let (_, _, sender) = session(&mock).await;
    let held = hold_all(&mock.inbound_places()).await;

    let ping = json!({ "response_requested": true });
    let answer = sender.send_and_wait::<Value>(PING, ping, PONG, 60);
    let ease = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let waiting = mock.mediator_inbox_count(mock.vta_did()).await;
        drop(held);
        waiting
    };
    let started = Instant::now();
    let (answer, waiting) = tokio::join!(answer, ease);
    println!("answered after {:?}", started.elapsed());
    assert_eq!(waiting, 1, "it waited at the mediator");
    answer.expect("an answer once there was room");
    let looking = Instant::now();
    while mock.mediator_inbox_count(mock.vta_did()).await > 0
        && looking.elapsed() < Duration::from_secs(10)
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(mock.mediator_inbox_count(mock.vta_did()).await, 0);
    sender.shutdown().await;
}

/// The reply to a sender whose mediator's document is not there in time goes
/// through our own mediator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_waits_so_long_for_the_senders_mediator() {
    vta_sdk::http::set_allow_private_endpoints(true);
    let mock = MockVta::start_with_transports().await;
    let (port, taken) = pending_host().await;

    // A party whose document names a mediator on that host.
    let peer = "did:web:peer.example";
    let (key_did, _, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let resolver = mock.ctx.state.did_resolver.as_ref().unwrap();
    let document = resolver.resolve(&key_did).await.unwrap().doc;
    let document = serde_json::to_string(&document).unwrap();
    let mut document: Value = serde_json::from_str(&document.replace(&key_did, peer)).unwrap();
    document["service"] = json!([{
        "id": format!("{peer}#tsp"),
        "type": "TSPTransport",
        "serviceEndpoint": { "uri": format!("did:web:localhost%3A{port}:mediator") },
    }]);
    mock.seed_did_document(peer, document).await;
    mock.register_mediator_account(peer).await;

    let limit = vti_common::tsp_route::PEER_MEDIATOR_LOOKUP_TIMEOUT;
    let transport = mock.ctx.state.tsp_transport().unwrap();
    let body = vta_sdk::tsp_binding::wrap_envelope(br#"{"probe":true}"#);
    let started = Instant::now();
    let sent = tokio::time::timeout(limit * 3, transport.send_reply(peer, &body)).await;
    println!("reply after {:?}: {sent:?}", started.elapsed());
    assert_eq!(
        taken.load(Ordering::SeqCst),
        1,
        "the mediator was looked up"
    );
    assert!(
        started.elapsed() < limit + Duration::from_secs(5),
        "the reply waited longer than the look-up may take"
    );
    sent.expect("in time")
        .expect("our own mediator took the reply");
    assert_eq!(mock.mediator_inbox_count(peer).await, 1);
}
