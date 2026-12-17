//! A seller named by its DID, paid over the seller Trust Tasks through a real
//! mediator: the VTA's `operations::payments::seller_loop` signs each request,
//! sends it over TSP to a `did:webvh` seller on `MockVta`'s embedded
//! mediator, and reads only the answer the seller signed on the request's
//! thread. The seller here is a test party on its own TSP socket, answering
//! as Agent Pay's gateway would.
#![cfg(all(feature = "payments", feature = "transport-harness"))]

use std::sync::{Arc, Mutex};

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vta_sdk::session::TspSession;
use vta_sdk::session_hub::SessionHub;
use vta_test_support::MockVta;
use vti_common::acl::{Capability, Role, list_acl_entries, store_acl_entry};

const SELLER_SEED: u8 = 0xB5;

fn public_multibase(seed: u8) -> String {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    vta_sdk::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
}

fn seller() -> String {
    format!("did:webvh:QmZwdGm4Ux8bPEZ9kXqvTvKDZbyxGhAp3cVFgrmaxBe{SELLER_SEED:03}:pay.example")
}

/// The seller's document: an Ed25519 key for its proofs, an X25519 key for
/// what is encrypted to it, and TSP at the mediator. No REST: the VTA must
/// not need one.
fn seller_document(mediator_did: &str) -> Value {
    let did = seller();
    let x =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([SELLER_SEED ^ 0x5A; 32]));
    let mut ka = vec![0xec, 0x01];
    ka.extend_from_slice(x.as_bytes());
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [
            {"id": format!("{did}#key-0"), "type": "Multikey", "controller": did,
             "publicKeyMultibase": public_multibase(SELLER_SEED)},
            {"id": format!("{did}#key-1"), "type": "Multikey", "controller": did,
             "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, &ka)},
        ],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
        "keyAgreement": [format!("{did}#key-1")],
        "service": [{"id": format!("{did}#tsp"), "type": "TSPTransport",
                     "serviceEndpoint": mediator_did}],
    })
}

fn seller_secrets() -> Vec<Secret> {
    let did = seller();
    vec![
        Secret::generate_ed25519(Some(&format!("{did}#key-0")), Some(&[SELLER_SEED; 32])),
        Secret::generate_x25519(
            Some(&format!("{did}#key-1")),
            Some(&[SELLER_SEED ^ 0x5A; 32]),
        )
        .expect("an X25519 secret"),
    ]
}

fn limits() -> Value {
    json!({"lines": [{
        "currency": "USD", "perPayment": 5_000,
        "day": {"amount": 10_000, "count": 10},
        "week": {"amount": 50_000, "count": 40},
        "month": {"amount": 100_000, "count": 120},
    }]})
}

fn wire<T: serde::de::DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("a request its schema takes")
}

fn json_of<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap()
}

/// What the seller answers each task with.
fn answer(task: &str, request: &Value) -> Value {
    match task {
        "describe" => json!({
            "surfaceId": "forecasts", "name": "Forecasts",
            "price": {"kind": "fixed", "amount": {"amount": 1250, "currency": "USD"}},
            "paymentPoints": [{"pointId": "mpp:stripe:stripe", "label": "Card",
                "credentialKinds": ["sharedPaymentToken"]}],
        }),
        "quote" => json!({
            "quoteId": format!("q-{}", request["payload"]["reference"].as_str().unwrap()),
            "amount": {"amount": 1250, "currency": "USD"},
            "payee": "acct_seller", "description": "one forecast",
            "expiresAt": "2099-01-01T00:00:00Z",
        }),
        "pay" => json!({"status": "paid", "receipt": {
            "id": "ch_tsp_1", "amount": {"amount": 1250, "currency": "USD"},
            "at": "2026-12-17T10:00:00Z",
        }}),
        other => panic!("the seller was asked {other}"),
    }
}

/// What one payment to the seller came to: the answer to `pay`, every
/// request the seller received, the seller's DID and the VTA's.
struct Run {
    paid: Value,
    received: Vec<Value>,
    seller: String,
    vta: String,
}

/// An agent pays the seller, which answers signed with `signing_seed`'s key
/// under its own `#key-0`: the seller's own key, or another.
async fn pay_the_seller(signing_seed: u8, reference: &str) -> Run {
    let mock = MockVta::start_with_transports_configured(|b| b, |_| {}).await;
    mock.configure_messaging().await;
    let vta_did = mock.vta_did().to_owned();
    let mediator = mock.mediator_did().to_owned();

    // The seller: its document known to the VTA and the mediator, an account
    // at the mediator, and a TSP socket related to the VTA.
    let did = seller();
    let document = seller_document(&mediator);
    mock.seed_did_document(&did, document.clone()).await;
    mock.register_mediator_account(&did).await;
    let mut resolver = DIDCacheClient::new(vta_sdk::resolver::build_did_cache_config(None))
        .await
        .expect("a DID resolver");
    resolver
        .add_did_document(&did, serde_json::from_value(document).unwrap())
        .await;
    let hub = SessionHub::with_configs(
        TDKConfig::builder()
            .with_did_resolver(resolver)
            .build()
            .expect("a TDK config"),
        ATMConfig::builder().build().expect("an ATM config"),
    )
    .await
    .expect("the seller's session hub");
    let socket = TspSession::connect_with_secrets_on(&hub, &did, seller_secrets(), &mediator)
        .await
        .expect("the seller opens its TSP socket");
    socket
        .relate(&vta_did)
        .await
        .expect("the seller relates to the VTA");

    // The seller answers what arrives, signed, on each request's thread.
    let received: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = received.clone();
    let (seller_did, seller_vta, seller_mediator) =
        (did.clone(), vta_did.clone(), mediator.clone());
    let serving = tokio::spawn(async move {
        loop {
            let Some(raw) = socket.receive_next(30).await.expect("the seller's socket") else {
                return;
            };
            let request: Value = serde_json::from_str(&raw).unwrap();
            seen.lock().unwrap().push(request.clone());
            let kind = request["type"].as_str().unwrap().to_owned();
            let task = kind
                .rsplit("/seller/")
                .next()
                .unwrap()
                .split('/')
                .next()
                .unwrap();
            let mut reply = TrustTask::new(
                format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                format!("{kind}#response").parse().unwrap(),
                answer(task, &request),
            );
            reply.issuer = Some(seller_did.clone());
            reply.recipient = Some(seller_vta.clone());
            reply.issued_at = Some(trust_tasks_rs::issued_at_now());
            reply.thread_id = request["id"].as_str().map(str::to_owned);
            vta_service::test_support::sign_with_vm(
                signing_seed,
                &format!("{seller_did}#key-0"),
                "authentication",
                &mut reply,
            );
            socket
                .send_document(
                    &seller_vta,
                    &seller_mediator,
                    &serde_json::to_vec(&reply).unwrap(),
                )
                .await
                .expect("the seller answers");
        }
    });
    tokio::spawn(vta_service::operations::payments::seller_loop(
        mock.ctx.state.clone(),
    ));

    // An owner's card and an agent's open mandate for any verified seller.
    vta_support::contexts::create_context(&mock.ctx.contexts_ks, "home", "Home")
        .await
        .unwrap();
    let owner = mock
        .signing_client(0x51, "admin", vec!["home".into()])
        .await;
    let agent = mock
        .signing_client(0x52, "application", vec!["home".into()])
        .await;
    let mut agent_did = String::new();
    for mut entry in list_acl_entries(&mock.ctx.acl_ks).await.unwrap() {
        entry.capabilities = if entry.role == Role::Admin {
            vec![
                Capability::PaymentInstrumentRead,
                Capability::PaymentInstrumentManage,
                Capability::PaymentPolicyManage,
                Capability::PaymentPay,
            ]
        } else {
            agent_did = entry.did.clone();
            vec![
                Capability::PaymentInstrumentRead,
                Capability::PaymentRequest,
            ]
        };
        store_acl_entry(&mock.ctx.acl_ks, &entry).await.unwrap();
    }
    let rail = json_of(
        &owner
            .payments_providers_status(&wire(json!({})))
            .await
            .unwrap(),
    )["rails"][0]["rail"]
        .as_str()
        .unwrap()
        .to_owned();
    let card = json_of(
        &owner
            .payments_instruments_enrol(&wire(json!({
                "label": "Everyday card", "railId": rail,
                "scope": {"kind": "contextTree", "path": "home"}, "policy": limits(),
            })))
            .await
            .unwrap(),
    )["instrument"]["instrumentId"]
        .as_str()
        .unwrap()
        .to_owned();
    owner
        .payments_mandates_create(&wire(json!({
            "instrumentId": card, "agent": agent_did,
            "terms": {"kind": "open", "notAfter": "2099-01-01T00:00:00Z",
                "policy": limits(), "sellers": {"kind": "anyVerified"}},
        })))
        .await
        .unwrap();

    let paid = json_of(
        &agent
            .payments_pay(&wire(json!({
                "reference": reference, "instrumentId": card, "context": "home",
                "target": format!("{did}?surface=forecasts&point=mpp:stripe:stripe"),
            })))
            .await
            .expect("pay round-trips"),
    );
    // Every answer the seller sends goes before the VTA answers the agent.
    serving.abort();
    let received = received.lock().unwrap().clone();
    Run {
        paid,
        received,
        seller: did,
        vta: vta_did,
    }
}

#[tokio::test]
async fn a_seller_on_tsp_is_described_quoted_and_paid_by_signed_requests() {
    let Run {
        paid,
        received,
        seller: did,
        vta: vta_did,
    } = pay_the_seller(SELLER_SEED, "order-tsp-1").await;
    assert_eq!(paid["next"], "paid", "{paid:#}");
    assert_eq!(paid["payment"]["seller"]["did"], did.as_str());
    assert_eq!(paid["payment"]["seller"]["verified"], true);
    let tasks: Vec<&str> = received
        .iter()
        .map(|r| {
            r["type"]
                .as_str()
                .unwrap()
                .rsplit("/seller/")
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(tasks, ["describe/0.1", "quote/0.1", "pay/0.1"]);
    for request in &received {
        assert_eq!(request["issuer"], vta_did.as_str());
        assert_eq!(request["recipient"], did.as_str());
        assert!(request["proof"].is_object(), "signed by the VTA: {request}");
    }
    let token = received[2]["payload"]["credential"]["token"]
        .as_str()
        .unwrap();
    assert!(
        !paid.to_string().contains(token),
        "the token reached the agent"
    );
}

#[tokio::test]
async fn an_answer_not_signed_by_the_sellers_key_is_no_answer_and_nothing_is_paid() {
    // Signed under the seller's key id with another key: the proof does not
    // verify against the seller's document, so the description is not read.
    let Run { paid, received, .. } = pay_the_seller(SELLER_SEED ^ 0xFF, "order-tsp-2").await;
    assert_eq!(paid["next"], "tryLater", "{paid:#}");
    let tasks: Vec<&str> = received
        .iter()
        .map(|r| {
            r["type"]
                .as_str()
                .unwrap()
                .rsplit("/seller/")
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(
        tasks,
        ["describe/0.1"],
        "nothing past the description was asked"
    );
}
