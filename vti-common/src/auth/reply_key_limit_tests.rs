//! What it takes to encrypt a reply to a sender whose DID document lists its
//! keys many times. The document is the sender's to write, and the reply is
//! due whoever the sender is: a refusal is one too.

use std::time::{Duration, Instant};

use affinidi_tdk::didcomm::Message;
use serde_json::json;

use super::authcrypt_test_support::{DidKeyParty, offline_atm_with};

#[tokio::test]
#[ignore = "needs an affinidi-did-common that limits the keys of a document"]
async fn a_reply_reads_a_limited_number_of_the_recipients_keys() {
    let service = DidKeyParty::from_seed([7; 32]);
    let atm = offline_atm_with(std::slice::from_ref(&service.key_agreement)).await;
    let mut late = Vec::new();
    for (listed, len) in [(1, 8_000), (7, 8_000), (1, 65_000), (1_000, 8_000)] {
        let did = format!("did:web:recipient-{listed}-{len}.example");
        let mut keys = vec![format!("{did}#own")];
        keys.extend(vec![format!("{did}#long"); listed]);
        let document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#own"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": service.key_agreement.get_public_keymultibase().unwrap(),
            }, {
                "id": format!("{did}#long"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": format!("z{}", "2".repeat(len)),
            }],
            "keyAgreement": keys,
        });
        let mut resolver = atm.get_tdk().did_resolver().clone();
        resolver
            .add_did_document(&did, serde_json::from_value(document).unwrap())
            .await;
        let started = Instant::now();
        let packed = pack(&atm, &service.did, &did).await;
        let took = started.elapsed();
        let what = format!(
            "reply to a document listing {listed} keys of {len}: {took:?}, sent: {}",
            packed.is_ok()
        );
        eprintln!("{what}");
        if listed < 8 && len < 8_192 {
            assert!(packed.is_ok(), "{:?}", packed.err());
        }
        if took > Duration::from_secs(1) {
            late.push(what);
        }
    }
    assert!(late.is_empty(), "{late:?}");
}

/// The largest document the resolver accepts: every relationship lists `own`
/// and as many other keys as it may, each its own, eight of them long.
fn largest_document(did: &str, own: &str) -> serde_json::Value {
    let mut methods = vec![json!({
        "id": format!("{did}#own"), "type": "Multikey", "controller": did,
        "publicKeyMultibase": own,
    })];
    let mut document = json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": did });
    for relationship in [
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        let mut listed = vec![format!("{did}#own")];
        for n in 0..63 {
            let id = format!("{did}#{relationship}-{n}");
            let len = if n < 8 { 8_180 } else { 40 };
            methods.push(json!({
                "id": id, "type": "Multikey", "controller": did,
                "publicKeyMultibase": format!("z{}{}", "2".repeat(len), 1000 + methods.len()).replace('0', "A"),
            }));
            listed.push(id);
        }
        document[relationship] = json!(listed);
    }
    document["verificationMethod"] = json!(methods);
    document
}

/// What the largest document accepted costs, and that it is accepted.
#[tokio::test]
#[ignore = "needs an affinidi-did-common that limits the keys of a document"]
async fn a_reply_to_the_largest_document_is_sent() {
    let service = DidKeyParty::from_seed([7; 32]);
    let atm = offline_atm_with(std::slice::from_ref(&service.key_agreement)).await;
    let did = "did:web:largest.example";
    let own = service.key_agreement.get_public_keymultibase().unwrap();
    let document = largest_document(did, &own);
    let size = document.to_string().len();
    let mut resolver = atm.get_tdk().did_resolver().clone();
    resolver
        .add_did_document(did, serde_json::from_value(document).unwrap())
        .await;
    let started = Instant::now();
    let packed = pack(&atm, &service.did, did).await;
    let took = started.elapsed();
    eprintln!("reply to the largest document, {size} bytes: {took:?}");
    packed.unwrap();
    assert!(took < Duration::from_secs(1), "{took:?}");
}

async fn pack(atm: &affinidi_tdk::messaging::ATM, from: &str, to: &str) -> Result<(), String> {
    let reply = Message::build(
        "urn:uuid:0b6f7c1e-reply".to_string(),
        "https://trusttasks.org/binding/didcomm/1.0/envelope".to_string(),
        json!({}),
    )
    .from(from.to_string())
    .to(to.to_string())
    .finalize();
    crate::didcomm_pack::pack_authcrypt(atm, &reply, to, from)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}
