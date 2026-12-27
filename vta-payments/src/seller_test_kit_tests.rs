//! The Agent Pay test kit (`test-kit/seller/`), held to this adapter.
//!
//! The kit tells a seller what this wallet sends for each `payments/seller/*`
//! task and what it does with every answer. This test is what keeps it true:
//!
//! - every case in `cases.json` is run through [`TrustTaskCheckout`] with the
//!   seller's answers scripted, and must come out as the case says;
//! - every request the adapter sends must be, payload for payload, the signed
//!   document the case names in `requests/`; and each of those documents must
//!   verify, be issued by the kit's wallet and be addressed to the seller.
//!
//! `UPDATE_SELLER_TEST_KIT=1` writes `requests/` and `wallet.json` again from
//! what the adapter sends (fresh ids and times), signed as the kit's wallet;
//! `SELLER_DID` addresses them to another seller than the kit's.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::*;
use crate::rail::{CredentialRef, CredentialSecret};

/// The kit wallet's signing seed. A test identity, used for nothing else: the
/// kit publishes only its DID.
const WALLET_SEED: [u8; 32] = [0x4b; 32];
const KIT_SELLER: &str = "did:example:agent-pay-gateway";
/// The placeholder token in `pay.json`: the pattern's shape, and nothing a
/// provider ever issued.
const KIT_TOKEN: &str = "spt_kit_placeholder_not_a_real_token";

fn kit_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("test-kit/seller")
}

fn read_json(path: PathBuf) -> Value {
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn wallet() -> (String, String) {
    let sk = ed25519_dalek::SigningKey::from_bytes(&WALLET_SEED);
    let mut public = vec![0xed, 0x01];
    public.extend_from_slice(sk.verifying_key().as_bytes());
    (
        format!(
            "did:key:{}",
            multibase::encode(multibase::Base::Base58Btc, public)
        ),
        multibase::encode(multibase::Base::Base58Btc, sk.to_bytes()),
    )
}

fn task_of(type_uri: &str) -> &str {
    type_uri
        .rsplit("/seller/")
        .next()
        .and_then(|rest| rest.split('/').next())
        .unwrap_or_default()
}

/// One exchange of a case: what the adapter must ask, and what it is told.
struct Exchange {
    task: String,
    request: String,
    answer: Value,
}

/// A seller answering from a case's script, recording what was asked.
struct Scripted {
    script: Mutex<VecDeque<Exchange>>,
    asked: Mutex<Vec<(String, String, Value)>>,
}

#[async_trait]
impl SellerMessenger for &Scripted {
    async fn ask(
        &self,
        seller: &str,
        type_uri: &str,
        payload: Value,
    ) -> Result<Value, SellerMessageError> {
        assert_eq!(seller, KIT_SELLER, "sent to the seller the target names");
        let next = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| panic!("asked {type_uri} beyond the case's script"));
        assert_eq!(task_of(type_uri), next.task, "the case's next task");
        self.asked
            .lock()
            .unwrap()
            .push((type_uri.to_owned(), next.request.clone(), payload));
        match &next.answer {
            Value::String(s) if s == "noAnswer" => Err(SellerMessageError::NoAnswer),
            answer if answer.get("error").is_some() => Err(SellerMessageError::Refused {
                code: answer["error"].as_str().unwrap().to_owned(),
            }),
            answer => Ok(answer["response"].clone()),
        }
    }
}

fn quote_label(result: Result<Quote, CheckoutError>) -> String {
    match result {
        Ok(q) => format!("quoted {} {}", q.amount.amount, q.amount.currency.as_str()),
        Err(CheckoutError::Unsupported(_)) => "unsupported".into(),
        Err(CheckoutError::Unavailable) => "unavailable".into(),
        Err(other) => format!("{other:?}"),
    }
}

fn pay_label(result: Result<CheckoutOutcome, CheckoutError>) -> String {
    match result {
        Ok(CheckoutOutcome::Paid(_)) => "paid".into(),
        Ok(CheckoutOutcome::Declined { .. }) => "declined".into(),
        Ok(CheckoutOutcome::SellerReview) => "sellerReview".into(),
        Ok(CheckoutOutcome::AlreadyUsed) => "alreadyUsed".into(),
        Ok(CheckoutOutcome::Unknown) => "unknown".into(),
        Err(CheckoutError::Unavailable) => "unavailable".into(),
        other => format!("{other:?}"),
    }
}

fn status_label(result: Result<SellerStatus, CheckoutError>) -> String {
    match result {
        Ok(SellerStatus::Paid(_)) => "paid".into(),
        Ok(SellerStatus::NotSeen) => "notSeen".into(),
        Ok(SellerStatus::Held) => "held".into(),
        Ok(SellerStatus::Failed { .. }) => "failed".into(),
        Err(CheckoutError::NoStatusLookup) => "noStatusLookup".into(),
        Err(CheckoutError::Unavailable) => "unavailable".into(),
        other => format!("{other:?}"),
    }
}

/// The quote the kit's `pay` and `status` cases follow: what
/// `quote-fixed-price` comes to.
fn kit_quote() -> Quote {
    Quote {
        seller: Seller {
            id: KIT_SELLER.to_owned(),
            display_name: "Weather reports".to_owned(),
            identity: SellerIdentity::Verified {
                did: KIT_SELLER.to_owned(),
            },
            provider_account: "profile_test_kit_seller".to_owned(),
        },
        amount: Money::new(1_250, Currency::new("USD").unwrap()),
        description: "one forecast".to_owned(),
        accepted: vec![CredentialKind::SharedPaymentToken],
        expires_at: crate::time::parse("2026-12-17T12:05:00Z").unwrap(),
        state: "q_kit_1".to_owned(),
    }
}

#[tokio::test]
async fn every_case_of_the_seller_test_kit_is_what_the_wallet_does() {
    let kit = read_json(kit_dir().join("cases.json"));
    let reference = PaymentReference::new(kit["reference"].as_str().unwrap()).unwrap();
    // request file -> (type URI, every payload sent under it)
    let mut sent: BTreeMap<String, (String, Vec<Value>)> = BTreeMap::new();
    let cases = kit["cases"].as_array().unwrap();
    assert!(cases.len() >= 20, "the kit covers every answer");

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let seller = Scripted {
            script: Mutex::new(
                case["exchanges"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| Exchange {
                        task: e["task"].as_str().unwrap().to_owned(),
                        request: e["request"].as_str().unwrap().to_owned(),
                        answer: e["answer"].clone(),
                    })
                    .collect(),
            ),
            asked: Mutex::new(Vec::new()),
        };
        let checkout = TrustTaskCheckout::new(&seller);
        let target = case["target"].as_str().unwrap();
        let got = match case["operation"].as_str().unwrap() {
            "quote" => quote_label(checkout.quote(target, &reference).await),
            "pay" => {
                let credential = Credential {
                    reference: CredentialRef("cred_kit_1".to_owned()),
                    kind: CredentialKind::SharedPaymentToken,
                    secret: CredentialSecret::new(KIT_TOKEN.to_owned()),
                    expires_at: kit_quote().expires_at,
                };
                pay_label(
                    checkout
                        .complete(target, &kit_quote(), &credential, &reference)
                        .await,
                )
            }
            "status" => status_label(checkout.status(target, &reference).await),
            other => panic!("{id}: no operation {other}"),
        };
        assert_eq!(got, case["expect"].as_str().unwrap(), "case {id}");
        assert!(
            seller.script.lock().unwrap().is_empty(),
            "case {id}: the wallet stopped before the case's last exchange"
        );
        assert!(
            !case["wallet"].as_str().unwrap_or_default().is_empty(),
            "case {id} says what the wallet does"
        );
        for (type_uri, file, payload) in seller.asked.into_inner().unwrap() {
            let entry = sent
                .entry(file)
                .or_insert_with(|| (type_uri.clone(), Vec::new()));
            assert_eq!(entry.0, type_uri, "one request file is one task");
            if !entry.1.contains(&payload) {
                entry.1.push(payload);
            }
        }
    }

    let (wallet_did, wallet_key) = wallet();
    let requests = kit_dir().join("requests");
    if std::env::var_os("UPDATE_SELLER_TEST_KIT").is_some() {
        let seller = std::env::var("SELLER_DID").unwrap_or_else(|_| KIT_SELLER.to_owned());
        for (file, (type_uri, payloads)) in &sent {
            assert_eq!(payloads.len(), 1, "{file}: one payload per request file");
            let mut doc = vta_sdk::trust_task_sign::build_unsigned(
                type_uri,
                payloads[0].clone(),
                &wallet_did,
                &seller,
            )
            .unwrap();
            vta_sdk::trust_task_sign::sign_in_place(&mut doc, &wallet_did, &wallet_key)
                .await
                .unwrap();
            let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
            std::fs::write(requests.join(file), text).unwrap();
        }
        let about = json!({
            "did": wallet_did,
            "note": "The test wallet that signs the requests in requests/. A test identity: accept it only on a test surface.",
        });
        std::fs::write(
            kit_dir().join("wallet.json"),
            serde_json::to_string_pretty(&about).unwrap() + "\n",
        )
        .unwrap();
    }

    assert_eq!(
        read_json(kit_dir().join("wallet.json"))["did"],
        json!(wallet_did)
    );
    let mut on_disk: Vec<String> = std::fs::read_dir(&requests)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    on_disk.sort();
    assert_eq!(
        on_disk,
        sent.keys().cloned().collect::<Vec<_>>(),
        "requests/ holds exactly the documents the cases send"
    );
    for (file, (type_uri, payloads)) in &sent {
        let doc = read_json(requests.join(file));
        assert_eq!(payloads.len(), 1, "{file}: one payload per request file");
        assert_eq!(doc["type"], json!(type_uri), "{file}");
        assert_eq!(doc["payload"], payloads[0], "{file}: what the wallet sends");
        assert_eq!(doc["issuer"], json!(wallet_did), "{file}");
        assert!(
            doc["recipient"]
                .as_str()
                .is_some_and(|r| r.starts_with("did:"))
        );
        let doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
        let signer = vta_sdk::trust_task_proof::verify_trust_task_proof(&doc)
            .await
            .unwrap_or_else(|e| panic!("{file}: the proof does not verify: {e}"));
        assert_eq!(signer, wallet_did, "{file}: signed by the kit's wallet");
    }
}
