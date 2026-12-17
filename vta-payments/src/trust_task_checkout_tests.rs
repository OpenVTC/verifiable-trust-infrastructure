use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::*;
use crate::checkout_conformance::{CheckoutFaults, CheckoutFixture, run};
use crate::rail::{CredentialRef, CredentialSecret};
use crate::simulated::SimulatedRail;
use crate::simulated_seller::SimulatedSeller;

const SELLER: &str = "did:example:agent-pay-gateway";
const TARGET: &str = "did:example:agent-pay-gateway?surface=shop&point=mpp:stripe:stripe";

fn now() -> DateTime<Utc> {
    "2026-12-16T12:00:00Z".parse().unwrap()
}

/// A seller serving the `payments/seller/*` tasks, in front of the
/// simulated seller: what Agent Pay would do in front of its gateway.
struct TaskSeller {
    inner: SimulatedSeller,
    quotes: Mutex<BTreeMap<String, Quote>>,
    sent: Mutex<Vec<(String, Value)>>,
}

impl TaskSeller {
    fn new(rail: &Arc<SimulatedRail>) -> Self {
        let inner = SimulatedSeller::new(rail.clone(), now());
        inner.set_price(
            "shop",
            Money::new(1_250, Currency::new("USD").unwrap()),
            "one forecast",
        );
        Self {
            inner,
            quotes: Mutex::new(BTreeMap::new()),
            sent: Mutex::new(Vec::new()),
        }
    }
}

fn refused(code: &str) -> SellerMessageError {
    SellerMessageError::Refused {
        code: code.to_owned(),
    }
}

fn paid(receipt: &Receipt, amount: &Money) -> Value {
    json!({"status": "paid", "receipt": {
        "id": receipt.charge,
        "amount": {"amount": amount.amount, "currency": amount.currency.as_str()},
        "at": "2026-12-16T12:00:01Z",
    }})
}

#[async_trait]
impl SellerMessenger for &TaskSeller {
    async fn ask(
        &self,
        seller: &str,
        type_uri: &str,
        payload: Value,
    ) -> Result<Value, SellerMessageError> {
        assert_eq!(seller, SELLER, "sent to the seller the target names");
        self.sent
            .lock()
            .unwrap()
            .push((type_uri.to_owned(), payload.clone()));
        let task = type_uri
            .rsplit("/seller/")
            .next()
            .and_then(|rest| rest.split('/').next())
            .unwrap_or_default();
        let reference =
            |p: &Value| PaymentReference::new(p["reference"].as_str().unwrap()).unwrap();
        match task {
            "describe" => Ok(json!({
                "surfaceId": payload["surfaceId"],
                "name": "Weather reports",
                "price": {"kind": "fixed", "amount": {"amount": 1250, "currency": "USD"}},
                "paymentPoints": [{"pointId": "mpp:stripe:stripe", "label": "Card",
                    "credentialKinds": ["sharedPaymentToken"], "processor": "stripe"}],
            })),
            "quote" => {
                let surface = payload["surfaceId"].as_str().unwrap();
                let quote = self
                    .inner
                    .quote(surface, &reference(&payload))
                    .await
                    .map_err(|_| SellerMessageError::NotSent)?;
                self.quotes
                    .lock()
                    .unwrap()
                    .insert(quote.state.clone(), quote.clone());
                Ok(json!({
                    "quoteId": quote.state,
                    "amount": {"amount": quote.amount.amount, "currency": quote.amount.currency.as_str()},
                    "payee": quote.seller.provider_account,
                    "description": quote.description,
                    "expiresAt": quote.expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                }))
            }
            "pay" => {
                let quote = self
                    .quotes
                    .lock()
                    .unwrap()
                    .get(payload["quoteId"].as_str().unwrap())
                    .cloned()
                    .ok_or_else(|| refused("payments:sellerQuoteNotUsable"))?;
                let credential = Credential {
                    reference: CredentialRef("received".to_owned()),
                    kind: CredentialKind::SharedPaymentToken,
                    secret: CredentialSecret::new(
                        payload["credential"]["token"].as_str().unwrap().to_owned(),
                    ),
                    expires_at: quote.expires_at,
                };
                let outcome = self
                    .inner
                    .complete("shop", &quote, &credential, &reference(&payload))
                    .await
                    .map_err(|_| SellerMessageError::NotSent)?;
                match outcome {
                    CheckoutOutcome::Paid(receipt) => Ok(paid(&receipt, &quote.amount)),
                    CheckoutOutcome::Declined { reason } => {
                        Ok(json!({"status": "declined", "reason": reason}))
                    }
                    CheckoutOutcome::SellerReview => {
                        Ok(json!({"status": "held", "caseId": "case-1"}))
                    }
                    CheckoutOutcome::Unknown => Err(SellerMessageError::NoAnswer),
                    CheckoutOutcome::AlreadyUsed | CheckoutOutcome::QuoteExpired => {
                        Err(refused("payments:sellerQuoteNotUsable"))
                    }
                    _ => Err(refused("payments:sellerOutcomeUnconfirmed")),
                }
            }
            "status" => {
                let status = self
                    .inner
                    .status("shop", &reference(&payload))
                    .await
                    .map_err(|_| SellerMessageError::NotSent)?;
                Ok(match status {
                    SellerStatus::Paid(receipt) => {
                        paid(&receipt, &Money::new(1_250, Currency::new("USD").unwrap()))
                    }
                    SellerStatus::Failed { .. } => json!({"status": "declined"}),
                    SellerStatus::Held => json!({"status": "held"}),
                    _ => json!({"status": "quoted"}),
                })
            }
            other => panic!("not a seller task: {other}"),
        }
    }
}

impl CheckoutFaults for &TaskSeller {
    fn outage_next(&self) {
        self.inner.outage_next();
    }
    fn lose_next_answer(&self) {
        self.inner.lose_next_answer();
    }
}

#[tokio::test]
async fn a_trust_task_seller_passes_the_checkout_checks() {
    let rail = Arc::new(SimulatedRail::new());
    let seller = TaskSeller::new(&rail);
    let checkout = TrustTaskCheckout::new(&seller);
    let fixture = CheckoutFixture {
        target: TARGET.to_owned(),
        provider_reference: "pm_simulated".to_owned(),
        credential_expires_at: "2026-12-16T12:10:00Z".parse().unwrap(),
        reference_prefix: "tt".to_owned(),
    };
    assert_eq!(
        run(&checkout, rail.as_ref(), &&seller, &fixture).await,
        Ok(())
    );
}

#[tokio::test]
async fn a_quote_is_the_sellers_signed_terms() {
    let rail = Arc::new(SimulatedRail::new());
    let seller = TaskSeller::new(&rail);
    let checkout = TrustTaskCheckout::new(&seller);
    let reference = PaymentReference::new("order-1").unwrap();
    let quote = checkout.quote(TARGET, &reference).await.unwrap();
    assert_eq!(quote.seller.id, SELLER);
    assert_eq!(
        quote.seller.identity,
        SellerIdentity::Verified {
            did: SELLER.to_owned()
        }
    );
    assert_eq!(quote.seller.display_name, "Weather reports");
    assert_eq!(quote.seller.provider_account, "sim_profile_1");
    assert_eq!(
        quote.amount,
        Money::new(1_250, Currency::new("USD").unwrap())
    );
    // Described, then quoted under the payment's reference.
    let sent = seller.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 2);
    assert!(sent[0].0.ends_with("/seller/describe/0.1"), "{sent:?}");
    assert_eq!(sent[1].1["reference"], "order-1");
    assert_eq!(sent[1].1["pointId"], "mpp:stripe:stripe");
}

#[tokio::test]
async fn a_target_names_the_seller_surface_and_point() {
    let ok =
        Target::parse("did:web:pay.example?surface=shop&point=mpp:stripe:stripe&request=preq_1")
            .unwrap();
    assert_eq!(ok.seller, "did:web:pay.example");
    assert_eq!(ok.request.as_deref(), Some("preq_1"));
    for bad in [
        "https://pay.example/shop",
        "did:web:pay.example",
        "did:web:pay.example?surface=shop",
        "did:web:pay.example?surface=shop&point=p&surface=again",
        "did:web:pay.example?surface=shop&point=p&extra=1",
        "did:web:pay.example?surface=sh%6Fp&point=p",
        "did:web:pay.example#frag?surface=shop&point=p",
    ] {
        assert!(Target::parse(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn an_unclear_answer_after_the_credential_is_unknown_never_declined() {
    struct Silent;
    #[async_trait]
    impl SellerMessenger for Silent {
        async fn ask(&self, _: &str, _: &str, _: Value) -> Result<Value, SellerMessageError> {
            Err(SellerMessageError::NoAnswer)
        }
    }
    struct Unconfirmed;
    #[async_trait]
    impl SellerMessenger for Unconfirmed {
        async fn ask(&self, _: &str, _: &str, _: Value) -> Result<Value, SellerMessageError> {
            Err(refused("payments:sellerOutcomeUnconfirmed"))
        }
    }
    let quote = Quote {
        seller: Seller {
            id: SELLER.to_owned(),
            display_name: "x".to_owned(),
            identity: SellerIdentity::Verified {
                did: SELLER.to_owned(),
            },
            provider_account: "acct".to_owned(),
        },
        amount: Money::new(1, Currency::new("USD").unwrap()),
        description: String::new(),
        accepted: vec![CredentialKind::SharedPaymentToken],
        expires_at: now(),
        state: "q_1".to_owned(),
    };
    let credential = || Credential {
        reference: CredentialRef("c".to_owned()),
        kind: CredentialKind::SharedPaymentToken,
        secret: CredentialSecret::new("spt_x".to_owned()),
        expires_at: now(),
    };
    let reference = PaymentReference::new("order-1").unwrap();
    let silent = TrustTaskCheckout::new(Silent);
    assert_eq!(
        silent
            .complete(TARGET, &quote, &credential(), &reference)
            .await,
        Ok(CheckoutOutcome::Unknown)
    );
    let unconfirmed = TrustTaskCheckout::new(Unconfirmed);
    assert_eq!(
        unconfirmed
            .complete(TARGET, &quote, &credential(), &reference)
            .await,
        Ok(CheckoutOutcome::Unknown)
    );
}

#[tokio::test]
async fn a_seller_that_refuses_the_status_lookup_leaves_it_to_the_rail() {
    struct NoLookup;
    #[async_trait]
    impl SellerMessenger for NoLookup {
        async fn ask(&self, _: &str, _: &str, _: Value) -> Result<Value, SellerMessageError> {
            Err(refused("unsupportedType"))
        }
    }
    struct Unreachable;
    #[async_trait]
    impl SellerMessenger for Unreachable {
        async fn ask(&self, _: &str, _: &str, _: Value) -> Result<Value, SellerMessageError> {
            Err(SellerMessageError::NoAnswer)
        }
    }
    let reference = PaymentReference::new("order-1").unwrap();
    assert_eq!(
        TrustTaskCheckout::new(NoLookup)
            .status(TARGET, &reference)
            .await,
        Err(CheckoutError::NoStatusLookup)
    );
    assert_eq!(
        TrustTaskCheckout::new(Unreachable)
            .status(TARGET, &reference)
            .await,
        Err(CheckoutError::Unavailable)
    );
}
