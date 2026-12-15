//! Paying a seller over MPP: the [`CheckoutProtocol`] for card charges.
//!
//! [`MppCheckout`] fetches the seller's 402, turns its `stripe` `charge`
//! challenge into a [`Quote`], and on completion sends the credential and
//! reads the answer. The wire is [`crate::mpp`]; the network is an
//! [`HttpFetch`].
//!
//! What plain MPP does not give, and how that is handled:
//!
//! - **No signed seller identity.** Every quote is unverified, so the engine
//!   refuses it unless unverified sellers are allowed.
//! - **No status lookup.** When an answer is lost, the provider is the only
//!   witness: the engine asks the rail whether the token was used.
//! - **The paid resource arrives once.** The seller's answer to the paid
//!   request is the thing bought. It is kept for [`MppCheckout::take_delivery`]
//!   and is lost if the process stops first; the payment is still recorded.
//!
//! A seller gateway that signs its identity and answers a status lookup lifts
//! the first two (payments-tasks.md, S4).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::checkout::{
    CheckoutDescriptor, CheckoutError, CheckoutOutcome, CheckoutProtocol, Quote, Receipt,
    SellerStatus,
};
use crate::http::{HttpError, HttpFetch, HttpRequest, HttpResponse};
use crate::model::{PaymentReference, RailId};
use crate::mpp::{self, Challenge, MppError, MppReceipt, Problem, StripeCharge};
use crate::rail::{Credential, CredentialKind};

/// The adapter's identifier.
pub const MPP_CHECKOUT_ID: &str = "org.openvtc.payments.mpp";
/// The drafts it is written against.
pub const MPP_VERSION: &str = "draft-httpauth-payment-01+draft-stripe-charge-00";
/// The most deliveries kept waiting to be taken.
const MAX_DELIVERIES: usize = 64;

/// What the seller served for a paid request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The body's media type, as the seller named it.
    pub content_type: Option<String>,
    /// The body.
    pub body: Vec<u8>,
}

/// The MPP checkout protocol, for `method="stripe"`, `intent="charge"`.
pub struct MppCheckout<H, C> {
    http: H,
    clock: C,
    livemode: bool,
    deliveries: Mutex<BTreeMap<PaymentReference, Delivery>>,
}

impl<H, C> MppCheckout<H, C>
where
    H: HttpFetch,
    C: Fn() -> DateTime<Utc> + Send + Sync,
{
    /// An adapter over `http`. `clock` dates a challenge that names no
    /// expiry; `livemode` is the mode the card rail runs in, and a challenge
    /// for the other mode is refused.
    pub fn new(http: H, clock: C, livemode: bool) -> Self {
        Self {
            http,
            clock,
            livemode,
            deliveries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Takes what the seller served for a paid request. Once.
    pub fn take_delivery(&self, reference: &PaymentReference) -> Option<Delivery> {
        self.deliveries().remove(reference)
    }

    // Never held across an await.
    fn deliveries(&self) -> MutexGuard<'_, BTreeMap<PaymentReference, Delivery>> {
        self.deliveries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, reference: &PaymentReference, response: &HttpResponse) {
        let mut deliveries = self.deliveries();
        if deliveries.len() >= MAX_DELIVERIES {
            // Oldest by reference order is as good as any: a delivery nobody
            // took is already lost to its caller.
            deliveries.pop_first();
        }
        deliveries.insert(
            reference.clone(),
            Delivery {
                content_type: response
                    .header_values("content-type")
                    .next()
                    .map(str::to_owned),
                body: response.body.clone(),
            },
        );
    }

    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, CheckoutError> {
        self.http.send(request).await.map_err(|error| match error {
            HttpError::NoAnswer => CheckoutError::Unavailable,
            HttpError::Refused => CheckoutError::Unsupported("the address is not allowed".into()),
            _ => CheckoutError::Malformed("the answer was too large".into()),
        })
    }
}

/// A target must be `https`, with no credentials in it.
fn check_target(target: &str) -> Result<(), CheckoutError> {
    let rest = target
        .strip_prefix("https://")
        .ok_or_else(|| CheckoutError::Unsupported("only https is paid over".into()))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(CheckoutError::Malformed("not an address".into()));
    }
    Ok(())
}

fn request(target: &str, headers: Vec<(String, String)>) -> HttpRequest {
    HttpRequest {
        method: "GET",
        url: target.to_owned(),
        headers,
        body: Vec::new(),
    }
}

/// The problem a 4xx answer names, from its `application/problem+json` body.
fn problem_of(response: &HttpResponse) -> (Problem, String) {
    let Ok(serde_json::Value::Object(body)) = serde_json::from_slice(&response.body) else {
        return (Problem::Other, String::new());
    };
    let text = |name: &str| body.get(name).and_then(|value| value.as_str());
    let problem = text("type").map_or(Problem::Other, Problem::from_type);
    let title = text("title").or(text("detail")).unwrap_or_default();
    // A seller's text, bounded before anything keeps it.
    (problem, title.chars().take(200).collect())
}

#[async_trait]
impl<H, C> CheckoutProtocol for MppCheckout<H, C>
where
    H: HttpFetch,
    C: Fn() -> DateTime<Utc> + Send + Sync,
{
    fn describe(&self) -> CheckoutDescriptor {
        CheckoutDescriptor {
            // Cannot be reached: the literal is a valid identifier.
            id: RailId::new(MPP_CHECKOUT_ID).unwrap_or_else(|_| unreachable!()),
            version: MPP_VERSION.to_owned(),
            verifies_seller: false,
            has_status_lookup: false,
        }
    }

    async fn quote(
        &self,
        target: &str,
        _reference: &PaymentReference,
    ) -> Result<Quote, CheckoutError> {
        check_target(target)?;
        let response = self.send(request(target, Vec::new())).await?;
        match response.status {
            402 => {}
            500..=599 => return Err(CheckoutError::Unavailable),
            200..=299 => {
                return Err(CheckoutError::Malformed(
                    "the seller asked for no payment".into(),
                ));
            }
            status => {
                return Err(CheckoutError::Malformed(format!(
                    "the seller answered {status}"
                )));
            }
        }
        let received = (self.clock)();
        // One header line per challenge; take the first that is a card
        // charge this adapter can pay, and say why if none is.
        let mut refusal = MppError::NotPayment;
        for header in response.header_values("www-authenticate") {
            let read = Challenge::parse(header).and_then(|challenge| {
                if challenge.digest.is_some() {
                    // A digest binds a request body, and this adapter sends
                    // none.
                    return Err(MppError::Invalid("digest"));
                }
                let charge = StripeCharge::read(&challenge, self.livemode)?;
                charge.quote(&challenge, received)
            });
            match read {
                Ok(quote) => return Ok(quote),
                Err(MppError::NotPayment) => {}
                Err(error) => refusal = error,
            }
        }
        Err(match refusal {
            MppError::NotPayment => CheckoutError::Malformed("no Payment challenge".into()),
            MppError::UnsupportedMethod | MppError::NoCardAccepted | MppError::WrongMode => {
                CheckoutError::Unsupported(refusal.to_string())
            }
            other => CheckoutError::Malformed(other.to_string()),
        })
    }

    async fn complete(
        &self,
        target: &str,
        quote: &Quote,
        credential: &Credential,
        reference: &PaymentReference,
    ) -> Result<CheckoutOutcome, CheckoutError> {
        check_target(target)?;
        if credential.kind != CredentialKind::SharedPaymentToken {
            return Err(CheckoutError::Unsupported(
                "only a shared payment token pays a card charge".into(),
            ));
        }
        let challenge = mpp::challenge_of(quote)
            .map_err(|error| CheckoutError::Malformed(error.to_string()))?;
        let (field, value) = mpp::credential(
            &challenge,
            credential.secret.expose(),
            Some(reference.as_str()),
        )
        .map_err(|error| CheckoutError::Malformed(error.to_string()))?;
        let response = self
            .send(request(target, vec![(field.to_owned(), value)]))
            .await?;

        Ok(match response.status {
            200..=299 => {
                // The seller served the resource: the payment verified.
                self.keep(reference, &response);
                let receipt = response
                    .header_values("payment-receipt")
                    .next()
                    .and_then(|header| MppReceipt::parse(header).ok())
                    // A receipt for another payment is no receipt for this
                    // one.
                    .filter(|receipt| {
                        receipt
                            .external_id
                            .as_deref()
                            .is_none_or(|id| id == reference.as_str())
                    });
                match receipt {
                    Some(receipt) => CheckoutOutcome::Paid(Receipt {
                        charge: receipt.reference.clone(),
                        document: serde_json::json!({
                            "method": "stripe",
                            "reference": receipt.reference,
                            "timestamp": receipt.timestamp.to_rfc3339(),
                        })
                        .to_string(),
                        // An MPP receipt is not signed.
                        verified: false,
                    }),
                    // Served without a receipt that reads: the provider says
                    // what was charged.
                    None => CheckoutOutcome::Unknown,
                }
            }
            402 => {
                let (problem, title) = problem_of(&response);
                match problem {
                    Problem::PaymentExpired => CheckoutOutcome::QuoteExpired,
                    // Unknown, expired or already used: it may be this
                    // payment's own earlier attempt.
                    Problem::InvalidChallenge => CheckoutOutcome::AlreadyUsed,
                    Problem::MalformedCredential => {
                        return Err(CheckoutError::Malformed(
                            "the seller could not read the credential".into(),
                        ));
                    }
                    _ => CheckoutOutcome::Declined {
                        reason: if title.is_empty() {
                            "the seller did not accept the payment".to_owned()
                        } else {
                            title
                        },
                    },
                }
            }
            // Valid payment, refused by the seller's policy: whether it
            // settled is not said, so the provider is asked.
            403 => CheckoutOutcome::Unknown,
            500..=599 => return Err(CheckoutError::Unavailable),
            status => {
                return Err(CheckoutError::Malformed(format!(
                    "the seller answered {status}"
                )));
            }
        })
    }

    async fn status(
        &self,
        _target: &str,
        _reference: &PaymentReference,
    ) -> Result<SellerStatus, CheckoutError> {
        Err(CheckoutError::NoStatusLookup)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkout::SellerIdentity;
    use crate::money::{Currency, Money};
    use crate::rail::{CredentialRef, CredentialSecret};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::collections::VecDeque;

    const TARGET: &str = "https://seller.example/forecast";

    #[derive(Default)]
    struct Script {
        answers: Mutex<VecDeque<Result<HttpResponse, HttpError>>>,
        sent: Mutex<Vec<HttpRequest>>,
    }

    #[async_trait]
    impl HttpFetch for &Script {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
            self.sent.lock().unwrap().push(request);
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(HttpError::NoAnswer))
        }
    }

    impl Script {
        fn answer(&self, status: u16, headers: &[(&str, &str)], body: &str) {
            self.answers.lock().unwrap().push_back(Ok(HttpResponse {
                status,
                headers: headers
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
                body: body.as_bytes().to_vec(),
            }));
        }
    }

    fn now() -> DateTime<Utc> {
        "2026-12-16T12:00:00Z".parse().unwrap()
    }

    fn checkout(script: &Script) -> MppCheckout<&Script, fn() -> DateTime<Utc>> {
        MppCheckout::new(script, now, true)
    }

    fn encode(json: serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(json.to_string())
    }

    fn challenge(extra: &str) -> String {
        let request = encode(serde_json::json!({
            "amount": "1250", "currency": "usd", "description": "one forecast",
            "methodDetails": {"networkId": "profile_1", "paymentMethodTypes": ["card"]}
        }));
        format!(
            "Payment id=\"ch_1\", realm=\"seller.example\", method=\"stripe\", intent=\"charge\", \
             expires=\"2026-12-16T12:05:00Z\", request=\"{request}\"{extra}"
        )
    }

    fn reference() -> PaymentReference {
        PaymentReference::new("order-1").unwrap()
    }

    fn token() -> Credential {
        Credential {
            reference: CredentialRef("spt_ref_1".to_owned()),
            kind: CredentialKind::SharedPaymentToken,
            secret: CredentialSecret::new("spt_secret_1".to_owned()),
            expires_at: "2026-12-16T12:10:00Z".parse().unwrap(),
        }
    }

    async fn quoted(script: &Script) -> Quote {
        script.answer(402, &[("WWW-Authenticate", &challenge(""))], "");
        checkout(script).quote(TARGET, &reference()).await.unwrap()
    }

    fn receipt(external_id: &str) -> String {
        encode(serde_json::json!({
            "method": "stripe", "reference": "pi_1", "status": "success",
            "timestamp": "2026-12-16T12:01:00Z", "externalId": external_id
        }))
    }

    #[tokio::test]
    async fn a_402_with_a_card_charge_challenge_becomes_an_unverified_quote() {
        let script = Script::default();
        let quote = quoted(&script).await;
        assert_eq!(
            quote.amount,
            Money::new(1_250, Currency::new("USD").unwrap())
        );
        assert_eq!(quote.seller.provider_account, "profile_1");
        assert_eq!(quote.seller.identity, SellerIdentity::Unverified);
        assert_eq!(
            quote.expires_at,
            "2026-12-16T12:05:00Z".parse::<DateTime<Utc>>().unwrap()
        );
        // The first request carried no credential.
        assert!(script.sent.lock().unwrap()[0].headers.is_empty());
    }

    #[tokio::test]
    async fn among_several_challenges_the_card_charge_is_taken() {
        let script = Script::default();
        let other =
            "Payment id=\"t\", realm=\"r\", method=\"tempo\", intent=\"charge\", request=\"e30\"";
        script.answer(
            402,
            &[
                ("www-authenticate", "Bearer realm=\"x\""),
                ("www-authenticate", other),
                ("www-authenticate", &challenge("")),
            ],
            "",
        );
        assert!(checkout(&script).quote(TARGET, &reference()).await.is_ok());

        // With no card charge among them, the refusal says so.
        script.answer(402, &[("www-authenticate", other)], "");
        assert!(matches!(
            checkout(&script).quote(TARGET, &reference()).await,
            Err(CheckoutError::Unsupported(_))
        ));
    }

    #[tokio::test]
    async fn a_target_that_is_not_plain_https_is_never_fetched() {
        let script = Script::default();
        for target in [
            "http://seller.example/x",
            "ftp://seller.example",
            "seller.example",
        ] {
            assert!(matches!(
                checkout(&script).quote(target, &reference()).await,
                Err(CheckoutError::Unsupported(_))
            ));
        }
        for target in ["https://", "https://user:pw@seller.example/x"] {
            assert!(matches!(
                checkout(&script).quote(target, &reference()).await,
                Err(CheckoutError::Malformed(_))
            ));
        }
        assert!(script.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn answers_that_are_not_a_payable_402_are_refused() {
        let script = Script::default();
        script.answer(200, &[], "free");
        script.answer(503, &[], "");
        script.answer(404, &[], "");
        script.answer(402, &[], "");
        script.answer(
            402,
            &[(
                "www-authenticate",
                &challenge(", digest=\"sha-256=:abc=:\""),
            )],
            "",
        );
        let checkout = checkout(&script);
        let reference = reference();
        assert!(matches!(
            checkout.quote(TARGET, &reference).await,
            Err(CheckoutError::Malformed(_))
        ));
        assert!(matches!(
            checkout.quote(TARGET, &reference).await,
            Err(CheckoutError::Unavailable)
        ));
        assert!(matches!(
            checkout.quote(TARGET, &reference).await,
            Err(CheckoutError::Malformed(_))
        ));
        assert!(matches!(
            checkout.quote(TARGET, &reference).await,
            Err(CheckoutError::Malformed(_))
        ));
        // A digest binds a body this adapter does not send.
        assert!(matches!(
            checkout.quote(TARGET, &reference).await,
            Err(CheckoutError::Malformed(_))
        ));
        // And no answer at all is an outage.
        assert!(matches!(
            checkout.quote(TARGET, &reference).await,
            Err(CheckoutError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn the_credential_is_sent_once_and_a_receipt_makes_it_paid() {
        let script = Script::default();
        let quote = quoted(&script).await;
        script.answer(
            200,
            &[
                ("Payment-Receipt", &receipt("order-1")),
                ("Content-Type", "text/plain"),
            ],
            "sunny",
        );
        let checkout = checkout(&script);
        let outcome = checkout
            .complete(TARGET, &quote, &token(), &reference())
            .await
            .unwrap();
        let CheckoutOutcome::Paid(paid) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(paid.charge, "pi_1");
        assert!(!paid.verified);

        // What was sent: the challenge echoed, the token, the reference.
        let sent = script.sent.lock().unwrap();
        let (field, value) = &sent[1].headers[0];
        assert_eq!(field, "Authorization");
        let body: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(value.strip_prefix("Payment ").unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["challenge"]["id"], "ch_1");
        assert_eq!(body["payload"]["spt"], "spt_secret_1");
        assert_eq!(body["payload"]["externalId"], "order-1");

        // The resource is handed over once.
        let delivery = checkout.take_delivery(&reference()).unwrap();
        assert_eq!(delivery.body, b"sunny");
        assert_eq!(delivery.content_type.as_deref(), Some("text/plain"));
        assert_eq!(checkout.take_delivery(&reference()), None);
    }

    #[tokio::test]
    async fn a_served_answer_with_no_receipt_for_this_payment_is_unknown() {
        let script = Script::default();
        let quote = quoted(&script).await;
        let checkout = checkout(&script);
        script.answer(200, &[], "sunny");
        script.answer(
            200,
            &[("payment-receipt", &receipt("someone-else"))],
            "sunny",
        );
        script.answer(200, &[("payment-receipt", "not a receipt")], "sunny");
        for _ in 0..3 {
            assert_eq!(
                checkout
                    .complete(TARGET, &quote, &token(), &reference())
                    .await
                    .unwrap(),
                CheckoutOutcome::Unknown
            );
        }
        // The resource was served all the same.
        assert!(checkout.take_delivery(&reference()).is_some());
    }

    fn problem(kind: &str) -> String {
        serde_json::json!({
            "type": format!("https://paymentauth.org/problems/{kind}"),
            "title": "the seller's words"
        })
        .to_string()
    }

    #[tokio::test]
    async fn a_refusal_is_read_from_the_problem_type() {
        let script = Script::default();
        let quote = quoted(&script).await;
        let checkout = checkout(&script);
        let (token, reference) = (token(), reference());
        let complete = || checkout.complete(TARGET, &quote, &token, &reference);

        script.answer(402, &[], &problem("payment-expired"));
        assert_eq!(complete().await.unwrap(), CheckoutOutcome::QuoteExpired);
        script.answer(402, &[], &problem("invalid-challenge"));
        assert_eq!(complete().await.unwrap(), CheckoutOutcome::AlreadyUsed);
        script.answer(402, &[], &problem("verification-failed"));
        assert_eq!(
            complete().await.unwrap(),
            CheckoutOutcome::Declined {
                reason: "the seller's words".to_owned()
            }
        );
        script.answer(402, &[], "");
        assert!(matches!(
            complete().await.unwrap(),
            CheckoutOutcome::Declined { .. }
        ));
        script.answer(402, &[], &problem("malformed-credential"));
        assert!(matches!(complete().await, Err(CheckoutError::Malformed(_))));
        // Refused by policy after a valid payment: whether it settled is not
        // said.
        script.answer(403, &[], "");
        assert_eq!(complete().await.unwrap(), CheckoutOutcome::Unknown);
        script.answer(502, &[], "");
        assert!(matches!(complete().await, Err(CheckoutError::Unavailable)));
        // No delivery was kept for any of them.
        assert_eq!(checkout.take_delivery(&reference), None);
    }

    #[tokio::test]
    async fn only_a_shared_payment_token_is_sent() {
        let script = Script::default();
        let quote = quoted(&script).await;
        let mut other = token();
        other.kind = CredentialKind::NetworkToken;
        assert!(matches!(
            checkout(&script)
                .complete(TARGET, &quote, &other, &reference())
                .await,
            Err(CheckoutError::Unsupported(_))
        ));
        // Nothing but the quote's own request left.
        assert_eq!(script.sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn there_is_no_status_lookup() {
        let script = Script::default();
        let checkout = checkout(&script);
        assert!(!checkout.describe().has_status_lookup);
        assert!(!checkout.describe().verifies_seller);
        assert!(matches!(
            checkout.status(TARGET, &reference()).await,
            Err(CheckoutError::NoStatusLookup)
        ));
    }
}
