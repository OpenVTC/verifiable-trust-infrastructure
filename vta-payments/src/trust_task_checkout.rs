//! A seller that speaks Trust Tasks: the `payments/seller/*` tasks
//! (`describe`, `quote`, `pay`, `status`), sent to the seller's DID.
//!
//! Decided 2026-12-16 for Agent Pay: the VTA and the seller exchange signed
//! Trust Task documents over the VTA's own messaging (TSP or DIDComm), so the
//! seller is known by the DID that signs its answers and no MCP or HTTP client
//! is needed. Carriage is the host's ([`SellerMessenger`]); this module builds
//! the requests from the generated types, reads the answers through them, and
//! maps them onto the checkout interface.
//!
//! A target names the seller and what is paid, as a DID URL:
//! `did:…?surface=<surfaceId>&point=<pointId>[&request=<requestId>]`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use vti_specs_payments::affinidi::payments::seller as wire;

use crate::checkout::{
    CheckoutDescriptor, CheckoutError, CheckoutOutcome, CheckoutProtocol, Quote, Receipt, Seller,
    SellerIdentity, SellerStatus,
};
use crate::guard;
use crate::model::{PaymentReference, RailId};
use crate::money::{Currency, Money};
use crate::rail::{Credential, CredentialKind};

/// The adapter's identifier.
pub const ID: &str = "org.openvtc.payments.checkout.trust-tasks";

/// Why a message to a seller has no answer to read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SellerMessageError {
    /// Nothing was sent: the seller could not be resolved or reached.
    #[error("the request was not sent")]
    NotSent,
    /// The request may have arrived and no answer came back.
    #[error("no answer")]
    NoAnswer,
    /// The seller answered with a refusal.
    #[error("refused: {code}")]
    Refused {
        /// The error code, as the seller sent it.
        code: String,
    },
}

/// How the host reaches a seller: one signed request, one answer.
///
/// The host signs the request as the VTA, sends it over the transport the
/// seller's DID document and its own have in common, and returns the
/// `#response` payload only when it is signed by `seller` itself. An answer it
/// cannot attribute to `seller` is [`SellerMessageError::NoAnswer`], never a
/// payload.
#[async_trait]
pub trait SellerMessenger: Send + Sync {
    /// Sends `payload` as a request of `type_uri` to `seller`.
    async fn ask(
        &self,
        seller: &str,
        type_uri: &str,
        payload: Value,
    ) -> Result<Value, SellerMessageError>;
}

/// What a target names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    seller: String,
    surface: String,
    point: String,
    request: Option<String>,
}

impl Target {
    fn parse(target: &str) -> Result<Self, CheckoutError> {
        let malformed = |why: &str| CheckoutError::Malformed(why.to_owned());
        let (did, query) = target
            .split_once('?')
            .ok_or_else(|| malformed("a seller target names a surface and a payment point"))?;
        if !did.starts_with("did:") || did.contains(['#', '/', '%']) {
            return Err(malformed("a seller target starts with the seller's DID"));
        }
        let (mut surface, mut point, mut request) = (None, None, None);
        for pair in query.split('&') {
            let (name, value) = pair
                .split_once('=')
                .ok_or_else(|| malformed("a seller target's query is name=value pairs"))?;
            if value.is_empty() || value.contains('%') {
                return Err(malformed("a seller target's value is empty or encoded"));
            }
            let slot = match name {
                "surface" => &mut surface,
                "point" => &mut point,
                "request" => &mut request,
                _ => return Err(malformed("a seller target names something unknown")),
            };
            if slot.replace(value.to_owned()).is_some() {
                return Err(malformed("a seller target names something twice"));
            }
        }
        Ok(Self {
            seller: did.to_owned(),
            surface: surface.ok_or_else(|| malformed("a seller target names no surface"))?,
            point: point.ok_or_else(|| malformed("a seller target names no payment point"))?,
            request,
        })
    }
}

/// Whether `target` is one this adapter reads.
pub fn is_target(target: &str) -> bool {
    target.starts_with("did:")
}

/// The Trust-Task checkout over a host's [`SellerMessenger`].
pub struct TrustTaskCheckout<M> {
    messenger: M,
}

impl<M: SellerMessenger> TrustTaskCheckout<M> {
    /// An adapter sending through `messenger`.
    pub fn new(messenger: M) -> Self {
        Self { messenger }
    }

    /// One request and its answer, both through their generated types.
    async fn ask<P, R>(&self, seller: &str, payload: Value) -> Result<R, SellerMessageError>
    where
        P: trust_tasks_rs::Payload + Serialize + DeserializeOwned,
        R: DeserializeOwned,
    {
        // Built only as the specification's own shape.
        let payload: P =
            serde_json::from_value(payload).map_err(|_| SellerMessageError::NotSent)?;
        let payload = serde_json::to_value(&payload).map_err(|_| SellerMessageError::NotSent)?;
        let answer = self
            .messenger
            .ask(seller, <P as trust_tasks_rs::Payload>::TYPE_URI, payload)
            .await?;
        // An answer that is not the specification's shape is no answer.
        serde_json::from_value(answer).map_err(|_| SellerMessageError::NoAnswer)
    }
}

/// A refusal before anything could charge: the seller's `unavailable` (its
/// rate limit, or a request it could not record) is "try later"; any other
/// refusal ends the payment with the seller's code, since asking again gets
/// the same answer (`sellerSurfaceNotFound` also says this VTA's DID is not
/// admitted to the surface, which only the seller's operator can change).
fn before_paying(what: &str) -> impl Fn(SellerMessageError) -> CheckoutError + '_ {
    move |error| match error {
        SellerMessageError::Refused { code } if code == "unavailable" => CheckoutError::Unavailable,
        SellerMessageError::Refused { code } => {
            CheckoutError::Unsupported(format!("the seller refused to {what}: {code}"))
        }
        _ => CheckoutError::Unavailable,
    }
}

fn reason(text: &str) -> String {
    guard::check_text(text).map_or_else(|_| "withheld".to_owned(), |()| text.to_owned())
}

fn money(value: &Value) -> Result<Money, CheckoutError> {
    let amount = value["amount"]
        .as_u64()
        .ok_or_else(|| CheckoutError::Malformed("an amount is not minor units".to_owned()))?;
    let currency = value["currency"]
        .as_str()
        .and_then(|c| Currency::new(c).ok())
        .ok_or_else(|| CheckoutError::Malformed("an unknown currency".to_owned()))?;
    Ok(Money::new(amount, currency))
}

fn receipt(answer: &Value) -> Option<Receipt> {
    let receipt = answer.get("receipt")?;
    Some(Receipt {
        charge: receipt["id"].as_str()?.to_owned(),
        // The seller's signed answer is the evidence.
        document: answer.to_string(),
        verified: true,
    })
}

#[async_trait]
impl<M: SellerMessenger> CheckoutProtocol for TrustTaskCheckout<M> {
    fn describe(&self) -> CheckoutDescriptor {
        CheckoutDescriptor {
            id: RailId::new(ID).expect("a valid identifier"),
            version: "0.1".to_owned(),
            verifies_seller: true,
            has_status_lookup: true,
        }
    }

    async fn quote(
        &self,
        target: &str,
        reference: &PaymentReference,
    ) -> Result<Quote, CheckoutError> {
        let target = Target::parse(target)?;
        let described: Value = self
            .ask::<wire::describe::v0_1::Payload, wire::describe::v0_1::Response>(
                &target.seller,
                json!({"surfaceId": target.surface}),
            )
            .await
            .map_err(before_paying("describe the surface"))
            .and_then(|r| serde_json::to_value(r).map_err(|_| CheckoutError::Unavailable))?;
        let point = described["paymentPoints"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p["pointId"] == target.point.as_str())
            .ok_or_else(|| CheckoutError::Unsupported("no such payment point".to_owned()))?;
        let takes_token = point["credentialKinds"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|k| k == "sharedPaymentToken"));
        if !takes_token {
            return Err(CheckoutError::Unsupported(
                "the payment point takes no credential this VTA issues".to_owned(),
            ));
        }
        let mut ask = json!({
            "surfaceId": target.surface,
            "pointId": target.point,
            "reference": reference.as_str(),
        });
        if let Some(request) = &target.request {
            ask["requestId"] = json!(request);
        }
        let quoted: Value = self
            .ask::<wire::quote::v0_1::Payload, wire::quote::v0_1::Response>(&target.seller, ask)
            .await
            .map_err(before_paying("quote"))
            .and_then(|r| serde_json::to_value(r).map_err(|_| CheckoutError::Unavailable))?;
        let expires_at: DateTime<Utc> =
            quoted["expiresAt"]
                .as_str()
                .and_then(|t| t.parse().ok())
                .ok_or_else(|| CheckoutError::Malformed("a quote with no expiry".to_owned()))?;
        let text = |value: &Value| value.as_str().map(reason).unwrap_or_default();
        Ok(Quote {
            seller: Seller {
                id: target.seller.clone(),
                display_name: text(&described["name"]),
                // Signed by the DID the VTA addressed: the messenger's contract.
                identity: SellerIdentity::Verified {
                    did: target.seller.clone(),
                },
                provider_account: text(&quoted["payee"]),
            },
            amount: money(&quoted["amount"])?,
            description: text(&quoted["description"]),
            accepted: vec![CredentialKind::SharedPaymentToken],
            expires_at,
            state: text(&quoted["quoteId"]),
        })
    }

    async fn complete(
        &self,
        target: &str,
        quote: &Quote,
        credential: &Credential,
        reference: &PaymentReference,
    ) -> Result<CheckoutOutcome, CheckoutError> {
        let target = Target::parse(target)?;
        if credential.kind != CredentialKind::SharedPaymentToken {
            return Err(CheckoutError::Unsupported(
                "the seller takes a shared payment token".to_owned(),
            ));
        }
        let payload = json!({
            "quoteId": quote.state,
            "reference": reference.as_str(),
            "credential": {"kind": "sharedPaymentToken", "token": credential.secret.expose()},
        });
        let answer = self
            .ask::<wire::pay::v0_1::Payload, wire::pay::v0_1::Response>(&target.seller, payload)
            .await;
        // From here on the credential may have arrived: anything unclear is
        // `Unknown`, never a decline, so no second credential is sent.
        let answer = match answer {
            Ok(answer) => serde_json::to_value(answer).unwrap_or(Value::Null),
            Err(SellerMessageError::NotSent) => return Err(CheckoutError::Unavailable),
            Err(SellerMessageError::NoAnswer) => return Ok(CheckoutOutcome::Unknown),
            Err(SellerMessageError::Refused { code }) => {
                return Ok(match code.as_str() {
                    "payments:sellerQuoteNotUsable" => CheckoutOutcome::AlreadyUsed,
                    "payments:sellerCredentialRefused" => CheckoutOutcome::Declined {
                        reason: "the seller does not take this credential".to_owned(),
                    },
                    _ => CheckoutOutcome::Unknown,
                });
            }
        };
        Ok(match answer["status"].as_str() {
            Some("paid") => match receipt(&answer) {
                Some(receipt) => CheckoutOutcome::Paid(receipt),
                None => CheckoutOutcome::Unknown,
            },
            Some("declined") => CheckoutOutcome::Declined {
                reason: answer["reason"]
                    .as_str()
                    .map_or_else(|| "declined".to_owned(), reason),
            },
            Some("held") => CheckoutOutcome::SellerReview,
            _ => CheckoutOutcome::Unknown,
        })
    }

    async fn status(
        &self,
        target: &str,
        reference: &PaymentReference,
    ) -> Result<SellerStatus, CheckoutError> {
        let target = Target::parse(target)?;
        let answer = self
            .ask::<wire::status::v0_1::Payload, wire::status::v0_1::Response>(
                &target.seller,
                json!({"surfaceId": target.surface, "reference": reference.as_str()}),
            )
            .await;
        let answer = match answer {
            Ok(answer) => serde_json::to_value(answer).unwrap_or(Value::Null),
            Err(SellerMessageError::Refused { code })
                if code == "payments:sellerSurfaceNotFound" =>
            {
                return Ok(SellerStatus::NotSeen);
            }
            // Rate limited: ask again later, never "cannot say".
            Err(SellerMessageError::Refused { code }) if code == "unavailable" => {
                return Err(CheckoutError::Unavailable);
            }
            // Any other refusal is an answer that the seller cannot say (a
            // seller without the lookup yet): the rail decides. Only a seller
            // not reached is asked again later.
            Err(SellerMessageError::Refused { .. }) => return Err(CheckoutError::NoStatusLookup),
            Err(_) => return Err(CheckoutError::Unavailable),
        };
        Ok(match answer["status"].as_str() {
            Some("paid") => match receipt(&answer) {
                Some(receipt) => SellerStatus::Paid(receipt),
                None => SellerStatus::Held,
            },
            Some("quoted") => SellerStatus::NotSeen,
            Some("declined") => SellerStatus::Failed {
                reason: "declined".to_owned(),
            },
            Some("expired") => SellerStatus::Failed {
                reason: "the quote expired unpaid".to_owned(),
            },
            // `held` and `unconfirmed`: not decided, so not ended.
            _ => SellerStatus::Held,
        })
    }
}

/// Chooses the checkout by target: a seller's DID goes to the Trust-Task
/// checkout, anything else to `other` (MPP over HTTPS).
pub struct ByTarget {
    trust_tasks: std::sync::Arc<dyn CheckoutProtocol>,
    other: std::sync::Arc<dyn CheckoutProtocol>,
}

impl ByTarget {
    /// A router over the two.
    pub fn new(
        trust_tasks: std::sync::Arc<dyn CheckoutProtocol>,
        other: std::sync::Arc<dyn CheckoutProtocol>,
    ) -> Self {
        Self { trust_tasks, other }
    }

    fn pick(&self, target: &str) -> &dyn CheckoutProtocol {
        if is_target(target) {
            self.trust_tasks.as_ref()
        } else {
            self.other.as_ref()
        }
    }
}

#[async_trait]
impl CheckoutProtocol for ByTarget {
    /// Either may verify sellers and answer a status lookup; one that cannot
    /// answers `NoStatusLookup`, which the engine reads as no answer.
    fn describe(&self) -> CheckoutDescriptor {
        let (a, b) = (self.trust_tasks.describe(), self.other.describe());
        CheckoutDescriptor {
            id: a.id,
            version: format!("{}+{}", a.version, b.version),
            verifies_seller: a.verifies_seller || b.verifies_seller,
            has_status_lookup: a.has_status_lookup || b.has_status_lookup,
        }
    }

    async fn quote(
        &self,
        target: &str,
        reference: &PaymentReference,
    ) -> Result<Quote, CheckoutError> {
        self.pick(target).quote(target, reference).await
    }

    async fn complete(
        &self,
        target: &str,
        quote: &Quote,
        credential: &Credential,
        reference: &PaymentReference,
    ) -> Result<CheckoutOutcome, CheckoutError> {
        self.pick(target)
            .complete(target, quote, credential, reference)
            .await
    }

    async fn status(
        &self,
        target: &str,
        reference: &PaymentReference,
    ) -> Result<SellerStatus, CheckoutError> {
        self.pick(target).status(target, reference).await
    }

    fn take_delivery(&self, reference: &PaymentReference) -> Option<crate::checkout::Delivery> {
        self.other
            .take_delivery(reference)
            .or_else(|| self.trust_tasks.take_delivery(reference))
    }
}

#[cfg(test)]
#[path = "trust_task_checkout_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "seller_test_kit_tests.rs"]
mod seller_test_kit_tests;
