//! The checkout-protocol interface: how the VTA reads a seller's request and
//! completes it.
//!
//! A checkout protocol is not a rail. It says what a seller is asking for and
//! where a credential goes; a rail mints the credential. MPP, UCP, ACP and
//! x402 are each one implementation (payments.md §3, §8).
//!
//! The VTA makes these calls itself. What the owner approves and what the
//! ledger holds come from a [`Quote`] the adapter fetched and verified,
//! never from text an agent supplied.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

use crate::model::PaymentReference;
use crate::money::Money;
use crate::rail::{Credential, CredentialKind};

/// A checkout protocol's description of itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckoutDescriptor {
    /// The adapter's identifier, in reverse-domain form.
    pub id: crate::model::RailId,
    /// The protocol version the adapter is pinned to.
    pub version: String,
    /// Whether a seller's identity is signed and checked. Where it is not,
    /// every quote is [`SellerIdentity::Unverified`] and policy decides
    /// whether such a seller may be paid at all.
    pub verifies_seller: bool,
    /// Whether the seller can be asked what happened to a payment.
    pub has_status_lookup: bool,
}

/// How far a seller's identity was checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
#[non_exhaustive]
pub enum SellerIdentity {
    /// The request was signed by this DID and the signature held.
    Verified {
        /// The signer.
        did: String,
    },
    /// Nothing but the address it was fetched from vouches for it.
    Unverified,
}

/// A seller, as the adapter read it from the seller's own request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Seller {
    /// A stable identifier for allow-lists and history.
    pub id: String,
    /// The name to show the owner.
    pub display_name: String,
    /// How far the identity was checked.
    pub identity: SellerIdentity,
    /// The seller in the rail provider's own terms: what a credential is
    /// minted for. A credential bound to it can pay nobody else.
    pub provider_account: String,
}

/// What a seller is asking for, fetched and checked by the VTA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Quote {
    /// Who is asking.
    pub seller: Seller,
    /// How much.
    pub amount: Money,
    /// What it is for, in the seller's words. Untrusted text: shown as such,
    /// never acted on.
    pub description: String,
    /// The kinds of credential the seller takes.
    pub accepted: Vec<CredentialKind>,
    /// When the request lapses.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
    /// The protocol's own state, echoed back unchanged on completion.
    pub state: String,
}

impl Quote {
    /// Whether `fresh` asks for the same thing from the same seller.
    ///
    /// When an approval outlasts a quote, the VTA fetches a fresh one. It may
    /// be paid without asking the owner again only if this holds; anything
    /// else goes back to the owner (payments.md §8).
    pub fn same_terms(&self, fresh: &Quote) -> bool {
        self.seller.id == fresh.seller.id
            && self.seller.identity == fresh.seller.identity
            && self.seller.provider_account == fresh.seller.provider_account
            && self.amount == fresh.amount
    }

    /// Whether the request has lapsed at `now`.
    pub fn is_expired(&self, now: SystemTime) -> bool {
        self.expires_at <= now
    }
}

/// A seller's acknowledgement of a payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    /// The seller's or the rail's reference for the charge.
    pub charge: String,
    /// The receipt as the seller sent it, kept as evidence.
    pub document: String,
    /// Whether the receipt was signed and the signature held against the
    /// seller's identity.
    pub verified: bool,
}

/// What a seller made of a payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum CheckoutOutcome {
    /// Paid.
    Paid(Receipt),
    /// Refused. The reason has been through [`crate::guard`].
    Declined {
        /// The seller's reason.
        reason: String,
    },
    /// The owner must act (a bank's own check) at this address.
    NeedsOwner {
        /// Where the owner's device goes.
        url: String,
    },
    /// The seller is holding the payment for its own review. Nothing the
    /// owner can do; ask again later.
    SellerReview,
    /// The request lapsed before the credential arrived. Nothing was
    /// charged.
    QuoteExpired,
    /// The seller says this request was already paid. That may be this
    /// payment's own earlier attempt: the caller asks for the status before
    /// concluding anything.
    AlreadyUsed,
    /// The credential was sent and no answer came back. The caller asks for
    /// the status, and never sends another credential meanwhile.
    Unknown,
}

/// What a seller says became of a payment, when asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum SellerStatus {
    /// It has no record of the payment.
    NotSeen,
    /// Paid.
    Paid(Receipt),
    /// Refused.
    Failed {
        /// The seller's reason.
        reason: String,
    },
    /// Held for the seller's review.
    Held,
    /// Paid and since returned.
    Refunded,
    /// Paid and since contested.
    Disputed,
}

/// A checkout could not be read or completed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CheckoutError {
    /// The seller could not be reached. Nothing was sent that could charge.
    #[error("the seller is unavailable")]
    Unavailable,
    /// The seller's request is not this protocol, or is malformed.
    #[error("not a request this protocol understands: {0}")]
    Malformed(String),
    /// The request carried a signature that did not hold. Never downgraded
    /// to an unverified seller.
    #[error("the seller's signature did not verify")]
    BadSignature,
    /// The seller asks for something this adapter does not do.
    #[error("the seller asks for something unsupported: {0}")]
    Unsupported(String),
    /// The seller offers no status lookup.
    #[error("the seller cannot be asked for a status")]
    NoStatusLookup,
}

/// How the VTA reads a seller's request and completes it.
#[async_trait]
pub trait CheckoutProtocol: Send + Sync {
    /// What this protocol adapter is and can do.
    fn describe(&self) -> CheckoutDescriptor;

    /// Fetches what the seller at `target` asks for, and checks it.
    ///
    /// `reference` is sent to the seller as the idempotency key, so a repeat
    /// is the same request there too.
    async fn quote(
        &self,
        target: &str,
        reference: &PaymentReference,
    ) -> Result<Quote, CheckoutError>;

    /// Sends a credential for a quote. The one place a credential's secret
    /// leaves the VTA.
    async fn complete(
        &self,
        target: &str,
        quote: &Quote,
        credential: &Credential,
        reference: &PaymentReference,
    ) -> Result<CheckoutOutcome, CheckoutError>;

    /// Asks the seller what became of a payment.
    async fn status(
        &self,
        target: &str,
        reference: &PaymentReference,
    ) -> Result<SellerStatus, CheckoutError>;

    /// Takes what the seller served for a paid request, where the protocol
    /// returns the thing bought with the payment. Once; `None` for a protocol
    /// that delivers some other way.
    fn take_delivery(&self, _reference: &PaymentReference) -> Option<Delivery> {
        None
    }
}

/// What a seller served for a paid request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The body's media type, as the seller named it.
    pub content_type: Option<String>,
    /// The body.
    pub body: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::money::Currency;

    fn quote() -> Quote {
        Quote {
            seller: Seller {
                id: "seller-1".to_owned(),
                display_name: "Weather Data Ltd".to_owned(),
                identity: SellerIdentity::Verified {
                    did: "did:example:gateway".to_owned(),
                },
                provider_account: "profile_1".to_owned(),
            },
            amount: Money::new(100, Currency::new("USD").unwrap()),
            description: "one forecast".to_owned(),
            accepted: vec![CredentialKind::SharedPaymentToken],
            expires_at: crate::time::parse("2026-12-16T12:05:00Z").unwrap(),
            state: "challenge-1".to_owned(),
        }
    }

    #[test]
    fn a_fresh_quote_with_a_new_expiry_and_state_has_the_same_terms() {
        let first = quote();
        let mut fresh = quote();
        fresh.expires_at = crate::time::parse("2026-12-16T12:20:00Z").unwrap();
        fresh.state = "challenge-2".to_owned();
        fresh.description = "one forecast (updated)".to_owned();
        assert!(first.same_terms(&fresh));
    }

    #[test]
    fn a_fresh_quote_that_differs_in_who_or_how_much_goes_back_to_the_owner() {
        let first = quote();

        let mut dearer = quote();
        dearer.amount.amount = 101;
        assert!(!first.same_terms(&dearer));

        let mut other_currency = quote();
        other_currency.amount.currency = Currency::new("EUR").unwrap();
        assert!(!first.same_terms(&other_currency));

        // The name on the request is the same and the money would go
        // somewhere else.
        let mut other_account = quote();
        other_account.seller.provider_account = "profile_2".to_owned();
        assert!(!first.same_terms(&other_account));

        let mut unsigned = quote();
        unsigned.seller.identity = SellerIdentity::Unverified;
        assert!(!first.same_terms(&unsigned));

        let mut other_seller = quote();
        other_seller.seller.id = "seller-2".to_owned();
        assert!(!first.same_terms(&other_seller));
    }

    #[test]
    fn a_quote_is_expired_from_its_expiry_onward() {
        let quote = quote();
        assert!(!quote.is_expired(crate::time::parse("2026-12-16T12:04:59Z").unwrap()));
        assert!(quote.is_expired(crate::time::parse("2026-12-16T12:05:00Z").unwrap()));
    }
}
