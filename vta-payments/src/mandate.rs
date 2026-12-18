//! Mandates: the owner's signed authority to spend.
//!
//! An open mandate is a budget for unattended spending; a closed mandate is
//! one payment. Inside the VTA a mandate is this model. A [`MandateFormat`]
//! turns it into an external signed document (AP2, Verifiable Intent) for a
//! seller or a network that accepts one (payments.md §3).
//!
//! A seller sees one payment's terms and nothing else. The owner's budget is
//! not the seller's to know, so there is no seller view of an open mandate:
//! [`Mandate::seller_view`] answers only for a closed one.

use serde::{Deserialize, Serialize};
use std::time::SystemTime;

use crate::limits::Policy;
use crate::model::{PaymentReference, RailId};
use crate::money::Money;

/// Which sellers an open mandate allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
#[non_exhaustive]
pub enum SellerRule {
    /// Only these seller identifiers. An empty list allows none.
    Only {
        /// The allowed sellers.
        sellers: Vec<String>,
    },
    /// Any seller whose identity verified.
    AnyVerified,
}

/// What a mandate authorises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind",
    deny_unknown_fields
)]
#[non_exhaustive]
pub enum MandateTerms {
    /// A budget an agent may spend from with nobody present.
    Open {
        /// The limits. The ledger applies them, narrowed by the instrument's
        /// own policy; a mandate can never widen it.
        policy: Policy,
        /// The sellers it covers.
        sellers: SellerRule,
        /// When it ends.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        not_after: SystemTime,
    },
    /// One payment the owner approved.
    Closed {
        /// The payment.
        reference: PaymentReference,
        /// The seller, as the VTA verified it.
        seller: String,
        /// The amount.
        amount: Money,
        /// When the approval lapses.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        not_after: SystemTime,
    },
}

/// The owner's authority to spend from an instrument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mandate {
    /// The VTA's identifier for it.
    pub id: String,
    /// The instrument it draws on.
    pub instrument: String,
    /// The owner who signed it.
    pub owner: String,
    /// The agent it authorises.
    pub agent: String,
    /// When it was signed.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub issued_at: SystemTime,
    /// When the mandate was carried to the agent's present identifier by a
    /// key rotation. A mandate binds an agent's entry that existed when it
    /// was issued or carried, never one made afterwards.
    #[serde(
        default,
        with = "affinidi_time::serde_rfc3339_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub bound_at: Option<SystemTime>,
    /// What it authorises.
    pub terms: MandateTerms,
}

/// What a seller may be shown: one payment's terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SellerView {
    /// The mandate.
    pub mandate: String,
    /// The payment.
    pub reference: PaymentReference,
    /// The seller.
    pub seller: String,
    /// The amount.
    pub amount: Money,
    /// When the approval lapses.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub not_after: SystemTime,
}

impl Mandate {
    /// Whether the mandate binds an agent whose entry on the host's access
    /// list was made at `entry_made`. An entry made after the mandate was
    /// issued (or carried) is another grant of access: the owner gave this
    /// mandate to the entry that was there then.
    pub fn binds_entry_made(&self, entry_made: SystemTime) -> bool {
        entry_made <= self.bound_at.unwrap_or(self.issued_at)
    }

    /// Whether the mandate covers paying `amount` to `seller` at `now`.
    ///
    /// For an open mandate this is who and when; how much is the ledger's
    /// question, asked with the mandate's policy. For a closed mandate it is
    /// the exact payment and nothing else.
    pub fn covers(
        &self,
        reference: &PaymentReference,
        seller: &str,
        seller_verified: bool,
        amount: &Money,
        now: SystemTime,
    ) -> bool {
        match &self.terms {
            MandateTerms::Open {
                policy,
                sellers,
                not_after,
            } => {
                let seller_allowed = match sellers {
                    SellerRule::Only { sellers } => sellers.iter().any(|allowed| allowed == seller),
                    SellerRule::AnyVerified => seller_verified,
                };
                now < *not_after && seller_allowed && policy.limits_for(&amount.currency).is_some()
            }
            MandateTerms::Closed {
                reference: approved,
                seller: approved_seller,
                amount: approved_amount,
                not_after,
            } => {
                now < *not_after
                    && approved == reference
                    && approved_seller == seller
                    && approved_amount == amount
            }
        }
    }

    /// What a seller may be shown, or `None` for an open mandate, which a
    /// seller is never shown.
    pub fn seller_view(&self) -> Option<SellerView> {
        match &self.terms {
            MandateTerms::Open { .. } => None,
            MandateTerms::Closed {
                reference,
                seller,
                amount,
                not_after,
            } => Some(SellerView {
                mandate: self.id.clone(),
                reference: reference.clone(),
                seller: seller.clone(),
                amount: amount.clone(),
                not_after: *not_after,
            }),
        }
    }
}

/// A mandate format's description of itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MandateFormatDescriptor {
    /// The adapter's identifier, in reverse-domain form.
    pub id: RailId,
    /// The format version the adapter is pinned to.
    pub version: String,
    /// The media type of the documents it makes.
    pub media_type: String,
}

/// A document ready to be signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepared {
    /// The bytes the key signs.
    pub signing_input: Vec<u8>,
    /// What the adapter needs to finish, opaque to the caller.
    pub state: String,
}

/// A mandate could not be made into a document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MandateFormatError {
    /// The format has no way to say this.
    #[error("the format cannot express this mandate: {0}")]
    Inexpressible(String),
}

/// Turns a seller's view of a mandate into a signed external document.
///
/// Signing is not done here. The adapter prepares the bytes, the VTA signs
/// them through its audited signing door, and the adapter finishes the
/// document: the same prepare and finish shape as `vta-signing`. Only a
/// [`SellerView`] can be encoded, so an open mandate's budget cannot reach a
/// seller by this route.
pub trait MandateFormat: Send + Sync {
    /// What this format adapter is.
    fn describe(&self) -> MandateFormatDescriptor;

    /// The bytes to sign for `view`.
    fn prepare(&self, view: &SellerView) -> Result<Prepared, MandateFormatError>;

    /// The finished document, given the signature over the prepared bytes.
    fn finish(&self, prepared: Prepared, signature: &[u8]) -> String;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{Limits, WindowLimit};
    use crate::money::Currency;
    use std::collections::BTreeMap;

    fn usd(amount: u64) -> Money {
        Money::new(amount, Currency::new("USD").unwrap())
    }

    fn at(text: &str) -> SystemTime {
        crate::time::parse(text).unwrap()
    }

    fn reference(text: &str) -> PaymentReference {
        PaymentReference::new(text).unwrap()
    }

    fn mandate(terms: MandateTerms) -> Mandate {
        Mandate {
            id: "m1".to_owned(),
            instrument: "i1".to_owned(),
            owner: "did:example:owner".to_owned(),
            agent: "did:example:agent".to_owned(),
            issued_at: at("2026-12-01T00:00:00Z"),
            bound_at: None,
            terms,
        }
    }

    fn open(sellers: SellerRule) -> Mandate {
        let window = WindowLimit {
            amount: 10_000,
            count: 20,
        };
        mandate(MandateTerms::Open {
            policy: Policy {
                lines: BTreeMap::from([(
                    Currency::new("USD").unwrap(),
                    Limits {
                        per_payment: 5_000,
                        day: window,
                        week: window,
                        month: window,
                    },
                )]),
            },
            sellers,
            not_after: at("2027-01-01T00:00:00Z"),
        })
    }

    fn closed() -> Mandate {
        mandate(MandateTerms::Closed {
            reference: reference("order-1"),
            seller: "seller-1".to_owned(),
            amount: usd(1_250),
            not_after: at("2026-12-16T12:15:00Z"),
        })
    }

    #[test]
    fn an_open_mandate_covers_its_sellers_until_it_ends() {
        let mandate = open(SellerRule::Only {
            sellers: vec!["seller-1".to_owned()],
        });
        let now = at("2026-12-16T12:00:00Z");
        let r = reference("order-1");
        assert!(mandate.covers(&r, "seller-1", false, &usd(100), now));
        assert!(!mandate.covers(&r, "seller-2", true, &usd(100), now));
        assert!(!mandate.covers(&r, "seller-1", true, &usd(100), at("2027-01-01T00:00:00Z")));
        // A currency its policy does not name.
        let eur = Money::new(100, Currency::new("EUR").unwrap());
        assert!(!mandate.covers(&r, "seller-1", true, &eur, now));
    }

    #[test]
    fn an_empty_seller_list_allows_nobody() {
        let mandate = open(SellerRule::Only { sellers: vec![] });
        assert!(!mandate.covers(
            &reference("order-1"),
            "seller-1",
            true,
            &usd(100),
            at("2026-12-16T12:00:00Z")
        ));
    }

    #[test]
    fn any_verified_seller_does_not_include_an_unverified_one() {
        let mandate = open(SellerRule::AnyVerified);
        let now = at("2026-12-16T12:00:00Z");
        let r = reference("order-1");
        assert!(mandate.covers(&r, "anyone", true, &usd(100), now));
        assert!(!mandate.covers(&r, "anyone", false, &usd(100), now));
    }

    #[test]
    fn a_closed_mandate_covers_exactly_the_payment_approved() {
        let mandate = closed();
        let now = at("2026-12-16T12:00:00Z");
        let r = reference("order-1");
        assert!(mandate.covers(&r, "seller-1", true, &usd(1_250), now));
        assert!(!mandate.covers(&r, "seller-1", true, &usd(1_251), now));
        assert!(!mandate.covers(&r, "seller-2", true, &usd(1_250), now));
        assert!(!mandate.covers(&reference("order-2"), "seller-1", true, &usd(1_250), now));
        assert!(!mandate.covers(
            &r,
            "seller-1",
            true,
            &usd(1_250),
            at("2026-12-16T12:15:00Z")
        ));
    }

    #[test]
    fn a_seller_is_never_shown_an_open_mandate() {
        assert_eq!(open(SellerRule::AnyVerified).seller_view(), None);
        let view = closed().seller_view().unwrap();
        let json = serde_json::to_string(&view).unwrap();
        // One payment's terms, and no budget, owner or agent.
        assert!(json.contains("1250"));
        for absent in ["policy", "perPayment", "owner", "agent", "did:example"] {
            assert!(!json.contains(absent), "{absent} in {json}");
        }
    }
}
