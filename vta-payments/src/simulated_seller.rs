//! A seller with no seller behind it.
//!
//! The reference implementation of [`CheckoutProtocol`], paired with
//! [`SimulatedRail`]: it quotes from a price list, "charges" a credential at
//! the simulated provider, and takes scripted faults so that a decline, a
//! review, an outage and a lost answer can each be produced on demand.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};

use crate::checkout::{
    CheckoutDescriptor, CheckoutError, CheckoutOutcome, CheckoutProtocol, Quote, Receipt, Seller,
    SellerIdentity, SellerStatus,
};
use crate::checkout_conformance::CheckoutFaults;
use crate::model::{PaymentReference, RailId};
use crate::money::Money;
use crate::rail::{Credential, CredentialKind};
use crate::simulated::SimulatedRail;

/// The simulated checkout protocol's identifier.
pub const SIMULATED_CHECKOUT_ID: &str = "org.openvtc.payments.simulated-checkout";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Outage,
    LostAnswer,
    Decline,
    Review,
    AlreadyUsed,
}

#[derive(Debug)]
struct State {
    now: DateTime<Utc>,
    prices: BTreeMap<String, (Money, String)>,
    quotes: BTreeMap<String, DateTime<Utc>>,
    paid: BTreeMap<PaymentReference, Receipt>,
    failed: BTreeMap<PaymentReference, String>,
    held: BTreeSet<PaymentReference>,
    next_fault: Option<Fault>,
    signs: bool,
    serial: u64,
}

/// A seller that quotes from a price list and charges at a [`SimulatedRail`].
#[derive(Debug)]
pub struct SimulatedSeller {
    rail: Arc<SimulatedRail>,
    state: Mutex<State>,
}

impl SimulatedSeller {
    /// A seller with an empty price list, whose clock reads `now`.
    pub fn new(rail: Arc<SimulatedRail>, now: DateTime<Utc>) -> Self {
        Self {
            rail,
            state: Mutex::new(State {
                now,
                prices: BTreeMap::new(),
                quotes: BTreeMap::new(),
                paid: BTreeMap::new(),
                failed: BTreeMap::new(),
                held: BTreeSet::new(),
                next_fault: None,
                signs: true,
                serial: 0,
            }),
        }
    }

    /// Sets what the resource at `target` costs.
    pub fn set_price(&self, target: &str, amount: Money, description: &str) {
        self.state()
            .prices
            .insert(target.to_owned(), (amount, description.to_owned()));
    }

    /// Moves the seller's clock.
    pub fn set_now(&self, now: DateTime<Utc>) {
        self.state().now = now;
    }

    /// Makes the seller stop signing its requests: its quotes are then
    /// unverified.
    pub fn stop_signing(&self) {
        self.state().signs = false;
    }

    /// Makes the next completion be declined.
    pub fn decline_next(&self) {
        self.state().next_fault = Some(Fault::Decline);
    }

    /// Makes the next completion be held for the seller's review.
    pub fn review_next(&self) {
        self.state().next_fault = Some(Fault::Review);
    }

    /// Ends the review of `reference`: its next completion is charged.
    pub fn end_review(&self, reference: &PaymentReference) {
        self.state().held.remove(reference);
    }

    /// Makes the next completion charge and then answer that the request was
    /// already used.
    pub fn already_used_next(&self) {
        self.state().next_fault = Some(Fault::AlreadyUsed);
    }

    // Never held across an await: every method takes it, works and drops it.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl CheckoutFaults for SimulatedSeller {
    fn outage_next(&self) {
        self.state().next_fault = Some(Fault::Outage);
    }

    fn lose_next_answer(&self) {
        self.state().next_fault = Some(Fault::LostAnswer);
    }
}

#[async_trait]
impl CheckoutProtocol for SimulatedSeller {
    fn describe(&self) -> CheckoutDescriptor {
        CheckoutDescriptor {
            // Cannot be reached: the literal is a valid identifier.
            id: RailId::new(SIMULATED_CHECKOUT_ID).unwrap_or_else(|_| unreachable!()),
            version: "simulated-1".to_owned(),
            verifies_seller: true,
            has_status_lookup: true,
        }
    }

    async fn quote(
        &self,
        target: &str,
        _reference: &PaymentReference,
    ) -> Result<Quote, CheckoutError> {
        let mut state = self.state();
        if state.next_fault == Some(Fault::Outage) {
            state.next_fault = None;
            return Err(CheckoutError::Unavailable);
        }
        let (amount, description) = state
            .prices
            .get(target)
            .cloned()
            .ok_or_else(|| CheckoutError::Malformed("nothing is sold there".to_owned()))?;
        state.serial += 1;
        let quote_state = format!("sim-quote-{}", state.serial);
        let expires_at = state.now + Duration::minutes(5);
        state.quotes.insert(quote_state.clone(), expires_at);
        let identity = if state.signs {
            SellerIdentity::Verified {
                did: "did:example:simulated-seller".to_owned(),
            }
        } else {
            SellerIdentity::Unverified
        };
        Ok(Quote {
            seller: Seller {
                id: "simulated-seller".to_owned(),
                display_name: "Simulated Seller".to_owned(),
                identity,
                provider_account: "sim_profile_1".to_owned(),
            },
            amount,
            description,
            accepted: vec![CredentialKind::SharedPaymentToken],
            expires_at,
            state: quote_state,
        })
    }

    async fn complete(
        &self,
        _target: &str,
        quote: &Quote,
        _credential: &Credential,
        reference: &PaymentReference,
    ) -> Result<CheckoutOutcome, CheckoutError> {
        let mut state = self.state();
        let fault = state.next_fault.take();
        if fault == Some(Fault::Outage) {
            return Err(CheckoutError::Unavailable);
        }
        // The same reference is the same payment: the first answer again.
        if let Some(receipt) = state.paid.get(reference) {
            return Ok(CheckoutOutcome::Paid(receipt.clone()));
        }
        match state.quotes.get(&quote.state) {
            Some(expires_at) if *expires_at > state.now => {}
            _ => return Ok(CheckoutOutcome::QuoteExpired),
        }
        if fault == Some(Fault::Decline) {
            let reason = "simulated decline".to_owned();
            state.failed.insert(reference.clone(), reason.clone());
            return Ok(CheckoutOutcome::Declined { reason });
        }
        if fault == Some(Fault::Review) {
            state.held.insert(reference.clone());
        }
        if state.held.contains(reference) {
            return Ok(CheckoutOutcome::SellerReview);
        }
        if !self.rail.charge(reference) {
            let reason = "the credential could not be charged".to_owned();
            state.failed.insert(reference.clone(), reason.clone());
            return Ok(CheckoutOutcome::Declined { reason });
        }
        let receipt = Receipt {
            charge: format!("sim_charge_{}", reference.as_str()),
            document: format!("simulated receipt for {}", reference.as_str()),
            verified: state.signs,
        };
        state.paid.insert(reference.clone(), receipt.clone());
        Ok(match fault {
            Some(Fault::LostAnswer) => CheckoutOutcome::Unknown,
            Some(Fault::AlreadyUsed) => CheckoutOutcome::AlreadyUsed,
            _ => CheckoutOutcome::Paid(receipt),
        })
    }

    async fn status(
        &self,
        _target: &str,
        reference: &PaymentReference,
    ) -> Result<SellerStatus, CheckoutError> {
        let mut state = self.state();
        if state.next_fault == Some(Fault::Outage) {
            state.next_fault = None;
            return Err(CheckoutError::Unavailable);
        }
        Ok(if let Some(receipt) = state.paid.get(reference) {
            SellerStatus::Paid(receipt.clone())
        } else if let Some(reason) = state.failed.get(reference) {
            SellerStatus::Failed {
                reason: reason.clone(),
            }
        } else if state.held.contains(reference) {
            SellerStatus::Held
        } else {
            SellerStatus::NotSeen
        })
    }
}
