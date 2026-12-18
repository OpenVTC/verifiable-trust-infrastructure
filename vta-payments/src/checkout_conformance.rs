//! The checks every checkout protocol passes before it may be used.
//!
//! [`run`] pays a seller through a [`CheckoutProtocol`] with credentials from
//! a [`Rail`] and checks what a payment depends on: a repeat is the same
//! payment and charges once, a lost answer can be asked about, an outage
//! sends nothing, and no result carries a card number. An adapter runs it
//! against the seller's sandbox.

use std::time::SystemTime;

use crate::checkout::{CheckoutError, CheckoutOutcome, CheckoutProtocol, Quote, SellerStatus};
use crate::conformance::Failure;
use crate::guard;
use crate::model::PaymentReference;
use crate::rail::{Credential, MintOutcome, MintRequest, Rail, RailEvent};

/// How the suite makes a seller misbehave on its next call.
pub trait CheckoutFaults {
    /// The next call finds the seller unreachable, and nothing happens.
    fn outage_next(&self);
    /// The next completion is charged and its answer is lost.
    fn lose_next_answer(&self);
}

/// What the suite needs to pay a seller.
#[derive(Debug, Clone)]
pub struct CheckoutFixture {
    /// Where the seller sells something.
    pub target: String,
    /// An enrolled payment method at the rail's provider.
    pub provider_reference: String,
    /// An expiry in the future, for the credentials.
    pub credential_expires_at: SystemTime,
    /// A prefix that makes this run's references its own.
    pub reference_prefix: String,
}

struct Run<'a> {
    checkout: &'a dyn CheckoutProtocol,
    rail: &'a dyn Rail,
    faults: &'a dyn CheckoutFaults,
    fixture: &'a CheckoutFixture,
    failures: Vec<Failure>,
}

impl Run<'_> {
    fn fail(&mut self, check: &'static str, detail: impl Into<String>) {
        self.failures.push(Failure {
            check,
            detail: detail.into(),
        });
    }

    fn guard<T: serde::Serialize>(&mut self, check: &'static str, value: &T) {
        match serde_json::to_value(value) {
            Ok(json) => {
                if let Err(found) = guard::check_json(&json) {
                    self.fail(check, found.to_string());
                }
            }
            Err(error) => self.fail(check, format!("the result does not serialise: {error}")),
        }
    }

    fn reference(&mut self, check: &'static str, name: &str) -> Option<PaymentReference> {
        let text = format!("{}-{name}", self.fixture.reference_prefix);
        let reference = PaymentReference::new(&text).ok();
        if reference.is_none() {
            self.fail(
                check,
                format!("the fixture's prefix makes no reference: {text}"),
            );
        }
        reference
    }

    async fn quote(&mut self, check: &'static str, reference: &PaymentReference) -> Option<Quote> {
        match self.checkout.quote(&self.fixture.target, reference).await {
            Ok(quote) => {
                self.guard(check, &quote);
                Some(quote)
            }
            Err(error) => {
                self.fail(check, format!("no quote: {error}"));
                None
            }
        }
    }

    async fn credential(
        &mut self,
        check: &'static str,
        reference: &PaymentReference,
        quote: &Quote,
    ) -> Option<Credential> {
        let request = MintRequest {
            key: reference.clone(),
            provider_reference: self.fixture.provider_reference.clone(),
            amount: quote.amount.clone(),
            seller: quote.seller.provider_account.clone(),
            expires_at: self.fixture.credential_expires_at,
        };
        match self.rail.mint(request).await {
            Ok(MintOutcome::Minted(credential)) => Some(credential),
            other => {
                self.fail(check, format!("the rail minted no credential: {other:?}"));
                None
            }
        }
    }

    async fn charges(&mut self, check: &'static str, reference: &PaymentReference) -> usize {
        match self.rail.events(Default::default()).await {
            Ok(page) => page
                .events
                .iter()
                .filter(|event| matches!(event, RailEvent::Charged { key, .. } if key == reference))
                .count(),
            Err(error) => {
                self.fail(
                    check,
                    format!("the rail's events could not be read: {error}"),
                );
                0
            }
        }
    }

    async fn a_repeat_is_one_payment(&mut self) {
        const CHECK: &str = "a repeat is the same payment and charges once";
        let Some(reference) = self.reference(CHECK, "repeat") else {
            return;
        };
        let Some(first_quote) = self.quote(CHECK, &reference).await else {
            return;
        };
        if let Some(again) = self.quote(CHECK, &reference).await
            && !first_quote.same_terms(&again)
        {
            self.fail(
                CHECK,
                "a second quote for the same reference has other terms",
            );
        }
        let Some(credential) = self.credential(CHECK, &reference, &first_quote).await else {
            return;
        };
        let mut charge = None;
        for attempt in ["first", "second"] {
            let outcome = self
                .checkout
                .complete(&self.fixture.target, &first_quote, &credential, &reference)
                .await;
            match outcome {
                Ok(CheckoutOutcome::Paid(receipt)) => {
                    self.guard(CHECK, &receipt);
                    if charge.get_or_insert_with(|| receipt.charge.clone()) != &receipt.charge {
                        self.fail(CHECK, "the repeat answered with a different charge");
                    }
                }
                Ok(other) => self.fail(CHECK, format!("the {attempt} attempt answered {other:?}")),
                Err(error) => self.fail(CHECK, format!("the {attempt} attempt failed: {error}")),
            }
        }
        let charges = self.charges(CHECK, &reference).await;
        if charges != 1 {
            self.fail(CHECK, format!("the credential was charged {charges} times"));
        }
    }

    async fn a_lost_answer_can_be_asked_about(&mut self) {
        const CHECK: &str = "a lost answer can be asked about";
        if !self.checkout.describe().has_status_lookup {
            return;
        }
        let Some(reference) = self.reference(CHECK, "lost") else {
            return;
        };
        let Some(quote) = self.quote(CHECK, &reference).await else {
            return;
        };
        let Some(credential) = self.credential(CHECK, &reference, &quote).await else {
            return;
        };
        self.faults.lose_next_answer();
        match self
            .checkout
            .complete(&self.fixture.target, &quote, &credential, &reference)
            .await
        {
            Ok(CheckoutOutcome::Unknown) => {}
            other => {
                self.fail(CHECK, format!("a lost answer was reported as {other:?}"));
                return;
            }
        }
        match self.checkout.status(&self.fixture.target, &reference).await {
            Ok(SellerStatus::Paid(receipt)) => self.guard(CHECK, &receipt),
            other => self.fail(CHECK, format!("the status answered {other:?}")),
        }
    }

    async fn an_outage_sends_nothing(&mut self) {
        const CHECK: &str = "an outage sends nothing";
        let Some(reference) = self.reference(CHECK, "outage") else {
            return;
        };
        let Some(quote) = self.quote(CHECK, &reference).await else {
            return;
        };
        let Some(credential) = self.credential(CHECK, &reference, &quote).await else {
            return;
        };
        self.faults.outage_next();
        match self
            .checkout
            .complete(&self.fixture.target, &quote, &credential, &reference)
            .await
        {
            Err(CheckoutError::Unavailable) => {}
            other => self.fail(CHECK, format!("the completion answered {other:?}")),
        }
        if self.charges(CHECK, &reference).await != 0 {
            self.fail(CHECK, "the credential was charged during an outage");
        }
        if self.checkout.describe().has_status_lookup {
            match self.checkout.status(&self.fixture.target, &reference).await {
                Ok(SellerStatus::NotSeen) => {}
                other => self.fail(CHECK, format!("the status answered {other:?}")),
            }
        }
    }
}

/// Runs every check, and returns the ones that did not hold.
pub async fn run(
    checkout: &dyn CheckoutProtocol,
    rail: &dyn Rail,
    faults: &dyn CheckoutFaults,
    fixture: &CheckoutFixture,
) -> Result<(), Vec<Failure>> {
    let mut run = Run {
        checkout,
        rail,
        faults,
        fixture,
        failures: Vec::new(),
    };
    let descriptor = checkout.describe();
    if descriptor.version.is_empty() {
        run.fail(
            "the protocol describes itself",
            "it is pinned to no version",
        );
    }
    run.guard("the protocol describes itself", &descriptor);
    run.a_repeat_is_one_payment().await;
    run.a_lost_answer_can_be_asked_about().await;
    run.an_outage_sends_nothing().await;
    if run.failures.is_empty() {
        Ok(())
    } else {
        Err(run.failures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkout::CheckoutDescriptor;
    use crate::money::{Currency, Money};
    use crate::simulated::SimulatedRail;
    use crate::simulated_seller::SimulatedSeller;
    use async_trait::async_trait;
    use std::sync::Arc;

    fn now() -> SystemTime {
        crate::time::parse("2026-12-16T12:00:00Z").unwrap()
    }

    fn fixture() -> CheckoutFixture {
        CheckoutFixture {
            target: "https://seller.example/forecast".to_owned(),
            provider_reference: "sim_pm_1".to_owned(),
            credential_expires_at: crate::time::parse("2026-12-16T12:10:00Z").unwrap(),
            reference_prefix: "conf".to_owned(),
        }
    }

    fn seller(rail: &Arc<SimulatedRail>) -> SimulatedSeller {
        let seller = SimulatedSeller::new(rail.clone(), now());
        seller.set_price(
            "https://seller.example/forecast",
            Money::new(100, Currency::new("USD").unwrap()),
            "one forecast",
        );
        seller
    }

    #[tokio::test]
    async fn the_simulated_seller_passes() {
        let rail = Arc::new(SimulatedRail::new());
        let seller = seller(&rail);
        assert_eq!(
            run(&seller, rail.as_ref(), &seller, &fixture()).await,
            Ok(())
        );
    }

    /// A seller that answers a lost payment as never seen.
    struct Amnesiac(SimulatedSeller);

    #[async_trait]
    impl CheckoutProtocol for Amnesiac {
        fn describe(&self) -> CheckoutDescriptor {
            self.0.describe()
        }
        async fn quote(
            &self,
            target: &str,
            reference: &PaymentReference,
        ) -> Result<Quote, CheckoutError> {
            self.0.quote(target, reference).await
        }
        async fn complete(
            &self,
            target: &str,
            quote: &Quote,
            credential: &Credential,
            reference: &PaymentReference,
        ) -> Result<CheckoutOutcome, CheckoutError> {
            self.0.complete(target, quote, credential, reference).await
        }
        async fn status(
            &self,
            _target: &str,
            _reference: &PaymentReference,
        ) -> Result<SellerStatus, CheckoutError> {
            Ok(SellerStatus::NotSeen)
        }
    }

    #[tokio::test]
    async fn a_seller_that_forgets_a_payment_it_charged_fails() {
        let rail = Arc::new(SimulatedRail::new());
        let seller = Amnesiac(seller(&rail));
        let failures = run(&seller, rail.as_ref(), &seller.0, &fixture())
            .await
            .unwrap_err();
        assert!(
            failures
                .iter()
                .any(|failure| failure.check == "a lost answer can be asked about"),
            "{failures:?}"
        );
    }
}
