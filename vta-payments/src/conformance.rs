//! The checks every rail passes before the router may offer it.
//!
//! [`run`] drives a [`Rail`] through the cases a payment depends on: a
//! repeat mints nothing new, an unknown outcome can be looked up, a revoked
//! credential stays revoked, an outage does nothing, and no result carries a
//! card number. A provider adapter runs it against the provider's sandbox,
//! with a [`FaultInjection`] that produces the faults there.

use std::time::SystemTime;

use crate::guard;
use crate::model::PaymentReference;
use crate::money::Money;
use crate::rail::{
    Credential, MintOutcome, MintRequest, ProviderState, Rail, RailError, RevokeOutcome,
};

/// How the suite makes a rail misbehave on its next call.
pub trait FaultInjection {
    /// The next call finds the provider unreachable, and nothing happens.
    fn outage_next(&self);
    /// The next mint happens at the provider and its answer is lost.
    fn lose_next_answer(&self);
}

/// What the suite needs to ask a rail for a credential.
#[derive(Debug, Clone)]
pub struct Fixture {
    /// An enrolled payment method at the provider.
    pub provider_reference: String,
    /// A seller the provider accepts.
    pub seller: String,
    /// An amount the provider accepts.
    pub amount: Money,
    /// An expiry in the future.
    pub expires_at: SystemTime,
    /// A prefix that makes this run's keys its own.
    pub reference_prefix: String,
}

/// One check that did not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The check.
    pub check: &'static str,
    /// What happened instead.
    pub detail: String,
}

struct Run<'a> {
    rail: &'a dyn Rail,
    faults: &'a dyn FaultInjection,
    fixture: &'a Fixture,
    failures: Vec<Failure>,
}

impl Run<'_> {
    fn fail(&mut self, check: &'static str, detail: impl Into<String>) {
        self.failures.push(Failure {
            check,
            detail: detail.into(),
        });
    }

    fn key(&mut self, check: &'static str, name: &str) -> Option<PaymentReference> {
        let key = format!("{}-{name}", self.fixture.reference_prefix);
        match PaymentReference::new(&key) {
            Ok(key) => Some(key),
            Err(_) => {
                self.fail(
                    check,
                    format!("the fixture's key prefix makes no reference: {key}"),
                );
                None
            }
        }
    }

    fn request(&self, key: &PaymentReference) -> MintRequest {
        MintRequest {
            key: key.clone(),
            provider_reference: self.fixture.provider_reference.clone(),
            amount: self.fixture.amount.clone(),
            seller: self.fixture.seller.clone(),
            expires_at: self.fixture.expires_at,
        }
    }

    /// Mints, expecting a credential, and runs the guard over it.
    async fn minted(&mut self, check: &'static str, key: &PaymentReference) -> Option<Credential> {
        match self.rail.mint(self.request(key)).await {
            Ok(MintOutcome::Minted(credential)) => {
                self.guard_credential(check, &credential);
                Some(credential)
            }
            Ok(other) => {
                self.fail(check, format!("expected a credential, got {other:?}"));
                None
            }
            Err(error) => {
                self.fail(check, format!("expected a credential, got {error}"));
                None
            }
        }
    }

    fn guard_credential(&mut self, check: &'static str, credential: &Credential) {
        if guard::check_text(&credential.reference.0).is_err()
            || guard::check_text(credential.secret.expose()).is_err()
        {
            self.fail(check, "a credential is shaped like a card number");
        }
    }

    fn guard_value<T: serde::Serialize>(&mut self, check: &'static str, value: &T) {
        match serde_json::to_value(value) {
            Ok(json) => {
                if let Err(found) = guard::check_json(&json) {
                    self.fail(check, found.to_string());
                }
            }
            Err(error) => self.fail(check, format!("the result does not serialise: {error}")),
        }
    }

    async fn descriptor(&mut self) {
        const CHECK: &str = "the rail describes itself";
        let descriptor = self.rail.describe();
        if descriptor.credential_kinds.is_empty() {
            self.fail(CHECK, "it mints no kind of credential");
        }
        if descriptor.currencies.is_empty() {
            self.fail(CHECK, "it pays in no currency");
        }
        if descriptor.modes.is_empty() {
            self.fail(CHECK, "no deployment mode may use it");
        }
        if descriptor.api_version.is_empty() {
            self.fail(CHECK, "it is pinned to no API version");
        }
        if !descriptor
            .currencies
            .contains(&self.fixture.amount.currency)
        {
            self.fail(CHECK, "the fixture's currency is not one it pays in");
        }
        self.guard_value(CHECK, &descriptor);
    }

    async fn repeat_mints_nothing_new(&mut self) {
        const CHECK: &str = "a repeat under the same key mints nothing new";
        let Some(key) = self.key(CHECK, "repeat") else {
            return;
        };
        let (Some(first), Some(second)) = (
            self.minted(CHECK, &key).await,
            self.minted(CHECK, &key).await,
        ) else {
            return;
        };
        if first.reference != second.reference {
            self.fail(CHECK, "the repeat returned a different credential");
        }
    }

    async fn key_reuse_for_other_terms(&mut self) {
        const CHECK: &str = "a key reused for other terms mints no second credential";
        let Some(key) = self.key(CHECK, "reuse") else {
            return;
        };
        let Some(first) = self.minted(CHECK, &key).await else {
            return;
        };
        let mut other = self.request(&key);
        other.seller.push_str("-other");
        match self.rail.mint(other).await {
            Err(RailError::KeyReused) => {}
            Ok(MintOutcome::Minted(credential)) if credential.reference == first.reference => {}
            Ok(outcome) => self.fail(CHECK, format!("got {outcome:?}")),
            Err(error) => self.fail(CHECK, format!("got {error}")),
        }
    }

    async fn unknown_outcome_can_be_looked_up(&mut self) {
        const CHECK: &str = "an unknown outcome can be looked up and repeated";
        let Some(key) = self.key(CHECK, "lost") else {
            return;
        };
        self.faults.lose_next_answer();
        match self.rail.mint(self.request(&key)).await {
            Ok(MintOutcome::Unknown) => {}
            Ok(outcome) => {
                self.fail(CHECK, format!("a lost answer was reported as {outcome:?}"));
                return;
            }
            Err(error) => {
                self.fail(CHECK, format!("a lost answer was reported as {error}"));
                return;
            }
        }
        let record = match self.rail.lookup(&key).await {
            Ok(Some(record)) => record,
            Ok(None) => {
                self.fail(CHECK, "the lookup found nothing for a mint that happened");
                return;
            }
            Err(error) => {
                self.fail(CHECK, format!("the lookup failed: {error}"));
                return;
            }
        };
        self.guard_value(CHECK, &record);
        if record.state != ProviderState::Active {
            self.fail(CHECK, format!("the credential is {:?}", record.state));
        }
        if let Some(again) = self.minted(CHECK, &key).await
            && again.reference != record.credential
        {
            self.fail(CHECK, "the repeat minted a second credential");
        }
    }

    async fn revocation_holds(&mut self) {
        const CHECK: &str = "a revoked credential stays revoked";
        let Some(key) = self.key(CHECK, "revoke") else {
            return;
        };
        let Some(credential) = self.minted(CHECK, &key).await else {
            return;
        };
        match self.rail.revoke(&credential.reference).await {
            Ok(RevokeOutcome::Revoked) => {}
            other => {
                self.fail(CHECK, format!("the first revoke answered {other:?}"));
                return;
            }
        }
        match self.rail.lookup(&key).await {
            Ok(Some(record)) if record.state == ProviderState::Revoked => {}
            other => self.fail(CHECK, format!("the lookup answered {other:?}")),
        }
        match self.rail.revoke(&credential.reference).await {
            Ok(RevokeOutcome::AlreadyGone | RevokeOutcome::Revoked) => {}
            other => self.fail(CHECK, format!("the second revoke answered {other:?}")),
        }
    }

    async fn outage_does_nothing(&mut self) {
        const CHECK: &str = "an outage does nothing";
        let Some(key) = self.key(CHECK, "outage") else {
            return;
        };
        self.faults.outage_next();
        match self.rail.mint(self.request(&key)).await {
            Err(RailError::Unavailable) => {}
            Ok(outcome) => self.fail(CHECK, format!("the mint answered {outcome:?}")),
            Err(error) => self.fail(CHECK, format!("the mint answered {error}")),
        }
        match self.rail.lookup(&key).await {
            Ok(None) => {}
            other => self.fail(
                CHECK,
                format!("after the outage the lookup answered {other:?}"),
            ),
        }
        // A revoke during an outage, of a credential the rail minted: a
        // reference it never issued says nothing about the outage.
        let Some(live) = self.key(CHECK, "outage-revoke") else {
            return;
        };
        let Some(credential) = self.minted(CHECK, &live).await else {
            return;
        };
        self.faults.outage_next();
        if !matches!(
            self.rail.revoke(&credential.reference).await,
            Err(RailError::Unavailable)
        ) {
            self.fail(
                CHECK,
                "a revoke during an outage did not fail as unavailable",
            );
        }
        match self.rail.lookup(&live).await {
            Ok(Some(record)) if record.state == ProviderState::Active => {}
            other => self.fail(
                CHECK,
                format!("after a revoke during an outage the lookup answered {other:?}"),
            ),
        }
    }

    async fn events_carry_no_card_data(&mut self) {
        const CHECK: &str = "events carry no card data";
        match self.rail.events(Default::default()).await {
            Ok(page) => self.guard_value(CHECK, &page),
            Err(RailError::Unsupported) => {}
            Err(error) => self.fail(CHECK, format!("reading events failed: {error}")),
        }
    }
}

/// Runs every check against `rail`, and returns the ones that did not hold.
///
/// Each run needs a `reference_prefix` of its own: the checks mint under fixed
/// names below it.
pub async fn run(
    rail: &dyn Rail,
    faults: &dyn FaultInjection,
    fixture: &Fixture,
) -> Result<(), Vec<Failure>> {
    let mut run = Run {
        rail,
        faults,
        fixture,
        failures: Vec::new(),
    };
    run.descriptor().await;
    run.repeat_mints_nothing_new().await;
    run.key_reuse_for_other_terms().await;
    run.unknown_outcome_can_be_looked_up().await;
    run.revocation_holds().await;
    run.outage_does_nothing().await;
    run.events_carry_no_card_data().await;
    if run.failures.is_empty() {
        Ok(())
    } else {
        Err(run.failures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::money::Currency;
    use crate::rail::CredentialRef;
    use crate::rail::{
        Cursor, EnrolOutcome, EnrolRequest, EventPage, ProviderRecord, RailDescriptor,
    };
    use crate::simulated::SimulatedRail;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fixture() -> Fixture {
        Fixture {
            provider_reference: "sim_pm_1".to_owned(),
            seller: "seller-1".to_owned(),
            amount: Money::new(1_250, Currency::new("USD").unwrap()),
            expires_at: crate::time::parse("2026-12-16T12:05:00Z").unwrap(),
            reference_prefix: "conf".to_owned(),
        }
    }

    #[tokio::test]
    async fn the_simulated_rail_passes() {
        let rail = SimulatedRail::new();
        assert_eq!(run(&rail, &rail, &fixture()).await, Ok(()));
    }

    /// A rail that forgets its idempotency keys: every mint is a new
    /// credential.
    struct Forgetful {
        inner: SimulatedRail,
        serial: AtomicU64,
    }

    #[async_trait]
    impl Rail for Forgetful {
        fn describe(&self) -> RailDescriptor {
            self.inner.describe()
        }
        async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError> {
            self.inner.enrol(request).await
        }
        async fn mint(&self, mut request: MintRequest) -> Result<MintOutcome, RailError> {
            let serial = self.serial.fetch_add(1, Ordering::Relaxed);
            request.key = PaymentReference::new(&format!("{}-{serial}", request.key.as_str()))
                .map_err(|_| RailError::Unsupported)?;
            self.inner.mint(request).await
        }
        async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError> {
            self.inner.revoke(credential).await
        }
        async fn lookup(
            &self,
            key: &PaymentReference,
        ) -> Result<Option<ProviderRecord>, RailError> {
            self.inner.lookup(key).await
        }
        async fn events(&self, since: Cursor) -> Result<EventPage, RailError> {
            self.inner.events(since).await
        }
    }

    #[tokio::test]
    async fn a_rail_that_forgets_its_keys_fails() {
        let rail = Forgetful {
            inner: SimulatedRail::new(),
            serial: AtomicU64::new(0),
        };
        let failures = run(&rail, &rail.inner, &fixture()).await.unwrap_err();
        let checks: Vec<&str> = failures.iter().map(|failure| failure.check).collect();
        assert!(
            checks.contains(&"a repeat under the same key mints nothing new"),
            "{checks:?}"
        );
        assert!(
            checks.contains(&"an unknown outcome can be looked up and repeated"),
            "{checks:?}"
        );
    }

    /// A rail whose provider leaks a card number into a decline reason and a
    /// credential reference.
    struct Leaky(SimulatedRail);

    #[async_trait]
    impl Rail for Leaky {
        fn describe(&self) -> RailDescriptor {
            self.0.describe()
        }
        async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError> {
            self.0.enrol(request).await
        }
        async fn mint(&self, request: MintRequest) -> Result<MintOutcome, RailError> {
            match self.0.mint(request).await? {
                MintOutcome::Minted(mut credential) => {
                    credential.reference = CredentialRef("4242424242424242".to_owned());
                    Ok(MintOutcome::Minted(credential))
                }
                other => Ok(other),
            }
        }
        async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError> {
            self.0.revoke(credential).await
        }
        async fn lookup(
            &self,
            key: &PaymentReference,
        ) -> Result<Option<ProviderRecord>, RailError> {
            self.0.lookup(key).await
        }
        async fn events(&self, since: Cursor) -> Result<EventPage, RailError> {
            self.0.events(since).await
        }
    }

    #[tokio::test]
    async fn a_rail_that_returns_a_card_number_fails() {
        let rail = Leaky(SimulatedRail::new());
        let failures = run(&rail, &rail.0, &fixture()).await.unwrap_err();
        assert!(
            failures
                .iter()
                .any(|failure| failure.detail == "a credential is shaped like a card number"),
            "{failures:?}"
        );
    }
}
