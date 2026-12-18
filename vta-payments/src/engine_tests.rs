//! The engine end to end, on the simulated rail and the simulated seller.

use std::collections::BTreeMap;
use std::sync::Arc;

use std::time::{Duration, SystemTime};

use crate::checkout_conformance::CheckoutFaults;
use crate::conformance::FaultInjection;
use crate::engine::{
    Authority, Denial, EngineConfig, Env, PaymentRecord, Step, Wait, advance, approval_expired,
    cancel, owner_denied,
};
use crate::ledger::{EntryState, Ledger};
use crate::limits::{Limits, Policy, Window, WindowLimit};
use crate::mandate::{Mandate, MandateTerms, SellerRule};
use crate::model::{
    DeploymentMode, Instrument, InstrumentKind, InstrumentStatus, PaymentReference, PaymentState,
    RailBinding, RailId, Scope,
};
use crate::money::{Currency, Money};
use crate::rail::{ProviderState, Rail, RailEvent};
use crate::simulated::{SIMULATED_RAIL_ID, SimulatedRail};
use crate::simulated_seller::SimulatedSeller;

const TARGET: &str = "https://seller.example/forecast";
const AGENT: &str = "did:example:agent";

fn usd(amount: u64) -> Money {
    Money::new(amount, Currency::new("USD").unwrap())
}

fn start() -> SystemTime {
    // A Wednesday.
    crate::time::parse("2026-12-16T12:00:00Z").unwrap()
}

fn policy(per_payment: u64, day: u64) -> Policy {
    let window = |amount| WindowLimit { amount, count: 10 };
    Policy {
        lines: BTreeMap::from([(
            Currency::new("USD").unwrap(),
            Limits {
                per_payment,
                day: window(day),
                week: window(day * 7),
                month: window(day * 30),
            },
        )]),
    }
}

struct World {
    rail: Arc<SimulatedRail>,
    seller: SimulatedSeller,
    instrument: Instrument,
    policy: Policy,
    mandates: Vec<Mandate>,
    ledger: Ledger,
    now: SystemTime,
    config: EngineConfig,
}

impl World {
    fn new() -> Self {
        let rail = Arc::new(SimulatedRail::new());
        let seller = SimulatedSeller::new(rail.clone(), start());
        seller.set_price(TARGET, usd(1_250), "one forecast");
        Self {
            rail,
            seller,
            instrument: Instrument {
                id: "i1".to_owned(),
                kind: InstrumentKind::OwnerCard,
                owner: "did:example:owner".to_owned(),
                label: "Everyday".to_owned(),
                brand: Some("visa".to_owned()),
                last_four: None,
                scope: Scope::ContextTree {
                    path: "home".to_owned(),
                },
                status: InstrumentStatus::Active,
                rails: vec![RailBinding {
                    rail: RailId::new(SIMULATED_RAIL_ID).unwrap(),
                    provider_reference: "sim_pm_1".to_owned(),
                }],
            },
            policy: policy(5_000, 10_000),
            mandates: Vec::new(),
            ledger: Ledger::new(),
            now: start(),
            config: EngineConfig::default(),
        }
    }

    fn with_open_mandate(mut self) -> Self {
        self.mandates.push(Mandate {
            id: "open-1".to_owned(),
            instrument: "i1".to_owned(),
            owner: "did:example:owner".to_owned(),
            agent: AGENT.to_owned(),
            issued_at: start(),
            bound_at: None,
            terms: MandateTerms::Open {
                policy: policy(2_000, 3_000),
                sellers: SellerRule::AnyVerified,
                not_after: start() + crate::time::days(30),
            },
        });
        self
    }

    fn approve(&mut self, record: &PaymentRecord) {
        let quote = record.quote.as_ref().unwrap();
        self.mandates.push(Mandate {
            id: format!("closed-{}", record.reference.as_str()),
            instrument: "i1".to_owned(),
            owner: "did:example:owner".to_owned(),
            agent: AGENT.to_owned(),
            issued_at: self.now,
            bound_at: None,
            terms: MandateTerms::Closed {
                reference: record.reference.clone(),
                seller: quote.seller.id.clone(),
                amount: quote.amount.clone(),
                not_after: self.now + crate::time::minutes(15),
            },
        });
    }

    fn record(&self, reference: &str) -> PaymentRecord {
        PaymentRecord::new(
            PaymentReference::new(reference).unwrap(),
            "i1",
            "home/shopping",
            AGENT,
            TARGET,
            self.now,
        )
    }

    fn pass(&mut self, time: Duration) {
        self.now += time;
        self.seller.set_now(self.now);
    }

    async fn step(&mut self, record: &mut PaymentRecord) -> Step {
        let rails: [&dyn Rail; 1] = [self.rail.as_ref()];
        let env = Env {
            checkout: &self.seller,
            rails: &rails,
            mode: DeploymentMode::Personal,
            config: self.config,
        };
        let authority = Authority {
            instrument: &self.instrument,
            policy: &self.policy,
            mandates: &self.mandates,
        };
        let step = advance(record, &mut self.ledger, &authority, &env, self.now).await;
        // What a caller stores between steps must be enough to carry on.
        let stored = serde_json::to_string(record).unwrap();
        *record = serde_json::from_str(&stored).unwrap();
        step
    }

    /// Steps until the engine has nothing more to do right now.
    async fn drive(&mut self, record: &mut PaymentRecord) -> Step {
        for _ in 0..12 {
            match self.step(record).await {
                Step::Continue => {}
                step => return step,
            }
        }
        panic!("the engine did not settle: {record:?}");
    }

    async fn charges(&self, record: &PaymentRecord) -> usize {
        let page = self.rail.events(Default::default()).await.unwrap();
        page.events
            .iter()
            .filter(
                |event| matches!(event, RailEvent::Charged { key, .. } if key == &record.reference),
            )
            .count()
    }

    fn day_used(&self) -> u64 {
        self.ledger
            .usage(
                &self.policy,
                &Currency::new("USD").unwrap(),
                Window::Day,
                self.now,
            )
            .unwrap()
            .used
    }
}

#[tokio::test]
async fn a_payment_inside_an_open_mandate_is_paid_with_nobody_asked() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::Paid);

    assert_eq!(record.state, PaymentState::Captured);
    assert_eq!(record.mandate.as_deref(), Some("open-1"));
    assert!(record.unattended);
    assert!(record.receipt.as_ref().unwrap().verified);
    assert_eq!(world.charges(&record).await, 1);
    assert_eq!(world.day_used(), 1_250);
    let states: Vec<PaymentState> = record.history.iter().map(|(_, state)| *state).collect();
    assert_eq!(
        states,
        [
            PaymentState::Requested,
            PaymentState::Held,
            PaymentState::Submitted,
            PaymentState::Captured
        ]
    );
    // Calling again changes nothing.
    assert_eq!(world.drive(&mut record).await, Step::Paid);
    assert_eq!(world.charges(&record).await, 1);
}

#[tokio::test]
async fn the_record_never_holds_the_credential_secret() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.drive(&mut record).await;
    let stored = serde_json::to_string(&record).unwrap();
    assert!(record.credential.is_some());
    assert!(!stored.contains("sim_secret"), "{stored}");
    assert!(!format!("{record:?}").contains("sim_secret"));
}

#[tokio::test]
async fn with_no_mandate_the_owner_is_asked_and_the_approved_quote_is_paid() {
    let mut world = World::new();
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::NeedsApproval);
    assert_eq!(record.state, PaymentState::AwaitingApproval);
    // Nothing is held and nothing minted while the owner decides.
    assert_eq!(world.day_used(), 0);
    assert_eq!(world.rail.lookup(&record.reference).await.unwrap(), None);
    // Asking again without an answer asks again.
    assert_eq!(world.drive(&mut record).await, Step::NeedsApproval);

    world.approve(&record);
    assert_eq!(world.drive(&mut record).await, Step::Paid);
    assert!(!record.unattended);
    assert_eq!(world.charges(&record).await, 1);
}

#[tokio::test]
async fn a_payment_over_the_limit_is_denied_without_asking_the_owner() {
    let mut world = World::new();
    world.seller.set_price(TARGET, usd(5_001), "too dear");
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Denied);
    assert!(matches!(record.denial, Some(Denial::OverBudget { .. })));
}

#[tokio::test]
async fn an_open_mandate_narrows_the_instrument_and_never_widens_it() {
    // The mandate allows 2,000 a payment and the instrument 5,000: a 2,500
    // payment is outside the mandate's limits, so it is refused, not passed
    // on the instrument's wider limit.
    let mut world = World::new().with_open_mandate();
    world.seller.set_price(TARGET, usd(2_500), "dearer");
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert!(matches!(record.denial, Some(Denial::OverBudget { .. })));

    // And the instrument's limit holds under a generous mandate.
    let mut world = World::new().with_open_mandate();
    world.policy = policy(1_000, 10_000);
    let mut record = world.record("order-2");
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert!(matches!(record.denial, Some(Denial::OverBudget { .. })));
}

#[tokio::test]
async fn an_instrument_out_of_scope_or_not_active_pays_nothing() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    record.context = "work".to_owned();
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.denial, Some(Denial::InstrumentNotUsable));

    world.instrument.status = InstrumentStatus::Frozen;
    let mut record = world.record("order-2");
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.denial, Some(Denial::InstrumentNotUsable));
}

#[tokio::test]
async fn an_unverified_seller_is_not_paid_unless_the_setting_allows_it() {
    let mut world = World::new().with_open_mandate();
    world.seller.stop_signing();
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.denial, Some(Denial::SellerNotVerified));

    // Allowed, an unverified seller is still outside "any verified seller",
    // so the owner is asked.
    world.config.allow_unverified_sellers = true;
    let mut record = world.record("order-2");
    assert_eq!(world.drive(&mut record).await, Step::NeedsApproval);
}

#[tokio::test]
async fn a_lost_answer_from_the_rail_is_repeated_and_mints_one_credential() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.rail.lose_next_answer();
    assert_eq!(
        world.drive(&mut record).await,
        Step::TryLater(Wait::OutcomeUnknown)
    );
    assert_eq!(record.state, PaymentState::Submitted);
    let minted = world.rail.lookup(&record.reference).await.unwrap().unwrap();

    assert_eq!(world.drive(&mut record).await, Step::Paid);
    assert_eq!(record.credential, Some(minted.credential));
    assert_eq!(world.charges(&record).await, 1);
}

#[tokio::test]
async fn a_lost_answer_from_the_seller_is_looked_up_and_never_paid_twice() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.seller.lose_next_answer();
    // The seller charged and its answer was lost; the engine asks it.
    assert_eq!(world.drive(&mut record).await, Step::Paid);
    let states: Vec<PaymentState> = record.history.iter().map(|(_, state)| *state).collect();
    assert!(states.contains(&PaymentState::Unknown));
    assert_eq!(record.state, PaymentState::Captured);
    assert_eq!(world.charges(&record).await, 1);
    assert_eq!(world.day_used(), 1_250);
}

#[tokio::test]
async fn already_used_is_looked_up_before_anything_is_concluded() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.seller.already_used_next();
    assert_eq!(world.drive(&mut record).await, Step::Paid);
    assert_eq!(world.charges(&record).await, 1);
}

#[tokio::test]
async fn while_the_seller_cannot_be_asked_an_unknown_payment_keeps_its_hold() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.seller.lose_next_answer();
    // One step at a time, to put an outage on the status lookup.
    while record.state != PaymentState::Unknown {
        world.step(&mut record).await;
    }
    CheckoutFaults::outage_next(&world.seller);
    assert_eq!(
        world.step(&mut record).await,
        Step::TryLater(Wait::SellerUnavailable)
    );
    assert_eq!(record.state, PaymentState::Unknown);
    assert_eq!(world.day_used(), 1_250);
    assert_eq!(world.drive(&mut record).await, Step::Paid);
}

#[tokio::test]
async fn a_seller_decline_revokes_the_credential_and_returns_the_budget() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.seller.decline_next();
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Failed);
    assert!(matches!(record.denial, Some(Denial::SellerDeclined { .. })));
    let credential = world.rail.lookup(&record.reference).await.unwrap().unwrap();
    assert_eq!(credential.state, ProviderState::Revoked);
    assert_eq!(world.day_used(), 0);
    assert_eq!(world.charges(&record).await, 0);
}

#[tokio::test]
async fn the_budget_is_not_returned_while_the_credential_cannot_be_revoked() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.seller.decline_next();
    while record.state != PaymentState::Unknown {
        world.step(&mut record).await;
    }
    // The provider is down, so the credential may still be live.
    FaultInjection::outage_next(world.rail.as_ref());
    assert_eq!(
        world.step(&mut record).await,
        Step::TryLater(Wait::RailUnavailable)
    );
    assert_eq!(record.state, PaymentState::Unknown);
    assert_eq!(world.day_used(), 1_250);

    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Failed);
    assert_eq!(world.day_used(), 0);
}

#[tokio::test]
async fn a_rail_decline_ends_the_payment_and_returns_the_budget() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.rail.decline_next();
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Failed);
    assert!(matches!(record.denial, Some(Denial::RailDeclined { .. })));
    assert_eq!(world.day_used(), 0);
}

#[tokio::test]
async fn an_outage_at_the_rail_or_the_seller_is_tried_again_later() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    while record.state != PaymentState::Submitted {
        world.step(&mut record).await;
    }
    FaultInjection::outage_next(world.rail.as_ref());
    assert_eq!(
        world.step(&mut record).await,
        Step::TryLater(Wait::RailUnavailable)
    );
    CheckoutFaults::outage_next(&world.seller);
    assert_eq!(
        world.step(&mut record).await,
        Step::TryLater(Wait::SellerUnavailable)
    );
    assert_eq!(world.drive(&mut record).await, Step::Paid);
    assert_eq!(world.charges(&record).await, 1);
}

#[tokio::test]
async fn a_seller_review_waits_and_is_paid_when_the_review_ends() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    world.seller.review_next();
    assert_eq!(
        world.drive(&mut record).await,
        Step::TryLater(Wait::SellerReview)
    );
    assert_eq!(
        world.drive(&mut record).await,
        Step::TryLater(Wait::SellerReview)
    );
    assert_eq!(world.day_used(), 1_250);
    world.seller.end_review(&record.reference);
    assert_eq!(world.drive(&mut record).await, Step::Paid);
}

#[tokio::test]
async fn a_slow_approval_is_paid_on_a_fresh_quote_with_the_same_terms() {
    let mut world = World::new();
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::NeedsApproval);
    let first = record.quote.clone().unwrap();

    // The owner takes eight minutes; the quote lived five.
    world.pass(crate::time::minutes(8));
    world.approve(&record);
    assert_eq!(world.drive(&mut record).await, Step::Paid);
    let paid_on = record.quote.clone().unwrap();
    assert_ne!(first.state, paid_on.state);
    assert!(first.same_terms(&paid_on));
}

#[tokio::test]
async fn a_price_that_changed_during_approval_goes_back_to_the_owner() {
    let mut world = World::new();
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::NeedsApproval);
    world.approve(&record);

    world.pass(crate::time::minutes(8));
    world
        .seller
        .set_price(TARGET, usd(1_300), "one forecast, dearer");
    // The approval was for 1,250. The fresh quote is not covered by it.
    assert_eq!(world.drive(&mut record).await, Step::NeedsApproval);
    assert_eq!(record.quote.as_ref().unwrap().amount, usd(1_300));
    assert_eq!(world.day_used(), 0);
    assert_eq!(world.rail.lookup(&record.reference).await.unwrap(), None);
}

#[tokio::test]
async fn a_price_that_changed_after_the_hold_lets_the_hold_go() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    while record.state != PaymentState::Held {
        world.step(&mut record).await;
    }
    world.pass(crate::time::minutes(6));
    world.seller.set_price(TARGET, usd(1_300), "dearer");
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Released);
    assert_eq!(record.denial, Some(Denial::TermsChanged));
    assert_eq!(world.day_used(), 0);
}

#[tokio::test]
async fn a_credential_that_lapsed_unsent_ends_the_payment_unpaid() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    while record.state != PaymentState::Submitted {
        world.step(&mut record).await;
    }
    world.pass(crate::time::minutes(11));
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Failed);
    assert_eq!(record.denial, Some(Denial::NeverCharged));
    assert_eq!(world.day_used(), 0);
}

#[tokio::test]
async fn an_instrument_enrolled_on_no_configured_rail_lets_the_hold_go() {
    let mut world = World::new().with_open_mandate();
    // The instrument is enrolled only on a rail this VTA does not run.
    world.instrument.rails[0].rail = RailId::new("test.absent").unwrap();
    let mut record = world.record("order-1");
    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Released);
    assert_eq!(record.denial, Some(Denial::NoRail));
    assert_eq!(world.day_used(), 0);
}

#[tokio::test]
async fn the_owner_saying_no_or_not_answering_ends_the_payment() {
    let mut world = World::new();
    let mut record = world.record("order-1");
    world.drive(&mut record).await;
    assert_eq!(owner_denied(&mut record, world.now), Step::Ended);
    assert_eq!(record.state, PaymentState::Denied);
    assert_eq!(record.denial, Some(Denial::OwnerDenied));
    // A later approval cannot revive it.
    world.approve(&record);
    assert_eq!(world.drive(&mut record).await, Step::Ended);

    let mut record = world.record("order-2");
    world.drive(&mut record).await;
    assert_eq!(approval_expired(&mut record, world.now), Step::Ended);
    assert_eq!(record.state, PaymentState::Expired);
}

#[tokio::test]
async fn a_payment_can_be_cancelled_only_before_anything_is_sent() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    while record.state != PaymentState::Held {
        world.step(&mut record).await;
    }
    assert!(cancel(&mut record, &mut world.ledger, world.now));
    assert_eq!(record.state, PaymentState::Released);
    assert_eq!(world.day_used(), 0);

    let mut record = world.record("order-2");
    while record.state != PaymentState::Submitted {
        world.step(&mut record).await;
    }
    assert!(!cancel(&mut record, &mut world.ledger, world.now));
    assert_eq!(
        world.ledger.entry(&record.reference).unwrap().state,
        EntryState::Submitted
    );
    assert_eq!(world.drive(&mut record).await, Step::Paid);
}

#[tokio::test]
async fn two_payments_share_one_budget() {
    let mut world = World::new().with_open_mandate();
    // The mandate allows 3,000 a day; each payment is 1,250.
    for reference in ["order-1", "order-2"] {
        let mut record = world.record(reference);
        assert_eq!(world.drive(&mut record).await, Step::Paid);
    }
    let mut third = world.record("order-3");
    assert_eq!(world.drive(&mut third).await, Step::Ended);
    assert!(matches!(third.denial, Some(Denial::OverBudget { .. })));
    assert_eq!(world.day_used(), 2_500);
}

#[tokio::test]
async fn a_held_payment_gets_no_credential_once_its_instrument_is_frozen() {
    let mut world = World::new().with_open_mandate();
    let mut record = world.record("order-1");
    while record.state != PaymentState::Held {
        world.step(&mut record).await;
    }
    assert_eq!(world.day_used(), 1_250);
    world.instrument.status = crate::model::InstrumentStatus::Frozen;

    assert_eq!(world.drive(&mut record).await, Step::Ended);
    assert_eq!(record.state, PaymentState::Released);
    assert_eq!(record.denial, Some(Denial::InstrumentNotUsable));
    // Nothing was minted and the budget is back.
    assert_eq!(world.rail.lookup(&record.reference).await.unwrap(), None);
    assert_eq!(world.day_used(), 0);
}
