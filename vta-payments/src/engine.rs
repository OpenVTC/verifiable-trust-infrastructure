//! The payment engine: one payment, a step at a time.
//!
//! [`advance`] moves a [`PaymentRecord`] one step through payments.md §8 and
//! returns. It makes at most one call that can move money per step, and what
//! it needs to carry on is in the record, so the caller stores the record
//! (and the ledger) after every step and a process that dies between steps
//! resumes from the last one. Calling [`advance`] again is always safe: the
//! rail and the seller both treat the payment's reference as the same
//! payment.
//!
//! What it never does:
//!
//! - pay on an agent's word: what is held and approved is the [`Quote`] it
//!   fetched from the seller;
//! - hand a credential's secret to the record, the caller or the agent;
//! - release a hold while a credential that could still be charged exists;
//! - pay again while an outcome is unknown: it asks the seller, then the
//!   rail.

use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime};

use crate::checkout::{
    CheckoutError, CheckoutOutcome, CheckoutProtocol, Quote, Receipt, SellerIdentity, SellerStatus,
};
use crate::guard;
use crate::ledger::{HoldRequest, Ledger};
use crate::limits::Policy;
use crate::mandate::{Mandate, MandateTerms};
use crate::model::{DeploymentMode, Instrument, InstrumentStatus, PaymentReference, PaymentState};
use crate::rail::{
    CredentialRef, MintOutcome, MintRequest, ProviderState, Rail, RailDescriptor, RailError,
    RevokeOutcome,
};
use crate::router::{Route, RouteRequest, route};

/// What stands in for text that was refused by [`guard`].
const WITHHELD: &str = "(withheld)";

/// The engine's settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfig {
    /// How long budget is held before anything has been sent.
    pub hold_ttl: Duration,
    /// How long a credential lives.
    pub credential_ttl: Duration,
    /// Whether a seller whose identity did not verify may be paid at all.
    pub allow_unverified_sellers: bool,
}

impl Default for EngineConfig {
    /// Fifteen minutes to hold, ten for a credential, verified sellers only.
    fn default() -> Self {
        Self {
            hold_ttl: crate::time::minutes(15),
            credential_ttl: crate::time::minutes(10),
            allow_unverified_sellers: false,
        }
    }
}

/// Why a payment ended without being paid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "code")]
#[non_exhaustive]
pub enum Denial {
    /// The instrument is not active, or not in scope for the context.
    InstrumentNotUsable,
    /// The seller's identity did not verify, and such sellers are not paid.
    SellerNotVerified,
    /// A limit would be passed.
    OverBudget {
        /// Which limit, and what remains.
        detail: String,
    },
    /// No rail can make the payment.
    NoRail,
    /// The seller's request could not be read.
    SellerRequestInvalid {
        /// What was wrong.
        detail: String,
    },
    /// The seller's request carried a card number.
    CardDataInRequest,
    /// The owner said no.
    OwnerDenied,
    /// The owner did not answer in time.
    ApprovalExpired,
    /// The caller withdrew the payment.
    Cancelled,
    /// The hold lapsed before anything was sent.
    HoldLapsed,
    /// The seller changed who or how much after approval.
    TermsChanged,
    /// The provider declined.
    RailDeclined {
        /// The provider's reason.
        reason: String,
    },
    /// The provider refused the request.
    RailRefused {
        /// What it said.
        detail: String,
    },
    /// The seller declined.
    SellerDeclined {
        /// The seller's reason.
        reason: String,
    },
    /// The credential lapsed or was withdrawn before the seller charged it.
    NeverCharged,
    /// The seller asked more than the caller's `maxAmount`, or in another
    /// currency.
    OverMaxAmount,
}

/// One payment and everything needed to carry it on.
///
/// Safe to store, log and show: it holds a credential's reference, never its
/// secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaymentRecord {
    /// The caller's reference: the idempotency key end to end.
    pub reference: PaymentReference,
    /// The instrument paying.
    pub instrument: String,
    /// The context the payment is made in.
    pub context: String,
    /// The agent that asked.
    pub agent: String,
    /// Where the seller's request is fetched from.
    pub target: String,
    /// Where the payment stands.
    pub state: PaymentState,
    /// Every state it has been in, and when.
    #[serde(with = "crate::time::serde_stamped")]
    pub history: Vec<(SystemTime, PaymentState)>,
    /// What the seller asks for, as the VTA fetched and checked it.
    pub quote: Option<Quote>,
    /// The mandate that authorised it.
    pub mandate: Option<String>,
    /// Whether it was authorised with nobody present.
    pub unattended: bool,
    /// The rail chosen. Fixed before anything is minted.
    pub route: Option<Route>,
    /// When the credential lapses. Fixed with the rail, so a repeat asks for
    /// the same credential.
    #[serde(default, with = "affinidi_time::serde_rfc3339_option")]
    pub credential_expires_at: Option<SystemTime>,
    /// The provider's name for the credential.
    pub credential: Option<CredentialRef>,
    /// The seller's receipt.
    pub receipt: Option<Receipt>,
    /// Why it ended unpaid; while the outcome is unknown, why it is expected
    /// to.
    pub denial: Option<Denial>,
    /// When the receipt's document was removed under the instrument's
    /// retention. The receipt's charge reference and verification stay.
    #[serde(
        default,
        with = "affinidi_time::serde_rfc3339_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub receipt_removed_at: Option<SystemTime>,
    /// The open mandate the agent asked to pay under (`pay`'s `mandateId`):
    /// no other open mandate covers it. Fixed when asked, part of what the
    /// reference names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub under: Option<String>,
    /// The most the caller agreed to pay (`pay`'s `maxAmount`): a ceiling,
    /// never the amount, which is the seller's. Fixed when asked, part of
    /// what the reference names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_amount: Option<crate::money::Money>,
}

impl PaymentRecord {
    /// A payment an agent has just asked for.
    pub fn new(
        reference: PaymentReference,
        instrument: &str,
        context: &str,
        agent: &str,
        target: &str,
        now: SystemTime,
    ) -> Self {
        Self {
            reference,
            instrument: instrument.to_owned(),
            context: context.to_owned(),
            agent: agent.to_owned(),
            target: target.to_owned(),
            state: PaymentState::Requested,
            history: vec![(now, PaymentState::Requested)],
            quote: None,
            mandate: None,
            unattended: false,
            route: None,
            credential_expires_at: None,
            credential: None,
            receipt: None,
            denial: None,
            receipt_removed_at: None,
            under: None,
            max_amount: None,
        }
    }

    fn become_state(&mut self, next: PaymentState, now: SystemTime) {
        debug_assert!(
            self.state.can_become(next),
            "{:?} cannot become {next:?}",
            self.state
        );
        self.state = next;
        self.history.push((now, next));
    }

    fn end(&mut self, state: PaymentState, denial: Denial, now: SystemTime) -> Step {
        self.denial = Some(denial);
        self.become_state(state, now);
        Step::Ended
    }

    /// Records why the payment is expected to fail and hands it to the
    /// unknown-outcome path, which ends it only once no credential can still
    /// be charged.
    fn doubt(&mut self, denial: Denial, now: SystemTime) -> Step {
        self.denial.get_or_insert(denial);
        self.become_state(PaymentState::Unknown, now);
        Step::Continue
    }
}

/// Why the caller should come back later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Wait {
    /// The provider cannot be reached.
    RailUnavailable,
    /// The seller cannot be reached.
    SellerUnavailable,
    /// The seller is reviewing the payment.
    SellerReview,
    /// What happened is not yet known.
    OutcomeUnknown,
    /// The payment waits for its owner and the instrument has been stopped
    /// since. Nothing happens until the owner lifts the stop.
    InstrumentStopped,
}

/// What one step came to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    /// There is more to do now: store the record and call again.
    Continue,
    /// Paid. The receipt is in the record.
    Paid,
    /// The owner must approve the record's quote. Call again once a closed
    /// mandate for it exists, or end it with [`owner_denied`] or
    /// [`approval_expired`].
    NeedsApproval,
    /// The owner must act at the provider or the bank. Call again afterwards.
    NeedsOwner {
        /// Where the owner's device goes.
        url: String,
    },
    /// Nothing can be done now. Call again later with the same record.
    TryLater(Wait),
    /// The payment has ended unpaid, or was already over. The record says
    /// why.
    Ended,
}

/// Who may spend what: read fresh by the caller for every step.
#[derive(Debug, Clone, Copy)]
pub struct Authority<'a> {
    /// The instrument.
    pub instrument: &'a Instrument,
    /// The instrument's own policy, already narrowed by its contexts.
    pub policy: &'a Policy,
    /// The mandates in force on it.
    pub mandates: &'a [Mandate],
}

/// What the engine reaches the outside through.
#[derive(Clone, Copy)]
pub struct Env<'a> {
    /// The checkout protocol the seller speaks.
    pub checkout: &'a dyn CheckoutProtocol,
    /// The rails configured on this VTA.
    pub rails: &'a [&'a dyn Rail],
    /// Who runs this VTA.
    pub mode: DeploymentMode,
    /// The settings.
    pub config: EngineConfig,
}

/// Text from outside, refused whole if it carries a card number.
fn clean(text: &str) -> String {
    if guard::check_text(text).is_ok() {
        text.to_owned()
    } else {
        WITHHELD.to_owned()
    }
}

fn carries_card_data<T: Serialize>(value: &T) -> bool {
    // A value that cannot be read is treated as one that failed the check.
    serde_json::to_value(value).map_or(true, |json| guard::check_json(&json).is_err())
}

/// The owner said no to a payment that was waiting for them.
pub fn owner_denied(record: &mut PaymentRecord, now: SystemTime) -> Step {
    if record.state == PaymentState::AwaitingApproval {
        record.end(PaymentState::Denied, Denial::OwnerDenied, now)
    } else {
        Step::Ended
    }
}

/// The owner did not answer in time.
pub fn approval_expired(record: &mut PaymentRecord, now: SystemTime) -> Step {
    if record.state == PaymentState::AwaitingApproval {
        record.end(PaymentState::Expired, Denial::ApprovalExpired, now)
    } else {
        Step::Ended
    }
}

/// Withdraws a payment, if nothing has been sent yet. Answers whether it was
/// withdrawn: once a credential may exist, a payment can only run its course.
pub fn cancel(record: &mut PaymentRecord, ledger: &mut Ledger, now: SystemTime) -> bool {
    match record.state {
        PaymentState::Requested | PaymentState::AwaitingApproval => {
            record.end(PaymentState::Denied, Denial::Cancelled, now);
            true
        }
        PaymentState::Held => {
            // Nothing was sent, so the hold can simply go.
            let _ = ledger.release(&record.reference);
            record.end(PaymentState::Released, Denial::Cancelled, now);
            true
        }
        _ => false,
    }
}

/// Moves a payment one step.
pub async fn advance(
    record: &mut PaymentRecord,
    ledger: &mut Ledger,
    authority: &Authority<'_>,
    env: &Env<'_>,
    now: SystemTime,
) -> Step {
    match record.state {
        PaymentState::Requested | PaymentState::AwaitingApproval => {
            decide(record, ledger, authority, env, now).await
        }
        PaymentState::Held => choose_rail(record, ledger, authority, env, now).await,
        PaymentState::Submitted => pay(record, ledger, env, now).await,
        PaymentState::Unknown => resolve(record, ledger, env, now).await,
        PaymentState::Captured => Step::Paid,
        _ => Step::Ended,
    }
}

/// Whether `amount` is at most `max`, in the same currency.
fn within_max(amount: &crate::money::Money, max: &crate::money::Money) -> bool {
    amount.currency == max.currency && amount.amount <= max.amount
}

/// Fetches a fresh quote into `fresh`. `Err` is the step to return.
async fn fetch_quote(record: &PaymentRecord, env: &Env<'_>) -> Result<Quote, Result<Wait, Denial>> {
    match env.checkout.quote(&record.target, &record.reference).await {
        Ok(quote) if carries_card_data(&quote) => Err(Err(Denial::CardDataInRequest)),
        Ok(quote) => Ok(quote),
        Err(CheckoutError::Unavailable) => Err(Ok(Wait::SellerUnavailable)),
        Err(error) => Err(Err(Denial::SellerRequestInvalid {
            detail: clean(&error.to_string()),
        })),
    }
}

/// Requested or awaiting approval: read the seller's request, find the
/// authority for it, and hold the budget.
async fn decide(
    record: &mut PaymentRecord,
    ledger: &mut Ledger,
    authority: &Authority<'_>,
    env: &Env<'_>,
    now: SystemTime,
) -> Step {
    if authority.instrument.id != record.instrument
        || !authority.instrument.usable_in(&record.context)
    {
        // A payment already put to its owner waits out a stop: it is neither
        // paid nor ended, and the owner is not asked again meanwhile.
        if authority.instrument.id == record.instrument
            && record.state == PaymentState::AwaitingApproval
            && authority.instrument.scope.covers(&record.context)
            && matches!(
                authority.instrument.status,
                InstrumentStatus::Frozen | InstrumentStatus::Suspended
            )
        {
            return Step::TryLater(Wait::InstrumentStopped);
        }
        return record.end(PaymentState::Denied, Denial::InstrumentNotUsable, now);
    }
    if record
        .quote
        .as_ref()
        .is_none_or(|quote| quote.is_expired(now))
    {
        match fetch_quote(record, env).await {
            Ok(quote) => record.quote = Some(quote),
            Err(Ok(wait)) => return Step::TryLater(wait),
            Err(Err(denial)) => return record.end(PaymentState::Denied, denial, now),
        }
    }
    let Some(quote) = record.quote.clone() else {
        return Step::TryLater(Wait::SellerUnavailable);
    };
    // A ceiling the caller agreed to: nothing is held for more, or in another
    // currency (`pay` rule 9). Later terms must be the same terms, so this
    // one check covers them.
    if let Some(max) = &record.max_amount
        && !within_max(&quote.amount, max)
    {
        return record.end(PaymentState::Denied, Denial::OverMaxAmount, now);
    }
    let verified = matches!(quote.seller.identity, SellerIdentity::Verified { .. });
    if !verified && !env.config.allow_unverified_sellers {
        return record.end(PaymentState::Denied, Denial::SellerNotVerified, now);
    }

    let mandate = authority.mandates.iter().find(|mandate| {
        // Named, only that open mandate; a closed one is this payment alone.
        let named = match (&record.under, &mandate.terms) {
            (Some(under), MandateTerms::Open { .. }) => &mandate.id == under,
            _ => true,
        };
        named
            && mandate.instrument == record.instrument
            && mandate.agent == record.agent
            && mandate.covers(
                &record.reference,
                &quote.seller.id,
                verified,
                &quote.amount,
                now,
            )
    });
    let request = HoldRequest {
        reference: record.reference.clone(),
        amount: quote.amount.clone(),
        seller: quote.seller.id.clone(),
        expires_at: now + env.config.hold_ttl,
        mandate: None,
    };
    let Some(mandate) = mandate else {
        // Do not trouble the owner with a payment the limits refuse anyway.
        if let Err(refusal) = ledger.clone().authorize(authority.policy, &request, now) {
            return record.end(
                PaymentState::Denied,
                Denial::OverBudget {
                    detail: refusal.to_string(),
                },
                now,
            );
        }
        if record.state == PaymentState::Requested {
            record.become_state(PaymentState::AwaitingApproval, now);
        }
        return Step::NeedsApproval;
    };

    // A mandate narrows the instrument's policy and never widens it: the
    // instrument's limits count everything, an open mandate's its own.
    let (own, unattended) = match &mandate.terms {
        MandateTerms::Open { policy, .. } => (Some(policy), true),
        _ => (None, false),
    };
    let request = HoldRequest {
        mandate: own.map(|_| mandate.id.clone()),
        ..request
    };
    if let Err(refusal) = ledger.authorize_within(authority.policy, own, &request, now) {
        return record.end(
            PaymentState::Denied,
            Denial::OverBudget {
                detail: refusal.to_string(),
            },
            now,
        );
    }
    record.mandate = Some(mandate.id.clone());
    record.unattended = unattended;
    record.become_state(PaymentState::Held, now);
    Step::Continue
}

/// Held: fix the rail and the credential's lifetime, before anything is
/// minted.
async fn choose_rail(
    record: &mut PaymentRecord,
    ledger: &mut Ledger,
    authority: &Authority<'_>,
    env: &Env<'_>,
    now: SystemTime,
) -> Step {
    let mut let_go = |record: &mut PaymentRecord, denial: Denial| {
        // Nothing has been minted, so the hold can simply go.
        let _ = ledger.release(&record.reference);
        record.end(PaymentState::Released, denial, now)
    };
    // Stopped since the budget was held: no credential is issued for it.
    if !authority.instrument.usable_in(&record.context) {
        return let_go(record, Denial::InstrumentNotUsable);
    }
    let Some(mut quote) = record.quote.clone() else {
        return let_go(record, Denial::HoldLapsed);
    };
    if quote.is_expired(now) {
        match fetch_quote(record, env).await {
            Ok(fresh) if quote.same_terms(&fresh) => {
                record.quote = Some(fresh.clone());
                quote = fresh;
            }
            Ok(_) => return let_go(record, Denial::TermsChanged),
            Err(Ok(wait)) => return Step::TryLater(wait),
            Err(Err(denial)) => return let_go(record, denial),
        }
    }
    let descriptors: Vec<RailDescriptor> = env.rails.iter().map(|rail| rail.describe()).collect();
    let request = RouteRequest {
        instrument: authority.instrument,
        amount: &quote.amount,
        accepted: &quote.accepted,
        mode: env.mode,
        unattended: record.unattended,
    };
    let Ok(routes) = route(&request, &descriptors) else {
        return let_go(record, Denial::NoRail);
    };
    let Some(chosen) = routes.into_iter().next() else {
        return let_go(record, Denial::NoRail);
    };
    if ledger.mark_submitted(&record.reference).is_err() {
        // The hold lapsed, or was let go, while the payment waited here.
        return record.end(PaymentState::Released, Denial::HoldLapsed, now);
    }
    record.route = Some(chosen);
    record.credential_expires_at = Some(now + env.config.credential_ttl);
    record.become_state(PaymentState::Submitted, now);
    Step::Continue
}

fn rail_for<'a>(env: &Env<'a>, route: &Route) -> Option<&'a dyn Rail> {
    env.rails
        .iter()
        .copied()
        .find(|rail| rail.describe().id == route.rail)
}

/// Submitted: mint the credential and send it to the seller. Both calls are
/// repeats of the same payment when made again.
async fn pay(
    record: &mut PaymentRecord,
    ledger: &mut Ledger,
    env: &Env<'_>,
    now: SystemTime,
) -> Step {
    let (Some(chosen), Some(expires_at), Some(mut quote)) = (
        record.route.clone(),
        record.credential_expires_at,
        record.quote.clone(),
    ) else {
        // A submitted record always has all three; without them, nothing can
        // be sent, and the unknown-outcome path decides how it ends.
        return record.doubt(Denial::NeverCharged, now);
    };
    if now >= expires_at {
        return record.doubt(Denial::NeverCharged, now);
    }
    let Some(rail) = rail_for(env, &chosen) else {
        return Step::TryLater(Wait::RailUnavailable);
    };
    if quote.is_expired(now) {
        match fetch_quote(record, env).await {
            Ok(fresh) if quote.same_terms(&fresh) => {
                record.quote = Some(fresh.clone());
                quote = fresh;
            }
            Ok(_) => return record.doubt(Denial::TermsChanged, now),
            Err(Ok(wait)) => return Step::TryLater(wait),
            Err(Err(denial)) => return record.doubt(denial, now),
        }
    }

    let request = MintRequest {
        key: record.reference.clone(),
        provider_reference: chosen.provider_reference.clone(),
        amount: quote.amount.clone(),
        seller: quote.seller.provider_account.clone(),
        expires_at,
    };
    let credential = match rail.mint(request).await {
        Ok(MintOutcome::Minted(credential)) => credential,
        Ok(MintOutcome::Declined { reason }) => {
            let reason = clean(&reason);
            return record.doubt(Denial::RailDeclined { reason }, now);
        }
        Ok(MintOutcome::NeedsOwner { url }) => return Step::NeedsOwner { url: clean(&url) },
        // A repeat under the same key is the same mint, so asking again later
        // is the lookup.
        Ok(MintOutcome::Unknown) => return Step::TryLater(Wait::OutcomeUnknown),
        Err(RailError::Unavailable) => return Step::TryLater(Wait::RailUnavailable),
        Err(error) => {
            let detail = clean(&error.to_string());
            return record.doubt(Denial::RailRefused { detail }, now);
        }
    };
    if guard::check_text(&credential.reference.0).is_err()
        || guard::check_text(credential.secret.expose()).is_err()
    {
        let detail = "the provider returned card data".to_owned();
        return record.doubt(Denial::RailRefused { detail }, now);
    }
    record.credential = Some(credential.reference.clone());

    let outcome = env
        .checkout
        .complete(&record.target, &quote, &credential, &record.reference)
        .await;
    match outcome {
        Ok(CheckoutOutcome::Paid(receipt)) => captured(record, ledger, receipt, now),
        Ok(CheckoutOutcome::Declined { reason }) => {
            let reason = clean(&reason);
            record.doubt(Denial::SellerDeclined { reason }, now)
        }
        Ok(CheckoutOutcome::NeedsOwner { url }) => Step::NeedsOwner { url: clean(&url) },
        Ok(CheckoutOutcome::SellerReview) => Step::TryLater(Wait::SellerReview),
        Ok(CheckoutOutcome::QuoteExpired) => {
            // The seller's clock is ahead of ours: fetch a fresh quote next.
            if let Some(held) = record.quote.as_mut() {
                held.expires_at = now;
            }
            Step::Continue
        }
        Ok(CheckoutOutcome::AlreadyUsed | CheckoutOutcome::Unknown) => {
            record.become_state(PaymentState::Unknown, now);
            Step::Continue
        }
        Err(CheckoutError::Unavailable) => Step::TryLater(Wait::SellerUnavailable),
        Err(error) => {
            let detail = clean(&error.to_string());
            record.doubt(Denial::SellerRequestInvalid { detail }, now)
        }
    }
}

fn captured(
    record: &mut PaymentRecord,
    ledger: &mut Ledger,
    receipt: Receipt,
    now: SystemTime,
) -> Step {
    let receipt = if carries_card_data(&receipt) {
        // Paid all the same; the document is not kept.
        Receipt {
            charge: clean(&receipt.charge),
            document: WITHHELD.to_owned(),
            verified: false,
        }
    } else {
        receipt
    };
    // The entry was marked submitted when the rail was chosen.
    let _ = ledger.capture(&record.reference);
    record.receipt = Some(receipt);
    record.denial = None;
    record.become_state(PaymentState::Captured, now);
    Step::Paid
}

/// Unknown: ask the seller, then the rail. The payment ends unpaid only once
/// no credential can still be charged.
async fn resolve(
    record: &mut PaymentRecord,
    ledger: &mut Ledger,
    env: &Env<'_>,
    now: SystemTime,
) -> Step {
    let seller_answers = env.checkout.describe().has_status_lookup;
    if seller_answers {
        match env.checkout.status(&record.target, &record.reference).await {
            Ok(SellerStatus::Paid(receipt)) => return captured(record, ledger, receipt, now),
            Ok(SellerStatus::Refunded) => {
                let amount = record.quote.as_ref().map_or(0, |quote| quote.amount.amount);
                let _ = ledger.capture(&record.reference);
                let _ = ledger.refund(&record.reference, amount);
                record.denial = None;
                record.become_state(PaymentState::Captured, now);
                record.become_state(PaymentState::Refunded, now);
                return Step::Ended;
            }
            Ok(SellerStatus::Disputed) => {
                let _ = ledger.capture(&record.reference);
                record.denial = None;
                record.become_state(PaymentState::Captured, now);
                record.become_state(PaymentState::Disputed, now);
                return Step::Ended;
            }
            Ok(SellerStatus::Held) => return Step::TryLater(Wait::SellerReview),
            Ok(SellerStatus::Failed { reason }) => {
                let reason = clean(&reason);
                record
                    .denial
                    .get_or_insert(Denial::SellerDeclined { reason });
            }
            // Not seen: the rail says whether the credential is still live.
            Ok(_) => {}
            Err(CheckoutError::Unavailable) => return Step::TryLater(Wait::SellerUnavailable),
            Err(_) => {}
        }
    }

    let Some(rail) = record
        .route
        .as_ref()
        .and_then(|chosen| rail_for(env, chosen))
    else {
        return if record.route.is_none() {
            // No rail was ever chosen, so no credential exists.
            fail(record, ledger, now)
        } else {
            Step::TryLater(Wait::RailUnavailable)
        };
    };
    // With the request it was minted by, where the record still has it: a
    // provider may only be able to find a credential that way.
    let request = match (&record.route, &record.quote, record.credential_expires_at) {
        (Some(chosen), Some(quote), Some(expires_at)) => Some(MintRequest {
            key: record.reference.clone(),
            provider_reference: chosen.provider_reference.clone(),
            amount: quote.amount.clone(),
            seller: quote.seller.provider_account.clone(),
            expires_at,
        }),
        _ => None,
    };
    let looked_up = match &request {
        Some(request) => rail.lookup_request(request).await,
        None => rail.lookup(&record.reference).await,
    };
    let found = match looked_up {
        Ok(found) => found,
        Err(_) => return Step::TryLater(Wait::RailUnavailable),
    };
    let Some(found) = found else {
        return fail(record, ledger, now);
    };
    record.credential.get_or_insert(found.credential.clone());
    match found.state {
        ProviderState::Used { charge } if !seller_answers => {
            // The provider is the only witness, and it says charged.
            let receipt = Receipt {
                charge: clean(&charge),
                document: String::new(),
                verified: false,
            };
            captured(record, ledger, receipt, now)
        }
        // Charged at the provider and not acknowledged by the seller: wait
        // for the seller, never release.
        ProviderState::Used { .. } => Step::TryLater(Wait::OutcomeUnknown),
        ProviderState::Active => {
            let lapsed = record.credential_expires_at.is_none_or(|at| now >= at);
            if !(seller_answers || record.denial.is_some() || lapsed) {
                return Step::TryLater(Wait::OutcomeUnknown);
            }
            match rail.revoke(&found.credential).await {
                Ok(RevokeOutcome::Revoked) => fail(record, ledger, now),
                // It changed under us: read it again next time.
                Ok(_) => Step::TryLater(Wait::OutcomeUnknown),
                Err(_) => Step::TryLater(Wait::RailUnavailable),
            }
        }
        // Revoked, expired, or a state added later that is not "charged".
        _ => fail(record, ledger, now),
    }
}

/// The owner stops a payment's credential (`payments/credentials/revoke`).
///
/// For a payment that is submitted or whose outcome is unknown; any other is
/// left as it is. The rail is asked where the credential stands and its
/// answer alone decides: a usable credential is revoked and the payment
/// fails, releasing its hold; a charged one is never revoked, and goes to
/// the unknown-outcome path to be recorded as paid. Where the rail holds no
/// credential yet the payment is only put in doubt, never failed here: a
/// request still in flight may be about to mint one, and the next step looks
/// again.
pub async fn revoke_credential(
    record: &mut PaymentRecord,
    ledger: &mut Ledger,
    env: &Env<'_>,
    now: SystemTime,
) -> Step {
    if !matches!(
        record.state,
        PaymentState::Submitted | PaymentState::Unknown
    ) {
        return Step::Ended;
    }
    let Some(rail) = record
        .route
        .as_ref()
        .and_then(|chosen| rail_for(env, chosen))
    else {
        return Step::TryLater(Wait::RailUnavailable);
    };
    let request = match (&record.route, &record.quote, record.credential_expires_at) {
        (Some(chosen), Some(quote), Some(expires_at)) => Some(MintRequest {
            key: record.reference.clone(),
            provider_reference: chosen.provider_reference.clone(),
            amount: quote.amount.clone(),
            seller: quote.seller.provider_account.clone(),
            expires_at,
        }),
        _ => None,
    };
    let looked_up = match &request {
        Some(request) => rail.lookup_request(request).await,
        None => rail.lookup(&record.reference).await,
    };
    let Ok(found) = looked_up else {
        return Step::TryLater(Wait::RailUnavailable);
    };
    let unknown = |record: &mut PaymentRecord| {
        if record.state == PaymentState::Submitted {
            record.become_state(PaymentState::Unknown, now);
        }
    };
    let Some(found) = found else {
        record.denial.get_or_insert(Denial::Cancelled);
        unknown(record);
        return Step::TryLater(Wait::OutcomeUnknown);
    };
    record.credential.get_or_insert(found.credential.clone());
    match found.state {
        // Charged: the payment was made. Nothing is revoked.
        ProviderState::Used { .. } => {
            unknown(record);
            resolve(record, ledger, env, now).await
        }
        ProviderState::Active => match rail.revoke(&found.credential).await {
            Ok(RevokeOutcome::Revoked) => {
                record.denial.get_or_insert(Denial::Cancelled);
                unknown(record);
                fail(record, ledger, now)
            }
            // It changed under us: the next request reads it again.
            Ok(_) => {
                unknown(record);
                Step::TryLater(Wait::OutcomeUnknown)
            }
            Err(_) => Step::TryLater(Wait::RailUnavailable),
        },
        // Revoked or expired already: no credential can still be charged.
        _ => {
            record.denial.get_or_insert(Denial::Cancelled);
            unknown(record);
            fail(record, ledger, now)
        }
    }
}

/// Ends an unknown payment as failed. Called only once no credential can
/// still be charged.
fn fail(record: &mut PaymentRecord, ledger: &mut Ledger, now: SystemTime) -> Step {
    let _ = ledger.release(&record.reference);
    let denial = record.denial.take().unwrap_or(Denial::NeverCharged);
    record.end(PaymentState::Failed, denial, now)
}
