//! The ledger: one per instrument, above every rail under it.
//!
//! [`Ledger::authorize`] is the one step that checks every window and places
//! the hold. It takes `&mut self`: whoever stores a ledger serialises access
//! per instrument, so two requests cannot both pass on the same remaining
//! budget. Because the ledger belongs to the instrument and not to a rail,
//! moving to another provider cannot spend a limit twice (payments.md §1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use std::time::SystemTime;

use crate::limits::{Policy, Window};
use crate::model::PaymentReference;
use crate::money::{Currency, Money};

/// Why the ledger refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LedgerError {
    /// The instrument is frozen.
    #[error("the instrument is frozen")]
    Frozen,
    /// The policy has no line for the currency.
    #[error("the policy does not allow {0:?}")]
    CurrencyNotAllowed(Currency),
    /// A payment of nothing.
    #[error("the amount is zero")]
    ZeroAmount,
    /// Larger than the largest single payment allowed.
    #[error("over the limit for one payment; the limit is {limit}")]
    OverPerPayment {
        /// The limit, in minor units.
        limit: u64,
    },
    /// It would take a window over its amount.
    #[error("over the {window:?} amount; {remaining} remains")]
    OverAmount {
        /// The window.
        window: Window,
        /// What is left in it, in minor units.
        remaining: u64,
    },
    /// It would take a window over its number of payments.
    #[error("over the {window:?} number of payments")]
    OverCount {
        /// The window.
        window: Window,
    },
    /// The reference was used before with a different amount or seller.
    #[error("the reference was used for a different payment")]
    ReferenceReused,
    /// No entry has the reference.
    #[error("no payment has that reference")]
    UnknownReference,
    /// The entry is not in a state the change applies to.
    #[error("the payment is {0:?}")]
    WrongState(EntryState),
    /// A refund larger than what was captured and not yet refunded.
    #[error("the refund is larger than what was paid")]
    RefundTooLarge,
    /// A total did not fit.
    #[error("amount out of range")]
    Overflow,
}

/// What a hold is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldRequest {
    /// The caller's reference: the idempotency key.
    pub reference: PaymentReference,
    /// What will be paid.
    pub amount: Money,
    /// The seller, as the VTA verified it.
    pub seller: String,
    /// When the hold lapses if nothing has been sent by then.
    pub expires_at: SystemTime,
    /// The open mandate it is held under, if any: its limits count only the
    /// entries held under it.
    pub mandate: Option<String>,
}

/// Where an entry stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EntryState {
    /// Budget reserved, nothing sent. Lapses at the entry's `expiresAt`.
    Held,
    /// A credential has gone to the seller. The hold stays until the outcome
    /// is known, however long that takes.
    Submitted,
    /// Paid.
    Captured,
    /// Let go: released, expired, or failed at the seller.
    Released,
}

/// One payment's line in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    /// What was authorised.
    pub amount: Money,
    /// The seller.
    pub seller: String,
    /// When it was authorised. This fixes the windows it counts in.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub placed_at: SystemTime,
    /// When an unsent hold lapses.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
    /// Where it stands.
    pub state: EntryState,
    /// How much of a captured payment has been refunded, in minor units.
    pub refunded: u64,
    /// The open mandate it was held under, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mandate: Option<String>,
}

impl Entry {
    /// What the entry takes from a budget now, in minor units.
    fn counted(&self) -> u64 {
        match self.state {
            EntryState::Held | EntryState::Submitted => self.amount.amount,
            EntryState::Captured => self.amount.amount.saturating_sub(self.refunded),
            EntryState::Released => 0,
        }
    }

    /// Whether it takes one of a window's payments. A fully refunded payment
    /// still does: it was made.
    fn counts_as_payment(&self) -> bool {
        !matches!(self.state, EntryState::Released)
    }
}

/// What [`Ledger::authorize`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authorized {
    /// A new hold was placed.
    Placed,
    /// The reference already had this payment; nothing changed. The caller
    /// reads its state and carries on from there.
    Existing(EntryState),
}

/// What is spent and left in one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowUsage {
    /// Held and captured, in minor units.
    pub used: u64,
    /// What remains, in minor units.
    pub remaining: u64,
    /// Payments made or held.
    pub payments: u32,
}

/// An instrument's ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ledger {
    entries: BTreeMap<PaymentReference, Entry>,
    frozen: bool,
}

impl Ledger {
    /// An empty ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stops every new hold. Existing entries are untouched: what was already
    /// sent still has an outcome to record.
    pub fn freeze(&mut self) {
        self.frozen = true;
    }

    /// Allows holds again.
    pub fn unfreeze(&mut self) {
        self.frozen = false;
    }

    /// Whether the ledger is frozen.
    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    /// The entry for `reference`.
    pub fn entry(&self, reference: &PaymentReference) -> Option<&Entry> {
        self.entries.get(reference)
    }

    /// Checks every limit and places the hold, in one step.
    ///
    /// A repeat of a reference with the same amount and seller changes
    /// nothing and returns [`Authorized::Existing`]; with different terms it
    /// is refused. Unsent holds that have lapsed by `now` are released first.
    pub fn authorize(
        &mut self,
        policy: &Policy,
        request: &HoldRequest,
        now: SystemTime,
    ) -> Result<Authorized, LedgerError> {
        self.authorize_within(policy, None, request, now)
    }

    /// [`authorize`](Self::authorize) under an open mandate: `policy`, the
    /// instrument's, counts every entry, and `mandate`'s limits count only
    /// the entries held under `request.mandate`. Both must admit the hold.
    pub fn authorize_within(
        &mut self,
        policy: &Policy,
        mandate: Option<&Policy>,
        request: &HoldRequest,
        now: SystemTime,
    ) -> Result<Authorized, LedgerError> {
        if let Some(existing) = self.entries.get(&request.reference) {
            return if existing.amount == request.amount && existing.seller == request.seller {
                Ok(Authorized::Existing(existing.state))
            } else {
                Err(LedgerError::ReferenceReused)
            };
        }
        if self.frozen {
            return Err(LedgerError::Frozen);
        }
        if request.amount.amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let currency = &request.amount.currency;
        // The instrument's limits over everything; a mandate's over its own.
        let mut checks = vec![(policy, None)];
        if let Some(mandate) = mandate {
            checks.push((
                mandate,
                Some(request.mandate.as_deref().unwrap_or_default()),
            ));
        }
        for (policy, _) in &checks {
            let limits = policy
                .limits_for(currency)
                .ok_or_else(|| LedgerError::CurrencyNotAllowed(currency.clone()))?;
            if request.amount.amount > limits.per_payment {
                return Err(LedgerError::OverPerPayment {
                    limit: limits.per_payment,
                });
            }
        }

        self.release_lapsed(now);

        for (policy, under) in &checks {
            let Some(limits) = policy.limits_for(currency) else {
                return Err(LedgerError::CurrencyNotAllowed(currency.clone()));
            };
            for window in Window::ALL {
                let limit = limits.window(window);
                let (used, payments) = self.usage_since(currency, window.start(now), *under)?;
                let remaining = limit.amount.saturating_sub(used);
                if request.amount.amount > remaining {
                    return Err(LedgerError::OverAmount { window, remaining });
                }
                if payments >= limit.count {
                    return Err(LedgerError::OverCount { window });
                }
            }
        }

        self.entries.insert(
            request.reference.clone(),
            Entry {
                amount: request.amount.clone(),
                seller: request.seller.clone(),
                placed_at: now,
                expires_at: request.expires_at,
                state: EntryState::Held,
                refunded: 0,
                mandate: request.mandate.clone(),
            },
        );
        Ok(Authorized::Placed)
    }

    /// Records that a credential has gone to the seller. From here the hold
    /// no longer lapses by itself.
    pub fn mark_submitted(&mut self, reference: &PaymentReference) -> Result<(), LedgerError> {
        self.change(reference, EntryState::Held, EntryState::Submitted)
    }

    /// Records that the payment was made.
    pub fn capture(&mut self, reference: &PaymentReference) -> Result<(), LedgerError> {
        self.change(reference, EntryState::Submitted, EntryState::Captured)
    }

    /// Lets a hold go: before anything was sent, or after the seller failed
    /// it. Never used while the outcome is unknown.
    pub fn release(&mut self, reference: &PaymentReference) -> Result<(), LedgerError> {
        let entry = self
            .entries
            .get_mut(reference)
            .ok_or(LedgerError::UnknownReference)?;
        match entry.state {
            EntryState::Held | EntryState::Submitted => {
                entry.state = EntryState::Released;
                Ok(())
            }
            state => Err(LedgerError::WrongState(state)),
        }
    }

    /// Returns `amount` of a captured payment to its budget.
    pub fn refund(&mut self, reference: &PaymentReference, amount: u64) -> Result<(), LedgerError> {
        let entry = self
            .entries
            .get_mut(reference)
            .ok_or(LedgerError::UnknownReference)?;
        if entry.state != EntryState::Captured {
            return Err(LedgerError::WrongState(entry.state));
        }
        let refunded = entry
            .refunded
            .checked_add(amount)
            .ok_or(LedgerError::Overflow)?;
        if refunded > entry.amount.amount {
            return Err(LedgerError::RefundTooLarge);
        }
        entry.refunded = refunded;
        Ok(())
    }

    /// Releases every unsent hold that has lapsed by `now`, and says how
    /// many.
    pub fn release_lapsed(&mut self, now: SystemTime) -> usize {
        let mut released = 0;
        for entry in self.entries.values_mut() {
            if entry.state == EntryState::Held && entry.expires_at <= now {
                entry.state = EntryState::Released;
                released += 1;
            }
        }
        released
    }

    /// What is spent and left in `window` at `now`, or `None` when the policy
    /// does not allow the currency.
    pub fn usage(
        &self,
        policy: &Policy,
        currency: &Currency,
        window: Window,
        now: SystemTime,
    ) -> Option<WindowUsage> {
        let limit = policy.limits_for(currency)?.window(window);
        let (used, payments) = self.usage_since(currency, window.start(now), None).ok()?;
        Some(WindowUsage {
            used,
            remaining: limit.amount.saturating_sub(used),
            payments,
        })
    }

    /// What was spent, and how many payments, in `currency` since `since`:
    /// every entry, or with `under` only those held under that mandate.
    fn usage_since(
        &self,
        currency: &Currency,
        since: SystemTime,
        under: Option<&str>,
    ) -> Result<(u64, u32), LedgerError> {
        let mut used: u64 = 0;
        let mut payments: u32 = 0;
        for entry in self.entries.values() {
            if &entry.amount.currency != currency || entry.placed_at < since {
                continue;
            }
            if under.is_some_and(|mandate| entry.mandate.as_deref() != Some(mandate)) {
                continue;
            }
            used = used
                .checked_add(entry.counted())
                .ok_or(LedgerError::Overflow)?;
            if entry.counts_as_payment() {
                payments = payments.checked_add(1).ok_or(LedgerError::Overflow)?;
            }
        }
        Ok((used, payments))
    }

    fn change(
        &mut self,
        reference: &PaymentReference,
        from: EntryState,
        to: EntryState,
    ) -> Result<(), LedgerError> {
        let entry = self
            .entries
            .get_mut(reference)
            .ok_or(LedgerError::UnknownReference)?;
        if entry.state == from {
            entry.state = to;
            Ok(())
        } else {
            Err(LedgerError::WrongState(entry.state))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{Limits, WindowLimit};

    fn usd() -> Currency {
        Currency::new("USD").unwrap()
    }

    fn now() -> SystemTime {
        // A Wednesday.
        crate::time::parse("2026-12-16T12:00:00Z").unwrap()
    }

    fn policy(per_payment: u64, day: u64, week: u64, month: u64, count: u32) -> Policy {
        let window = |amount| WindowLimit { amount, count };
        Policy {
            lines: BTreeMap::from([(
                usd(),
                Limits {
                    per_payment,
                    day: window(day),
                    week: window(week),
                    month: window(month),
                },
            )]),
        }
    }

    fn request(reference: &str, amount: u64) -> HoldRequest {
        HoldRequest {
            reference: PaymentReference::new(reference).unwrap(),
            amount: Money::new(amount, usd()),
            seller: "seller-1".to_owned(),
            expires_at: now() + crate::time::minutes(15),
            mandate: None,
        }
    }

    fn reference(text: &str) -> PaymentReference {
        PaymentReference::new(text).unwrap()
    }

    #[test]
    fn two_payments_cannot_both_pass_on_the_same_remaining_budget() {
        let policy = policy(100, 150, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        assert_eq!(
            ledger.authorize(&policy, &request("a", 100), now()),
            Ok(Authorized::Placed)
        );
        // The first is only held, not yet paid, and still counts in full.
        assert_eq!(
            ledger.authorize(&policy, &request("b", 100), now()),
            Err(LedgerError::OverAmount {
                window: Window::Day,
                remaining: 50
            })
        );
        assert_eq!(
            ledger.authorize(&policy, &request("c", 50), now()),
            Ok(Authorized::Placed)
        );
    }

    #[test]
    fn a_repeat_of_a_reference_returns_the_first_payment_and_holds_nothing_more() {
        let policy = policy(100, 150, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        ledger
            .authorize(&policy, &request("a", 100), now())
            .unwrap();
        assert_eq!(
            ledger.authorize(&policy, &request("a", 100), now()),
            Ok(Authorized::Existing(EntryState::Held))
        );
        let usage = ledger.usage(&policy, &usd(), Window::Day, now()).unwrap();
        assert_eq!((usage.used, usage.payments), (100, 1));

        // A repeat still answers when the instrument has since been frozen:
        // the caller needs the first payment's state, not a new refusal.
        ledger.freeze();
        assert_eq!(
            ledger.authorize(&policy, &request("a", 100), now()),
            Ok(Authorized::Existing(EntryState::Held))
        );
    }

    #[test]
    fn a_reference_reused_for_other_terms_is_refused() {
        let policy = policy(100, 150, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        ledger.authorize(&policy, &request("a", 10), now()).unwrap();
        assert_eq!(
            ledger.authorize(&policy, &request("a", 11), now()),
            Err(LedgerError::ReferenceReused)
        );
        let mut other_seller = request("a", 10);
        other_seller.seller = "seller-2".to_owned();
        assert_eq!(
            ledger.authorize(&policy, &other_seller, now()),
            Err(LedgerError::ReferenceReused)
        );
    }

    #[test]
    fn a_currency_the_policy_does_not_name_is_refused() {
        let policy = policy(100, 150, 1_000, 1_000, 10);
        let mut eur = request("a", 10);
        eur.amount = Money::new(10, Currency::new("EUR").unwrap());
        assert_eq!(
            Ledger::new().authorize(&policy, &eur, now()),
            Err(LedgerError::CurrencyNotAllowed(
                Currency::new("EUR").unwrap()
            ))
        );
        assert_eq!(
            Ledger::new().authorize(&Policy::default(), &request("a", 10), now()),
            Err(LedgerError::CurrencyNotAllowed(usd()))
        );
    }

    #[test]
    fn the_single_payment_limit_and_a_zero_amount_are_refused() {
        let policy = policy(100, 1_000, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        assert_eq!(
            ledger.authorize(&policy, &request("a", 101), now()),
            Err(LedgerError::OverPerPayment { limit: 100 })
        );
        assert_eq!(
            ledger.authorize(&policy, &request("b", 0), now()),
            Err(LedgerError::ZeroAmount)
        );
    }

    #[test]
    fn the_week_and_month_hold_when_the_day_has_room() {
        let policy = policy(100, 100, 150, 1_000, 10);
        let mut ledger = Ledger::new();
        // Monday of the same week.
        let monday = now() - crate::time::days(2);
        ledger
            .authorize(&policy, &request("mon", 100), monday)
            .unwrap();
        // Paid, so it does not lapse like an unsent hold.
        ledger.mark_submitted(&reference("mon")).unwrap();
        ledger.capture(&reference("mon")).unwrap();
        assert_eq!(
            ledger.authorize(&policy, &request("wed", 100), now()),
            Err(LedgerError::OverAmount {
                window: Window::Week,
                remaining: 50
            })
        );
        // The Monday after, the week is new and the month still counts both.
        let next_monday = monday + crate::time::days(7);
        assert_eq!(
            ledger.authorize(&policy, &request("next", 100), next_monday),
            Ok(Authorized::Placed)
        );
        let month = ledger
            .usage(&policy, &usd(), Window::Month, next_monday)
            .unwrap();
        assert_eq!(month.used, 200);
    }

    #[test]
    fn the_number_of_payments_is_limited_as_well_as_the_amount() {
        let policy = policy(100, 1_000, 1_000, 1_000, 2);
        let mut ledger = Ledger::new();
        ledger.authorize(&policy, &request("a", 1), now()).unwrap();
        ledger.authorize(&policy, &request("b", 1), now()).unwrap();
        assert_eq!(
            ledger.authorize(&policy, &request("c", 1), now()),
            Err(LedgerError::OverCount {
                window: Window::Day
            })
        );
    }

    #[test]
    fn a_frozen_ledger_places_no_hold_and_still_records_outcomes() {
        let policy = policy(100, 1_000, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        ledger.authorize(&policy, &request("a", 10), now()).unwrap();
        ledger.mark_submitted(&reference("a")).unwrap();
        ledger.freeze();
        assert_eq!(
            ledger.authorize(&policy, &request("b", 10), now()),
            Err(LedgerError::Frozen)
        );
        assert_eq!(ledger.capture(&reference("a")), Ok(()));
        ledger.unfreeze();
        assert_eq!(
            ledger.authorize(&policy, &request("b", 10), now()),
            Ok(Authorized::Placed)
        );
    }

    #[test]
    fn an_unsent_hold_lapses_and_a_submitted_one_never_does() {
        let policy = policy(100, 100, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        ledger
            .authorize(&policy, &request("unsent", 60), now())
            .unwrap();
        let later = now() + crate::time::minutes(16);
        // The lapsed hold is released by the next authorisation, which then
        // fits.
        assert_eq!(
            ledger.authorize(&policy, &request("sent", 60), later),
            Ok(Authorized::Placed)
        );
        assert_eq!(
            ledger.entry(&reference("unsent")).unwrap().state,
            EntryState::Released
        );

        ledger.mark_submitted(&reference("sent")).unwrap();
        let much_later = later + crate::time::hours(6);
        assert_eq!(ledger.release_lapsed(much_later), 0);
        assert_eq!(
            ledger.authorize(&policy, &request("third", 60), much_later),
            Err(LedgerError::OverAmount {
                window: Window::Day,
                remaining: 40
            })
        );
    }

    #[test]
    fn a_refund_returns_budget_and_cannot_exceed_what_was_paid() {
        let policy = policy(100, 100, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        ledger
            .authorize(&policy, &request("a", 100), now())
            .unwrap();
        // Not yet paid: nothing to refund.
        assert_eq!(
            ledger.refund(&reference("a"), 10),
            Err(LedgerError::WrongState(EntryState::Held))
        );
        ledger.mark_submitted(&reference("a")).unwrap();
        ledger.capture(&reference("a")).unwrap();

        ledger.refund(&reference("a"), 40).unwrap();
        let usage = ledger.usage(&policy, &usd(), Window::Day, now()).unwrap();
        assert_eq!((usage.used, usage.remaining, usage.payments), (60, 40, 1));
        assert_eq!(
            ledger.refund(&reference("a"), 61),
            Err(LedgerError::RefundTooLarge)
        );
        ledger.refund(&reference("a"), 60).unwrap();
        assert_eq!(
            ledger
                .usage(&policy, &usd(), Window::Day, now())
                .unwrap()
                .remaining,
            100
        );
    }

    #[test]
    fn a_payment_is_captured_only_after_it_was_submitted() {
        let policy = policy(100, 100, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        ledger.authorize(&policy, &request("a", 10), now()).unwrap();
        assert_eq!(
            ledger.capture(&reference("a")),
            Err(LedgerError::WrongState(EntryState::Held))
        );
        assert_eq!(
            ledger.capture(&reference("missing")),
            Err(LedgerError::UnknownReference)
        );
        ledger.mark_submitted(&reference("a")).unwrap();
        ledger.capture(&reference("a")).unwrap();
        assert_eq!(
            ledger.release(&reference("a")),
            Err(LedgerError::WrongState(EntryState::Captured))
        );
    }

    #[test]
    fn a_ledger_survives_being_stored_and_read_back() {
        let policy = policy(100, 100, 1_000, 1_000, 10);
        let mut ledger = Ledger::new();
        ledger.authorize(&policy, &request("a", 10), now()).unwrap();
        let stored = serde_json::to_string(&ledger).unwrap();
        assert_eq!(serde_json::from_str::<Ledger>(&stored).unwrap(), ledger);
    }
}
