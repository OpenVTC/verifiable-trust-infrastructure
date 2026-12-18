//! A policy's limits, and the calendar windows they are counted over.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use std::time::SystemTime;

use crate::money::Currency;

/// A calendar period a limit is counted over, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Window {
    /// From 00:00 UTC.
    Day,
    /// From 00:00 UTC on Monday.
    Week,
    /// From 00:00 UTC on the first of the month.
    Month,
}

impl Window {
    /// Every window, shortest first.
    pub const ALL: [Window; 3] = [Window::Day, Window::Week, Window::Month];

    /// When the window containing `at` began.
    pub fn start(self, at: SystemTime) -> SystemTime {
        let date = crate::time::utc_day(at);
        let first = match self {
            Window::Day => date,
            Window::Week => date
                .checked_sub(
                    jiff::Span::new().days(i64::from(date.weekday().to_monday_zero_offset())),
                )
                .unwrap_or(date),
            Window::Month => date.first_of_month(),
        };
        crate::time::start_of_day(first)
    }
}

/// An amount and a number of payments allowed in one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WindowLimit {
    /// The most that may be spent, in minor units.
    pub amount: u64,
    /// The most payments that may be made.
    pub count: u32,
}

/// The limits for one currency.
///
/// Every field is required: absence never means "no limit"
/// (the workspace rule that a missing scope field reads as the most
/// restrictive). An owner who wants a wide limit writes a large number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    /// The largest single payment, in minor units.
    pub per_payment: u64,
    /// The daily limit.
    pub day: WindowLimit,
    /// The weekly limit.
    pub week: WindowLimit,
    /// The monthly limit.
    pub month: WindowLimit,
}

impl Limits {
    /// The limit for `window`.
    pub fn window(&self, window: Window) -> WindowLimit {
        match window {
            Window::Day => self.day,
            Window::Week => self.week,
            Window::Month => self.month,
        }
    }

    /// The tighter of the two in every field: what a child context gets when
    /// its parent also sets limits. A child can only narrow.
    pub fn narrowed_by(&self, other: &Limits) -> Limits {
        let tighter = |a: WindowLimit, b: WindowLimit| WindowLimit {
            amount: a.amount.min(b.amount),
            count: a.count.min(b.count),
        };
        Limits {
            per_payment: self.per_payment.min(other.per_payment),
            day: tighter(self.day, other.day),
            week: tighter(self.week, other.week),
            month: tighter(self.month, other.month),
        }
    }
}

/// What an instrument may spend: one line of limits per currency.
///
/// A currency with no line is refused. There is no conversion.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    /// The limits, by currency.
    pub lines: BTreeMap<Currency, Limits>,
}

impl Policy {
    /// The limits for `currency`, if the policy allows it at all.
    pub fn limits_for(&self, currency: &Currency) -> Option<&Limits> {
        self.lines.get(currency)
    }

    /// This policy narrowed by a parent's: a currency stays only if both
    /// allow it, at the tighter limit in every field.
    pub fn narrowed_by(&self, parent: &Policy) -> Policy {
        let lines = self
            .lines
            .iter()
            .filter_map(|(currency, limits)| {
                parent
                    .lines
                    .get(currency)
                    .map(|theirs| (currency.clone(), limits.narrowed_by(theirs)))
            })
            .collect();
        Policy { lines }
    }
}

/// When an owner's approval of a payment must carry a proof that the owner
/// was verified on their device, beyond the device's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "proof", content = "amount")]
#[non_exhaustive]
pub enum ProofRule {
    /// Every approval.
    Always,
    /// An approval of more than this many minor units.
    Above(u64),
    /// None: the signature is enough.
    Never,
}

/// An instrument's approval rules, by currency.
///
/// A currency with no rule always needs the proof, and so does an instrument
/// with no rules at all: absence is the strictest reading.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalPolicy {
    /// The rule for each currency that has one.
    pub lines: BTreeMap<Currency, ProofRule>,
}

impl ApprovalPolicy {
    /// Whether approving a payment of `amount` needs the proof.
    /// Whether lifting a freeze needs a proof that the owner was verified on
    /// their device: yes, unless there are rules and every one of them says
    /// a proof is never needed. Lifting a freeze names no amount, so it is
    /// held to the strictest rule the instrument has.
    pub fn unfreeze_needs_proof(&self) -> bool {
        self.lines.is_empty() || self.lines.values().any(|rule| *rule != ProofRule::Never)
    }

    /// Whether approving a payment of `amount` needs that proof.
    pub fn needs_proof(&self, amount: &crate::money::Money) -> bool {
        match self.lines.get(&amount.currency) {
            Some(ProofRule::Never) => false,
            Some(ProofRule::Above(limit)) => amount.amount > *limit,
            Some(ProofRule::Always) | None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_approval_needs_proof_unless_a_rule_for_its_currency_says_otherwise() {
        use crate::money::Money;
        let usd = |amount| Money::new(amount, Currency::new("USD").unwrap());
        let eur = |amount| Money::new(amount, Currency::new("EUR").unwrap());
        let none = ApprovalPolicy::default();
        assert!(none.needs_proof(&usd(1)));

        let mut rules = ApprovalPolicy::default();
        rules
            .lines
            .insert(Currency::new("USD").unwrap(), ProofRule::Above(500));
        assert!(!rules.needs_proof(&usd(499)));
        assert!(
            !rules.needs_proof(&usd(500)),
            "at the amount is not above it"
        );
        assert!(rules.needs_proof(&usd(501)));
        // A rule for one currency says nothing about another.
        assert!(rules.needs_proof(&eur(1)));

        rules
            .lines
            .insert(Currency::new("EUR").unwrap(), ProofRule::Never);
        assert!(!rules.needs_proof(&eur(u64::MAX)));
    }

    fn at(text: &str) -> SystemTime {
        crate::time::parse(text).unwrap()
    }

    fn limits(per_payment: u64, day: u64, week: u64, month: u64) -> Limits {
        let window = |amount| WindowLimit { amount, count: 10 };
        Limits {
            per_payment,
            day: window(day),
            week: window(week),
            month: window(month),
        }
    }

    #[test]
    fn a_week_starts_on_monday_and_a_month_on_the_first_in_utc() {
        // 2026-12-16 is a Wednesday.
        let now = at("2026-12-16T15:30:00Z");
        assert_eq!(Window::Day.start(now), at("2026-12-16T00:00:00Z"));
        assert_eq!(Window::Week.start(now), at("2026-12-14T00:00:00Z"));
        assert_eq!(Window::Month.start(now), at("2026-12-01T00:00:00Z"));
        // A Monday is its own week's start; a week may begin in the month
        // before.
        assert_eq!(
            Window::Week.start(at("2026-12-14T00:00:00Z")),
            at("2026-12-14T00:00:00Z")
        );
        assert_eq!(
            Window::Week.start(at("2027-01-01T09:00:00Z")),
            at("2026-12-28T00:00:00Z")
        );
    }

    #[test]
    fn a_limit_left_out_does_not_deserialize() {
        let missing_month = serde_json::json!({
            "perPayment": 100,
            "day": {"amount": 100, "count": 1},
            "week": {"amount": 100, "count": 1}
        });
        assert!(serde_json::from_value::<Limits>(missing_month).is_err());
    }

    #[test]
    fn a_child_policy_can_only_narrow() {
        let usd = Currency::new("USD").unwrap();
        let eur = Currency::new("EUR").unwrap();
        let child = Policy {
            lines: BTreeMap::from([
                (usd.clone(), limits(500, 1_000, 9_000, 9_000)),
                (eur.clone(), limits(500, 1_000, 9_000, 9_000)),
            ]),
        };
        let parent = Policy {
            lines: BTreeMap::from([(usd.clone(), limits(200, 2_000, 5_000, 20_000))]),
        };
        let narrowed = child.narrowed_by(&parent);
        // The parent does not allow EUR, so the child does not either.
        assert!(narrowed.limits_for(&eur).is_none());
        assert_eq!(
            narrowed.limits_for(&usd),
            Some(&limits(200, 1_000, 5_000, 9_000))
        );
    }
}
