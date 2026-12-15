//! Instruments, their scope, and the states a payment moves through.

use serde::{Deserialize, Serialize};

/// Why a model value could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ModelError {
    /// Not four ASCII digits.
    #[error("the last four digits are four digits")]
    InvalidLastFour,
    /// Not a reverse-domain identifier such as `com.example.rail`.
    #[error("a rail id is a reverse-domain name")]
    InvalidRailId,
    /// Empty, too long, or with characters outside the allowed set.
    #[error("not a valid reference")]
    InvalidReference,
}

/// The caller's own name for one payment: the idempotency key from the agent
/// to the seller (payments.md §5).
///
/// 1 to 128 characters of `A-Z a-z 0-9 . _ : -`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PaymentReference(String);

impl PaymentReference {
    /// Checks and wraps a reference.
    pub fn new(reference: &str) -> Result<Self, ModelError> {
        let ok = (1..=128).contains(&reference.len())
            && reference
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
        if ok {
            Ok(Self(reference.to_owned()))
        } else {
            Err(ModelError::InvalidReference)
        }
    }

    /// The reference.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PaymentReference {
    type Error = ModelError;
    fn try_from(reference: String) -> Result<Self, Self::Error> {
        Self::new(&reference)
    }
}

impl From<PaymentReference> for String {
    fn from(reference: PaymentReference) -> Self {
        reference.0
    }
}

/// An adapter's identifier, in reverse-domain form (`com.example.rail`).
///
/// The only place a provider is named. Lower-case letters, digits and
/// dashes in two or more dot-separated labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RailId(String);

impl RailId {
    /// Checks and wraps an identifier.
    pub fn new(id: &str) -> Result<Self, ModelError> {
        let labels: Vec<&str> = id.split('.').collect();
        let label_ok = |label: &&str| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if id.len() <= 128 && labels.len() >= 2 && labels.iter().all(label_ok) {
            Ok(Self(id.to_owned()))
        } else {
            Err(ModelError::InvalidRailId)
        }
    }

    /// The identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RailId {
    type Error = ModelError;
    fn try_from(id: String) -> Result<Self, Self::Error> {
        Self::new(&id)
    }
}

impl From<RailId> for String {
    fn from(id: RailId) -> Self {
        id.0
    }
}

/// What kind of payment method an instrument is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum InstrumentKind {
    /// The owner's own card, tokenized by a provider.
    OwnerCard,
    /// A virtual card a provider issued to a group.
    IssuedCard,
    /// A stablecoin account.
    StablecoinAccount,
}

/// Who runs the VTA, which decides the rails it may use (payments.md §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DeploymentMode {
    /// One person.
    Personal,
    /// A family or group, through a VTC.
    Community,
    /// A business registered with a payment provider.
    RegisteredBusiness,
}

/// The last four digits of a card, the most of a card number anything here
/// may hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LastFour(String);

impl LastFour {
    /// Checks and wraps four digits.
    pub fn new(digits: &str) -> Result<Self, ModelError> {
        if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) {
            Ok(Self(digits.to_owned()))
        } else {
            Err(ModelError::InvalidLastFour)
        }
    }

    /// The four digits.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for LastFour {
    type Error = ModelError;
    fn try_from(digits: String) -> Result<Self, Self::Error> {
        Self::new(&digits)
    }
}

impl From<LastFour> for String {
    fn from(digits: LastFour) -> Self {
        digits.0
    }
}

/// Where an instrument may be used.
///
/// A context is a materialised path (`acme/eng/team-a`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
#[non_exhaustive]
pub enum Scope {
    /// Every context of the VTA.
    Vta,
    /// One context, and nothing under it.
    Context {
        /// The context's path.
        path: String,
    },
    /// One context and every context under it.
    ContextTree {
        /// The path of the tree's root.
        path: String,
    },
}

impl Scope {
    /// Whether a payment made in `context` may use an instrument with this
    /// scope.
    ///
    /// A tree covers a path only at a `/` boundary: `acme/eng` covers
    /// `acme/eng/team-a` and never `acme/engineering`.
    pub fn covers(&self, context: &str) -> bool {
        match self {
            Scope::Vta => true,
            Scope::Context { path } => path == context,
            Scope::ContextTree { path } => {
                context == path
                    || context
                        .strip_prefix(path.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            }
        }
    }
}

/// Whether an instrument can be paid from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum InstrumentStatus {
    /// Enrolment at the rail's provider is not finished. Not usable.
    Pending,
    /// Usable.
    Active,
    /// Paused by its owner.
    Suspended,
    /// Stopped in an emergency; every credential under it is revoked.
    Frozen,
    /// Removed. Its history remains.
    Deleted,
}

/// An instrument's enrolment on one rail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RailBinding {
    /// The rail.
    pub rail: RailId,
    /// The provider's own reference for the enrolled payment method. Opaque,
    /// and never a card number: it is checked by [`crate::guard`] when the
    /// rail returns it.
    pub provider_reference: String,
}

/// A payment method: the unit of ownership, limits, freeze and history.
///
/// There is no field for a card number, an expiry date or a security code,
/// and none may be added (payments.md §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Instrument {
    /// The VTA's identifier for it.
    pub id: String,
    /// What it is.
    pub kind: InstrumentKind,
    /// The DID of the one party who may manage it.
    pub owner: String,
    /// The owner's own label.
    pub label: String,
    /// The card brand, for display. Absent for a stablecoin account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// The last four digits, for display. Absent for a stablecoin account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_four: Option<LastFour>,
    /// Where it may be used.
    pub scope: Scope,
    /// Whether it can be paid from.
    pub status: InstrumentStatus,
    /// The rails it is enrolled on.
    pub rails: Vec<RailBinding>,
}

impl Instrument {
    /// Whether a payment in `context` may use it now.
    pub fn usable_in(&self, context: &str) -> bool {
        self.status == InstrumentStatus::Active && self.scope.covers(context)
    }
}

/// Where a payment is in its life (payments.md §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PaymentState {
    /// Received, not yet decided.
    Requested,
    /// Waiting for the owner.
    AwaitingApproval,
    /// Refused by policy or by the owner.
    Denied,
    /// The owner did not answer in time.
    Expired,
    /// Authorised, budget held, nothing sent yet.
    Held,
    /// Let go before anything was sent.
    Released,
    /// A credential was sent to the seller; the outcome is awaited.
    Submitted,
    /// The seller or the rail did not say what happened.
    Unknown,
    /// The seller or the rail refused.
    Failed,
    /// Paid.
    Captured,
    /// Paid, then returned in full or in part.
    Refunded,
    /// Paid, then contested.
    Disputed,
}

impl PaymentState {
    /// Whether a payment in this state may move to `next`.
    ///
    /// `Unknown` leaves only by a lookup's answer: to `Captured` or `Failed`,
    /// never back to `Submitted` (which would pay again).
    pub fn can_become(self, next: PaymentState) -> bool {
        use PaymentState::*;
        matches!(
            (self, next),
            (Requested, AwaitingApproval | Denied | Held)
                | (AwaitingApproval, Denied | Expired | Held)
                | (Held, Released | Submitted)
                | (Submitted, Captured | Failed | Unknown)
                | (Unknown, Captured | Failed)
                | (Captured, Refunded | Disputed)
                | (Refunded, Disputed)
        )
    }

    /// Whether nothing further can happen.
    pub fn is_final(self) -> bool {
        use PaymentState::*;
        matches!(self, Denied | Expired | Released | Failed | Disputed)
    }

    /// Whether budget is reserved or spent in this state.
    pub fn counts_against_budget(self) -> bool {
        use PaymentState::*;
        matches!(self, Held | Submitted | Unknown | Captured | Disputed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reference_is_short_and_plain() {
        assert!(PaymentReference::new("order-2026:0001_a.b").is_ok());
        let long = "a".repeat(129);
        for bad in ["", "has space", "new\nline", "sláinte", long.as_str()] {
            assert_eq!(
                PaymentReference::new(bad),
                Err(ModelError::InvalidReference),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_rail_id_is_a_reverse_domain_name() {
        assert!(RailId::new("org.openvtc.simulated").is_ok());
        for bad in [
            "simulated",
            "Org.Openvtc.rail",
            "org..rail",
            "org.rail.",
            "",
        ] {
            assert_eq!(RailId::new(bad), Err(ModelError::InvalidRailId), "{bad}");
        }
    }

    #[test]
    fn last_four_is_exactly_four_digits() {
        assert!(LastFour::new("4242").is_ok());
        for bad in ["424", "42424", "42a2", "", "4242424242424242"] {
            assert_eq!(
                LastFour::new(bad),
                Err(ModelError::InvalidLastFour),
                "{bad}"
            );
        }
        assert!(serde_json::from_str::<LastFour>("\"4242424242424242\"").is_err());
    }

    #[test]
    fn a_tree_scope_covers_only_at_a_path_boundary() {
        let tree = Scope::ContextTree {
            path: "acme/eng".to_owned(),
        };
        assert!(tree.covers("acme/eng"));
        assert!(tree.covers("acme/eng/team-a"));
        assert!(!tree.covers("acme/engineering"));
        assert!(!tree.covers("acme"));

        let one = Scope::Context {
            path: "acme/eng".to_owned(),
        };
        assert!(one.covers("acme/eng"));
        assert!(!one.covers("acme/eng/team-a"));
        assert!(Scope::Vta.covers("anything"));
    }

    #[test]
    fn an_instrument_has_no_field_that_could_carry_a_card_number() {
        // `deny_unknown_fields` holds the rule on the way in.
        let with_number = serde_json::json!({
            "id": "i1", "kind": "ownerCard", "owner": "did:example:o", "label": "Card",
            "scope": {"kind": "vta"}, "status": "active", "rails": [],
            "number": "4242424242424242"
        });
        assert!(serde_json::from_value::<Instrument>(with_number).is_err());
    }

    #[test]
    fn only_an_active_instrument_in_scope_is_usable() {
        let mut instrument = Instrument {
            id: "i1".to_owned(),
            kind: InstrumentKind::OwnerCard,
            owner: "did:example:owner".to_owned(),
            label: "Everyday".to_owned(),
            brand: Some("visa".to_owned()),
            last_four: Some(LastFour::new("4242").unwrap()),
            scope: Scope::Context {
                path: "home/shopping".to_owned(),
            },
            status: InstrumentStatus::Active,
            rails: vec![],
        };
        assert!(instrument.usable_in("home/shopping"));
        assert!(!instrument.usable_in("home"));
        for status in [
            InstrumentStatus::Suspended,
            InstrumentStatus::Frozen,
            InstrumentStatus::Deleted,
        ] {
            instrument.status = status;
            assert!(!instrument.usable_in("home/shopping"), "{status:?}");
        }
    }

    #[test]
    fn an_unknown_outcome_never_returns_to_submitted() {
        use PaymentState::*;
        assert!(Unknown.can_become(Captured));
        assert!(Unknown.can_become(Failed));
        assert!(!Unknown.can_become(Submitted));
        assert!(!Unknown.can_become(Held));
    }

    #[test]
    fn a_final_state_moves_nowhere() {
        use PaymentState::*;
        let all = [
            Requested,
            AwaitingApproval,
            Denied,
            Expired,
            Held,
            Released,
            Submitted,
            Unknown,
            Failed,
            Captured,
            Refunded,
            Disputed,
        ];
        for from in all.into_iter().filter(|state| state.is_final()) {
            for to in all {
                assert!(!from.can_become(to), "{from:?} -> {to:?}");
            }
        }
        // Nothing is paid without a hold first.
        for from in all {
            if from.can_become(Submitted) {
                assert_eq!(from, Held);
            }
        }
    }
}
