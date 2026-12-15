//! The wallet-link interface: a limited, revocable right to spend from an
//! owner's own stablecoin wallet.
//!
//! The owner keeps the wallet and its key. They grant the VTA an allowance
//! that the wallet's own contract enforces on chain; the VTA draws from it
//! into a small float and pays from the float (payments.md §3). This is the
//! interface only: the first real links belong to the second phase.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::limits::Window;
use crate::model::{PaymentReference, RailId};
use crate::money::{Currency, Money};

/// A wallet link's description of itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletLinkDescriptor {
    /// The adapter's identifier, in reverse-domain form.
    pub id: RailId,
    /// The networks it works on, as CAIP-2 identifiers.
    pub networks: Vec<String>,
    /// The assets an allowance can be in.
    pub assets: Vec<Currency>,
    /// Whether the allowance is enforced on chain by the wallet's contract.
    /// A link where it is not is a promise, and is described as one to the
    /// owner.
    pub enforced_on_chain: bool,
    /// Every host the adapter calls.
    pub hosts: Vec<String>,
}

/// What an owner is asked to grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Allowance {
    /// The most that may be drawn in one period.
    pub amount: Money,
    /// The period.
    pub period: Window,
    /// The account the VTA draws into: its float's address.
    pub spender: String,
}

/// What the owner's wallet must sign to make a grant. The VTA never signs
/// it: it goes to the owner's device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRequest {
    /// Where the owner's device goes, or the payload their wallet signs.
    pub for_owner: String,
}

/// What a draw came to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DrawOutcome {
    /// The funds are in the float.
    Drawn {
        /// The transaction.
        transaction: String,
    },
    /// The allowance does not cover it.
    OverAllowance {
        /// What is left in this period.
        remaining: Money,
    },
    /// The grant has been revoked.
    Revoked,
    /// The transaction was sent and its fate is not known. The caller looks
    /// the key up before drawing again.
    Unknown,
}

/// A wallet link could not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WalletLinkError {
    /// The network or the wallet's service could not be reached. Nothing was
    /// sent.
    #[error("the wallet link is unavailable")]
    Unavailable,
    /// No grant has that reference.
    #[error("no such grant")]
    UnknownGrant,
    /// The link does not offer the operation.
    #[error("the wallet link does not support this")]
    Unsupported,
}

/// A right to spend from an owner's wallet, within an allowance.
#[async_trait]
pub trait WalletLink: Send + Sync {
    /// What this link is and can do.
    fn describe(&self) -> WalletLinkDescriptor;

    /// What the owner's wallet must sign to grant `allowance`.
    async fn grant_request(&self, allowance: &Allowance) -> Result<GrantRequest, WalletLinkError>;

    /// What is left of a grant in the current period, read from the chain.
    async fn remaining(&self, grant: &str) -> Result<Money, WalletLinkError>;

    /// Draws `amount` into the float. A repeat under the same key draws
    /// nothing more.
    async fn draw(
        &self,
        grant: &str,
        amount: &Money,
        key: &PaymentReference,
    ) -> Result<DrawOutcome, WalletLinkError>;
}
