//! The VTA's payments core.
//!
//! An agent asks the VTA to pay; the VTA pays on its behalf, under limits the
//! owner signed, with a provider's token. No VTI component holds a card
//! number (`docs/05-design-notes/payments.md`, §1).
//!
//! This crate is the provider-neutral part, below the spine: it must not
//! depend on `vta-service`, which will depend on it behind its `payments`
//! feature (`docs/05-design-notes/vta-service-decomposition.md`).
//!
//! - [`money`]: [`Money`] and [`Currency`], minor units and checked
//!   arithmetic.
//! - [`guard`]: the card-number guard run over everything an adapter returns.
//! - [`model`]: instruments, scope and the payment states.
//! - [`limits`]: a policy's per-currency limits and their calendar windows.
//! - [`ledger`]: [`Ledger`], one per instrument: the single step that checks
//!   every window and places the hold, idempotent on the payment reference.
//! - [`rail`]: [`Rail`], the interface a provider adapter implements, and
//!   [`RailDescriptor`], how it describes itself.
//! - [`simulated`]: [`SimulatedRail`], the reference rail with no provider
//!   behind it.
//! - [`conformance`]: the checks every rail passes before the router may
//!   offer it.
//!
//! # Rules held here
//!
//! - No type has a field for a card number, an expiry date or a security
//!   code.
//! - A credential's secret has a redacting `Debug` and is wiped on drop.
//! - A currency with no policy line is refused; there is no unlimited
//!   default.
//! - Check-and-hold is one step on an exclusively held [`Ledger`].
//! - An unknown outcome is a state to look up, never a reason to pay again.

pub mod conformance;
pub mod guard;
pub mod ledger;
pub mod limits;
pub mod model;
pub mod money;
pub mod rail;
pub mod simulated;

pub use ledger::{Authorized, HoldRequest, Ledger, LedgerError};
pub use limits::{Limits, Policy, Window};
pub use money::{Currency, Money, MoneyError};
pub use rail::{Rail, RailDescriptor, RailError};
pub use simulated::SimulatedRail;
