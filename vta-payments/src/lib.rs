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
//! - [`router`]: chooses a rail for a payment from the descriptors alone.
//! - [`checkout`]: [`checkout::CheckoutProtocol`], how the VTA reads a
//!   seller's request and completes it, and the [`checkout::Quote`] the owner
//!   approves.
//! - [`engine`]: [`engine::advance`], one payment a step at a time: quote,
//!   authority, hold, rail, credential, seller, record. Resumable after every
//!   step, and never pays twice.
//! - [`simulated_seller`] and [`checkout_conformance`]: the reference seller
//!   and the checks every checkout protocol passes.
//! - [`mpp`]: the Machine Payments Protocol on the wire for card charges:
//!   the challenge, the credential and the receipt. No HTTP and no key.
//! - [`store`]: the instruments, mandates, ledgers and payments at rest, with
//!   the compare-and-set that makes one instrument one writer.
//! - [`mpp_checkout`]: [`mpp_checkout::MppCheckout`], the checkout protocol that
//!   pays a seller over MPP through an [`http::HttpFetch`].
//! - [`service`]: [`service::Payments`], the `payments/*` tasks over the core:
//!   who may do what, the wire mapping, the audit row before each change.
//! - [`stripe`]: the Stripe account rail (Shared Payment Tokens). Written
//!   from the published reference and **not yet run against Stripe**.
//! - [`link`]: the Stripe Link rail (Shared Payment Tokens from the owner's
//!   own Link wallet, approved in Link each time). Written from Link's
//!   documentation and SDK source and **not yet run against Link**.
//! - [`mandate`]: the owner's signed authority to spend, and
//!   [`mandate::MandateFormat`], which makes a seller's view of it into an
//!   external document.
//! - [`wallet_link`] and [`identity`]: the interfaces for an owner's
//!   stablecoin wallet and for signing outbound requests. Interfaces only;
//!   their first adapters belong to the second phase.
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

pub mod checkout;
pub mod checkout_conformance;
pub mod conformance;
pub mod engine;
pub mod guard;
pub mod http;
pub mod identity;
pub mod ledger;
pub mod limits;
pub mod link;
pub mod mandate;
pub mod model;
pub mod money;
pub mod mpp;
pub mod mpp_checkout;
pub mod rail;
pub mod router;
pub mod service;
pub mod simulated;
pub mod simulated_seller;
pub mod store;
pub mod stripe;
pub mod time;
pub mod trust_task_checkout;
pub mod wallet_link;

#[cfg(test)]
mod engine_tests;
#[cfg(test)]
mod link_tests;
#[cfg(test)]
mod service_tests;

pub use ledger::{Authorized, HoldRequest, Ledger, LedgerError};
pub use limits::{Limits, Policy, Window};
pub use money::{Currency, Money, MoneyError};
pub use rail::{Rail, RailDescriptor, RailError};
pub use simulated::SimulatedRail;
