//! `vti-oidc-provider`: the optional OIDC provider
//! (`docs/05-design-notes/oidc-provider.md`; the build plan is
//! `oidc-provider-plan.md`).
//!
//! A person signs in to an existing web app with their wallet. The provider is
//! the OpenID Provider the app already knows how to talk to; the wallet side is
//! `auth/oob`. Admission is closed by default: only the DIDs on an allow list
//! sign in.
//!
//! Task 1a of the plan: the crate, `provider.toml` ([`config`]), admission
//! ([`admission`]), the store ([`store`]), the keyring ([`keys`]) and the
//! two-phase setup ([`setup`]). Task 1b: the `auth/oob` host ([`oob_host`]),
//! the `/v1/trust-tasks` door ([`http`]), the authorization cookie and the
//! binding of a request to the browser that started it ([`cookie`],
//! [`binding`]). Task 1c: the ID-token signer and the JWKS ([`signer`]) and
//! the pairwise subject ([`subject`]). Task 1d: the OIDC endpoints ([`op`]).
//! Step 5: back-channel logout ([`logout`]). Step 6: admission from the members
//! of a VTC ([`vtc`]).
//!
//! The library target exists so every core is testable without a socket; the
//! binary is the product.

#![deny(clippy::print_stdout, clippy::print_stderr)]

#[macro_use]
mod print_macros;

pub mod admission;
pub mod binding;
pub mod check;
pub mod config;
pub mod cookie;
pub mod did_log;
pub mod http;
pub mod keys;
pub mod keys_cli;
pub mod logout;
pub mod metrics;
pub mod oob_host;
pub mod op;
pub mod probes;
pub mod qr;
pub mod serve;
pub mod setup;
pub mod signer;
pub mod signin;
pub mod store;
pub mod subject;
pub mod vtc;
