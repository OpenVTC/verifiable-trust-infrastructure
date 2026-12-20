//! `vti-oidc-provider`: the optional OIDC provider
//! (`docs/05-design-notes/oidc-provider.md`; the build plan is
//! `oidc-provider-plan.md`).
//!
//! A person signs in to an existing web app with their wallet. The provider is
//! the OpenID Provider the app already knows how to talk to; the wallet side is
//! `auth/oob`. Admission is closed by default: only the DIDs on an allow list
//! sign in.
//!
//! This is tasks 1a and 1c of the plan: the crate, `provider.toml`
//! ([`config`]), admission ([`admission`]), the store ([`store`]), the keyring
//! ([`keys`]) and the two-phase setup ([`setup`]); the ID-token signer and the
//! JWKS ([`signer`]) and the pairwise subject ([`subject`]). It serves no
//! endpoint yet: the `auth/oob` host and door are task 1b, the OIDC endpoints
//! 1d.
//!
//! The library target exists so every core is testable without a socket; the
//! binary is the product.

pub mod admission;
pub mod check;
pub mod config;
pub mod keys;
pub mod keys_cli;
pub mod setup;
pub mod signer;
pub mod store;
pub mod subject;
