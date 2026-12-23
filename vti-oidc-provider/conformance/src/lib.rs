//! The conformance harness (plan step 3, task 3a).
//!
//! The OpenID conformance suite drives dozens of authorizations, each of which
//! needs a wallet approval; its browser cannot run the sign-in page's WebCrypto
//! Ed25519 or scan a QR code. This crate serves the PRODUCTION provider router
//! (`vti_oidc_provider`'s `http::router`, `signin::routes` and `op::router`,
//! with the production store, keyring, signer and `auth/oob` host) behind one
//! extra layer on `/authorize` that plays the page and the wallet for DIDs it
//! generated itself.
//!
//! It is never shipped and nothing depends on it: see the crate's `Cargo.toml`.

pub mod app;
pub mod config;
pub mod fixtures;
pub mod trigger;
pub mod wallet;

/// What the binary prints at start-up, and what a log reader should look for.
pub const BANNER: &str = "CONFORMANCE TEST HARNESS: signs in generated test DIDs without a person or a phone. \
NEVER run this in front of real users.";
