//! VTC setup surface.
//!
//! - [`bundle`] — `VtcKeyBundle`, the secret-store payload that
//!   carries the VTA-provisioned DID + key material.
//! - [`wizard`] — interactive `vtc setup` flow (feature-gated on
//!   `setup`).
//! - [`from_toml`] — non-interactive `vtc setup --from <toml>`
//!   (feature-gated on `setup`). Builds the same `WizardPlan` the
//!   interactive wizard does and feeds it to the same `apply`.
//! - [`phase1`] — `vtc setup --setup-key-out <path>`: phase 1 of the
//!   headless two-phase flow (mint + persist the ephemeral key, print
//!   the grant command). Phase 2 is [`from_toml`].
//! - [`secrets_prompt`] — the wizard's secret-store question, over the
//!   host probe and menu it shares with `vta setup` (`vti_secrets::setup`).
//!
//! See `tasks/vtc-mvp/vta-driven-keys.md` for the design that
//! drove this module's shape.

pub mod bundle;
#[cfg(feature = "setup")]
pub mod from_toml;
pub(crate) mod own_document;
#[cfg(feature = "setup")]
pub mod phase1;
pub mod refresh;
pub(crate) mod retiring;
#[cfg(feature = "setup")]
pub(crate) mod secrets_prompt;
#[cfg(feature = "setup")]
pub mod wizard;

pub use bundle::VtcKeyBundle;
#[cfg(feature = "setup")]
pub use from_toml::run_setup_from_file;
#[cfg(feature = "setup")]
pub use phase1::run_setup_phase1;
#[cfg(feature = "setup")]
pub use wizard::run_setup_wizard;
