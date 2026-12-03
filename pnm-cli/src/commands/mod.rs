//! Per-subcommand dispatchers for the `pnm` CLI.
//!
//! Each module owns the dispatch table for one top-level (or nested)
//! `Commands::*` arm. `main.rs` is intentionally a thin router: parse
//! → dispatch into one of these modules → exit.
//!
//! Authentication routing lives in [`crate::cli::requires_auth`]; the
//! modules below assume the caller already built (or skipped building)
//! a `VtaClient` per that decision.

pub(crate) mod acl;
pub(crate) mod agent_names;
pub(crate) mod approvals;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod auth_credential;
pub(crate) mod backup;
pub(crate) mod boards;
pub(crate) mod bootstrap;
pub(crate) mod calendar;
pub(crate) mod collection;
pub(crate) mod config;
pub(crate) mod consent;
pub(crate) mod contexts;
pub(crate) mod cred_vault;
pub(crate) mod device;
pub(crate) mod did_templates;
pub(crate) mod elections;
pub(crate) mod external;
pub(crate) mod findtime;
pub(crate) mod health;
pub(crate) mod keys;
pub(crate) mod memory;
// TEMP(tdk-0.53 cycle): `pnm messaging` drives the mediator console
// (`affinidi-messaging-mediator-admin` / `-tui`), whose 0.59 releases are still
// on the TDK 0.52 generation. `tdk_cycle_mediator` is never set, so until the
// mediator releases on 0.53 the command is the stub below, which says so.
#[cfg(tdk_cycle_mediator)]
pub(crate) mod messaging;
#[cfg(not(tdk_cycle_mediator))]
pub(crate) mod messaging {
    //! `pnm messaging`, while the mediator console is out of the build.

    use vta_sdk::client::VtaClient;

    use crate::cli::MessagingCommands;

    /// Refuses every `pnm messaging` command: the mediator console is not in
    /// this build (TEMP(tdk-0.53 cycle)).
    pub(crate) async fn run(
        _client: &VtaClient,
        _keyring_key: &str,
        _mediator_hint: Option<&str>,
        _command: MessagingCommands,
    ) -> Result<(), Box<dyn std::error::Error>> {
        Err(
            "`pnm messaging` is not available in this build of pnm: the mediator \
             console it drives has not yet been released on the TDK 0.53 \
             generation this release is built on. Use an earlier pnm release, \
             or the mediator's own console, until it returns."
                .into(),
        )
    }
}
pub(crate) mod mnemonic;
pub(crate) mod notifications;
pub(crate) mod persona;
pub(crate) mod policy;
pub(crate) mod rooms;
pub(crate) mod services;
pub(crate) mod setup;
pub(crate) mod vault;
pub(crate) mod vta;
pub(crate) mod webs;
pub(crate) mod webvh;
