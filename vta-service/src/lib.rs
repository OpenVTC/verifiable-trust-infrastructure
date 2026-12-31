//! VTA (Verifiable Trust Agent) service library.
//!
//! This is the shared business logic used by both the `vta` binary
//! (local/dev/cloud) and the `vta-enclave` binary (Nitro Enclave).
//!
//! Front-end binaries import this library and call `server::run()`
//! with the appropriate store backend and TEE context.

// The spawned inbound handler's future nests the whole Trust Task dispatch
// spine — policy gate, planner, webvh update, the SDK's TSP send — and proving
// it `Send` walks that nesting. It sat at the default limit of 128; moving the
// device pushes onto `messaging::push` changed the order the compiler explores
// it in and took it over, on a path that does not pass through the pushes.
#![recursion_limit = "256"]
#![deny(clippy::print_stdout, clippy::print_stderr)]

#[macro_use]
mod print_macros;

// Re-exported so front-end binaries (e.g. `vta-enclave`, which only depends
// on this crate) can install the rustls aws-lc-rs CryptoProvider at startup
// without taking a direct `vta-sdk` dependency.
pub use vta_sdk::crypto_init;
/// Process-level protection for secret material in memory, re-exported so a
/// front-end such as `vta-enclave` applies it without its own `vti-common` dep.
pub use vti_common::process_hardening;

pub mod acl;
/// Structured audit logging (the `audit!` tracing macro + audit-keyspace
/// persistence helpers), extracted to the `vta-audit` crate and re-exported so
/// every `crate::audit::{record,record_consent,…}` path and `audit!(…)` call
/// site is unchanged. The macro is `#[macro_export]`ed from `vta-audit`, so
/// `use crate::audit::{self, audit}` resolves the same as before.
pub use vta_audit as audit;
/// Background TTL sweepers (ACL grant expiry, pending-consent expiry,
/// soft-deleted-vault purge), extracted to the `vta-sweepers` crate and
/// re-exported so every `crate::{acl_sweeper,consent_sweeper,vault_sweeper}::…`
/// path (the storage-thread sweep loop, provision-integration) is unchanged.
pub use vta_sweepers::{acl_sweeper, consent_sweeper, idempotency_sweeper, vault_sweeper};
pub mod auth;
/// Backup/restore subsystem, extracted to the `vta-backup` crate. The sealed
/// backup-bundle store + its TTL sweeper are re-exported so every
/// `crate::{backup_bundle_store,backup_bundle_sweeper}::…` path is unchanged;
/// the export/import operations are re-exported as `crate::operations::backup`
/// (see `operations/mod.rs`).
pub use vta_backup::{backup_bundle_store, backup_bundle_sweeper};
/// VTA configuration types, extracted to the `vta-config` crate. Re-exported as
/// `crate::config` so every `crate::config::…` path stays unchanged, and so
/// `vta_service::config` keeps resolving for `vta-enclave`. The `tee` cargo
/// feature gates the same `TeeConfig` / `TeeMode` items, wired to
/// `vta-config/tee` in `Cargo.toml`.
pub use vta_config as config;
#[cfg(test)]
mod chrono_forms_tests;
pub mod cli_store;
pub(crate) mod clock;
/// Retired `config.toml` settings: commented out at boot and by `vta config migrate`.
pub mod config_migrate;
/// Shared mid-layer services (trust-context store, sealed-transfer seal
/// helper, anti-replay nonce store), extracted to the `vta-support` crate and
/// re-exported so every `crate::{contexts,seal,sealed_nonce_store}::…` path is
/// unchanged.
pub use vta_support::contexts;
pub mod deprecation;
/// DID-template storage (the `tpl:` keyspace), extracted to the `vta-support`
/// crate and re-exported so every `crate::did_templates::…` path is unchanged.
pub use vta_support::did_templates;
pub mod didcomm_bridge;
/// A VTA run inside another application's process ([`embedded::EmbeddedVta`]).
pub mod embedded;
pub mod error;
/// Replies held for the next mediator session after the one they arrived on
/// ended for a replacement of this VTA's own keys (VTI-KEY-125).
pub mod held_replies;
/// Key management (master seed, BIP-32 derivation, wrapping, seed-store
/// backends), extracted to the `vta-keys` crate. Re-exported as `crate::keys`
/// so every `crate::keys::…` path stays unchanged and `vta_service::keys` keeps
/// resolving for `vta-enclave`. The seed-store backend features
/// (`aws-secrets` … `keyring`, `tee`) are wired to the matching `vta-keys/*`
/// features in `Cargo.toml`.
pub use vta_keys as keys;
pub mod hardened_bootstrap;
pub mod keyspaces;
/// Mediator connection + inbound dispatch. Present whenever *either*
/// transport is compiled: the mediator socket is shared, and TSP rides it
/// (ADR 0005 — one websocket per DID). The DIDComm protocol surface inside
/// is separately gated on `didcomm`.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub mod messaging;
#[cfg(feature = "rest")]
pub mod metrics;
pub mod operations;
/// Policy subsystem (regorus engine, default policy bundle, consent model,
/// decision evaluators), extracted to the `vta-policy` crate and re-exported so
/// every `crate::policy::…` path is unchanged.
pub use vta_policy as policy;
#[cfg(feature = "rest")]
pub mod restore;
pub mod routes;
/// Durable did:scid version floors for the identities this VTA authorises
/// (VTI-KEY-162).
pub mod scid_floors;
/// Moving a cleartext master seed to a protected backend at boot (D7).
pub mod seed_move;
pub use vta_support::seal;
pub use vta_support::sealed_nonce_store;
/// The first-boot authority the VTA's own level-2 identity is minted on
/// (VTI-VTA-008): setup's, or a TEE first boot's.
#[cfg(any(feature = "setup", all(feature = "tee", feature = "webvh")))]
pub mod first_boot;
pub mod server;
/// The setup engine `vta setup` runs, usable by an application that runs a
/// VTA in its own process (see [`server::run_with`]).
#[cfg(feature = "setup")]
pub mod setup;
pub mod status;
pub mod store;
/// TEE bootstrap subsystem (attestation providers, KMS attest/decrypt, the
/// anchor MAC, first-boot DID autogen), extracted to the `vta-tee` crate and
/// re-exported as `crate::tee` so `vta_service::tee::…` keeps resolving for
/// `vta-enclave` and every existing call site.
#[cfg(feature = "tee")]
pub use vta_tee as tee;
/// A TEE VTA whose own identity is a `did:webs` (`[tee.kms] vta_did_webs`):
/// the first-boot mint, through the create `vta setup` runs.
#[cfg(feature = "tee")]
pub mod tee_webs;
/// Bridges the TEE first-boot DID auto-generation (`tee::did_autogen`) into the
/// `webvh` keyspace so `list_services`, the self-DID resolver preload, and
/// `/.well-known/did.jsonl` can find the serverless VTA's own DID record + log.
#[cfg(feature = "tee")]
pub mod tee_webvh;
/// Transport-neutral Trust-Task dispatch subsystem. Both the REST route
/// (`routes::trust_tasks`-mounted `dispatch_trust_task`) and the DIDComm
/// `handle_trust_task` handler dispatch through `dispatch_trust_task_core`
/// here, so it lives at the crate root rather than under `routes::` (P2.4).
pub mod trust_tasks;
/// External accounts (`external/*`): the account store, auth-model drivers and
/// scope checks, extracted to `vta-external`. New code should depend on that
/// crate directly.
pub use vta_external as external;
/// The holder credential vault, extracted to the `vta-vault` crate. Re-exported
/// as `crate::vault` so every `crate::vault::…` path (dispatch handlers, the
/// sweeper, `credential_exchange`) keeps resolving unchanged. The `bbs` /
/// `webvh` cargo features gate the same code they did before, wired through to
/// `vta-vault/bbs` and `vta-vault/webvh` in `Cargo.toml`.
pub use vta_vault as vault;
/// The WebVH DID-record store, extracted to the `vta-webvh` crate and
/// re-exported so every `crate::webvh_store::…` path is unchanged.
#[cfg(feature = "webvh")]
pub use vta_webvh::webvh_store;
/// This VTA's self-registered account on a DID hosting service: renewal,
/// status and expiry notices.
#[cfg(feature = "webvh")]
pub mod hosting_account;
pub mod self_keys;
/// `did:webs` DID records. The context purge is built in every build.
pub mod webs_store;
/// The Trust-Task client to a DID hosting service.
#[cfg(feature = "webvh")]
pub mod webvh_host;

// `test_support` is gated internally on `any(test, feature = "test-support")`.
// `#[cfg(...)]` here would hide the module from the test builds that
// don't pass `--features test-support` explicitly; the module header
// handles that itself.
pub mod test_support;

/// Initialize tracing/logging from config. Call once at startup before any
/// log output. Shared by all VTA front-end binaries.
pub fn init_tracing(config: &config::AppConfig) {
    init_tracing_with_writer(config, std::io::stderr);
}

/// Initialize tracing with a custom `MakeWriter`.
///
/// The enclave binary uses this to tee log output to both stderr and a
/// vsock connection for forwarding to the parent EC2 instance.
pub fn init_tracing_with_writer<W>(config: &config::AppConfig, writer: W)
where
    W: for<'a> tracing_subscriber::fmt::MakeWriter<'a> + Send + Sync + 'static,
{
    use tracing_subscriber::EnvFilter;

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.log.level));

    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(CleanLog {
            to: writer,
            json: matches!(config.log.format, config::LogFormat::Json),
        });

    match config.log.format {
        config::LogFormat::Json => subscriber.json().init(),
        config::LogFormat::Text => subscriber.init(),
    }
}

/// `to`, with every event through [`LogWriter`](vti_common::terminal::LogWriter).
struct CleanLog<W> {
    to: W,
    json: bool,
}

impl<'a, W> tracing_subscriber::fmt::MakeWriter<'a> for CleanLog<W>
where
    W: tracing_subscriber::fmt::MakeWriter<'a>,
{
    type Writer = vti_common::terminal::LogWriter<W::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        self.cleaned(self.to.make_writer())
    }

    fn make_writer_for(&'a self, meta: &tracing::Metadata<'_>) -> Self::Writer {
        self.cleaned(self.to.make_writer_for(meta))
    }
}

impl<W> CleanLog<W> {
    fn cleaned<T: std::io::Write>(&self, to: T) -> vti_common::terminal::LogWriter<T> {
        if self.json {
            vti_common::terminal::LogWriter::json(to)
        } else {
            vti_common::terminal::LogWriter::new(to)
        }
    }
}

#[cfg(test)]
mod log_tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::util::SubscriberInitExt;

    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Said;

    const SAID: &str = "a\u{1b}[8m\u{1b}[0m\u{1b}[32m\n\u{2713} b";

    impl std::fmt::Debug for Said {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(SAID)
        }
    }

    /// In the message, in every kind of field, and in the fields of a span.
    #[test]
    fn no_code_of_a_field_reaches_the_log() {
        for json in [false, true] {
            let kept = Kept::default();
            let to = kept.clone();
            let log = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(super::CleanLog {
                    to: move || to.clone(),
                    json,
                });
            let guard = if json {
                log.json().set_default()
            } else {
                log.set_default()
            };
            tracing::error!("{SAID}");
            let span = tracing::error_span!("s", shown = %SAID, dbg = ?Said, text = SAID);
            span.in_scope(|| tracing::error!(shown = %SAID, dbg = ?Said, text = SAID, "m"));
            drop(guard);
            let said = String::from_utf8(kept.0.lock().unwrap().clone()).unwrap();
            assert!(!said.contains('\u{1b}'), "{said}");
            for line in said.lines() {
                let own = line.contains("ERROR");
                assert!(own || (!json && line.starts_with("  | ")), "{line}");
            }
        }
    }
}
