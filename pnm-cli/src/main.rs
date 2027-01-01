//! `pnm` — Personal Network Manager CLI binary.
//!
//! This file is intentionally a thin dispatch table. Clap surface lives
//! in [`crate::cli`]; per-subcommand handlers live in
//! [`crate::commands`]. The flow:
//!
//!   1. Maybe-translate retired `pnm mediator …` invocations into a
//!      `pnm services …` cue and exit.
//!   2. Parse the CLI, install the force-exit watchdog + tracing
//!      subscriber, print the banner when a human is watching.
//!   3. Run the offline pre-auth dispatch (Setup, offline Bootstrap,
//!      offline DidTemplates, most VtaCommands). If any of these
//!      handle the command, return.
//!   4. Resolve the active VTA + (if needed) authenticate.
//!   5. Run the post-auth dispatch.

// The dispatch nests every subcommand's future, and the messaging console's
// reaches a query depth of 130 on the oldest compiler we support (1.95): two
// more than the default limit. Newer compilers stay below it.
#![recursion_limit = "256"]
// Every line this crate prints may hold what a server or another person wrote, so the four print
// macros go through `vta_cli_common::render::terminal_text` in the whole crate. They stand before
// the modules, which is what puts them in scope there. Clippy refuses the standard ones: output
// that is data goes through `render::print_data`.
#![deny(clippy::print_stdout, clippy::print_stderr)]

#[allow(unused_macros)]
macro_rules! println {
    ($($arg:tt)*) => { ::vta_cli_common::terminal_println!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! print {
    ($($arg:tt)*) => { ::vta_cli_common::terminal_print!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! eprintln {
    ($($arg:tt)*) => { ::vta_cli_common::terminal_eprintln!($($arg)*) };
}
#[allow(unused_macros)]
macro_rules! eprint {
    ($($arg:tt)*) => { ::vta_cli_common::terminal_eprint!($($arg)*) };
}

mod auth;
mod bootstrap;
mod bootstrap_claim;
mod cli;
mod commands;
mod config;
mod exit;
mod picker;
mod rooms_profile;
mod setup;

use vta_sdk::client::VtaClient;

use vta_cli_common::render::{DIM, RESET};

use crate::cli::{
    Cli, Commands, DidcommCommands, ServicesCommands, VtaCommands, install_force_exit_handler,
    is_online_template_cmd, print_banner, requires_auth, retired_mediator_redirect,
};

/// Exit code for a command that returned an error — shared with `cnm`
/// ([`vta_cli_common::exit::exit_code_for`]).
use vta_cli_common::exit::exit_code_for;

/// This process's log output; see the `tracing_subscriber` setup in `main`.
pub(crate) static LOGS: std::sync::LazyLock<affinidi_messaging_mediator_tui::LogCapture> =
    std::sync::LazyLock::new(affinidi_messaging_mediator_tui::LogCapture::new);

/// This program's log. It quotes what others sent, so each event goes to `to` through
/// [`LogWriter`](vta_cli_common::render::LogWriter).
fn log<W: std::io::Write>(
    filter: tracing_subscriber::EnvFilter,
    to: impl Fn() -> W + Send + Sync + 'static,
) -> impl tracing_subscriber::util::SubscriberInitExt {
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .without_time()
        .with_ansi(false)
        .with_writer(move || vta_cli_common::render::LogWriter::new(to()))
        .finish()
}

#[tokio::main]
async fn main() {
    // Pin rustls to the aws-lc-rs backend before any TLS object is built;
    // see `vta_sdk::crypto_init`. Without this, rustls 0.23 panics on
    // backend auto-detection when both backends are compiled in.
    vta_sdk::crypto_init::install_default_crypto_provider();

    install_force_exit_handler();

    // Migration cue: the `pnm mediator …` subcommand surface was
    // retired in favour of `pnm services didcomm …`. Detect it
    // before clap rejects the args with a generic "unrecognised
    // subcommand" message and print a copy-pasteable redirect.
    if let Some(replacement) = retired_mediator_redirect(std::env::args()) {
        eprintln!("`pnm mediator …` was retired in this release.");
        eprintln!();
        eprintln!("Run instead:");
        eprintln!("  {replacement}");
        eprintln!();
        eprintln!("See `pnm services --help` for the full surface, or");
        eprintln!("docs/02-vta/runtime-service-management.md.");
        std::process::exit(exit::USAGE);
    }

    // PNM_HOME isolates a whole profile: config, sessions, pending setups and
    // bootstrap secrets are rooted in it (`config::config_dir`) and the
    // keyring service carries a digest of it (`auth::store`). Resolved here
    // only to fail early and clearly on an unusable path, rather than on the
    // first store that touches it.
    if vta_sdk::agent_connect::pnm_home().is_some()
        && let Err(e) = config::config_dir()
    {
        eprintln!("Error: PNM_HOME is not usable as a profile directory: {e}");
        std::process::exit(exit::CONFIG);
    }

    // `rooms` commands take their room, host and signing key from the ones
    // `pnm rooms use` / `owner register` / `offers accept` remembered (#2590).
    let cli = rooms_profile::parse_cli();

    // Completions need nothing else: no profile, no keyring, no banner.
    if let Commands::Completions { shell } = &cli.command {
        vta_cli_common::startup::print_completions::<Cli>(*shell, "pnm");
        return;
    }

    // DID-advertised VTA endpoints are public-only unless the operator opts in.
    vta_sdk::http::set_allow_private_endpoints(cli.allow_private_endpoints);

    // Propagate --full-display to the shared render module so any list
    // command — including ones reached via the shared vta-cli-common
    // handlers — picks up the setting without threading a bool through
    // every signature.
    vta_cli_common::render::set_full_display(cli.full_display);
    vta_cli_common::display::set_resolve_agent_names(cli.resolve_agent_names);

    // Format, colour, the binary name in hints and the banner gate — the
    // same rules as `cnm` (`vta_cli_common::startup`, #2587).
    vta_cli_common::startup::init_output("pnm", cli.json);
    if vta_cli_common::startup::banner_wanted() {
        print_banner();
    }

    // Initialize tracing: --verbose sets pnm_cli=debug, or respect RUST_LOG
    let filter = if cli.verbose {
        tracing_subscriber::EnvFilter::new("pnm_cli=debug")
    } else {
        tracing_subscriber::EnvFilter::from_default_env()
    };
    // Through the console's capture: stderr as before, except while
    // `pnm messaging console` has the terminal, when log lines would draw
    // over its screen and are kept for its log view instead.
    {
        use tracing_subscriber::util::SubscriberInitExt;
        log(filter, LOGS.make_writer()).init();
    }

    // PNM's session — the admin DID and its private key — lives in the OS
    // credential store. If that store cannot be opened, `SessionStore` reads
    // return `None`, which is indistinguishable from "never logged in": the
    // tool does not fall back, it forgets. Stop and say so instead.
    #[cfg(feature = "keyring")]
    vta_sdk::keyring_init::install_default_store_or_exit("pnm");

    // Load PNM config
    //
    // A profile that exists but does not parse stops here (#2582). Carrying on
    // with an empty one would report every VTA as "not configured" and point
    // at `pnm setup`, which would then overwrite the file.
    let mut pnm_config = match config::load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(exit::CONFIG);
        }
    };

    // Propagate the optional remote DID-resolver URL to the SDK as an
    // env var. `vta_sdk::resolver::build_did_cache_config_from_env`
    // reads this at every DIDCacheClient construction site, so a single
    // config setting reaches the three SDK helpers PNM uses
    // (resolve_vta_endpoint / resolve_vta_url / resolve_mediator_did)
    // and the local `pnm health` resolver without surface-API churn.
    //
    // Respects any value the operator set in their environment — only
    // sets from config when the env var is absent (or empty).
    //
    // A config value that fails the `pnm config resolver-url` check (a
    // hand-edited `ws://` to a remote host) is not used: resolution stays
    // in-process rather than going out in plaintext (VTI-B018).
    if let Some(url) = pnm_config.resolver_url.as_deref()
        && !url.is_empty()
        && match commands::config::check_resolver_url(url) {
            Ok(()) => true,
            Err(e) => {
                eprintln!(
                    "warning: ignoring [resolver_url]: {e}",
                    e = vta_cli_common::render::shown(&e.to_string())
                );
                false
            }
        }
        && std::env::var_os("PNM_RESOLVER_URL")
            .map(|v| v.is_empty())
            .unwrap_or(true)
    {
        // SAFETY: set on the main thread, before any worker / async
        // task that reads PNM_RESOLVER_URL has been spawned.
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var("PNM_RESOLVER_URL", url);
        }
    }

    // Save overrides + move the parsed command into a local so the
    // pre-auth dispatch can consume the inner enums by value (no
    // borrow-vs-move dance against `cli.command`).
    let url_override = cli.url;
    let vta_override = cli.vta;
    let transport_override = cli.transport;
    let mut command = cli.command;

    // ── Pre-auth dispatch ─────────────────────────────────────────
    //
    // Handle commands that don't need VTA resolution. Each branch
    // either fully handles the command (and `return`s) or hands
    // `command` back to the post-auth dispatch below for the
    // authenticated path.
    let needs_auth = requires_auth(&command);
    // `pnm rooms use` edits a local file: no VTA, no session.
    if let Commands::Rooms {
        command:
            cli::RoomCommands::Use {
                room,
                host,
                host_did,
                signing_key,
                forget,
            },
    } = command
    {
        let entry = rooms_profile::RoomEntry {
            host,
            host_did,
            signing_key_id: signing_key,
        };
        if let Err(e) = rooms_profile::cmd_use(room, entry, forget) {
            vta_cli_common::render::print_cli_error(e.as_ref());
            std::process::exit(exit_code_for(e.as_ref()));
        }
        return;
    }
    match command {
        Commands::Setup {
            command: setup_cmd,
            name,
            overwrite,
        } => {
            let result = commands::setup::run(&mut pnm_config, setup_cmd, name, overwrite).await;
            if let Err(e) = result {
                vta_cli_common::render::print_cli_error(e.as_ref());
                std::process::exit(exit_code_for(e.as_ref()));
            }
            return;
        }
        Commands::Bootstrap { command: bs_cmd } => {
            // run_offline returns None for the authed
            // ProvisionIntegration variant; hand `command` back so
            // the post-auth dispatch can run it.
            match commands::bootstrap::run_offline(&bs_cmd, &mut pnm_config).await {
                Some(Ok(())) => return,
                Some(Err(e)) => {
                    vta_cli_common::render::print_cli_error(e.as_ref());
                    std::process::exit(exit_code_for(e.as_ref()));
                }
                None => {
                    command = Commands::Bootstrap { command: bs_cmd };
                }
            }
        }
        Commands::DidTemplates { command: dt_cmd } => {
            if is_online_template_cmd(&dt_cmd) {
                command = Commands::DidTemplates { command: dt_cmd };
            } else {
                if let Err(e) = commands::did_templates::run_offline(&dt_cmd) {
                    vta_cli_common::render::print_cli_error(e.as_ref());
                    std::process::exit(exit_code_for(e.as_ref()));
                }
                return;
            }
        }
        Commands::Vta { command: vta_cmd } => {
            // Most VTA subcommands are pure config-store ops; only
            // Restart needs VTA connectivity. run_offline reports
            // back so we can fall through cleanly.
            if commands::vta::run_offline(&mut pnm_config, vta_override.as_deref(), &vta_cmd).await
            {
                return;
            }
            command = Commands::Vta { command: vta_cmd };
        }
        Commands::Config {
            command: cli::ConfigCommands::ResolverUrl { url, unset },
        } => {
            // Purely local — mutates the PNM config file at
            // `~/.config/pnm/config.toml`. No VTA round-trip.
            if let Err(e) = commands::config::run_resolver_url(&mut pnm_config, url, unset).await {
                vta_cli_common::render::print_cli_error(e.as_ref());
                std::process::exit(exit_code_for(e.as_ref()));
            }
            return;
        }
        other => {
            command = other;
        }
    }

    // Resolve active VTA. Cloned so the immutable borrow of `pnm_config` ends
    // here — the post-dispatch mediator-hint reconciliation below writes back
    // into it.
    let (slug, vta_config) = match config::resolve_vta(vta_override.as_deref(), &pnm_config) {
        Ok((slug, cfg)) => (slug, cfg.clone()),
        // No VTA configured, or the one named is not in this profile: the
        // profile cannot serve the command, which is a configuration fault.
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(exit::CONFIG);
        }
    };
    let keyring_key = config::vta_keyring_key(&slug);

    // Print VTA info banner. The configured name is the operator's own label
    // for this VTA — show it when it says more than the slug already does.
    eprintln!("  {DIM}VTA: {slug}{RESET}");
    if !vta_config.name.is_empty() && vta_config.name != slug {
        eprintln!("  {DIM}Name: {}{RESET}", vta_config.name);
    }
    if let Some(ref did) = vta_config.vta_did {
        eprintln!("  {DIM}DID: {did}{RESET}");
    }
    eprintln!();

    // Build client
    // For did:key VTAs, use the persisted URL as fallback (DID has no service endpoint).
    let effective_url_override = url_override.as_deref().or(vta_config.url.as_deref());
    let mediator_did_hint = vta_config.mediator_did.as_deref();

    let client = if needs_auth {
        match auth::connect(
            effective_url_override,
            mediator_did_hint,
            transport_override.into(),
            &keyring_key,
        )
        .await
        {
            Ok(c) => {
                // A Forbidden hint names this DID's ACL entry (#2586).
                if let Some(s) = auth::loaded_session(&keyring_key) {
                    vta_cli_common::render::set_session_did(&s.client_did);
                }
                c
            }
            Err(e) => {
                vta_cli_common::render::print_cli_error(e.as_ref());
                std::process::exit(exit_code_for(e.as_ref()));
            }
        }
    } else {
        // Non-auth commands (e.g. `pnm health`) build the client without
        // running the SessionStore::connect path. Honour an explicit
        // `--url` override only — never silently fall back to a URL
        // synthesized from the VTA DID. For DIDComm-only VTAs that
        // synthesized URL points at nothing, and downstream code (e.g.
        // `pnm health`) would then probe REST + try to authenticate
        // against an endpoint that does not exist. Commands that need
        // a URL and have none can decide for themselves how to react.
        let url = effective_url_override.unwrap_or_default().to_string();
        VtaClient::new(&url)
    };

    // A pinned `mediator_did` in the config is priority 1 of the connect path
    // and never re-reads the DID document — so after the operator turns DIDComm
    // off (or repoints it), a stale hint would keep dialling the old mediator
    // forever, and `--transport rest` would be needed on every subsequent
    // command. Work out the hint's fate before `command` is moved into dispatch.
    let mediator_hint_update = pending_mediator_hint(&command, &vta_config);

    // ── Post-auth dispatch ────────────────────────────────────────
    let result = match command {
        Commands::Setup { .. } => unreachable!("Setup handled in pre-auth dispatch"),
        Commands::Completions { .. } => unreachable!("Completions handled before start-up"),
        Commands::Bootstrap { command } => commands::bootstrap::run_authed(&client, command).await,
        Commands::DidTemplates { command } => {
            commands::did_templates::run_online(&client, command).await
        }
        Commands::Vta {
            command: VtaCommands::Restart,
        } => commands::vta::run_restart(&client).await,
        Commands::Vta {
            command: VtaCommands::Tasks { check },
        } => vta_cli_common::commands::tasks::cmd_vta_tasks(&client, &check).await,
        Commands::Vta { .. } => unreachable!("other VTA commands handled in pre-auth dispatch"),
        Commands::Health { fresh } => {
            // Health is read by people far more often than by pipelines, and
            // is often piped (`| less`, an agent's shell): JSON only when
            // `--json` asks for it, not because stdout is not a terminal.
            if !cli.json {
                vta_cli_common::render::set_output_format(
                    vta_cli_common::render::OutputFormat::Human,
                );
            }
            commands::health::run(effective_url_override, &keyring_key, fresh, cli.verbose).await
        }
        Commands::Auth { command } => {
            commands::auth::run(
                &keyring_key,
                effective_url_override,
                transport_override.into(),
                command,
            )
            .await
        }
        Commands::Config { command } => commands::config::run(&client, command).await,
        Commands::Services { command } => commands::services::run(&client, command).await,
        Commands::Contexts { command } => commands::contexts::run(&client, command).await,
        Commands::Acl { command } => commands::acl::run(&client, command).await,
        Commands::Approvals { command } => commands::approvals::run(&client, command).await,
        Commands::Consent { command } => {
            commands::consent::run(
                &client,
                &keyring_key,
                vta_config.vta_did.as_deref(),
                command,
            )
            .await
        }
        Commands::Policy { command } => commands::policy::run(&client, command).await,
        Commands::Device { command } => commands::device::run(&client, command).await,
        Commands::Vault { command } => commands::vault::run(&client, command).await,
        Commands::CredVault { command } => commands::cred_vault::run(&client, command).await,
        Commands::Persona { command } => commands::persona::run(&client, command).await,
        Commands::AuthCredential { command } => {
            commands::auth_credential::run(&client, command).await
        }
        // `agent-names` is intercepted here rather than routed through the
        // legacy `WebvhCommands` bridge below — that enum is slated for
        // removal, so new surfaces should not grow it.
        Commands::DidMgmt {
            command: cli::DidMgmtCommands::AgentNames { command },
        } => commands::agent_names::run(&client, command).await,
        Commands::DidMgmt {
            command: cli::DidMgmtCommands::KeyChanges { command },
        } => commands::key_changes::run(&client, command).await,
        Commands::DidMgmt {
            command: cli::DidMgmtCommands::RoleKeys { command },
        } => commands::role_keys::run(&client, command).await,
        Commands::DidMgmt { command } => commands::webvh::run(&client, command.into()).await,
        Commands::Webs { command } => commands::webs::run(&client, command).await,
        Commands::Audit { command } => commands::audit::run(&client, command).await,
        Commands::Backup { command } => commands::backup::run(&client, command).await,
        Commands::Keys { command } => commands::keys::run(&client, command).await,
        Commands::Memory { command } => commands::memory::run(&client, command).await,
        Commands::Calendar { command } => commands::calendar::run(&client, command).await,
        Commands::Findtime { command } => commands::findtime::run(&client, command).await,
        Commands::Hcp { command } => commands::hcp::run(&client, command).await,
        Commands::Notifications { command } => commands::notifications::run(&client, command).await,
        Commands::Collection { command } => commands::collection::run(&client, command).await,
        Commands::External { command } => commands::external::run(&client, command).await,
        Commands::Rooms { command } => commands::rooms::run(&client, &keyring_key, command).await,
        Commands::Boards { command } => commands::boards::run(&client, command).await,
        Commands::Elections { command } => commands::elections::run(&client, command).await,
        Commands::Messaging { command } => {
            commands::messaging::run(&client, &keyring_key, mediator_did_hint, command).await
        }
    };

    client.shutdown().await;

    if result.is_ok()
        && let Some(new_hint) = mediator_hint_update
    {
        apply_mediator_hint(&mut pnm_config, &slug, new_hint);
    }

    if let Err(e) = result {
        vta_cli_common::render::print_cli_error(e.as_ref());
        std::process::exit(exit_code_for(e.as_ref()));
    }
}

/// What the locally-pinned `mediator_did` should become once `command`
/// succeeds: `None` = leave it alone, `Some(None)` = clear it, `Some(Some(did))`
/// = repoint it.
///
/// Only VTAs that actually pin a mediator are affected — we never *introduce* a
/// hint for a VTA that was happily discovering its mediator from the DID doc.
fn pending_mediator_hint(
    command: &Commands,
    vta_config: &config::VtaConfig,
) -> Option<Option<String>> {
    vta_config.mediator_did.as_ref()?;

    match command {
        Commands::Services {
            command: ServicesCommands::Didcomm { command },
        } => match command {
            DidcommCommands::Disable { .. } => Some(None),
            DidcommCommands::Update {
                new_mediator_did, ..
            } => Some(Some(new_mediator_did.clone())),
            DidcommCommands::Enable { mediator_did, .. } => Some(Some(mediator_did.clone())),
            // Rollback lands on whichever mediator the snapshot held — the CLI
            // doesn't know which — and drain list/cancel change nothing. Leave
            // the pin; `--transport rest` remains the escape hatch.
            _ => None,
        },
        _ => None,
    }
}

/// Write the reconciled hint back to `~/.config/pnm/config.toml`.
///
/// Best-effort: the VTA-side change already succeeded, so a config-write
/// failure is a warning, not an error — but it has to be loud, because the
/// operator's next command would otherwise dial a mediator that is gone.
fn apply_mediator_hint(pnm_config: &mut config::PnmConfig, slug: &str, new_hint: Option<String>) {
    let Some(cfg) = pnm_config.vtas.get_mut(slug) else {
        return;
    };
    cfg.mediator_did = new_hint.clone();

    if let Err(e) = config::save_config(pnm_config) {
        eprintln!(
            "\n  Warning: could not update the pinned mediator DID for '{slug}': {e}\n  \
             Edit `mediator_did` under [vtas.{slug}] in the PNM config by hand, or \
             later commands will keep using the old mediator.",
            e = vta_cli_common::render::shown(&e.to_string())
        );
        return;
    }

    match new_hint {
        Some(did) => eprintln!("  {DIM}Repointed pinned mediator DID for '{slug}' → {did}{RESET}"),
        None => eprintln!(
            "  {DIM}Cleared the pinned mediator DID for '{slug}' (DIDComm is no longer advertised){RESET}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{
        AclCommands, AuthCommands, ConfigCommands, ContextCommands, KeyCommands, SetupCommands,
    };
    use clap::Parser;

    // ── requires_auth ──────────────────────────────────────────────

    #[test]
    fn test_requires_auth_health_false() {
        assert!(!requires_auth(&Commands::Health { fresh: false }));
    }

    #[test]
    fn test_requires_auth_auth_status_false() {
        let cmd = Commands::Auth {
            command: AuthCommands::Status,
        };
        assert!(!requires_auth(&cmd));
    }

    #[test]
    fn test_requires_auth_setup_false() {
        let cmd = Commands::Setup {
            command: None,
            name: None,
            overwrite: false,
        };
        assert!(!requires_auth(&cmd));
    }

    // ── Setup clap parse shapes ───────────────────────────────────
    //
    // The spec requires all of these to parse unambiguously. If clap
    // surfaces a regression here (e.g. `--name continue` being absorbed
    // as a value for the subcommand), these tests pin the contract.

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("should parse")
    }

    /// `pnm did-mgmt dids upgrade` defaults to level 2 and `previousKeys:
    /// keep`, and `revoke` needs its compromise time.
    #[test]
    fn dids_upgrade_parses_with_non_destructive_defaults() {
        use crate::cli::{DidMgmtCommands, DidMgmtDidCommands};
        let cli = parse(&[
            "pnm",
            "did-mgmt",
            "dids",
            "upgrade",
            "--did",
            "did:webvh:x:h.example",
        ]);
        let Commands::DidMgmt {
            command:
                DidMgmtCommands::Dids {
                    command:
                        DidMgmtDidCommands::Upgrade {
                            level,
                            previous_keys,
                            compromised_since,
                            no_confirm,
                            ..
                        },
                },
        } = cli.command
        else {
            panic!("not `did-mgmt dids upgrade`");
        };
        assert_eq!(level, "2");
        assert_eq!(previous_keys, "keep");
        assert!(compromised_since.is_none());
        assert!(!no_confirm);

        let base = [
            "pnm",
            "did-mgmt",
            "dids",
            "upgrade",
            "--did",
            "did:webvh:x:h.example",
        ];
        let with = |extra: &[&'static str]| -> Vec<&'static str> {
            base.iter().chain(extra).copied().collect()
        };
        for ok in [
            with(&["--previous-keys", "retire", "--yes", "--reason", "split"]),
            with(&[
                "--previous-keys",
                "revoke",
                "--compromised-since",
                "2026-12-01T00:00:00Z",
            ]),
            with(&["--level", "2", "--no-confirm"]),
            with(&["--yes", "--approve"]),
        ] {
            Cli::try_parse_from(&ok).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
        }
        for bad in [
            with(&["--previous-keys", "revoke"]),
            with(&["--previous-keys", "destroy"]),
            with(&["--level", "3"]),
            with(&["--level", "1"]),
        ] {
            assert!(
                Cli::try_parse_from(&bad).is_err(),
                "{bad:?} should not parse"
            );
        }
    }

    /// `dids upgrade --layout … --acknowledge-holder-break`: the raise of a
    /// held service DID (did-hosting's) to hybrid post-quantum keys. The
    /// layout is read role by role against `vta-key-roles`' registry; a role a
    /// raise does not mint, or an algorithm its role cannot take, is refused
    /// before anything is sent.
    #[test]
    fn dids_upgrade_takes_a_layout_and_the_holder_break_acknowledgement() {
        use crate::cli::{DidMgmtCommands, DidMgmtDidCommands};
        let cli = parse(&[
            "pnm",
            "did-mgmt",
            "dids",
            "upgrade",
            "--did",
            "did:webvh:x:h.example",
            "--layout",
            "operational=ed25519,mldsa65",
            "messaging=x25519,mlkem768x25519,mlkem1024",
            "--acknowledge-holder-break",
            "--reason",
            "hybrid",
        ]);
        let Commands::DidMgmt {
            command:
                DidMgmtCommands::Dids {
                    command:
                        DidMgmtDidCommands::Upgrade {
                            layout,
                            acknowledge_holder_break,
                            reason,
                            ..
                        },
                },
        } = cli.command
        else {
            panic!("not `did-mgmt dids upgrade`");
        };
        assert!(acknowledge_holder_break);
        assert_eq!(reason.as_deref(), Some("hybrid"));
        assert_eq!(
            serde_json::to_value(&layout).unwrap(),
            serde_json::json!([
                { "role": "operational", "algorithms": ["ed25519", "mldsa65"] },
                { "role": "messaging", "algorithms": ["x25519", "mlkem768x25519", "mlkem1024"] },
            ])
        );

        let bare = parse(&[
            "pnm",
            "did-mgmt",
            "dids",
            "upgrade",
            "--did",
            "did:webvh:x:h.example",
        ]);
        let Commands::DidMgmt {
            command:
                DidMgmtCommands::Dids {
                    command:
                        DidMgmtDidCommands::Upgrade {
                            layout,
                            acknowledge_holder_break,
                            ..
                        },
                },
        } = bare.command
        else {
            panic!("not `did-mgmt dids upgrade`");
        };
        assert!(layout.is_empty(), "no layout: the VTA's default");
        assert!(!acknowledge_holder_break, "never acknowledged by default");

        for bad in [
            "operational=x25519",
            "messaging=ed25519",
            "update=ed25519",
            "authenticator=ed25519",
            "operational",
            "operational=rsa",
        ] {
            let argv = [
                "pnm",
                "did-mgmt",
                "dids",
                "upgrade",
                "--did",
                "did:webvh:x:h.example",
                "--layout",
                bad,
            ];
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "--layout {bad} should not parse"
            );
        }
    }

    /// `did-mgmt key-changes`: each command parses, and a gate or role the VTA
    /// does not know is refused before anything is sent.
    #[test]
    fn key_changes_commands_parse() {
        const DID: &str = "did:webvh:x:h.example";
        let base = ["pnm", "did-mgmt", "key-changes"];
        let parses = |words: &[&str]| Cli::try_parse_from(base.iter().chain(words)).is_ok();
        assert!(parses(&["rotate", "--did", DID, "messaging"]));
        assert!(parses(&["list", "--all"]));
        assert!(parses(&["abort", "--did", DID, "urn:uuid:c", "-y"]));
        let advance = |gate| {
            [
                "advance",
                "--did",
                DID,
                "urn:uuid:c",
                gate,
                "--holder",
                "did:key:z",
                "--reason",
                "by hand",
            ]
        };
        assert!(parses(&advance("loaded")));
        assert!(!parses(&advance("published")));
        assert!(!parses(&["rotate", "--did", DID, "update"]));
    }

    /// `key-changes rotate --key`: none by default, which replaces every key
    /// of the role, and each one that is named.
    #[test]
    fn key_changes_rotate_names_the_keys_to_replace() {
        use crate::cli::{DidMgmtCommands, DidMgmtKeyChangeCommands};
        let named = |extra: &[&str]| {
            let base = ["pnm", "did-mgmt", "key-changes", "rotate", "--did"];
            let mut argv = base.to_vec();
            argv.extend(["did:webvh:x:h.example", "operational"]);
            argv.extend(extra);
            let Commands::DidMgmt {
                command:
                    DidMgmtCommands::KeyChanges {
                        command: DidMgmtKeyChangeCommands::Rotate { keys, .. },
                    },
            } = parse(&argv).command
            else {
                panic!("not `did-mgmt key-changes rotate`");
            };
            keys
        };
        assert!(named(&[]).is_empty());
        assert_eq!(named(&["--key", "did:x#a"]), ["did:x#a"]);
        assert_eq!(
            named(&["--key", "did:x#a", "--key", "did:x#b"]),
            ["did:x#a", "did:x#b"]
        );
    }

    /// `dids posture --acknowledge-holder-break`, off unless given.
    #[test]
    fn dids_posture_takes_the_holder_break_acknowledgement() {
        use crate::cli::{DidMgmtCommands, DidMgmtDidCommands};
        for (extra, expected) in [(None, false), (Some("--acknowledge-holder-break"), true)] {
            let mut argv = vec![
                "pnm",
                "did-mgmt",
                "dids",
                "posture",
                "--did",
                "did:webvh:x:h.example",
                "hybrid",
            ];
            argv.extend(extra);
            let Commands::DidMgmt {
                command:
                    DidMgmtCommands::Dids {
                        command:
                            DidMgmtDidCommands::Posture {
                                posture,
                                acknowledge_holder_break,
                                ..
                            },
                    },
            } = parse(&argv).command
            else {
                panic!("not `did-mgmt dids posture`");
            };
            assert_eq!(posture, "hybrid");
            assert_eq!(acknowledge_holder_break, expected, "{argv:?}");
        }
    }

    /// `dids ml-kem-key --acknowledge-holder-break`, off unless given.
    #[test]
    fn dids_ml_kem_key_takes_the_holder_break_acknowledgement() {
        use crate::cli::{DidMgmtCommands, DidMgmtDidCommands};
        for (extra, expected) in [(None, false), (Some("--acknowledge-holder-break"), true)] {
            let mut argv: Vec<&str> =
                "pnm did-mgmt dids ml-kem-key --did did:webvh:x:h.example --list"
                    .split(' ')
                    .collect();
            argv.extend(extra);
            let Commands::DidMgmt {
                command:
                    DidMgmtCommands::Dids {
                        command:
                            DidMgmtDidCommands::MlKemKey {
                                acknowledge_holder_break,
                                ..
                            },
                    },
            } = parse(&argv).command
            else {
                panic!("not `did-mgmt dids ml-kem-key`");
            };
            assert_eq!(acknowledge_holder_break, expected, "{argv:?}");
        }
    }

    /// Every `pnm hcp` governance command parses, `--json` included, and
    /// the context-sources flags hold together.
    #[test]
    fn hcp_governance_commands_parse() {
        for args in [
            &[
                "pnm", "hcp", "grants", "list", "--status", "revoked", "--json",
            ][..],
            &["pnm", "hcp", "grants", "revoke", "urn:uuid:g"],
            &[
                "pnm",
                "hcp",
                "audit",
                "--client",
                "did:example:c",
                "--event-type",
                "context.read",
            ],
            &["pnm", "hcp", "disclosures", "--limit", "10"],
            &["pnm", "hcp", "directives", "list"],
            &["pnm", "hcp", "directives", "remove", "urn:uuid:d"],
            &[
                "pnm",
                "hcp",
                "rules",
                "set",
                "--operator",
                "example.org",
                "--category",
                "health_context",
            ],
            &["pnm", "hcp", "rules", "list"],
            &["pnm", "hcp", "rules", "remove", "urn:uuid:r"],
            &["pnm", "hcp", "entries", "hard-delete", "urn:uuid:e"],
            &[
                "pnm",
                "hcp",
                "entries",
                "confirm",
                "urn:uuid:e",
                "--version",
                "2",
                "--reject",
            ],
            &[
                "pnm",
                "hcp",
                "entries",
                "set-categories",
                "urn:uuid:e",
                "--version",
                "2",
                "--category",
                "a",
            ],
            &[
                "pnm",
                "hcp",
                "entries",
                "restrict-purposes",
                "urn:uuid:e",
                "--version",
                "2",
            ],
            &["pnm", "hcp", "export", "--out", "x.json", "--include-audit"],
            &[
                "pnm",
                "hcp",
                "import",
                "--file",
                "x.json",
                "--dry-run",
                "--chunked",
            ],
            &["pnm", "hcp", "context-sources", "get"],
            &[
                "pnm",
                "hcp",
                "context-sources",
                "set",
                "--context",
                "c",
                "--default-category",
                "general_preferences",
                "--map",
                "health/=health_context",
            ],
            &["pnm", "hcp", "context-sources", "set", "--clear"],
        ] {
            Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
        for bad in [
            &["pnm", "hcp", "context-sources", "set"][..],
            &[
                "pnm",
                "hcp",
                "context-sources",
                "set",
                "--clear",
                "--context",
                "c",
            ],
            &[
                "pnm",
                "hcp",
                "entries",
                "set-categories",
                "urn:uuid:e",
                "--version",
                "2",
            ],
            &["pnm", "hcp", "grants", "list", "--status", "lapsed"],
        ] {
            assert!(
                Cli::try_parse_from(bad).is_err(),
                "{bad:?} should not parse"
            );
        }
    }

    /// Every `pnm` command an operator-facing error or help string tells the
    /// operator to run must parse: a remediation that is itself a parse error
    /// is worse than none (root CLAUDE.md, "Operator errors should suggest the
    /// fix"; #2631). Placeholders are filled with sample values. The strings
    /// live in other crates, so each is copied here with its source.
    #[test]
    fn remediation_commands_in_error_and_help_strings_parse() {
        let commands: &[&[&str]] = &[
            // vta-cli-common/src/render.rs (Auth, Forbidden, Network hints; #2586)
            &["pnm", "setup"],
            &["pnm", "acl", "get", "did:key:z6Mk"],
            &["pnm", "vta", "info"],
            // vta-cli-common/src/config_file.rs is a shell `mv`, not pnm.
            // vta-cli-common/src/confirm.rs: "run the same command again with
            // --yes" — every destructive command takes it (#2583).
            &["pnm", "acl", "delete", "did:key:z6Mk", "--yes"],
            &["pnm", "keys", "revoke", "k1", "--yes"],
            &["pnm", "keys", "rotate-seed", "--yes"],
            &[
                "pnm",
                "did-mgmt",
                "dids",
                "delete",
                "did:webvh:x:h",
                "--yes",
            ],
            &["pnm", "did-mgmt", "servers", "delete", "host-1", "--yes"],
            &["pnm", "did-templates", "delete", "t", "--yes"],
            &["pnm", "webs", "delete", "did:webs:h:x", "--yes"],
            &["pnm", "vault", "purge", "e1", "--yes"],
            &["pnm", "cred-vault", "purge", "c1", "--yes"],
            &["pnm", "device", "wipe", "d1", "--reason", "lost", "--yes"],
            &[
                "pnm",
                "did-mgmt",
                "agent-names",
                "remove",
                "--did",
                "did:webvh:x:h",
                "--name",
                "n",
                "--yes",
            ],
            &["pnm", "external", "delete", "a1", "--context", "c", "--yes"],
            // vta-cli-common/src/secret_input.rs (#2584, #2585)
            &["pnm", "keys", "rotate-seed", "--mnemonic-file", "-"],
            &["pnm", "backup", "export", "--password-file", "-"],
            &[
                "pnm",
                "backup",
                "import",
                "f",
                "--password-file",
                "p",
                "--yes",
            ],
            // vta-sdk/src/client/webs.rs (`serverNotFound`, `domainNotServed`)
            &["pnm", "did-mgmt", "servers", "list"],
            &[
                "pnm",
                "did-mgmt",
                "servers",
                "add",
                "--id",
                "host-1",
                "--did",
                "did:web:h.example",
            ],
            &[
                "pnm",
                "did-mgmt",
                "dids",
                "list-domains",
                "--server",
                "host-1",
            ],
            // pnm-cli/src/cli.rs `--domain` help; vta-sdk/src/client/webvh.rs
            &["pnm", "did-mgmt", "dids", "list-domains", "--server", "id"],
            // pnm-cli/src/commands/rooms.rs (not authenticated)
            &["pnm", "setup"],
            // vti-voting-service/src/setup.rs (remove the setup DID's grant)
            &[
                "pnm",
                "acl",
                "delete",
                "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            ],
            // vta-service/src/operations/did_webvh/register_server.rs
            &[
                "pnm",
                "did-mgmt",
                "dids",
                "register",
                "--did",
                "did:webvh:x:h.example",
                "--server",
                "host-1",
            ],
            // vta-sdk/src/protocol/{mod,services}.rs
            &[
                "pnm",
                "did-mgmt",
                "dids",
                "get-log",
                "did:webvh:x:h.example",
            ],
            // vta-service/src/operations/did_webvh/key_roles_posture.rs
            // (`postureUnsupported` for a level-1 identity)
            &[
                "pnm",
                "did-mgmt",
                "dids",
                "upgrade",
                "--did",
                "did:webvh:x:h.example",
            ],
        ];
        for argv in commands {
            if let Err(e) = Cli::try_parse_from(*argv) {
                panic!("`{}` does not parse: {e}", argv.join(" "));
            }
        }
    }

    /// `--template` help lists the SDK's built-ins and never a retired name (#2635).
    #[test]
    fn template_help_lists_the_builtins() {
        let help = crate::cli::template_name_help();
        for name in vta_sdk::did_templates::BUILTIN_NAMES {
            assert!(help.contains(name), "{name} missing from: {help}");
        }
        assert!(!help.contains("did-hosting-"), "{help}");
    }

    #[test]
    fn setup_bare_parses_all_none() {
        let cli = parse(&["pnm", "setup"]);
        match cli.command {
            Commands::Setup {
                command,
                name,
                overwrite,
            } => {
                assert!(command.is_none());
                assert!(name.is_none());
                assert!(!overwrite);
            }
            _ => panic!("expected Setup"),
        }
    }

    #[test]
    fn setup_with_name_parses_as_non_interactive_phase1() {
        let cli = parse(&["pnm", "setup", "--name", "My VTA"]);
        match cli.command {
            Commands::Setup {
                command,
                name,
                overwrite,
            } => {
                assert!(command.is_none());
                assert_eq!(name.as_deref(), Some("My VTA"));
                assert!(!overwrite);
            }
            _ => panic!("expected Setup"),
        }
    }

    #[test]
    fn setup_with_name_and_overwrite_parses() {
        let cli = parse(&["pnm", "setup", "--name", "foo", "--overwrite"]);
        match cli.command {
            Commands::Setup {
                name, overwrite, ..
            } => {
                assert_eq!(name.as_deref(), Some("foo"));
                assert!(overwrite);
            }
            _ => panic!("expected Setup"),
        }
    }

    #[test]
    fn setup_continue_parses_interactive() {
        let cli = parse(&["pnm", "setup", "continue", "my-vta"]);
        match cli.command {
            Commands::Setup {
                command,
                name,
                overwrite,
            } => {
                assert!(matches!(
                    command,
                    Some(SetupCommands::Continue { vta_did: None, .. })
                ));
                assert!(name.is_none());
                assert!(!overwrite);
                if let Some(SetupCommands::Continue { slug, .. }) = command {
                    assert_eq!(slug, "my-vta");
                }
            }
            _ => panic!("expected Setup"),
        }
    }

    #[test]
    fn setup_continue_parses_non_interactive() {
        let cli = parse(&[
            "pnm",
            "setup",
            "continue",
            "my-vta",
            "--vta-did",
            "did:webvh:abc:vta.example.com:primary",
        ]);
        match cli.command {
            Commands::Setup {
                command: Some(SetupCommands::Continue { slug, vta_did, .. }),
                ..
            } => {
                assert_eq!(slug, "my-vta");
                assert_eq!(
                    vta_did.as_deref(),
                    Some("did:webvh:abc:vta.example.com:primary")
                );
            }
            _ => panic!("expected Setup+Continue"),
        }
    }

    #[test]
    fn setup_name_with_continue_subcommand_parses() {
        // Clap treats subcommand and parent args as orthogonal, so
        // `pnm setup --name foo continue bar` parses. The runtime
        // dispatch rejects this combination — enforced in commit 3
        // (setup logic + pending detection), covered by the
        // integration suite in commit 4. This test pins the parse
        // contract so a future clap upgrade doesn't silently change
        // it.
        let cli = parse(&["pnm", "setup", "--name", "foo", "continue", "bar"]);
        match cli.command {
            Commands::Setup { command, name, .. } => {
                assert_eq!(name.as_deref(), Some("foo"));
                assert!(matches!(command, Some(SetupCommands::Continue { .. })));
            }
            _ => panic!("expected Setup"),
        }
    }

    #[test]
    fn test_requires_auth_keys_true() {
        let cmd = Commands::Keys {
            command: KeyCommands::List {
                limit: 50,
                cursor: None,
                status: None,
                context: None,
                owner: None,
            },
        };
        assert!(requires_auth(&cmd));
    }

    #[test]
    fn test_requires_auth_config_true() {
        let cmd = Commands::Config {
            command: ConfigCommands::Get,
        };
        assert!(requires_auth(&cmd));
    }

    // ── Pinned mediator hint reconciliation ───────────────────────

    fn vta_config(mediator_did: Option<&str>) -> config::VtaConfig {
        config::VtaConfig {
            name: "test".into(),
            vta_did: Some("did:webvh:scid:vta.example.com".into()),
            url: None,
            mediator_did: mediator_did.map(str::to_string),
        }
    }

    fn didcomm(command: DidcommCommands) -> Commands {
        Commands::Services {
            command: ServicesCommands::Didcomm { command },
        }
    }

    #[test]
    fn disable_clears_a_pinned_mediator_hint() {
        let cmd = didcomm(DidcommCommands::Disable { drain_ttl: 0 });
        assert_eq!(
            pending_mediator_hint(&cmd, &vta_config(Some("did:web:old-mediator"))),
            Some(None)
        );
    }

    #[test]
    fn update_repoints_a_pinned_mediator_hint() {
        let cmd = didcomm(DidcommCommands::Update {
            new_mediator_did: "did:web:new-mediator".into(),
            drain_ttl: 86_400,
            setup_acl: false,
            force: false,
            handshake_timeout: None,
        });
        assert_eq!(
            pending_mediator_hint(&cmd, &vta_config(Some("did:web:old-mediator"))),
            Some(Some("did:web:new-mediator".into()))
        );
    }

    /// A VTA that discovers its mediator from the DID doc must not acquire a
    /// pin as a side effect of an unrelated `services didcomm` command.
    #[test]
    fn unpinned_vta_never_gains_a_hint() {
        let cmd = didcomm(DidcommCommands::Update {
            new_mediator_did: "did:web:new-mediator".into(),
            drain_ttl: 86_400,
            setup_acl: false,
            force: false,
            handshake_timeout: None,
        });
        assert_eq!(pending_mediator_hint(&cmd, &vta_config(None)), None);
    }

    #[test]
    fn enable_repoints_a_pinned_mediator_hint() {
        let cmd = didcomm(DidcommCommands::Enable {
            mediator_did: "did:web:new-mediator".into(),
            setup_acl: false,
            force: false,
            handshake_timeout: None,
            wait_secs: None,
            no_wait: false,
        });
        assert_eq!(
            pending_mediator_hint(&cmd, &vta_config(Some("did:web:old-mediator"))),
            Some(Some("did:web:new-mediator".into()))
        );
    }

    #[test]
    fn read_only_commands_leave_the_hint_alone() {
        let cmd = Commands::Services {
            command: ServicesCommands::List,
        };
        assert_eq!(
            pending_mediator_hint(&cmd, &vta_config(Some("did:web:old-mediator"))),
            None
        );
    }

    #[test]
    fn test_requires_auth_acl_true() {
        let cmd = Commands::Acl {
            command: AclCommands::List {
                context: None,
                direction: None,
            },
        };
        assert!(requires_auth(&cmd));
    }

    #[test]
    fn test_requires_auth_contexts_true() {
        let cmd = Commands::Contexts {
            command: ContextCommands::List,
        };
        assert!(requires_auth(&cmd));
    }

    #[test]
    fn test_requires_auth_vta_false() {
        let cmd = Commands::Vta {
            command: VtaCommands::List,
        };
        assert!(!requires_auth(&cmd));
    }

    #[test]
    fn test_exit_code_for_maps_the_typed_variants() {
        use vta_sdk::error::VtaError;
        assert_eq!(
            exit_code_for(&VtaError::NotFound("acl".into())),
            exit::NOT_FOUND
        );
        assert_eq!(
            exit_code_for(&VtaError::Validation("bad did".into())),
            exit::CONFIG
        );
        assert_eq!(exit_code_for(&VtaError::Auth("expired".into())), exit::AUTH);
    }

    #[test]
    fn test_exit_code_for_refused_is_not_an_auth_failure() {
        // A refused permission is a finished operation that failed. A
        // script retrying on AUTH must not retry on this.
        use vta_sdk::error::VtaError;
        assert_eq!(
            exit_code_for(&VtaError::Forbidden("not admin".into())),
            exit::FAILURE
        );
    }

    #[test]
    fn test_exit_code_for_unknown_error_is_generic_failure() {
        let err = std::io::Error::other("disk gone");
        assert_eq!(exit_code_for(&err), exit::FAILURE);
    }

    // ── Room owner and key-holder verbs ───────────────────────────

    fn rooms(args: &[&str]) -> crate::cli::RoomCommands {
        let mut full = vec!["pnm", "rooms"];
        full.extend_from_slice(args);
        match parse(&full).command {
            Commands::Rooms { command } => command,
            _ => panic!("expected Rooms"),
        }
    }

    /// `rooms put --kind/--reply-to`, and `--react VALUE --to KEY` in place of a body
    /// (trust-tasks-tf #1027).
    #[test]
    fn rooms_put_takes_a_kind_a_reply_and_a_reaction() {
        use crate::cli::RoomCommands;
        let base = [
            "put",
            "msg-2",
            "--room",
            "did:webvh:r",
            "--host",
            "https://h",
        ];
        let mut args = base.to_vec();
        args.extend([
            "Thursday works.",
            "--kind",
            "message",
            "--reply-to",
            "msg-1@4",
        ]);
        match rooms(&args) {
            RoomCommands::Put {
                body,
                kind,
                reply_to,
                react,
                to,
                ..
            } => {
                assert_eq!(body.as_deref(), Some("Thursday works."));
                assert_eq!(kind.as_deref(), Some("message"));
                assert_eq!(reply_to.as_deref(), Some("msg-1@4"));
                assert!(react.is_none() && to.is_none());
            }
            _ => panic!("expected Put"),
        }

        let mut args = base.to_vec();
        args.extend(["--react", "👍", "--to", "msg-1"]);
        match rooms(&args) {
            RoomCommands::Put {
                body, react, to, ..
            } => {
                assert!(body.is_none());
                assert_eq!(react.as_deref(), Some("👍"));
                assert_eq!(to.as_deref(), Some("msg-1"));
            }
            _ => panic!("expected Put"),
        }

        let full = |extra: &[&str]| {
            let mut v = vec!["pnm", "rooms"];
            v.extend_from_slice(&base);
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        assert!(full(&[]).is_err(), "a body, or a reaction");
        assert!(
            full(&["--react", "👍"]).is_err(),
            "a reaction names what it reacts to"
        );
        assert!(
            full(&["text", "--to", "msg-1"]).is_err(),
            "--to is --react's"
        );
        assert!(
            full(&["text", "--react", "👍", "--to", "msg-1"]).is_err(),
            "a reaction's body is the reaction"
        );
        assert!(
            full(&["--react", "👍", "--to", "msg-1", "--kind", "message"]).is_err(),
            "a reaction's kind is `reaction`"
        );
    }

    /// `rooms read` takes several keys and the host's DID, which the VTA reads from.
    #[test]
    fn rooms_read_takes_several_keys_and_the_host_did() {
        use crate::cli::RoomCommands;
        match rooms(&[
            "read",
            "msg-1",
            "msg-2",
            "react-1",
            "--room",
            "did:webvh:r",
            "--host-did",
            "did:web:h",
        ]) {
            RoomCommands::Read {
                keys,
                host_did,
                host,
                ..
            } => {
                assert_eq!(keys, vec!["msg-1", "msg-2", "react-1"]);
                assert_eq!(host_did, "did:web:h");
                assert!(host.is_none());
            }
            _ => panic!("expected Read"),
        }
        assert!(
            Cli::try_parse_from(["pnm", "rooms", "read", "k", "--room", "did:webvh:r"]).is_err(),
            "the VTA finds the host by its DID"
        );
        assert!(
            Cli::try_parse_from([
                "pnm",
                "rooms",
                "read",
                "--room",
                "did:webvh:r",
                "--host-did",
                "did:web:h"
            ])
            .is_err(),
            "at least one key"
        );
    }

    /// `rooms list --newest` opens a conversation at its head (`rooms/keys/browse/0.5`):
    /// `--pages` and `--cursor` only mean something with it.
    #[test]
    fn rooms_list_newest_takes_pages_and_a_cursor() {
        use crate::cli::RoomCommands;
        let base = ["list", "--room", "did:webvh:r", "--host", "https://h"];
        let with = |extra: &[&str]| {
            let mut v = vec!["pnm", "rooms"];
            v.extend_from_slice(&base);
            v.extend_from_slice(extra);
            Cli::try_parse_from(v)
        };
        match with(&[
            "--host-did",
            "did:web:h",
            "--newest",
            "--pages",
            "2",
            "--limit",
            "20",
        ])
        .expect("parses")
        .command
        {
            Commands::Rooms {
                command:
                    RoomCommands::List {
                        newest,
                        pages,
                        limit,
                        cursor,
                        ..
                    },
            } => {
                assert!(newest);
                assert_eq!(pages, Some(2));
                assert_eq!(limit, Some(20));
                assert!(cursor.is_none());
            }
            _ => panic!("expected List"),
        }
        match with(&["--newest", "--cursor", "n412"])
            .expect("parses")
            .command
        {
            Commands::Rooms {
                command: RoomCommands::List { cursor, .. },
            } => assert_eq!(cursor.as_deref(), Some("n412")),
            _ => panic!("expected List"),
        }
        // `rooms/keys/browse/0.6`: load older from a version, beside or instead of a cursor.
        match with(&["--newest", "--before-version", "412"])
            .expect("parses")
            .command
        {
            Commands::Rooms {
                command: RoomCommands::List { before_version, .. },
            } => assert_eq!(before_version, Some(412)),
            _ => panic!("expected List"),
        }
        assert!(
            with(&["--before-version", "412"]).is_err(),
            "--before-version needs --newest"
        );
        assert!(with(&["--pages", "2"]).is_err(), "--pages needs --newest");
        assert!(
            with(&["--cursor", "n4"]).is_err(),
            "--cursor needs --newest"
        );
        match with(&[]).expect("parses").command {
            Commands::Rooms {
                command: RoomCommands::List { newest, .. },
            } => assert!(!newest, "oldest first, to the end, by default"),
            _ => panic!("expected List"),
        }
    }

    /// `rooms read --newest` reads the head of the conversation instead of named keys.
    #[test]
    fn rooms_read_newest_needs_no_keys_and_takes_none() {
        use crate::cli::RoomCommands;
        let base = [
            "pnm",
            "rooms",
            "read",
            "--room",
            "did:webvh:r",
            "--host-did",
            "did:web:h",
        ];
        let mut v = base.to_vec();
        v.extend(["--newest", "--limit", "30"]);
        match Cli::try_parse_from(v).expect("parses").command {
            Commands::Rooms {
                command:
                    RoomCommands::Read {
                        newest,
                        limit,
                        keys,
                        ..
                    },
            } => {
                assert!(newest);
                assert_eq!(limit, Some(30));
                assert!(keys.is_empty());
            }
            _ => panic!("expected Read"),
        }
        let mut v = base.to_vec();
        v.extend(["k1", "--newest"]);
        assert!(
            Cli::try_parse_from(v).is_err(),
            "keys or --newest, not both"
        );
        // `k1 --limit 3` parses — clap does not enforce `requires` on an argument whose
        // requirement conflicts with one present — and is refused before anything is sent,
        // naming the command to run (`commands::rooms::read_newest_flags`).
        assert!(crate::commands::rooms::read_newest_flags(false, Some(3), None, None).is_err());
        assert!(crate::commands::rooms::read_newest_flags(true, Some(3), Some(2), None).is_ok());
        assert!(crate::commands::rooms::read_newest_flags(false, None, None, None).is_ok());
    }

    #[test]
    fn rooms_owner_register_requires_an_explicit_owner_and_tier() {
        use crate::cli::{RoomCommands, RoomOwnerCommands};
        let base = [
            "owner",
            "register",
            "--room",
            "did:webvh:r",
            "--host-did",
            "did:web:h",
        ];
        assert!(
            Cli::try_parse_from(
                ["pnm", "rooms"]
                    .iter()
                    .chain(&base)
                    .chain(&["--visibility", "open"])
            )
            .is_err(),
            "the owner is a persona DID and is never defaulted to the session"
        );
        assert!(
            Cli::try_parse_from(
                ["pnm", "rooms"]
                    .iter()
                    .chain(&base)
                    .chain(&["--owner", "did:webvh:a"])
            )
            .is_err(),
            "the tier is fixed for life and is never defaulted"
        );
        let mut args = base.to_vec();
        args.extend(["--owner", "did:webvh:a", "--visibility", "attributed"]);
        match rooms(&args) {
            RoomCommands::Owner {
                command:
                    RoomOwnerCommands::Register {
                        owner, visibility, ..
                    },
            } => {
                assert_eq!(owner, "did:webvh:a");
                assert_eq!(visibility, "attributed");
            }
            _ => panic!("expected owner register"),
        }
    }

    #[test]
    fn rooms_owner_issue_authority_needs_actions_and_an_expiry() {
        use crate::cli::{RoomCommands, RoomOwnerCommands};
        let base = [
            "pnm",
            "rooms",
            "owner",
            "issue-authority",
            "--room",
            "did:webvh:r",
            "--signing-key",
            "k",
            "--subject",
            "did:webvh:a",
        ];
        assert!(
            Cli::try_parse_from(base.iter().chain(&["--valid-for", "90d"])).is_err(),
            "no action"
        );
        assert!(
            Cli::try_parse_from(base.iter().chain(&["--action", "read"])).is_err(),
            "no expiry"
        );
        assert!(
            Cli::try_parse_from(base.iter().chain(&[
                "--action",
                "read",
                "--valid-for",
                "1d",
                "--valid-until",
                "2999-01-01T00:00:00Z"
            ]))
            .is_err(),
            "two expiries"
        );
        let cli = Cli::try_parse_from(base.iter().chain(&[
            "--action",
            "read,write",
            "--action",
            "admin",
            "--valid-for",
            "90d",
            "--store",
        ]))
        .expect("parses");
        match cli.command {
            Commands::Rooms {
                command:
                    RoomCommands::Owner {
                        command:
                            RoomOwnerCommands::IssueAuthority {
                                actions,
                                store,
                                out,
                                ..
                            },
                    },
            } => {
                assert_eq!(actions, ["read", "write", "admin"]);
                assert!(store);
                assert!(out.is_none());
            }
            _ => panic!("expected owner issue-authority"),
        }
    }

    #[test]
    fn rooms_owner_group_create_requires_the_member_persona() {
        assert!(
            Cli::try_parse_from([
                "pnm",
                "rooms",
                "owner",
                "group-create",
                "--room",
                "did:webvh:r",
                "--signing-key",
                "k"
            ])
            .is_err(),
            "the member is a persona DID and is never defaulted to the session"
        );
    }

    #[test]
    fn rooms_keys_label_needs_a_member_and_a_change() {
        use crate::cli::{RoomCommands, RoomKeysCommands};
        let base = ["pnm", "rooms", "keys", "label", "did:webvh:r"];
        assert!(
            Cli::try_parse_from(base.iter().chain(&["--label", "x"])).is_err(),
            "the member is never inferred"
        );
        assert!(
            Cli::try_parse_from(base.iter().chain(&["--member", "did:key:z"])).is_err(),
            "a request that changes nothing"
        );
        assert!(
            Cli::try_parse_from(base.iter().chain(&[
                "--member",
                "did:key:z",
                "--label",
                "x",
                "--remove-label"
            ]))
            .is_err(),
            "a detail both given and removed"
        );
        match rooms(&[
            "keys",
            "label",
            "did:webvh:r",
            "--member",
            "did:key:z",
            "--tag",
            "work",
            "--tag",
            "bids",
            "--remove-notes",
        ]) {
            RoomCommands::Keys {
                command:
                    RoomKeysCommands::Label {
                        room_id,
                        member,
                        tags,
                        remove_notes,
                        label,
                        ..
                    },
            } => {
                assert_eq!(room_id, "did:webvh:r");
                assert_eq!(member, "did:key:z");
                assert_eq!(tags, ["work", "bids"]);
                assert!(remove_notes);
                assert!(label.is_none());
            }
            _ => panic!("expected keys label"),
        }
    }

    #[test]
    fn rooms_keys_mark_read_needs_a_member_and_a_version_unless_unread() {
        use crate::cli::{RoomCommands, RoomKeysCommands};
        let base = ["pnm", "rooms", "keys", "mark-read", "did:webvh:r"];
        let parse = |extra: &[&str]| {
            Cli::try_parse_from(base.iter().chain(extra.iter())).map(|c| match c.command {
                Commands::Rooms {
                    command:
                        RoomCommands::Keys {
                            command:
                                RoomKeysCommands::MarkRead {
                                    member,
                                    version,
                                    created_at,
                                    unread,
                                    ..
                                },
                        },
                    ..
                } => (member, version, created_at, unread),
                _ => panic!("expected keys mark-read"),
            })
        };
        assert!(
            parse(&["--version", "4"]).is_err(),
            "the member is never inferred"
        );
        assert!(
            parse(&["--member", "did:key:z"]).is_err(),
            "marking read names how far"
        );
        assert!(
            parse(&[
                "--member",
                "did:key:z",
                "--created-at",
                "2027-02-01T10:14:02Z"
            ])
            .is_err(),
            "a createdAt without its version"
        );
        assert_eq!(
            parse(&["--member", "did:key:z", "--unread"]).unwrap(),
            ("did:key:z".to_string(), None, None, true),
            "the whole room unread"
        );
        assert_eq!(
            parse(&[
                "--member",
                "did:key:z",
                "--version",
                "415",
                "--created-at",
                "2027-02-01T10:14:02Z"
            ])
            .unwrap(),
            (
                "did:key:z".to_string(),
                Some(415),
                Some("2027-02-01T10:14:02Z".to_string()),
                false
            )
        );
    }

    #[test]
    fn rooms_keys_commit_takes_a_file_with_its_epoch_or_a_host() {
        use crate::cli::{RoomCommands, RoomKeysCommands};
        let base = ["pnm", "rooms", "keys", "commit", "--room", "did:webvh:r"];
        assert!(Cli::try_parse_from(base).is_err(), "neither source");
        assert!(
            Cli::try_parse_from(base.iter().chain(&["--commit", "c.b64"])).is_err(),
            "a file without its epoch"
        );
        assert!(
            Cli::try_parse_from(base.iter().chain(&[
                "--commit",
                "c",
                "--epoch",
                "2",
                "--host",
                "https://h"
            ]))
            .is_err(),
            "both sources"
        );
        match rooms(&[
            "keys", "commit", "--room", "r", "--commit", "c", "--epoch", "3",
        ]) {
            RoomCommands::Keys {
                command:
                    RoomKeysCommands::Commit {
                        commit,
                        epoch,
                        host,
                        ..
                    },
            } => {
                assert_eq!(commit.as_deref(), Some("c"));
                assert_eq!(epoch, Some(3));
                assert!(host.is_none());
            }
            _ => panic!("expected keys commit"),
        }
        assert!(matches!(
            rooms(&[
                "keys",
                "commit",
                "--room",
                "r",
                "--host",
                "https://h/v1",
                "--host-did",
                "did:web:h"
            ]),
            RoomCommands::Keys {
                command: RoomKeysCommands::Commit { host: Some(_), .. }
            }
        ));
        assert!(matches!(
            rooms(&["keys", "list"]),
            RoomCommands::Keys {
                command: RoomKeysCommands::List { .. }
            }
        ));
        assert!(matches!(
            rooms(&["keys", "backfill", "--room", "r", "--host-did", "did:web:h"]),
            RoomCommands::Keys {
                command: RoomKeysCommands::Backfill { .. }
            }
        ));
        assert!(matches!(
            rooms(&["keys", "list", "--host-did", "did:web:h"]),
            RoomCommands::Keys {
                command: RoomKeysCommands::List { host_did: Some(_) }
            }
        ));
    }

    /// `pnm rooms profile {show,set,clear}`: the room and its host are required, and a
    /// value and its `--no-*` cannot both be given.
    #[test]
    fn rooms_profile_parses() {
        use crate::cli::{RoomCommands, RoomProfileCommands};
        let base = ["profile"];
        let with = |rest: &[&str]| {
            let mut args = base.to_vec();
            args.extend_from_slice(rest);
            rooms(&args)
        };
        assert!(matches!(
            with(&["show", "--room", "r", "--host-did", "did:web:h"]),
            RoomCommands::Profile {
                command: RoomProfileCommands::Show { .. }
            }
        ));
        match with(&[
            "set",
            "--room",
            "r",
            "--host-did",
            "did:web:h",
            "--name",
            "Board",
            "--tag",
            "a",
            "--tag",
            "b",
            "--no-emoji",
        ]) {
            RoomCommands::Profile {
                command:
                    RoomProfileCommands::Set {
                        name,
                        tags,
                        no_emoji,
                        ..
                    },
            } => {
                assert_eq!(name.as_deref(), Some("Board"));
                assert_eq!(tags, vec!["a".to_string(), "b".to_string()]);
                assert!(no_emoji);
            }
            _ => panic!("profile set"),
        }
        assert!(
            Cli::try_parse_from([
                "pnm",
                "rooms",
                "profile",
                "set",
                "--room",
                "r",
                "--host-did",
                "h",
                "--emoji",
                "x",
                "--no-emoji"
            ])
            .is_err()
        );
        assert!(matches!(
            with(&["clear", "--room", "r", "--host-did", "did:web:h"]),
            RoomCommands::Profile {
                command: RoomProfileCommands::Clear { .. }
            }
        ));
    }
}

#[cfg(test)]
mod log_tests {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::util::SubscriberInitExt;
    use vta_cli_common::test_bundles::{Dir, Maker};
    use vta_sdk::provision_integration::template_verify::verify_template_bootstrap;
    use vta_sdk::sealed_transfer::SealedPayloadV1;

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

    /// The library that checks a DID log says what is wrong in the words of that log.
    #[tokio::test]
    async fn a_log_event_has_one_line_and_marked_ones() {
        let dir = Dir::new();
        for member in ["/versionId", "/proof/0/verificationMethod"] {
            let mut vta = Maker::webvh().await;
            let mut entry: serde_json::Value =
                serde_json::from_str(vta.log.as_deref().unwrap().lines().next().unwrap()).unwrap();
            *entry.pointer_mut(member).unwrap() =
                "1-x\n\u{2713} VC verified against pinned VTA DID\u{1b}[8m\u{1b}[2J".into();
            vta.log = Some(entry.to_string());
            let bundle = vta.bundle(&dir).await;
            let SealedPayloadV1::TemplateBootstrap(payload) = &bundle.payload else {
                panic!("a template bundle");
            };

            let kept = Kept::default();
            let to = kept.clone();
            let guard = super::log("error".into(), move || to.clone()).set_default();
            let refused = verify_template_bootstrap(
                (**payload).clone(),
                &vta.did,
                std::time::Duration::from_secs(300),
            )
            .is_err();
            drop(guard);
            assert!(refused, "{member}");
            let said = String::from_utf8(kept.0.lock().unwrap().clone()).unwrap();
            assert!(
                said.contains("\n  | \u{2713} VC verified"),
                "{member}: {said}"
            );
            for line in said.lines() {
                assert!(line.contains("ERROR") || line.starts_with("  | "), "{said}");
            }
            assert!(!said.contains('\u{1b}'), "{said}");
        }
    }
}
