//! `vti-oidc-provider`: the optional OIDC provider binary.

#![deny(clippy::print_stdout, clippy::print_stderr)]

#[macro_use]
mod print_macros;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use vti_common::terminal::{OwnText, print_own};
use vti_oidc_provider::{check, config, keys_cli, op, serve, setup};

#[derive(Parser)]
#[command(
    name = "vti-oidc-provider",
    version,
    about = "Optional OIDC provider: VTA sign-in for existing web apps, admitting only the DIDs on an allow list"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Provision the provider's DID from the operator's VTA (two phases).
    Setup(SetupArgs),
    /// Check provider.toml, the allow list and the stored keys.
    Check {
        /// The configuration `setup` wrote.
        #[arg(long, short, default_value = "provider.toml")]
        config: PathBuf,
        /// Also contact the VTC (`source = "vtc"`): resolve its DID, read the member
        /// list, and confirm `audit/verify` is refused to the provider's entry.
        #[arg(long)]
        online: bool,
    },
    /// Serve the provider: the `auth/oob` door and the OIDC endpoints.
    Serve {
        /// The configuration `setup` wrote.
        #[arg(long, short, default_value = "provider.toml")]
        config: PathBuf,
    },
    /// Print the DID template to upload to the VTA (`pnm did-templates create --file`).
    Template,
    /// Take over the keys after a rotation in the VTA.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Manage the registered applications.
    Clients {
        #[command(subcommand)]
        command: ClientsCommand,
    },
}

#[derive(Subcommand)]
enum ClientsCommand {
    /// Make a client secret: print it once, with the digest to put in provider.toml.
    NewSecret {
        /// The client the secret is for (only to label the printed lines).
        #[arg(long)]
        client_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Write a bootstrap request and keep its secret in the secret store.
    Request {
        /// The configuration `setup` wrote.
        #[arg(long, short, default_value = "provider.toml")]
        config: PathBuf,
        /// Write the request here instead of to standard output.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Open the sealed bundle made for the pending request and replace the
    /// DID's keys with what it holds.
    Import {
        /// The configuration `setup` wrote.
        #[arg(long, short, default_value = "provider.toml")]
        config: PathBuf,
        /// The armoured sealed bundle (`pnm keys bundle <context> --recipient <request>`).
        #[arg(long)]
        bundle: PathBuf,
        /// The digest `pnm` printed, carried separately from the bundle.
        #[arg(long)]
        digest: String,
        /// Drop the old public keys at once (the old keys are suspected
        /// compromised) instead of keeping them until their tokens expire.
        #[arg(long)]
        drop_old_keys: bool,
        /// The DID's current log (`pnm did-mgmt dids get-log <did> --out <file>`).
        /// Needed when `serve` answers the log and the one it has does not list
        /// the new keys.
        #[arg(long)]
        did_log: Option<PathBuf>,
    },
}

#[derive(Args)]
struct SetupArgs {
    /// Phase 1: mint an ephemeral setup key, store it here (0600) and print
    /// the `pnm` grant to run at the VTA.
    #[arg(long, conflicts_with = "from")]
    setup_key_out: Option<PathBuf>,
    /// The VTA context the phase-1 grant names (phase 1 only).
    #[arg(long, default_value = setup::DEFAULT_CONTEXT)]
    context: String,
    /// Phase 2: provision from this setup file, once the grant is in place.
    #[arg(long)]
    from: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_ansi(false)
        .with_writer(|| vti_common::terminal::LogWriter::new(std::io::stdout()))
        .init();
    // rustls cannot pick a provider on its own with two compiled in.
    vta_sdk::crypto_init::install_default_crypto_provider();
    #[cfg(feature = "keyring")]
    vta_sdk::keyring_init::warn_store_unavailable("vti-oidc-provider");

    let cli = Cli::parse();
    let running = matches!(cli.command, Command::Serve { .. });
    let result = match cli.command {
        Command::Setup(args) => match (args.setup_key_out, args.from) {
            (Some(out), None) => setup::run_phase1(&out, &args.context).await,
            (None, Some(from)) => setup::run_from_file(&from).await,
            _ => Err(anyhow::anyhow!(
                "give --setup-key-out <path> (phase 1) or --from <setup.toml> (phase 2)"
            )),
        },
        Command::Check { config, online } => {
            let report = if online {
                check::run_online(&config).await.map(|(r, o)| (r, Some(o)))
            } else {
                check::run(&config).await.map(|r| (r, None))
            };
            report.map(|(report, online)| {
                println!("ok: {} (issuer {})", report.service_did, report.issuer);
                println!(
                    "clients={} allowed={} retired_keys={}",
                    report.clients, report.allowed, report.retired_keys
                );
                if let Some(online) = online {
                    println!(
                        "online: the VTC's DID resolves; members/list returned {} member(s); \
                         audit/verify is refused (permissionDenied)",
                        online.members
                    );
                } else if report.source == config::AdmissionSource::Vtc {
                    println!(
                        "admission: the members of the VTC in [vtc] (not contacted; use --online)"
                    );
                } else if report.allowed == 0 {
                    println!("note: the allow list is empty, so nobody can sign in");
                }
            })
        }
        Command::Serve { config } => serve::run(&config).await,
        Command::Template => {
            print_own(&OwnText::of(setup::TEMPLATE_JSON, usize::MAX));
            Ok(())
        }
        Command::Clients { command } => match command {
            ClientsCommand::NewSecret { client_id } => {
                op::clients::run_new_secret(client_id.as_deref());
                Ok(())
            }
        },
        Command::Keys { command } => match command {
            KeysCommand::Request { config, out } => keys_cli::run_request(&config, out).await,
            KeysCommand::Import {
                config,
                bundle,
                digest,
                drop_old_keys,
                did_log,
            } => {
                keys_cli::run_import(&config, &bundle, &digest, drop_old_keys, did_log.as_deref())
                    .await
            }
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // A service's last word is for its log, which its journal keeps.
            if running {
                tracing::error!("{e:#}");
            } else {
                eprintln!("error: {e:#}");
            }
            ExitCode::FAILURE
        }
    }
}
