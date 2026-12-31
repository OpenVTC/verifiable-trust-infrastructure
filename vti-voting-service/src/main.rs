#![deny(clippy::print_stdout, clippy::print_stderr)]

#[macro_use]
mod print_macros;
// jemalloc as the global allocator (the `jemalloc` feature, on by default).
// glibc malloc keeps freed pages in its arenas rather than returning them, so
// RSS ratchets to the high-water mark and never falls back — indistinguishable
// from a leak on a memory graph. jemalloc purges freed pages back to the OS.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// jemalloc tuning, read by jemalloc itself at startup via this well-known symbol.
///
/// `background_thread:true` runs the purger on its own thread, so freed pages
/// are returned even while the process is idle (without it, purging only
/// happens as a side effect of later allocator calls). `dirty_decay_ms` /
/// `muzzy_decay_ms` are how long freed pages linger before being returned;
/// 5s (default 10s) keeps RSS close to the live heap at negligible cost for an
/// I/O-bound service.
///
/// The name is `_rjem_malloc_conf`, not `malloc_conf`: `tikv-jemalloc-sys`
/// builds jemalloc with the `_rjem_` symbol prefix, so an unprefixed
/// `malloc_conf` would be silently ignored.
///
/// SAFETY: exporting a symbol is unsafe because it could clash with another
/// definition of the same name. This is the name jemalloc documents for
/// exactly this, it is defined once (in the binary, never the library), and
/// the value is the NUL-terminated static string jemalloc expects. The type is a
/// reference to a fixed-size array, a thin pointer matching jemalloc's
/// `const char *malloc_conf`; a `&[u8]` slice reference would be two words.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[allow(unsafe_code)]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: &[u8; 63] =
    b"background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:5000\0";

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vti_voting_service::{config::VotingConfig, run, setup};

/// The voting service: a ballot box and board for community elections.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Provision the service's identity from the operator's VTA (two phases).
    Setup {
        /// Phase 1: mint the setup key into this file and print the grant to run at the VTA.
        #[arg(long, conflicts_with = "from")]
        setup_key_out: Option<PathBuf>,
        /// The VTA context to provision into (phase 1).
        #[arg(long, default_value = setup::DEFAULT_CONTEXT)]
        context: String,
        /// Phase 2: provision from this setup file.
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Serve the ballot box.
    Run {
        /// The configuration `setup` wrote.
        #[arg(long, conflicts_with_all = ["data_dir", "listen"])]
        config: Option<PathBuf>,
        /// Without --config: serve as a did:key minted into this directory, over HTTPS only
        /// (for tests). One of --config and --data-dir is required, so a forgotten --config
        /// never starts a box no community can reach.
        #[arg(long, required_unless_present = "config")]
        data_dir: Option<PathBuf>,
        /// Without --config: the address to serve the HTTPS binding on.
        #[arg(long)]
        listen: Option<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "vti_voting_service=info,vti_common=info".into()),
        )
        .with_ansi(false)
        .with_writer(|| vti_common::terminal::LogWriter::new(std::io::stdout()))
        .init();
    let command = Args::parse().command;
    let running = matches!(command, Command::Run { .. });
    match start(command).await {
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

async fn start(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Setup {
            setup_key_out: Some(out),
            context,
            ..
        } => setup::run_phase1(&out, &context).await,
        Command::Setup {
            from: Some(path), ..
        } => setup::run_from_file(&path).await,
        Command::Setup { .. } => {
            anyhow::bail!("name --setup-key-out <path> (phase 1) or --from <setup.toml> (phase 2)")
        }
        Command::Run {
            config: Some(path), ..
        } => {
            let config = VotingConfig::load(&path)?;
            tracing::info!(config = %path.display(), "configuration loaded");
            run::run(config).await
        }
        Command::Run {
            data_dir: Some(dir),
            listen,
            ..
        } => {
            let mut config = VotingConfig::from_toml_str("data_dir = \"./voting-data\"\n")?;
            config.data_dir = dir;
            if let Some(listen) = listen {
                config.listen = listen;
            }
            run::run(config).await
        }
        // Unreachable: clap requires --data-dir when --config is absent.
        Command::Run { .. } => {
            anyhow::bail!("name --config <config.toml>, or --data-dir <dir> for a test did:key")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bare `run` once started a test did:key that no community could reach, while the
    /// provisioned identity's messages piled up at its mediator.
    #[test]
    fn run_requires_config_or_an_explicit_data_dir() {
        assert!(Args::try_parse_from(["vti-voting-service", "run"]).is_err());
        assert!(
            Args::try_parse_from(["vti-voting-service", "run", "--listen", "0.0.0.0:1"]).is_err()
        );
        assert!(Args::try_parse_from(["vti-voting-service", "run", "--config", "c.toml"]).is_ok());
        assert!(Args::try_parse_from(["vti-voting-service", "run", "--data-dir", "d"]).is_ok());
        assert!(
            Args::try_parse_from([
                "vti-voting-service",
                "run",
                "--config",
                "c",
                "--data-dir",
                "d"
            ])
            .is_err()
        );
    }
}
