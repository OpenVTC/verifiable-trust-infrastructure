//! `vti-oidc-provider-conformance`: serve the production provider for the
//! OpenID conformance suite, with a generated wallet. Never shipped.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use vti_oidc_provider_conformance::config::HarnessConfig;
use vti_oidc_provider_conformance::{BANNER, app};

#[derive(Parser)]
#[command(name = "vti-oidc-provider-conformance", version, about = BANNER)]
struct Cli {
    /// The harness configuration (issuer, listen address, static clients).
    #[arg(long, short, default_value = "harness.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    eprintln!("*** {BANNER} ***");
    let cli = Cli::parse();
    let run = async {
        let cfg = HarnessConfig::parse(&std::fs::read_to_string(&cli.config)?)?;
        let addr: SocketAddr = cfg.listen.parse()?;
        let built = app::build(&cfg).await?;
        tracing::info!(person = %built.person_did, "generated test DID");
        app::serve(built, addr).await
    };
    match run.await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
