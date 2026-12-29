//! Dispatch for `pnm config …`.

use vta_cli_common::commands::config as config_cmd;
use vta_sdk::client::VtaClient;

use crate::cli::ConfigCommands;
use crate::config::{PnmConfig, save_config};

pub(crate) async fn run(
    client: &VtaClient,
    command: ConfigCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ConfigCommands::Get => config_cmd::cmd_config_get(client, "").await,
        ConfigCommands::Update {
            community_vta_name,
            public_url,
            rate_limit_interval_secs,
            rate_limit_burst,
            did_log_rate_limit_interval_secs,
            did_log_rate_limit_burst,
        } => {
            let mut rate_limits = config_cmd::RateLimitOverrides::default();
            rate_limits.rate_limit_interval_secs = rate_limit_interval_secs;
            rate_limits.rate_limit_burst = rate_limit_burst;
            rate_limits.did_log_rate_limit_interval_secs = did_log_rate_limit_interval_secs;
            rate_limits.did_log_rate_limit_burst = did_log_rate_limit_burst;
            config_cmd::cmd_config_patch(client, "", community_vta_name, public_url, rate_limits)
                .await
        }
        ConfigCommands::ResolverUrl { .. } => {
            // Handled in the pre-auth dispatcher (see `main.rs`) — local
            // config mutation, no VTA round-trip. Reaching here means
            // `requires_auth` and the pre-auth match disagreed.
            unreachable!("`pnm config resolver-url` is handled pre-auth in main.rs");
        }
    }
}

/// A resolver URL PNM will dispatch DID resolutions to: `wss://` anywhere, or
/// `ws://` only to an exact loopback host (a local sidecar). A resolver
/// answers with the DID documents every trust decision rests on, so a
/// plaintext hop off this machine would let anyone on the path rewrite them
/// (VTI-B018).
pub(crate) fn check_resolver_url(url: &str) -> Result<(), String> {
    let shown = vta_sdk::untrusted_text::sanitize_display(url);
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| format!("resolver URL `{shown}` is not a valid URL: {e}"))?;
    match parsed.scheme() {
        "wss" => Ok(()),
        "ws" if parsed
            .host()
            .is_some_and(|h| vta_sdk::protocol::matching::is_loopback_host(&h)) =>
        {
            Ok(())
        }
        "ws" => Err(format!(
            "resolver URL `{shown}` is plaintext ws:// to a non-loopback host; use wss:// \
             (ws:// is accepted only for localhost, 127.0.0.0/8 or ::1)"
        )),
        _ => Err(format!(
            "resolver URL must start with ws:// or wss:// (got `{shown}`)"
        )),
    }
}

/// Local handler for `pnm config resolver-url [url] [--unset]`. Mutates
/// `~/.config/pnm/config.toml`'s `resolver_url` field. No VTA round-trip.
///
/// Argument matrix:
/// - `(None, false)` — print the current value (or "(unset)" if absent).
/// - `(Some(url), false)` — set `resolver_url` to `url`.
/// - `(None, true)` — clear `resolver_url`.
/// - `(Some(_), true)` — rejected by clap's `conflicts_with`.
pub(crate) async fn run_resolver_url(
    config: &mut PnmConfig,
    url: Option<String>,
    unset: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if unset {
        if config.resolver_url.is_some() {
            config.resolver_url = None;
            save_config(config)?;
            eprintln!("Cleared resolver URL. PNM will now resolve DIDs in-process.");
        } else {
            eprintln!("No resolver URL was set — nothing to clear.");
        }
        return Ok(());
    }

    if let Some(url) = url {
        let url = url.trim().to_string();
        check_resolver_url(&url)?;
        config.resolver_url = Some(url.clone());
        save_config(config)?;
        eprintln!("Set resolver URL: {url}");
        eprintln!("PNM will dispatch DID resolutions to this server on next invocation.");
        return Ok(());
    }

    // No url, no --unset: show current value.
    match &config.resolver_url {
        Some(u) => println!("{u}"),
        None => println!("(unset — PNM resolves DIDs in-process)"),
    }
    Ok(())
}

#[cfg(test)]
mod resolver_url_tests {
    use super::check_resolver_url;

    /// VTI-B018: plaintext resolver traffic never leaves the machine.
    #[test]
    fn plaintext_resolver_urls_are_loopback_only() {
        for ok in [
            "wss://resolver.example.com",
            "ws://localhost:8080",
            "ws://127.0.0.1:8080/ws",
            "ws://[::1]:8080",
        ] {
            assert!(check_resolver_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "ws://resolver.example.com",
            "ws://127.0.0.1.evil.example",
            "ws://10.0.0.5:8080",
            "https://resolver.example.com",
            "resolver.example.com",
        ] {
            assert!(check_resolver_url(bad).is_err(), "{bad}");
        }
    }
}
