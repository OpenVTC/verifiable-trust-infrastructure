//! Dispatch for `pnm vta …`.
//!
//! Most subcommands are pure config-store operations and run without
//! VTA connectivity ([`run_offline`] returns `true` when it handled
//! them). `Restart` and `Tasks` need an authenticated client and fall
//! through to the post-auth main-loop pass ([`run_restart`],
//! `vta_cli_common::commands::tasks::cmd_vta_tasks`).

use vta_cli_common::render::shown;
use vta_sdk::client::VtaClient;

use vta_cli_common::commands::contexts;
use vta_cli_common::render::{DIM, GREEN, RED, RESET, YELLOW};

use crate::auth;
use crate::cli::VtaCommands;
use crate::config::{self, PnmConfig};

/// Handle the offline VTA subcommands. Returns `true` if the command
/// was handled (caller should `return`); `false` if it needs the
/// authenticated dispatch path (`Restart`, `Tasks`).
/// The JSON shape of a configured VTA.
///
/// Shared by `vta list` and `vta info` so the same record cannot be
/// described two different ways by two commands. `url` is always the
/// configured value; `info` adds `resolvedUrl` on top.
fn vta_json(slug: &str, vta: &config::VtaConfig, is_default: bool) -> serde_json::Value {
    serde_json::json!({
        "slug": slug,
        "name": vta.name,
        "did": vta.vta_did,
        "url": vta.url,
        "mediatorDid": vta.mediator_did,
        "default": is_default,
    })
}

pub(crate) async fn run_offline(
    pnm_config: &mut PnmConfig,
    vta_override: Option<&str>,
    command: &VtaCommands,
) -> bool {
    match command {
        VtaCommands::List => {
            if vta_cli_common::render::is_json_output() {
                let default = pnm_config.default_vta.as_deref().unwrap_or("");
                let out: Vec<_> = pnm_config
                    .vtas
                    .iter()
                    .map(|(slug, vta)| vta_json(slug, vta, slug == default))
                    .collect();
                vta_cli_common::render::print_json_or_exit(&out, "VTA list");
                return true;
            }
            if pnm_config.vtas.is_empty() {
                println!("No VTAs configured.");
                println!("\nRun `pnm setup` to configure your first VTA.");
            } else {
                let default = pnm_config.default_vta.as_deref().unwrap_or("");
                for (slug, vta) in &pnm_config.vtas {
                    let marker = if slug == default { " (default)" } else { "" };
                    println!("  {slug}{marker}");
                    println!("    Name: {}", shown(&vta.name));
                    if let Some(ref did) = vta.vta_did {
                        println!("    DID:  {did}", did = shown(did));
                    }
                    println!();
                }
            }
            true
        }
        VtaCommands::Use { slug } => {
            if !pnm_config.vtas.contains_key(slug) {
                eprintln!(
                    "Error: VTA '{slug}' not found.\n\nConfigured VTAs: {}",
                    shown(
                        &pnm_config
                            .vtas
                            .keys()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                );
                std::process::exit(crate::exit::NOT_FOUND);
            }
            pnm_config.default_vta = Some(slug.clone());
            if let Err(e) = config::save_config(pnm_config) {
                eprintln!(
                    "Error saving config: {e}",
                    e = vta_cli_common::render::shown(&e.to_string())
                );
                std::process::exit(crate::exit::FAILURE);
            }
            println!("Default VTA set to '{slug}'.");
            true
        }
        VtaCommands::Delete { slug, yes } => {
            let Some(vta) = pnm_config.vtas.get(slug) else {
                eprintln!("Error: VTA '{slug}' not found.");
                std::process::exit(crate::exit::NOT_FOUND);
            };
            let key = config::vta_keyring_key(slug);
            // Read before the keyring entry goes: the notice names the DID
            // whose ACL entry survives on the VTA.
            let client_did = auth::loaded_session(&key).map(|s| s.client_did);

            // Deletion drops the stored connection *and* the cached
            // credential — it is not recoverable from the config file,
            // so show what goes and ask before doing it.
            if !yes {
                println!("About to delete VTA connection '{slug}':");
                println!("  Name: {}", shown(&vta.name));
                if let Some(ref did) = vta.vta_did {
                    println!("  DID:  {did}", did = shown(did));
                }
                println!("  The stored credential for this VTA will be deleted.");
                if pnm_config.default_vta.as_deref() == Some(slug.as_str()) {
                    println!("  This is the default VTA — the default will move.");
                }
                println!();
                print_local_only_notice(slug, client_did.as_deref());
                println!();
                let proceed = contexts::confirm_destructive("Proceed with deletion?")
                    .unwrap_or_else(|e| {
                        eprintln!(
                            "Error reading confirmation: {e}",
                            e = vta_cli_common::render::shown(&e.to_string())
                        );
                        std::process::exit(crate::exit::FAILURE);
                    });
                if !proceed {
                    println!("Aborted.");
                    return true;
                }
            }

            // Before the mutation, not after: once `auth::logout` has run the
            // credential is gone, and a notice about what was just destroyed
            // is of no use to someone who would have stopped.
            if *yes {
                print_local_only_notice(slug, client_did.as_deref());
            }

            pnm_config.vtas.remove(slug);
            // Clear default if it was the deleted VTA
            if pnm_config.default_vta.as_deref() == Some(slug.as_str()) {
                pnm_config.default_vta = pnm_config.vtas.keys().next().cloned();
            }
            // Clear the keyring entry
            auth::logout(&key);
            if let Err(e) = config::save_config(pnm_config) {
                eprintln!(
                    "Error saving config: {e}",
                    e = vta_cli_common::render::shown(&e.to_string())
                );
                std::process::exit(crate::exit::FAILURE);
            }
            println!("{GREEN}✓{RESET} VTA connection '{slug}' deleted.");
            true
        }
        VtaCommands::Info => {
            match config::resolve_vta(vta_override, pnm_config) {
                Ok((slug, vta)) => {
                    if vta_cli_common::render::is_json_output() {
                        let is_default = pnm_config.default_vta.as_deref() == Some(slug.as_str());
                        let mut out = vta_json(&slug, vta, is_default);
                        // Only `info` pays for resolution — doing it per row in
                        // `list` would be one network round trip per VTA. It is a
                        // separate key because it is a separate fact: `url` is what
                        // the config holds, `resolvedUrl` is what the DID document
                        // advertises right now.
                        if let Some(ref did) = vta.vta_did
                            && let Ok(resolved) = vta_sdk::session::resolve_vta_url(did).await
                        {
                            out["resolvedUrl"] = serde_json::json!(resolved);
                        }
                        let key = config::vta_keyring_key(&slug);
                        out["session"] = auth::status_json(&key);
                        vta_cli_common::render::print_json_or_exit(&out, "VTA info");
                        return true;
                    }
                    println!("Active VTA: {slug}");
                    println!("  Name: {}", shown(&vta.name));
                    if let Some(ref did) = vta.vta_did {
                        println!("  DID:  {did}", did = shown(did));
                        // REST endpoint isn't stored in PNM config —
                        // it lives in the VTA's DID document. Try to
                        // resolve and surface it for the operator.
                        if let Ok(url) = vta_sdk::session::resolve_vta_url(did).await {
                            println!("  URL:  {url} (from DID)", url = shown(&url));
                        }
                    }
                    let key = config::vta_keyring_key(&slug);
                    auth::status(&key);
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(crate::exit::CONFIG);
                }
            }
            true
        }
        VtaCommands::Qr { did, out } => {
            let (label, did) = match qr_subject(vta_override, pnm_config, did.as_deref()) {
                Ok(subject) => subject,
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(crate::exit::FAILURE);
                }
            };
            if let Err(e) = show_qr(label.as_deref(), &did, out.as_deref()) {
                eprintln!("Error: {e}");
                std::process::exit(crate::exit::FAILURE);
            }
            true
        }
        VtaCommands::Restart => false,
        VtaCommands::Tasks { .. } => {
            // Validated here, before `auth::connect`, so a malformed check
            // exits CONFIG whatever the state of the session; the command
            // itself runs in the authenticated pass.
            if let Err(e) = precheck(command) {
                vta_cli_common::exit::fail(&e);
            }
            false
        }
        VtaCommands::Mnemonic { command } => {
            if let Err(e) = crate::commands::mnemonic::run(command).await {
                eprintln!("Error: {e}");
                std::process::exit(crate::exit::FAILURE);
            }
            true
        }
    }
}

/// What `run_offline` checks of a command before the authenticated pass
/// connects: that every `vta tasks --check` is a Trust Task type.
fn precheck(command: &VtaCommands) -> Result<(), vta_cli_common::commands::tasks::BadTaskQuery> {
    match command {
        VtaCommands::Tasks { check } => vta_cli_common::commands::tasks::validate_checks(check),
        _ => Ok(()),
    }
}

/// The DID `pnm vta qr` draws, and the label to print above it: the `--did`
/// given, else the active VTA's (`--vta`, then the default).
fn qr_subject(
    vta_override: Option<&str>,
    pnm_config: &PnmConfig,
    explicit: Option<&str>,
) -> Result<(Option<String>, String), Box<dyn std::error::Error>> {
    if let Some(did) = explicit {
        if !did.starts_with("did:") {
            return Err(format!("'{did}' is not a DID — it should start with `did:`").into());
        }
        return Ok((None, did.to_string()));
    }
    let (slug, vta) = config::resolve_vta(vta_override, pnm_config)?;
    let did = vta.vta_did.clone().ok_or_else(|| {
        format!(
            "no DID is stored for VTA '{slug}'.\n\n\
             Finish its setup with `pnm setup continue {slug}`, or pass --did <DID>."
        )
    })?;
    Ok((Some(format!("{slug} ({})", vta.name)), did))
}

/// `pnm vta qr` — print `did` as a terminal QR code, and write it as an SVG
/// when `out` is given.
fn show_qr(
    label: Option<&str>,
    did: &str,
    out: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let lines = vta_cli_common::qr::terminal_lines(did)?;
    if let Some(label) = label {
        println!("{DIM}VTA{RESET}  {label}", label = shown(label));
    }
    println!();
    for line in &lines {
        // Indented so the code's white margin stands clear of the prompt.
        vta_cli_common::render::write_stdout(&format!("  {line}\n"));
    }
    println!();
    println!("{DIM}DID{RESET}  {did}", did = shown(did));
    println!("{DIM}Scan with Keyring. The code holds only this public DID.{RESET}");

    if let Some(path) = out {
        std::fs::write(path, vta_cli_common::qr::svg(did)?)
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
        println!("{GREEN}✓{RESET} Wrote {}", path.display());
    }
    Ok(())
}

/// `pnm vta restart` — soft restart the VTA service and poll health.
pub(crate) async fn run_restart(client: &VtaClient) -> Result<(), Box<dyn std::error::Error>> {
    println!("Requesting VTA restart...");
    client.restart().await?;
    println!("{GREEN}✓{RESET} Restart initiated");

    // Wait briefly, then check health
    println!("Waiting for VTA to come back...");
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    for attempt in 1..=5 {
        match client.health().await {
            Ok(resp) => {
                let ver = resp.version.as_deref().unwrap_or("?");
                println!("{GREEN}✓{RESET} VTA is back (v{ver})");
                return Ok(());
            }
            Err(_) if attempt < 5 => {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(e) => {
                println!(
                    "{RED}✗{RESET} VTA did not come back after restart: {e}",
                    e = vta_cli_common::render::shown(&e.to_string())
                );
                println!("  The VTA may still be restarting. Try `pnm health` in a few seconds.");
            }
        }
    }
    Ok(())
}

/// `pnm vta delete` is not a complete delete: it forgets the connection on
/// this machine, while the VTA keeps the ACL entry that authorises the
/// credential. Say so, and name the command that revokes it, because an
/// operator retiring a credential usually means both.
fn print_local_only_notice(slug: &str, client_did: Option<&str>) {
    eprintln!(
        "{YELLOW}⚠{RESET} This deletes only the local connection and credential for '{slug}'. \
         The VTA, and its ACL entry for this credential, are untouched."
    );
    match client_did {
        Some(did) => eprintln!(
            "  To revoke the credential on the VTA as well, run this from an admin \
             connection to it{DIM} (not if it is that VTA's only admin){RESET}:\n    \
             pnm acl delete {did}",
            did = shown(did)
        ),
        None => eprintln!(
            "  To revoke a credential on the VTA as well, run `pnm acl delete <did>` from \
             an admin connection to it."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::VtaConfig;

    /// A malformed `--check` is refused by the validation `run_offline` runs
    /// before any connection, as a configuration error (exit 4) — never as an
    /// authentication failure from a session it never needed.
    #[test]
    fn a_malformed_tasks_check_is_config_before_connecting() {
        let err = precheck(&VtaCommands::Tasks {
            check: vec!["acl/list/0.4".into(), "https://example.com/x/0.1".into()],
        })
        .unwrap_err();
        assert!(
            precheck(&VtaCommands::Tasks {
                check: vec!["rooms/owner/retire".into()],
            })
            .is_ok()
        );
        assert_eq!(
            vta_cli_common::exit::exit_code_for(&err),
            crate::exit::CONFIG
        );
    }

    fn config_with(vta_did: Option<&str>) -> PnmConfig {
        let mut config = PnmConfig::default();
        config.default_vta = Some("personal".into());
        config.vtas.insert(
            "personal".into(),
            VtaConfig {
                name: "Personal VTA".into(),
                vta_did: vta_did.map(str::to_string),
                url: None,
                mediator_did: None,
            },
        );
        config
    }

    #[test]
    fn qr_draws_the_default_vta_did() {
        let config = config_with(Some("did:webvh:QmScid:vta.example.com"));
        let (label, did) = qr_subject(None, &config, None).unwrap();
        assert_eq!(did, "did:webvh:QmScid:vta.example.com");
        assert_eq!(label.as_deref(), Some("personal (Personal VTA)"));
    }

    #[test]
    fn qr_did_flag_overrides_the_vta_and_needs_no_config() {
        let (label, did) = qr_subject(None, &PnmConfig::default(), Some("did:key:z6Mk")).unwrap();
        assert_eq!(did, "did:key:z6Mk");
        assert!(label.is_none());
    }

    #[test]
    fn qr_refuses_something_that_is_not_a_did() {
        let err = qr_subject(None, &PnmConfig::default(), Some("https://vta.example.com"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a DID"), "{err}");
    }

    #[test]
    fn qr_on_an_unknown_vta_names_the_list_command() {
        let config = config_with(Some("did:webvh:QmScid:vta.example.com"));
        let err = qr_subject(Some("missing"), &config, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("pnm vta list"), "{err}");
    }

    #[test]
    fn test_vta_json_shape_is_shared_and_marks_default() {
        let vta = VtaConfig {
            name: "alpha".into(),
            vta_did: Some("did:webvh:Qm:example".into()),
            url: None,
            mediator_did: None,
        };
        let v = vta_json("alpha", &vta, true);
        assert_eq!(v["slug"], "alpha");
        assert_eq!(v["did"], "did:webvh:Qm:example");
        assert_eq!(v["default"], true);
        // `url` is the configured value in both commands; only `info`
        // adds `resolvedUrl`, so `list` must never carry one.
        assert!(v["url"].is_null());
        assert!(v.get("resolvedUrl").is_none());
    }

    #[test]
    fn test_vta_json_non_default_is_marked_false() {
        let vta = VtaConfig {
            name: "beta".into(),
            vta_did: None,
            url: Some("https://example.test".into()),
            mediator_did: None,
        };
        let v = vta_json("beta", &vta, false);
        assert_eq!(v["default"], false);
        assert_eq!(v["url"], "https://example.test");
    }
}
