//! Dispatch for `pnm health` — the multi-section diagnostic run.
//!
//! Sections:
//!   - VTA: DID, resolution, advertised mode (REST / DIDComm / both)
//!   - Authentication: token freshness against the resolved REST URL
//!   - Mediator + DIDComm pings: trust-ping over the configured mediator
//!   - Crypto: key assurance, posture and post-quantum protection of the VTA
//!     and mediator DIDs, and of each leg this run used (informational — it
//!     never makes the run unhealthy; see `health_crypto`)
//!
//! Sections are intentionally individually fault-tolerant — a failure
//! in one row never aborts the rest, since the operator's most common
//! reason to run `pnm health` is precisely to find the broken row.

use vta_cli_common::render::{CYAN, DIM, GREEN, RED, RESET, YELLOW, print_section};
use vta_sdk::client::VtaClient;

use crate::auth;
use crate::commands::health_crypto::{self, CryptoSummary};

/// `println!` that stays quiet when the caller asked for JSON — the
/// document is emitted once at the end instead.
macro_rules! hprintln {
    ($($arg:tt)*) => {
        if !vta_cli_common::render::is_json_output() {
            println!($($arg)*);
        }
    };
}

/// One probe's verdict.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Check {
    section: &'static str,
    name: &'static str,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

/// What this run found. Built as the run goes, so the sequence that
/// prints the human rows is the one that yields the JSON document and
/// the two cannot disagree. Owned by `run` rather than held globally —
/// it is per-run data, and a second run must not inherit the first's
/// verdicts.
#[derive(Debug, Default)]
struct Report {
    section: &'static str,
    checks: Vec<Check>,
}

impl Report {
    /// Open a section. Prints its heading for a human; under `--json` it
    /// only sets what subsequent checks are filed under.
    fn section(&mut self, name: &'static str, label: &str) {
        self.section = name;
        if !vta_cli_common::render::is_json_output() {
            print_section(label);
        }
    }

    fn record(&mut self, name: &'static str, ok: bool, detail: Option<String>) {
        self.checks.push(Check {
            section: self.section,
            name,
            ok,
            detail,
        });
    }

    fn failures(&self) -> usize {
        self.checks.iter().filter(|c| !c.ok).count()
    }

    /// Whether this run established health.
    ///
    /// A run that probed nothing has not — an unconfigured profile
    /// records no checks, and reporting that as healthy would hand a
    /// pipeline a green light for a VTA that was never contacted.
    fn healthy(&self) -> bool {
        !self.checks.is_empty() && self.failures() == 0
    }
}

pub(crate) async fn run(
    url_override: Option<&str>,
    keyring_key: &str,
    fresh_tsp_probe: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut report = Report::default();
    let session = auth::loaded_session(keyring_key);

    // The process-shared DID resolver — the same one the SDK's own entry points
    // (authentication, endpoint discovery) use, so a DID resolved here is not
    // fetched again by them. Honours PNM_RESOLVER_URL (set from
    // `~/.config/pnm/config.toml`'s `resolver_url` at startup).
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await.ok();

    // The documents resolved below, kept for the Crypto section so it adds no
    // resolution of its own.
    let mut vta_doc: Option<affinidi_did_common::Document> = None;
    let mut mediator_doc: Option<affinidi_did_common::Document> = None;
    let mut crypto = CryptoSummary::default();
    let upgrade_available = dids_upgrade_command_available();

    // ── VTA ────────────────────────────────────────────────────────
    report.section("vta", "VTA");

    if let Some(ref info) = session {
        match info.vta_did.as_deref() {
            Some(vta_did) => {
                hprintln!("  {CYAN}{:<13}{RESET} {vta_did}", "DID");
                if let Some(ref resolver) = did_resolver {
                    match resolver.resolve(vta_did).await {
                        Ok(resolved) => {
                            let method = vta_did
                                .strip_prefix("did:")
                                .and_then(|s| s.split(':').next())
                                .unwrap_or("?");
                            report.record("resolution", true, Some(method.to_string()));
                            hprintln!("                {GREEN}✓{RESET} resolves ({method})");
                            // Names the document claims via `alsoKnownAs`.
                            // Free — the document is already in hand — and
                            // marked as claims because that half of the
                            // binding is self-asserted until resolved forward.
                            for claim in &resolved.doc.also_known_as {
                                hprintln!(
                                    "                {DIM}claims (unverified): {claim}{RESET}"
                                );
                            }
                            vta_doc = Some(resolved.doc);
                        }
                        Err(e) => {
                            report.record("resolution", false, Some(e.to_string()));
                            hprintln!("                {RED}✗{RESET} resolution failed: {e}")
                        }
                    }
                }
            }
            None => {
                hprintln!(
                    "  {CYAN}{:<13}{RESET} {DIM}(pending — run `pnm setup continue <slug>`){RESET}",
                    "DID"
                );
            }
        }
    }

    // What the VTA's DID document actually advertises — the source of truth for
    // the "Mode" label below, and for whether to show URL / probe Service /
    // attempt REST authentication. Parse advertised transports by service
    // **type** (TSPTransport / DIDCommMessaging / VTARest) via the SDK's
    // canonical matcher — never by the `#id` fragment. This is what makes a
    // TSP-enabled VTA show as "TSP + DIDComm" rather than the old TSP-blind
    // "DIDComm-only" (the previous `resolve_vta_endpoint` had no TSP variant and
    // matched REST by `#vta-rest` id). An explicit `--url` override (or
    // `[vta] url = "..."` in pnm config) is still the only thing that can light
    // up the REST rows when the DID document doesn't advertise REST itself.
    // Uses the shared cached resolver rather than spinning up its own.
    let caps = vta_doc
        .as_ref()
        .and_then(|doc| serde_json::to_value(doc).ok())
        .map(|doc| vta_sdk::protocol::matching::ServiceCapabilities::from_did_document(&doc));
    crypto.vta = vta_doc
        .as_ref()
        .map(|doc| health_crypto::summarize_party(doc, upgrade_available));

    let has_vta_did = session
        .as_ref()
        .and_then(|s| s.vta_did.as_deref())
        .is_some();

    let (mode_label, advertised_rest_url, advertises_messaging) = match &caps {
        Some(caps) => {
            use vta_sdk::protocol::matching::Protocol;
            let label = if caps.advertised().is_empty() {
                "unknown (no advertised services)".to_string()
            } else {
                caps.advertised()
                    .iter()
                    .map(|p| match p {
                        Protocol::Tsp => "TSP",
                        Protocol::Didcomm => "DIDComm",
                        Protocol::Rest => "REST",
                    })
                    .collect::<Vec<_>>()
                    .join(" + ")
            };
            let rest_url = caps
                .rest
                .as_deref()
                .map(|u| u.trim_matches('"').trim_end_matches('/').to_string());
            (
                label,
                rest_url,
                caps.tsp.is_some() || caps.didcomm.is_some(),
            )
        }
        None if has_vta_did => (
            "unknown (could not enumerate services)".to_string(),
            None,
            false,
        ),
        None => ("(pending DID setup)".to_string(), None, false),
    };
    hprintln!("  {CYAN}{:<13}{RESET} {mode_label}", "Mode");

    // Effective URL = explicit override (CLI / config) OR what the DID
    // doc advertised. When neither is present (DIDComm-only VTA, no
    // override), `effective_rest_url` stays None and the URL / Service
    // / Authentication rows below are suppressed entirely.
    let override_url = url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let url_overridden =
        override_url.is_some() && advertised_rest_url.as_deref() != override_url.as_deref();
    let effective_rest_url = override_url.clone().or_else(|| advertised_rest_url.clone());

    if let Some(ref url) = effective_rest_url {
        let suffix = if url_overridden {
            format!(" {DIM}(--url override){RESET}")
        } else {
            format!(" {DIM}(from DID){RESET}")
        };
        hprintln!("  {CYAN}{:<13}{RESET} {url}{suffix}", "URL");

        let probe_client = VtaClient::new(url);
        match probe_client.health().await {
            Ok(resp) => {
                let ver = resp
                    .version
                    .as_deref()
                    .map(|v| format!(" (v{v})"))
                    .unwrap_or_default();
                report.record("service", true, None);
                hprintln!("  {CYAN}{:<13}{RESET} {GREEN}✓{RESET} ok{ver}", "Service");
            }
            Err(e) => {
                report.record("service", false, Some(e.to_string()));
                hprintln!(
                    "  {CYAN}{:<13}{RESET} {RED}✗{RESET} unreachable ({e})",
                    "Service"
                );
            }
        }
    }

    // ── Authentication ─────────────────────────────────────────────
    report.section("authentication", "Authentication");

    if let Some(ref url) = effective_rest_url {
        if let Some(ref info) = session {
            hprintln!("  {CYAN}{:<13}{RESET} {}", "Client DID", info.client_did);
            match auth::ensure_authenticated(url, keyring_key).await {
                Ok(_token) => {
                    if let Some(status) = auth::session_status(keyring_key) {
                        match status.token_status {
                            vta_sdk::session::TokenStatus::Valid { expires_in_secs } => {
                                report.record(
                                    "token",
                                    true,
                                    Some(format!("expires in {expires_in_secs}s")),
                                );
                                hprintln!(
                                    "  {CYAN}{:<13}{RESET} {GREEN}✓{RESET} valid (expires in {expires_in_secs}s)",
                                    "Token"
                                );
                            }
                            _ => {
                                report.record("token", true, None);
                                hprintln!("  {CYAN}{:<13}{RESET} {GREEN}✓{RESET} valid", "Token");
                            }
                        }
                    }
                }
                Err(e) => {
                    report.record("token", false, Some(e.to_string()));
                    hprintln!("  {CYAN}{:<13}{RESET} {RED}✗{RESET} {e}", "Token");
                }
            }
        } else {
            hprintln!("  {DIM}Not authenticated{RESET}");
        }
    } else if advertises_messaging {
        hprintln!("  {DIM}Messaging-only VTA (TSP/DIDComm) — no REST auth{RESET}");
    } else {
        hprintln!("  {DIM}No transport advertised{RESET}");
    }

    // Re-read the session before anything below uses its key material.
    //
    // The `session` above is a snapshot taken at the top of `run`, but the
    // Authentication section just called `ensure_authenticated`, which rotates a
    // `needs_rotation` temp did:key: it mints a fresh DID, moves the ACL entry
    // onto it and *deletes the temp entry at the VTA*. The snapshot's
    // `client_did` / `private_key_multibase` are the dead temp identity from
    // that point on.
    //
    // Reading a stale identity used to cost only a failing ping. It now costs a
    // write: the DIDComm probe below provisions an allow-all mediator account
    // keyed on `sha256(client_did)`, so a stale DID here leaves a permanently
    // open account for a throwaway credential — exactly the litter
    // `vta_sdk::acl_setup`'s module docs say the SDK avoids.
    let session = auth::loaded_session(keyring_key).or(session);

    // pnm's own identity, and its document for the DIDComm envelope decision.
    // A did:key or did:peer resolves locally — no network.
    let client_doc = match (session.as_ref(), did_resolver.as_ref()) {
        (Some(info), Some(resolver)) => {
            let doc = resolver.resolve(&info.client_did).await.ok().map(|r| r.doc);
            crypto.client = Some(health_crypto::client_crypto(
                &info.client_did,
                auth::store().is_post_quantum(keyring_key),
                doc.as_ref(),
            ));
            doc
        }
        _ => None,
    };

    // ── Deployment ─────────────────────────────────────────────────
    // The VTA's own report on itself, over whichever transport it speaks:
    // `vta/health/details` (the public flags) and `vta/restore/status` (version
    // and restore record, administrators only). Both used to be one REST route,
    // `GET /health/details`. The client is shut down before the mediator probe
    // below, which opens its own socket for the same DID — the mediator allows
    // one per DID.
    if session.is_some()
        && (effective_rest_url.is_some() || advertises_messaging)
        && !vta_cli_common::render::is_json_output()
    {
        print_section("Deployment");
        match auth::connect(
            url_override,
            None,
            vta_sdk::session::TransportChoice::Auto,
            keyring_key,
        )
        .await
        {
            Ok(client) => {
                print_deployment(&client).await;
                client.shutdown().await;
            }
            Err(e) => println!("  {DIM}(could not connect: {e}){RESET}"),
        }
    }

    // ── Mediator + DIDComm pings ──────────────────────────────────
    report.section("mediator", "Mediator");

    if let Some(ref info) = session
        && let Some(vta_did) = info.vta_did.as_deref()
    {
        // Resolve mediator DID using the shared resolver (avoids creating a second one)
        let mediator_result = if let Some(ref resolver) = did_resolver {
            vta_sdk::session::resolve_mediator_did_with_resolver(vta_did, resolver).await
        } else {
            vta_sdk::session::resolve_mediator_did(vta_did).await
        };

        let mediator_result = match mediator_result {
            Ok(Some(mediator_did)) => Ok(Some((mediator_did, false))),
            Ok(None) => {
                // DID document has no DIDCommMessaging service (e.g. did:key).
                // Fallback: query VTA's REST status endpoint for mediator info.
                if let Some(url) = effective_rest_url.as_deref() {
                    match auth::ensure_authenticated(url, keyring_key).await {
                        Ok(_token) => {
                            let client = match auth::authenticated_client(url, keyring_key).await {
                                Ok(c) => c,
                                // The outer arm already handled an auth
                                // failure; this can only be a missing session,
                                // which the DIDComm probe below reports.
                                Err(_) => return Ok(()),
                            };
                            match client.didcomm_status().await {
                                Ok(status) if status.enabled => {
                                    Ok(status.mediator_did.map(|did| (did, true)))
                                }
                                Ok(_) => Ok(None),
                                Err(e) => {
                                    hprintln!("  {DIM}(status check failed: {e}){RESET}");
                                    Ok(None)
                                }
                            }
                        }
                        Err(e) => {
                            hprintln!("  {DIM}(auth for status check failed: {e}){RESET}");
                            Ok(None)
                        }
                    }
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e),
        };

        match mediator_result {
            Ok(Some((mediator_did, via_status_endpoint))) => {
                hprintln!("  {CYAN}{:<13}{RESET} {mediator_did}", "DID");
                if via_status_endpoint {
                    hprintln!("                {DIM}discovered via vta/services/get{RESET}");
                }

                // Resolve mediator DID document (uses cached resolver)
                if let Some(ref resolver) = did_resolver {
                    match resolver.resolve(&mediator_did).await {
                        Ok(resolved) => {
                            crypto.mediator = Some(health_crypto::summarize_party(
                                &resolved.doc,
                                upgrade_available,
                            ));
                            mediator_doc = Some(resolved.doc);
                            let method = mediator_did
                                .strip_prefix("did:")
                                .and_then(|s| s.split(':').next())
                                .unwrap_or("?");
                            report.record("resolution", true, Some(method.to_string()));
                            hprintln!("                {GREEN}✓{RESET} resolves ({method})");
                        }
                        Err(e) => {
                            report.record("resolution", false, Some(e.to_string()));
                            hprintln!("                {RED}✗{RESET} resolution failed: {e}");
                        }
                    }
                }

                // Set up a single DIDComm session and reuse for both pings
                match tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    auth::store().trust_ping_session(keyring_key, &mediator_did),
                )
                .await
                {
                    Ok(Ok(session)) => {
                        crypto.legs.push(health_crypto::didcomm_leg(
                            "didcomm-mediator",
                            "mediator",
                            client_doc.as_ref(),
                            mediator_doc.as_ref(),
                        ));
                        crypto.legs.push(health_crypto::didcomm_leg(
                            "didcomm-vta",
                            "VTA",
                            client_doc.as_ref(),
                            vta_doc.as_ref(),
                        ));
                        // Open this client's own mediator account (allow-all)
                        // over the session's live socket before the forwarded
                        // VTA trust-ping. A freshly bootstrapped or rotated
                        // client is closed for forwarded delivery, so the VTA's
                        // pong would otherwise be dropped by the mediator.
                        session.provision_client_acl("pnm").await;

                        // Ping mediator (steady-state: warm-up + measured)
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(20),
                            steady_ping(&session, None),
                        )
                        .await
                        {
                            Ok(Ok(latency)) => {
                                report.record("trust-ping", true, Some(format!("{latency}ms")));
                                hprintln!("                {GREEN}✓{RESET} pong ({latency}ms)");
                            }
                            Ok(Err(e)) => {
                                report.record("trust-ping", false, Some(e.to_string()));
                                hprintln!("                {RED}✗{RESET} trust-ping failed: {e}");
                            }
                            Err(_) => {
                                report.record("trust-ping", false, None);
                                hprintln!("                {RED}✗{RESET} trust-ping timed out");
                            }
                        }

                        // Ping VTA through the same session (steady-state)
                        report.section("vta-didcomm", "VTA DIDComm");

                        match tokio::time::timeout(
                            std::time::Duration::from_secs(30),
                            steady_ping(&session, Some(vta_did)),
                        )
                        .await
                        {
                            Ok(Ok(latency)) => {
                                report.record("trust-ping", true, Some(format!("{latency}ms")));
                                hprintln!(
                                    "  {CYAN}{:<13}{RESET} {GREEN}✓{RESET} pong ({latency}ms)",
                                    "Trust-ping"
                                );
                            }
                            Ok(Err(e)) => {
                                report.record("trust-ping", false, Some(e.to_string()));
                                hprintln!(
                                    "  {CYAN}{:<13}{RESET} {RED}✗{RESET} trust-ping failed: {e}",
                                    "Trust-ping"
                                );
                            }
                            Err(_) => {
                                report.record("trust-ping", false, None);
                                hprintln!(
                                    "  {CYAN}{:<13}{RESET} {RED}✗{RESET} trust-ping timed out",
                                    "Trust-ping"
                                );
                            }
                        }

                        session.shutdown().await;
                    }
                    Ok(Err(e)) => {
                        report.record("setup", false, Some(e.to_string()));
                        hprintln!("                {RED}✗{RESET} DIDComm setup failed: {e}");
                    }
                    Err(_) => {
                        report.record("setup", false, None);
                        hprintln!("                {RED}✗{RESET} DIDComm setup timed out");
                    }
                }
            }
            Ok(None) => {
                hprintln!("  {DIM}(not configured){RESET}");
            }
            Err(e) => {
                report.record("vta-did", false, Some(e.to_string()));
                hprintln!(
                    "  {CYAN}{:<13}{RESET} {RED}✗{RESET} could not resolve VTA DID: {e}",
                    "DID"
                );
            }
        }
    } else {
        hprintln!("  {DIM}(no session){RESET}");
    }

    // ── VTA TSP ────────────────────────────────────────────────────
    // TSP is the highest-preference transport; probe it when the VTA's DID
    // document advertises a `TSPTransport` service. That `#tsp` endpoint is the
    // mediator DID (the VTA is a local account on it — the same mediator the
    // DIDComm probe used). This runs *after* the DIDComm `TrustPingSession`
    // above has shut down, so the client DID never holds two mediator sockets at
    // once (the one-socket-per-DID rule — ADR 0005).
    let tsp_mediator = caps.as_ref().and_then(|c| c.tsp.as_deref());
    if let (Some(tsp_mediator), Some(info)) = (tsp_mediator, session.as_ref())
        && let Some(vta_did) = info.vta_did.as_deref()
    {
        report.section("vta-tsp", "VTA TSP");
        #[cfg(feature = "tsp")]
        crypto.legs.push(health_crypto::tsp_leg(
            vta_doc.as_ref(),
            client_doc.as_ref(),
        ));
        // `--fresh`: probe from a throwaway `did:key` minted right here. A DID
        // that did not exist until this instant can hold no pre-existing TSP
        // relationship, so a successful cold *send* is an unambiguous
        // relationship-free routed send — the §3 test with no reliance on the
        // in-memory-store assumption. Only the send is judged: the throwaway VID
        // has no ACL entry and isn't a registered mediator account, so it can't
        // complete a round-trip. Session identity (`cold = false`) does the full
        // pong round-trip.
        if fresh_tsp_probe {
            let (fresh_did, fresh_key) =
                vta_cli_common::local_keygen::generate_unbound_admin_did_key();
            hprintln!(
                "  {DIM}cold send probe — fresh throwaway DID (no prior relationship possible):{RESET}"
            );
            hprintln!("  {CYAN}{:<13}{RESET} {fresh_did}", "Probe DID");
            tsp_probe(
                ProbeIdentity::Fresh {
                    did: &fresh_did,
                    private_key_multibase: &fresh_key,
                },
                tsp_mediator,
                vta_did,
                true,
                &mut report,
            )
            .await;
        } else {
            tsp_probe(
                ProbeIdentity::Session { keyring_key },
                tsp_mediator,
                vta_did,
                false,
                &mut report,
            )
            .await;
        }
    }

    let failed = report.failures();

    if report.checks.is_empty() {
        // Nothing was probed. Saying so beats an empty document that
        // reads as a pass.
        hprintln!();
        hprintln!("  {RED}✗{RESET} no checks ran — is a VTA configured? (`pnm vta list`)");
    }

    // ── Crypto ─────────────────────────────────────────────────────
    // Informational: nothing here is recorded as a check, so a classical
    // deployment never turns `healthy` false.
    if !crypto.is_empty() && !vta_cli_common::render::is_json_output() {
        print_section("Crypto");
        for line in health_crypto::render_lines(&crypto) {
            println!("{line}");
        }
    }

    if vta_cli_common::render::is_json_output() {
        let mut doc = serde_json::json!({
            "healthy": report.healthy(),
            "checks": report.checks,
        });
        if !crypto.is_empty() {
            doc["crypto"] = serde_json::to_value(&crypto)?;
        }
        vta_cli_common::render::print_json(&doc)?;
    } else if !report.checks.is_empty() {
        print_section("Checks");
        for line in checks_table(&report.checks) {
            println!("{line}");
        }
    }

    // The rows above are printed whether they passed or not; without this
    // the command exits 0 over a broken VTA and a pipeline gating on it
    // stays green.
    if report.checks.is_empty() {
        return Err("no health checks ran — no VTA is configured for this profile".into());
    }

    if failed > 0 {
        return Err(format!(
            "{failed} health check{} failed (see the rows above)",
            if failed == 1 { "" } else { "s" }
        )
        .into());
    }

    Ok(())
}

/// Whether this build of pnm has `pnm did-mgmt dids upgrade` (the
/// `vta/dids/upgrade` task). Read from the clap tree, so a hint never names a
/// command this binary would refuse.
fn dids_upgrade_command_available() -> bool {
    use clap::CommandFactory;
    crate::cli::Cli::command()
        .find_subcommand("did-mgmt")
        .and_then(|c| c.find_subcommand("dids"))
        .and_then(|c| c.find_subcommand("upgrade"))
        .is_some()
}

/// The checks as a table: section, check, ok, detail.
fn checks_table(checks: &[Check]) -> Vec<String> {
    let w_section = checks
        .iter()
        .map(|c| c.section.len())
        .chain(["section".len()])
        .max()
        .unwrap_or(0);
    let w_name = checks
        .iter()
        .map(|c| c.name.len())
        .chain(["check".len()])
        .max()
        .unwrap_or(0);
    let mut out = vec![format!(
        "  {DIM}{:<w_section$}  {:<w_name$}  {:<2}  detail{RESET}",
        "section", "check", "ok"
    )];
    for c in checks {
        let mark = if c.ok {
            format!("{GREEN}✓{RESET} ")
        } else {
            format!("{RED}✗{RESET} ")
        };
        let line = format!(
            "  {:<w_section$}  {:<w_name$}  {mark}  {}",
            c.section,
            c.name,
            c.detail.as_deref().unwrap_or("")
        );
        out.push(line.trim_end().to_string());
    }
    out
}

/// Ping `target` twice through `session`, discarding the first and returning the
/// second — a **steady-state** latency. The first ping pays one-time costs the
/// steady state shouldn't be blamed for (resolving the target's DID + routing on
/// first send), which is why a cold VTA ping reads far higher than the
/// already-connected mediator ping. If the warm-up fails, its error is returned
/// (the endpoint is down; measuring twice adds nothing).
async fn steady_ping(
    session: &vta_sdk::session::TrustPingSession,
    target: Option<&str>,
) -> Result<u128, Box<dyn std::error::Error>> {
    session.ping(target).await?; // warm-up (propagates a genuine failure)
    session.ping(target).await // measured
}

/// Drive the TSP connectivity probe: open the client's TSP websocket to the
/// mediator and send a Trust Task to the VTA over TSP. With `cold = false`
/// (session identity) it awaits the reply and reports round-trip latency. With
/// `cold = true` (a throwaway `--fresh` DID) it reports on the **send** alone —
/// a throwaway VID has no ACL entry (the VTA 403s the ping) and isn't a
/// registered mediator account (the reply can't route back), so a round-trip is
/// impossible; the send succeeding is the §3 test (a cold relationship-free
/// routed send). Compiled only with the `tsp` feature.
#[cfg(feature = "tsp")]
async fn tsp_probe(
    identity: ProbeIdentity<'_>,
    mediator_did: &str,
    vta_did: &str,
    cold: bool,
    report: &mut Report,
) {
    let open = async {
        match identity {
            ProbeIdentity::Fresh {
                did,
                private_key_multibase,
            } => {
                vta_sdk::session::TspPingSession::new(did, private_key_multibase, mediator_did)
                    .await
            }
            // The session's own identity, did:key or post-quantum did:peer.
            ProbeIdentity::Session { keyring_key } => {
                auth::store()
                    .tsp_ping_session(keyring_key, mediator_did)
                    .await
            }
        }
    };
    match tokio::time::timeout(std::time::Duration::from_secs(15), open).await {
        Ok(Ok(mut session)) => {
            if cold {
                // The cold routed SEND is the whole §3 test here — no reply wait,
                // because a throwaway VID can never complete the round-trip.
                match session.probe_send(vta_did).await {
                    Ok(()) => {
                        report.record("cold-send", true, None);
                        hprintln!(
                            "  {CYAN}{:<13}{RESET} {GREEN}✓{RESET} cold send accepted — relationship-free routed send (§3 = 3c)",
                            "Cold-send"
                        );
                    }
                    Err(e) => {
                        report.record("cold-send", false, Some(e.to_string()));
                        hprintln!(
                            "  {CYAN}{:<13}{RESET} {RED}✗{RESET} cold send failed: {e}",
                            "Cold-send"
                        );
                    }
                }
            } else {
                // §7.2.2: the VTA drops an application-level ping from a VID it
                // holds no relationship with — which, for a session-identity
                // probe, is every fresh run. Form the relationship first (the
                // VTA's answering arm accepts it, and an invite already admits
                // the messages that follow it, §3.6). `relate` is idempotent by
                // state read, so a persisted relationship is a no-op.
                //
                // Then a warm-up ping (pays the first-send VID/route resolution)
                // and a measured one — a steady-state latency comparable to the
                // DIDComm probe. A relate or warm-up failure is reported straight
                // away.
                let ping_timeout = std::time::Duration::from_secs(10);
                let measured = match session.relate(vta_did).await {
                    Ok(()) => match session.ping(vta_did, ping_timeout).await {
                        Ok(_) => session.ping(vta_did, ping_timeout).await,
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                };
                match measured {
                    Ok(latency) => {
                        report.record("ping", true, Some(format!("{latency}ms")));
                        hprintln!(
                            "  {CYAN}{:<13}{RESET} {GREEN}✓{RESET} pong ({latency}ms)",
                            "Trust-ping"
                        );
                    }
                    Err(e) => {
                        report.record("ping", false, Some(e.to_string()));
                        hprintln!(
                            "  {CYAN}{:<13}{RESET} {RED}✗{RESET} TSP ping failed: {e}",
                            "Trust-ping"
                        );
                    }
                }
            }
            session.shutdown().await;
        }
        Ok(Err(e)) => {
            report.record("setup", false, Some(e.to_string()));
            hprintln!(
                "  {CYAN}{:<13}{RESET} {RED}✗{RESET} TSP setup failed: {e}",
                "Trust-ping"
            );
        }
        Err(_) => {
            report.record("setup", false, None);
            hprintln!(
                "  {CYAN}{:<13}{RESET} {RED}✗{RESET} TSP setup timed out",
                "Trust-ping"
            );
        }
    }
}

/// Whose identity a TSP probe speaks as: a throwaway `did:key` (`--fresh`),
/// or the stored session's own, which may be a post-quantum did:peer.
enum ProbeIdentity<'a> {
    Fresh {
        did: &'a str,
        private_key_multibase: &'a str,
    },
    Session {
        keyring_key: &'a str,
    },
}

/// Without the `tsp` feature the probe machinery isn't compiled in; note that
/// TSP is advertised but not exercised so the operator isn't misled into
/// thinking the transport was tested.
#[cfg(not(feature = "tsp"))]
async fn tsp_probe(
    _identity: ProbeIdentity<'_>,
    _mediator_did: &str,
    _vta_did: &str,
    _cold: bool,
    _report: &mut Report,
) {
    hprintln!("  {DIM}advertised — rebuild pnm with `--features tsp` to probe over TSP{RESET}");
}

/// The "Deployment" rows: `vta/health/details/0.1` for everyone, then
/// `vta/restore/status/0.1`, which answers only an administrator — anyone else
/// gets a dim note rather than a failure, since not being an admin is not a
/// health problem.
async fn print_deployment(client: &VtaClient) {
    let yes_no = |b: bool, yes: &str, no: &str| {
        if b {
            format!("{GREEN}{yes}{RESET}")
        } else {
            no.to_string()
        }
    };
    match client.health_details().await {
        Ok(h) => {
            let h = serde_json::to_value(&h).unwrap_or_default();
            let flag = |k: &str| h.get(k).and_then(serde_json::Value::as_bool) == Some(true);
            println!(
                "  {CYAN}{:<13}{RESET} {}",
                "Sealed",
                yes_no(flag("sealed"), "yes", "no")
            );
            println!(
                "  {CYAN}{:<13}{RESET} {}",
                "Storage",
                yes_no(
                    flag("storageEncrypted"),
                    "encrypted at rest",
                    "not encrypted"
                )
            );
            println!(
                "  {CYAN}{:<13}{RESET} {}",
                "TSP",
                yes_no(flag("tspEnabled"), "enabled", "disabled")
            );
            if let Some(tee) = h.get("teeStatus") {
                let kind = tee.get("teeType").and_then(|v| v.as_str()).unwrap_or("?");
                let detected = tee.get("detected").and_then(|v| v.as_bool()) == Some(true);
                let version = tee
                    .get("platformVersion")
                    .and_then(|v| v.as_str())
                    .map(|v| format!(" {DIM}({v}){RESET}"))
                    .unwrap_or_default();
                let state = if detected {
                    format!("{GREEN}detected{RESET}")
                } else {
                    format!("{RED}configured but not detected{RESET}")
                };
                println!("  {CYAN}{:<13}{RESET} {kind}, {state}{version}", "TEE");
            }
        }
        Err(e) => println!("  {CYAN}{:<13}{RESET} {RED}✗{RESET} {e}", "Health"),
    }

    match client.restore_status().await {
        Ok(r) => {
            println!("  {CYAN}{:<13}{RESET} {}", "Version", r.version.as_str());
            let r = serde_json::to_value(&r).unwrap_or_default();
            match r.get("restore") {
                None => println!("  {CYAN}{:<13}{RESET} no", "Restored"),
                Some(rec) => {
                    let s = |k: &str| rec.get(k).and_then(|v| v.as_str()).unwrap_or("?");
                    println!(
                        "  {CYAN}{:<13}{RESET} {YELLOW}yes{RESET} — applied {}, staged by {}",
                        "Restored",
                        s("appliedAt"),
                        s("stagedBy")
                    );
                    if let Some(src) = rec.get("sourceDid").and_then(|v| v.as_str()) {
                        println!("                from {src}");
                    }
                    println!(
                        "                {} → {}",
                        rec.get("sourceEnvironment")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown"),
                        s("targetEnvironment")
                    );
                    for key in rec
                        .get("internalKeysLost")
                        .and_then(|v| v.as_array())
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str())
                    {
                        println!("                {YELLOW}lost{RESET} internal key {key}");
                    }
                    for did in rec
                        .get("hostedDidsDetached")
                        .and_then(|v| v.as_array())
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str())
                    {
                        println!(
                            "                {YELLOW}detached{RESET} {did} — re-register: \
                             pnm did-mgmt dids register --did {did} --server <id>"
                        );
                    }
                }
            }
        }
        Err(e) if e.is_auth() => {
            println!("  {DIM}(version and restore record are shown to administrators only){RESET}")
        }
        Err(e) => println!("  {CYAN}{:<13}{RESET} {RED}✗{RESET} {e}", "Restore"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_report_files_checks_under_the_open_section() {
        let mut r = Report::default();
        r.section("vta", "VTA");
        r.record("resolution", true, Some("webvh".into()));
        r.section("mediator", "Mediator");
        r.record("trust-ping", false, None);

        let sections: Vec<_> = r.checks.iter().map(|c| c.section).collect();
        assert_eq!(sections, vec!["vta", "mediator"]);
    }

    #[test]
    fn test_report_failures_counts_only_failed_checks() {
        let mut r = Report::default();
        r.section("vta", "VTA");
        r.record("a", true, None);
        r.record("b", false, None);
        r.record("c", false, None);
        assert_eq!(r.failures(), 2);
    }

    #[test]
    fn test_report_empty_is_not_healthy() {
        // A run that probed nothing has not established health, so it
        // must not hand a pipeline a green light.
        let r = Report::default();
        assert_eq!(r.failures(), 0, "nothing ran, so nothing failed");
        assert!(!r.healthy(), "but zero checks is not a pass");
    }

    #[test]
    fn test_report_all_passing_is_healthy() {
        let mut r = Report::default();
        r.section("vta", "VTA");
        r.record("resolution", true, None);
        assert!(r.healthy());
    }

    #[test]
    fn test_check_serializes_camel_case_and_omits_absent_detail() {
        let mut r = Report::default();
        r.section("vta", "VTA");
        r.record("resolution", true, None);
        let v = serde_json::to_value(&r.checks).expect("checks should serialize");
        let first = &v[0];
        assert_eq!(first["section"], "vta");
        assert_eq!(first["ok"], true);
        assert!(
            first.get("detail").is_none(),
            "an absent detail must not appear as null: {first}"
        );
    }
}
