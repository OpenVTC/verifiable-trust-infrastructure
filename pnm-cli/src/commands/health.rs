//! Dispatch for `pnm health` — the multi-section diagnostic run.
//!
//! What it probes, in order (the `--json` `checks` keep these section names):
//!   - `vta`: DID resolution, the advertised transports, the REST service
//!   - `authentication`: token freshness against the resolved REST URL
//!   - `mediator`, `vta-didcomm`: trust-pings over the configured mediator
//!   - `vta-tsp`: a ping to the VTA over TSP
//!   - Crypto: key assurance, posture and post-quantum protection of the VTA
//!     and mediator DIDs, and of each leg this run used (informational — it
//!     never makes the run unhealthy; see `health_crypto`)
//!
//! Probes are individually fault-tolerant — a failure in one never aborts
//! the rest, since the operator's most common reason to run `pnm health` is
//! precisely to find the broken one. The run collects; `health_render` lays
//! the human output out once at the end, and `--json` serializes the same
//! report.

use std::io::{IsTerminal, Write};

use vta_sdk::client::VtaClient;

use crate::auth;
use crate::commands::health_crypto::{self, CryptoSummary};
use crate::commands::health_render::{
    self, AuthView, DeploymentView, FailedCheck, HealthFlags, HealthView, MediatorView, Probe,
    RenderOptions, RestoreRecord, RestoreView, TeeView, VtaView,
};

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
/// yields the JSON document is the one the human view is built beside,
/// and the two cannot disagree. Owned by `run` rather than held globally —
/// it is per-run data, and a second run must not inherit the first's
/// verdicts.
#[derive(Debug, Default)]
struct Report {
    section: &'static str,
    checks: Vec<Check>,
}

impl Report {
    /// Open a section: what subsequent checks are filed under.
    fn section(&mut self, name: &'static str) {
        self.section = name;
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

/// The `--json` document: `healthy`, `checks` and, when anything was read,
/// `crypto`. A contract — its shape does not follow the human layout.
fn json_document(
    report: &Report,
    crypto: &CryptoSummary,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut doc = serde_json::json!({
        "healthy": report.healthy(),
        "checks": report.checks,
    });
    if !crypto.is_empty() {
        doc["crypto"] = serde_json::to_value(crypto)?;
    }
    Ok(doc)
}

/// A one-line note on stderr naming the probe in flight, so the seconds
/// before the report (a probe may wait out its timeout) are not silent.
/// Only on a terminal and never under `--json`; cleared when dropped.
struct Progress {
    on: bool,
}

impl Progress {
    /// Off under `verbose`, whose debug logs share stderr with it.
    fn new(verbose: bool) -> Self {
        Self {
            on: !verbose
                && !vta_cli_common::render::is_json_output()
                && std::io::stderr().is_terminal(),
        }
    }

    fn step(&self, what: &str) {
        if self.on {
            let mut err = std::io::stderr();
            let _ = write!(err, "\r\x1b[2K  {what}…");
            let _ = err.flush();
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if self.on {
            let mut err = std::io::stderr();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    }
}

/// The terminal's width: the terminal itself, else `COLUMNS`, else the
/// rendering's cap.
fn terminal_width() -> usize {
    ratatui::crossterm::terminal::size()
        .ok()
        .map(|(w, _)| usize::from(w))
        .filter(|w| *w > 0)
        .or_else(|| {
            std::env::var("COLUMNS")
                .ok()
                .and_then(|c| c.trim().parse().ok())
        })
        .unwrap_or(health_render::MAX_WIDTH)
}

fn did_method(did: &str) -> String {
    did.strip_prefix("did:")
        .and_then(|s| s.split(':').next())
        .unwrap_or("?")
        .to_string()
}

/// Run `pnm health`. `verbose` (`--verbose`) — like `--full-display` — shows
/// every DID unabbreviated and the full reason for each leg, and turns the
/// progress note off.
pub(crate) async fn run(
    url_override: Option<&str>,
    keyring_key: &str,
    fresh_tsp_probe: bool,
    verbose: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let full_dids = verbose || vta_cli_common::render::is_full_display();
    let mut report = Report::default();
    let progress = Progress::new(verbose);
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
    let mut vta = VtaView {
        has_session: session.is_some(),
        ..VtaView::default()
    };
    let mut mediator_notes: Vec<String> = Vec::new();

    // ── VTA ────────────────────────────────────────────────────────
    report.section("vta");
    progress.step("resolving the VTA's DID");

    if let Some(ref info) = session {
        vta.did = info.vta_did.clone();
        if let Some(vta_did) = info.vta_did.as_deref()
            && let Some(ref resolver) = did_resolver
        {
            match resolver.resolve(vta_did).await {
                Ok(resolved) => {
                    let method = did_method(vta_did);
                    report.record("resolution", true, Some(method.clone()));
                    vta.resolution = Some(Ok(method));
                    // Names the document claims via `alsoKnownAs`. Free — the
                    // document is already in hand — and shown as claims because
                    // that half of the binding is self-asserted until resolved
                    // forward.
                    vta.claims = resolved
                        .doc
                        .also_known_as
                        .iter()
                        .map(|c| c.to_string())
                        .collect();
                    vta_doc = Some(resolved.doc);
                }
                Err(e) => {
                    report.record("resolution", false, Some(e.to_string()));
                    vta.resolution = Some(Err(e.to_string()));
                }
            }
        }
    }

    // What the VTA's DID document actually advertises — the source of truth for
    // the Transport row, and for whether to show URL / probe REST / attempt REST
    // authentication. Parse advertised transports by service **type**
    // (TSPTransport / DIDCommMessaging / VTARest) via the SDK's canonical
    // matcher — never by the `#id` fragment. An explicit `--url` override (or
    // `[vta] url = "..."` in pnm config) is still the only thing that can light
    // up the REST rows when the DID document doesn't advertise REST itself.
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
    vta.transport = mode_label;
    vta.advertises_messaging = advertises_messaging;
    vta.advertises_tsp = caps.as_ref().map(|c| c.tsp.is_some());

    // Effective URL = explicit override (CLI / config) OR what the DID
    // doc advertised. When neither is present (DIDComm-only VTA, no
    // override), `effective_rest_url` stays None and the URL / REST /
    // authentication rows are left out entirely.
    let override_url = url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let url_overridden =
        override_url.is_some() && advertised_rest_url.as_deref() != override_url.as_deref();
    let effective_rest_url = override_url.clone().or_else(|| advertised_rest_url.clone());

    if let Some(ref url) = effective_rest_url {
        vta.rest_url = Some((url.clone(), url_overridden));
        progress.step("probing the VTA over REST");
        let probe_client = VtaClient::new(url);
        match probe_client.health().await {
            Ok(resp) => {
                report.record("service", true, None);
                vta.reach_rest = Some(Probe::Ok(resp.version.map(|v| format!("v{v}"))));
            }
            Err(e) => {
                report.record("service", false, Some(e.to_string()));
                vta.reach_rest = Some(Probe::Failed("unreachable".to_string()));
            }
        }
    }

    // ── Authentication ─────────────────────────────────────────────
    report.section("authentication");

    if let Some(ref url) = effective_rest_url {
        if let Some(ref info) = session {
            progress.step("authenticating over REST");
            let token = match auth::ensure_authenticated(url, keyring_key).await {
                Ok(_token) => match auth::session_status(keyring_key).map(|s| s.token_status) {
                    Some(vta_sdk::session::TokenStatus::Valid { expires_in_secs }) => {
                        report.record(
                            "token",
                            true,
                            Some(format!("expires in {expires_in_secs}s")),
                        );
                        Some(Ok(Some(expires_in_secs)))
                    }
                    Some(_) => {
                        report.record("token", true, None);
                        Some(Ok(None))
                    }
                    // Nothing recorded, so nothing claimed.
                    None => None,
                },
                Err(e) => {
                    report.record("token", false, Some(e.to_string()));
                    Some(Err(e.to_string()))
                }
            };
            vta.auth = Some(AuthView::Session {
                client_did: info.client_did.clone(),
                token,
            });
        } else {
            vta.auth = Some(AuthView::NoSession);
        }
    }

    // Re-read the session before anything below uses its key material.
    //
    // The `session` above is a snapshot taken at the top of `run`, but the
    // authentication step just called `ensure_authenticated`, which rotates a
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
        progress.step("asking the VTA about itself");
        vta.deployment = Some(
            match auth::connect(
                url_override,
                None,
                vta_sdk::session::TransportChoice::Auto,
                keyring_key,
            )
            .await
            {
                Ok(client) => {
                    let d = fetch_deployment(&client).await;
                    client.shutdown().await;
                    d
                }
                Err(e) => DeploymentView::CouldNotConnect(e.to_string()),
            },
        );
    }

    // ── Mediator + DIDComm pings ──────────────────────────────────
    report.section("mediator");

    let mediator = if let Some(ref info) = session
        && let Some(vta_did) = info.vta_did.as_deref()
    {
        progress.step("finding the mediator");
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
                        Ok(_token) => match auth::authenticated_client(url, keyring_key).await {
                            Ok(client) => match client.didcomm_status().await {
                                Ok(status) if status.enabled => {
                                    Ok(status.mediator_did.map(|did| (did, true)))
                                }
                                Ok(_) => Ok(None),
                                Err(e) => {
                                    mediator_notes.push(format!("(status check failed: {e})"));
                                    Ok(None)
                                }
                            },
                            // The outer arm already handled an auth failure;
                            // this can only be a missing session.
                            Err(e) => {
                                mediator_notes.push(format!("(status check failed: {e})"));
                                Ok(None)
                            }
                        },
                        Err(e) => {
                            mediator_notes.push(format!("(auth for status check failed: {e})"));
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
                // Resolve mediator DID document (uses cached resolver)
                let resolution = match did_resolver {
                    Some(ref resolver) => match resolver.resolve(&mediator_did).await {
                        Ok(resolved) => {
                            crypto.mediator = Some(health_crypto::summarize_party(
                                &resolved.doc,
                                upgrade_available,
                            ));
                            mediator_doc = Some(resolved.doc);
                            let method = did_method(&mediator_did);
                            report.record("resolution", true, Some(method.clone()));
                            Some(Ok(method))
                        }
                        Err(e) => {
                            report.record("resolution", false, Some(e.to_string()));
                            Some(Err(e.to_string()))
                        }
                    },
                    None => None,
                };

                // Set up a single DIDComm session and reuse for both pings
                progress.step("pinging the mediator over DIDComm");
                let pong = match tokio::time::timeout(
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
                        let pong = match tokio::time::timeout(
                            std::time::Duration::from_secs(20),
                            steady_ping(&session, None),
                        )
                        .await
                        {
                            Ok(Ok(latency)) => {
                                report.record("trust-ping", true, Some(format!("{latency}ms")));
                                Probe::Ok(Some(format!("{latency}ms")))
                            }
                            Ok(Err(e)) => {
                                report.record("trust-ping", false, Some(e.to_string()));
                                Probe::Failed("trust-ping failed".to_string())
                            }
                            Err(_) => {
                                report.record("trust-ping", false, None);
                                Probe::Failed("trust-ping timed out".to_string())
                            }
                        };

                        // Ping VTA through the same session (steady-state)
                        report.section("vta-didcomm");
                        progress.step("pinging the VTA over DIDComm");
                        vta.reach_didcomm = Some(
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(30),
                                steady_ping(&session, Some(vta_did)),
                            )
                            .await
                            {
                                Ok(Ok(latency)) => {
                                    report.record("trust-ping", true, Some(format!("{latency}ms")));
                                    Probe::Ok(Some(format!("{latency}ms")))
                                }
                                Ok(Err(e)) => {
                                    report.record("trust-ping", false, Some(e.to_string()));
                                    Probe::Failed("failed".to_string())
                                }
                                Err(_) => {
                                    report.record("trust-ping", false, None);
                                    Probe::Failed("timed out".to_string())
                                }
                            },
                        );

                        session.shutdown().await;
                        pong
                    }
                    Ok(Err(e)) => {
                        report.record("setup", false, Some(e.to_string()));
                        vta.reach_didcomm = Some(Probe::Failed("no DIDComm session".to_string()));
                        Probe::Failed("DIDComm setup failed".to_string())
                    }
                    Err(_) => {
                        report.record("setup", false, None);
                        vta.reach_didcomm = Some(Probe::Failed("no DIDComm session".to_string()));
                        Probe::Failed("DIDComm setup timed out".to_string())
                    }
                };
                MediatorView::Found {
                    did: mediator_did,
                    via_status_endpoint,
                    resolution,
                    pong,
                }
            }
            Ok(None) => MediatorView::NotConfigured,
            Err(e) => {
                report.record("vta-did", false, Some(e.to_string()));
                MediatorView::VtaDidError(e.to_string())
            }
        }
    } else {
        MediatorView::NoSession
    };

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
        report.section("vta-tsp");
        progress.step("pinging the VTA over TSP");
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
        vta.reach_tsp = Some(if fresh_tsp_probe {
            let (fresh_did, fresh_key) =
                vta_cli_common::local_keygen::generate_unbound_admin_did_key();
            let probe = tsp_probe(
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
            vta.probe_did = Some(fresh_did);
            probe
        } else {
            tsp_probe(
                ProbeIdentity::Session { keyring_key },
                tsp_mediator,
                vta_did,
                false,
                &mut report,
            )
            .await
        });
    }
    drop(progress);

    let failed = report.failures();

    if vta_cli_common::render::is_json_output() {
        vta_cli_common::render::print_json(&json_document(&report, &crypto)?)?;
    } else {
        let view = HealthView {
            vta,
            mediator,
            mediator_notes,
            crypto,
            failures: report
                .checks
                .iter()
                .filter(|c| !c.ok)
                .map(|c| FailedCheck {
                    section: c.section,
                    name: c.name,
                    detail: c.detail.clone(),
                })
                .collect(),
            no_checks: report.checks.is_empty(),
        };
        let options = RenderOptions {
            width: terminal_width(),
            full_dids,
            color: vta_cli_common::render::color_enabled(),
        };
        for line in health_render::render(&view, &options) {
            println!("{line}");
        }
    }

    // Every row is printed whether it passed or not; without this the
    // command exits 0 over a broken VTA and a pipeline gating on it stays
    // green.
    if report.checks.is_empty() {
        return Err("no health checks ran — no VTA is configured for this profile".into());
    }

    if failed > 0 {
        let see = if vta_cli_common::render::is_json_output() {
            "see `checks` in the JSON document"
        } else {
            "see Failed above"
        };
        return Err(format!(
            "{failed} health check{} failed ({see})",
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
) -> Probe {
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
            let probe = if cold {
                // The cold routed SEND is the whole §3 test here — no reply wait,
                // because a throwaway VID can never complete the round-trip.
                match session.probe_send(vta_did).await {
                    Ok(()) => {
                        report.record("cold-send", true, None);
                        Probe::Ok(Some("cold send accepted".to_string()))
                    }
                    Err(e) => {
                        report.record("cold-send", false, Some(e.to_string()));
                        Probe::Failed("cold send failed".to_string())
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
                        Probe::Ok(Some(format!("{latency}ms")))
                    }
                    Err(e) => {
                        report.record("ping", false, Some(e.to_string()));
                        Probe::Failed("failed".to_string())
                    }
                }
            };
            session.shutdown().await;
            probe
        }
        Ok(Err(e)) => {
            report.record("setup", false, Some(e.to_string()));
            Probe::Failed("setup failed".to_string())
        }
        Err(_) => {
            report.record("setup", false, None);
            Probe::Failed("setup timed out".to_string())
        }
    }
}

/// Whose identity a TSP probe speaks as: a throwaway `did:key` (`--fresh`),
/// or the stored session's own, which may be a post-quantum did:peer.
#[cfg_attr(not(feature = "tsp"), allow(dead_code))]
enum ProbeIdentity<'a> {
    Fresh {
        did: &'a str,
        private_key_multibase: &'a str,
    },
    Session {
        keyring_key: &'a str,
    },
}

/// Without the `tsp` feature the probe machinery isn't compiled in; say that
/// TSP is advertised but not exercised so the operator isn't misled into
/// thinking the transport was tested.
#[cfg(not(feature = "tsp"))]
async fn tsp_probe(
    _identity: ProbeIdentity<'_>,
    _mediator_did: &str,
    _vta_did: &str,
    _cold: bool,
    _report: &mut Report,
) -> Probe {
    Probe::Skipped("rebuild pnm with `--features tsp`".to_string())
}

/// The VTA's report on itself: `vta/health/details/0.1` for everyone, then
/// `vta/restore/status/0.1`, which answers only an administrator — anyone else
/// gets a note rather than a failure, since not being an admin is not a
/// health problem.
async fn fetch_deployment(client: &VtaClient) -> DeploymentView {
    let health = match client.health_details().await {
        Ok(h) => {
            let h = serde_json::to_value(&h).unwrap_or_default();
            let flag = |k: &str| h.get(k).and_then(serde_json::Value::as_bool) == Some(true);
            Ok(HealthFlags {
                sealed: flag("sealed"),
                storage_encrypted: flag("storageEncrypted"),
                tsp_enabled: flag("tspEnabled"),
                tee: h.get("teeStatus").map(|tee| TeeView {
                    kind: tee
                        .get("teeType")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?")
                        .to_string(),
                    detected: tee.get("detected").and_then(|v| v.as_bool()) == Some(true),
                    platform_version: tee
                        .get("platformVersion")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                }),
            })
        }
        Err(e) => Err(e.to_string()),
    };

    let restore = match client.restore_status().await {
        Ok(r) => {
            let version = r.version.as_str().to_string();
            let r = serde_json::to_value(&r).unwrap_or_default();
            let restore = r.get("restore").map(|rec| {
                let s = |k: &str| {
                    rec.get(k)
                        .and_then(|v| v.as_str())
                        .unwrap_or("?")
                        .to_string()
                };
                let list = |k: &str| -> Vec<String> {
                    rec.get(k)
                        .and_then(|v| v.as_array())
                        .into_iter()
                        .flatten()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                };
                Box::new(RestoreRecord {
                    applied_at: s("appliedAt"),
                    staged_by: s("stagedBy"),
                    source_did: rec
                        .get("sourceDid")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    source_environment: rec
                        .get("sourceEnvironment")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string(),
                    target_environment: s("targetEnvironment"),
                    internal_keys_lost: list("internalKeysLost"),
                    hosted_dids_detached: list("hostedDidsDetached"),
                })
            });
            RestoreView::Status { version, restore }
        }
        Err(e) if e.is_auth() => RestoreView::AdminOnly,
        Err(e) => RestoreView::Error(e.to_string()),
    };

    DeploymentView::Report { health, restore }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_report_files_checks_under_the_open_section() {
        let mut r = Report::default();
        r.section("vta");
        r.record("resolution", true, Some("webvh".into()));
        r.section("mediator");
        r.record("trust-ping", false, None);

        let sections: Vec<_> = r.checks.iter().map(|c| c.section).collect();
        assert_eq!(sections, vec!["vta", "mediator"]);
    }

    #[test]
    fn test_report_failures_counts_only_failed_checks() {
        let mut r = Report::default();
        r.section("vta");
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
        r.section("vta");
        r.record("resolution", true, None);
        assert!(r.healthy());
    }

    /// `--json` is a contract: the document's members, their order and their
    /// spelling do not follow the human layout.
    /// `pnm health --json` with every member populated, pinned byte for byte.
    const FULL_JSON_DOCUMENT: &str = concat!(
        r#"{"checks":[{"detail":"webvh","name":"resolution","ok":true,"section":"vta"},"#,
        r#"{"detail":"webvh","name":"resolution","ok":true,"section":"mediator"},{"detail":"70ms","#,
        r#""name":"trust-ping","ok":true,"section":"mediator"},{"name":"trust-ping","#,
        r#""ok":false,"section":"vta-didcomm"},{"detail":"94ms","name":"ping","ok":true,"#,
        r#""section":"vta-tsp"}],"crypto":{"client":{"didMethod":"key","postQuantum":false,"#,
        r#""pqHybridDidcomm":false,"verdict":"PQC: no — classical did:key, Ed25519 Trust Task proofs (raise: pnm auth upgrade-pq)"},"#,
        r#""legs":[{"leg":"tsp-vta","protection":"classical","reason":"the long reason"}],"#,
        r#""mediator":{"declaredPosture":"hybrid","did":"did:webvh:Qm2:m.example","#,
        r#""effectivePosture":"classical","keyAgreement":["X25519"],"keyAssuranceLevel":2,"#,
        r#""keyRoles":true,"postureGaps":["no ML-KEM-1024 key under keyAgreement"],"#,
        r#""pq":{"attestation":true,"didcomm":false,"signing":false,"tsp":false},"signing":["Ed25519","#,
        r#""ML-DSA-44"],"verdict":"PQC: partial"},"vta":{"declaredPosture":null,"did":"did:webvh:Qm1:vta.example","#,
        r#""effectivePosture":"classical","keyAgreement":["X25519"],"keyAssuranceLevel":2,"#,
        r#""keyRoles":true,"postureGaps":["no ML-KEM-1024 key under keyAgreement"],"#,
        r#""pq":{"attestation":true,"didcomm":false,"signing":false,"tsp":false},"signing":["Ed25519","#,
        r#""ML-DSA-44"],"verdict":"PQC: partial"}},"healthy":false}"#,
    );

    #[test]
    fn test_json_document_is_unchanged() {
        let mut r = Report::default();
        r.section("vta");
        r.record("resolution", true, Some("webvh".into()));
        r.section("authentication");
        r.section("mediator");
        r.record("resolution", true, Some("webvh".into()));
        r.record("trust-ping", true, Some("70ms".into()));
        r.section("vta-didcomm");
        r.record("trust-ping", false, None);
        r.section("vta-tsp");
        r.record("ping", true, Some("94ms".into()));

        let empty = json_document(&r, &CryptoSummary::default()).unwrap();
        assert_eq!(
            serde_json::to_string(&empty).unwrap(),
            concat!(
                r#"{"checks":["#,
                r#"{"detail":"webvh","name":"resolution","ok":true,"section":"vta"},"#,
                r#"{"detail":"webvh","name":"resolution","ok":true,"section":"mediator"},"#,
                r#"{"detail":"70ms","name":"trust-ping","ok":true,"section":"mediator"},"#,
                r#"{"name":"trust-ping","ok":false,"section":"vta-didcomm"},"#,
                r#"{"detail":"94ms","name":"ping","ok":true,"section":"vta-tsp"}"#,
                r#"],"healthy":false}"#
            )
        );

        let crypto = CryptoSummary {
            vta: None,
            mediator: None,
            legs: vec![health_crypto::Leg {
                leg: "tsp-vta",
                protection: health_crypto::Protection::Classical,
                reason: "the long reason".to_string(),
                summary: "a short one the JSON never carries".to_string(),
            }],
            client: Some(health_crypto::client_crypto("did:key:z6Mk", false, None)),
        };
        let doc = json_document(&r, &crypto).unwrap();
        assert_eq!(
            serde_json::to_string(&doc["crypto"]).unwrap(),
            concat!(
                r#"{"client":{"didMethod":"key","postQuantum":false,"pqHybridDidcomm":false,"#,
                r#""verdict":"PQC: no — classical did:key, Ed25519 Trust Task proofs "#,
                r#"(raise: pnm auth upgrade-pq)"},"#,
                r#""legs":[{"leg":"tsp-vta","protection":"classical","reason":"the long reason"}]}"#
            )
        );

        // The whole document, with both parties' crypto: the human-only
        // `upgradeCommandAvailable` and `summary` never appear.
        use affinidi_did_common::posture::CryptoPosture;
        let party = |did: &str, posture: CryptoPosture, declared: Option<CryptoPosture>| {
            health_crypto::PartyCrypto {
                did: did.to_string(),
                key_assurance_level: Some(2),
                level_declaration_error: None,
                key_roles: true,
                declared_posture: declared,
                effective_posture: posture,
                key_agreement: vec!["X25519".to_string()],
                signing: vec!["Ed25519".to_string(), "ML-DSA-44".to_string()],
                pq: health_crypto::PqOffer {
                    didcomm: false,
                    tsp: false,
                    signing: false,
                    attestation: true,
                },
                posture_gaps: vec!["no ML-KEM-1024 key under keyAgreement".to_string()],
                verdict: "PQC: partial".to_string(),
                upgrade_command_available: true,
            }
        };
        let crypto = CryptoSummary {
            vta: Some(party(
                "did:webvh:Qm1:vta.example",
                CryptoPosture::Classical,
                None,
            )),
            mediator: Some(party(
                "did:webvh:Qm2:m.example",
                CryptoPosture::Classical,
                Some(CryptoPosture::Hybrid),
            )),
            ..crypto
        };
        let doc = json_document(&r, &crypto).unwrap();
        assert_eq!(serde_json::to_string(&doc).unwrap(), FULL_JSON_DOCUMENT);
    }

    #[test]
    fn test_check_serializes_camel_case_and_omits_absent_detail() {
        let mut r = Report::default();
        r.section("vta");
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
