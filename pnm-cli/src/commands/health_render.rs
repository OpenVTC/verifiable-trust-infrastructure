//! The human rendering of `pnm health`.
//!
//! [`super::health`] probes and records; this module only lays out what the
//! run found, as lines. It is pure — no I/O, no global colour or width state —
//! so every layout (all-pass, failures, REST, a narrow terminal) is tested as a
//! string. `--json` never comes here: its document is built from the same
//! [`super::health`] report and [`CryptoSummary`], and is unchanged by how the
//! human output looks.
//!
//! Layout rules:
//!
//! - a fact appears once: the probes are folded into the VTA's `Reach` row and
//!   the mediator's status line, and the checks are listed again only when one
//!   failed, with its error and a suggested fix;
//! - section rules span the terminal, capped at [`MAX_WIDTH`];
//! - long DIDs are abbreviated in the middle of their longest segment unless
//!   the caller asked for full DIDs (`--verbose` / `--full-display`); a
//!   command printed under "Next steps" always carries the full DID, so it
//!   runs as shown.

use affinidi_did_common::posture::CryptoPosture;
use vta_cli_common::render::{Ansi, BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW};

use crate::commands::health_crypto::{CryptoSummary, PartyCrypto, Protection};

/// The widest a section rule or a wrapped line gets, whatever the terminal.
pub(crate) const MAX_WIDTH: usize = 100;

/// A DID longer than this is abbreviated in a DID row.
const DID_ABBREVIATE_OVER: usize = 60;

/// Width of the label column in the VTA and Mediator sections.
const LABEL: usize = 11;

/// Width of the label column in the Crypto section.
const CRYPTO_LABEL: usize = 15;

/// How to render.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RenderOptions {
    /// The terminal's width in columns.
    pub width: usize,
    /// Show every DID in full (`--verbose` / `--full-display`).
    pub full_dids: bool,
    /// Emit ANSI colour.
    pub color: bool,
}

impl RenderOptions {
    fn line_width(&self) -> usize {
        self.width.clamp(40, MAX_WIDTH)
    }

    fn c(&self, a: Ansi) -> &'static str {
        if self.color { a.code() } else { "" }
    }

    fn ok(&self) -> String {
        format!("{}✓{}", self.c(GREEN), self.c(RESET))
    }

    fn fail(&self) -> String {
        format!("{}✗{}", self.c(RED), self.c(RESET))
    }

    fn dim(&self, s: &str) -> String {
        format!("{}{s}{}", self.c(DIM), self.c(RESET))
    }

    fn paint(&self, a: Ansi, s: &str) -> String {
        format!("{}{s}{}", self.c(a), self.c(RESET))
    }

    fn label(&self, label: &str, width: usize) -> String {
        format!(
            "  {}{label}{}{}",
            self.c(CYAN),
            self.c(RESET),
            " ".repeat(width.saturating_sub(label.chars().count()))
        )
    }
}

/// The outcome of one probe, as the `Reach` row and the mediator line show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Answered; the detail is a latency or a version.
    Ok(Option<String>),
    /// Failed; a few words (the full error is in the failure list).
    Failed(String),
    /// Not exercised, and why (TSP in a build without the `tsp` feature).
    #[cfg_attr(feature = "tsp", allow(dead_code))]
    Skipped(String),
}

/// `pnm` authenticated over REST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthView {
    NoSession,
    Session {
        client_did: String,
        /// Expiry in seconds when known, or the error; `None` when no token
        /// check was recorded (no session status to read).
        token: Option<Result<Option<u64>, String>>,
    },
}

/// The VTA's TEE, as `vta/health/details` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TeeView {
    pub kind: String,
    pub detected: bool,
    pub platform_version: Option<String>,
}

/// `vta/health/details`' public flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HealthFlags {
    pub sealed: bool,
    pub storage_encrypted: bool,
    pub tsp_enabled: bool,
    pub tee: Option<TeeView>,
}

/// A restore the VTA booted from, as `vta/restore/status` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RestoreRecord {
    pub applied_at: String,
    pub staged_by: String,
    pub source_did: Option<String>,
    pub source_environment: String,
    pub target_environment: String,
    pub internal_keys_lost: Vec<String>,
    pub hosted_dids_detached: Vec<String>,
}

/// `vta/restore/status`, which answers administrators only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RestoreView {
    AdminOnly,
    Error(String),
    Status {
        version: String,
        restore: Option<Box<RestoreRecord>>,
    },
}

/// The VTA's report on itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeploymentView {
    CouldNotConnect(String),
    Report {
        health: Result<HealthFlags, String>,
        restore: RestoreView,
    },
}

/// What the run found about the VTA.
#[derive(Debug, Clone, Default)]
pub(crate) struct VtaView {
    /// Whether a session is configured at all.
    pub has_session: bool,
    /// The VTA's DID; `None` with a session means DID setup is pending.
    pub did: Option<String>,
    /// The DID method it resolved by, or the resolution error.
    pub resolution: Option<Result<String, String>>,
    /// `alsoKnownAs` names the document claims.
    pub claims: Vec<String>,
    /// The transports the DID document advertises, as a label
    /// (`TSP + DIDComm`), or why they are unknown.
    pub transport: String,
    /// Whether the document advertises TSP; `None` when its services were not
    /// read (an unresolved DID), so nothing is compared against the VTA's flag.
    pub advertises_tsp: Option<bool>,
    /// Whether the document advertises TSP or DIDComm.
    pub advertises_messaging: bool,
    /// The REST URL used, and whether `--url` overrode the DID's.
    pub rest_url: Option<(String, bool)>,
    /// REST authentication, when there is a REST URL.
    pub auth: Option<AuthView>,
    pub reach_tsp: Option<Probe>,
    pub reach_didcomm: Option<Probe>,
    pub reach_rest: Option<Probe>,
    /// The throwaway DID a `--fresh` TSP probe sent from.
    pub probe_did: Option<String>,
    pub deployment: Option<DeploymentView>,
}

/// What the run found about the mediator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MediatorView {
    NoSession,
    NotConfigured,
    /// The VTA's DID could not be read for its mediator.
    VtaDidError(String),
    Found {
        did: String,
        /// Found through `vta/services/get`, not the DID document.
        via_status_endpoint: bool,
        resolution: Option<Result<String, String>>,
        /// The mediator trust-ping, or the DIDComm session failure.
        pong: Probe,
    },
}

/// A check that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FailedCheck {
    pub section: &'static str,
    pub name: &'static str,
    pub detail: Option<String>,
}

/// Everything the human output shows.
#[derive(Debug, Clone)]
pub(crate) struct HealthView {
    pub vta: VtaView,
    pub mediator: MediatorView,
    /// Lines the run printed about lookups that are not checks (a status
    /// endpoint that could not be read), shown dim under the mediator.
    pub mediator_notes: Vec<String>,
    pub crypto: CryptoSummary,
    pub failures: Vec<FailedCheck>,
    /// No check ran at all.
    pub no_checks: bool,
}

/// One numbered next step: what it does and, where there is one, the command,
/// as segments joined by spaces (or by a `\` line break when too wide).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NextStep {
    what: String,
    command: Vec<String>,
    post_quantum: bool,
}

/// Render the whole human output (each section is preceded by a blank line).
pub(crate) fn render(view: &HealthView, o: &RenderOptions) -> Vec<String> {
    let mut out = Vec::new();
    let mut steps: Vec<NextStep> = Vec::new();

    section(&mut out, "VTA", o);
    render_vta(&mut out, &mut steps, &view.vta, o);

    section(&mut out, "Mediator", o);
    render_mediator(&mut out, &view.mediator, &view.mediator_notes, o);

    if !view.crypto.is_empty() {
        section(&mut out, "Crypto", o);
        render_crypto(&mut out, &mut steps, &view.crypto, o);
    }

    if !steps.is_empty() {
        let title = if steps.iter().all(|s| s.post_quantum) {
            "To go post-quantum"
        } else {
            "Next steps"
        };
        section(&mut out, title, o);
        render_steps(&mut out, &steps, o);
    }

    if view.no_checks {
        out.push(String::new());
        out.push(format!(
            "  {} no checks ran — is a VTA configured? (`pnm vta list`)",
            o.fail()
        ));
    } else if !view.failures.is_empty() {
        section(&mut out, "Failed", o);
        render_failures(&mut out, &view.failures, o);
    }
    out
}

/// A blank line, then `── Title ───…` across the terminal (capped).
fn section(out: &mut Vec<String>, title: &str, o: &RenderOptions) {
    let used = 4 + title.chars().count();
    let pad = o.line_width().saturating_sub(used).max(3);
    out.push(String::new());
    out.push(format!(
        "{}──{} {}{title}{} {}",
        o.c(DIM),
        o.c(RESET),
        o.c(BOLD),
        o.c(RESET),
        o.dim(&"─".repeat(pad))
    ));
}

/// Abbreviate a long DID in the middle of its longest segment, unless full
/// DIDs were asked for or it is short enough to fit.
pub(crate) fn display_did(did: &str, o: &RenderOptions) -> String {
    let len = did.chars().count();
    if o.full_dids || (len <= DID_ABBREVIATE_OVER && len + LABEL + 2 <= o.width) {
        return did.to_string();
    }
    abbreviate_did(did)
}

fn abbreviate_did(did: &str) -> String {
    // did:<method>:<method-specific id>; the longest segment of the id is the
    // hash (an SCID, a multibase key, a did:peer's encoded keys).
    let mut parts = did.splitn(3, ':');
    let (Some("did"), Some(method), Some(msi)) = (parts.next(), parts.next(), parts.next()) else {
        return did.to_string();
    };
    let segments: Vec<&str> = msi.split(':').collect();
    let Some((longest, seg)) = segments
        .iter()
        .enumerate()
        .max_by_key(|(_, s)| s.chars().count())
    else {
        return did.to_string();
    };
    let chars: Vec<char> = seg.chars().collect();
    if chars.len() <= 12 {
        return did.to_string();
    }
    let short: String = chars[..4]
        .iter()
        .chain(std::iter::once(&'…'))
        .chain(&chars[chars.len() - 5..])
        .collect();
    let mut segments: Vec<String> = segments.iter().map(|s| s.to_string()).collect();
    segments[longest] = short;
    format!("did:{method}:{}", segments.join(":"))
}

/// The visible width of a string: its characters, less ANSI escapes.
fn visible_len(s: &str) -> usize {
    let mut n = 0;
    let mut in_escape = false;
    for ch in s.chars() {
        if in_escape {
            if ch.is_ascii_alphabetic() {
                in_escape = false;
            }
        } else if ch == '\x1b' {
            in_escape = true;
        } else {
            n += 1;
        }
    }
    n
}

/// Word-wrap `text` to `width`: the first line after `first`, the rest after
/// `rest` (a hanging indent). A word longer than the line is not broken.
fn wrap(first: &str, rest: &str, text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = first.to_string();
    let mut empty = true;
    for word in text.split(' ').filter(|w| !w.is_empty()) {
        if !empty && visible_len(&line) + 1 + visible_len(word) > width {
            lines.push(line);
            line = rest.to_string();
            empty = true;
        }
        if !empty {
            line.push(' ');
        }
        line.push_str(word);
        empty = false;
    }
    lines.push(line);
    lines
}

fn indent(width: usize) -> String {
    " ".repeat(width)
}

fn render_probe(label: &str, probe: &Probe, o: &RenderOptions) -> String {
    match probe {
        Probe::Ok(Some(detail)) => format!("{} {label} {detail}", o.ok()),
        Probe::Ok(None) => format!("{} {label}", o.ok()),
        Probe::Failed(why) => format!("{} {label} {}", o.fail(), o.dim(&format!("({why})"))),
        Probe::Skipped(why) => o.dim(&format!("– {label} not probed ({why})")),
    }
}

fn resolution_cell(r: &Result<String, String>, o: &RenderOptions) -> String {
    match r {
        Ok(method) => format!("{} resolves ({method})", o.ok()),
        Err(e) => format!("{} resolution failed: {e}", o.fail()),
    }
}

fn render_vta(out: &mut Vec<String>, steps: &mut Vec<NextStep>, v: &VtaView, o: &RenderOptions) {
    let cont = indent(LABEL + 2);
    let w = o.line_width();

    if v.has_session {
        match v.did.as_deref() {
            Some(did) => {
                out.push(format!("{}{}", o.label("DID", LABEL), display_did(did, o)));
                let mut status = Vec::new();
                if let Some(r) = &v.resolution {
                    status.push(resolution_cell(r, o));
                }
                for claim in &v.claims {
                    status.push(o.dim(&format!("claims (unverified): {claim}")));
                }
                push_cells(out, &cont, &status, w);
            }
            None => out.push(format!(
                "{}{}",
                o.label("DID", LABEL),
                o.dim("(pending — run `pnm setup continue <slug>`)")
            )),
        }
    }

    // Transport: what the DID advertises, how pnm reaches it, and where the
    // VTA's own report disagrees with the document.
    let mut transport = v.transport.clone();
    if v.advertises_messaging && v.rest_url.is_none() {
        transport.push_str(" (messaging only, no REST)");
    }
    if let Some(DeploymentView::Report {
        health: Ok(flags), ..
    }) = &v.deployment
    {
        if v.advertises_tsp == Some(true) && !flags.tsp_enabled {
            transport.push_str(&format!(
                " · {}",
                o.paint(YELLOW, "TSP disabled on the VTA")
            ));
        } else if v.advertises_tsp == Some(false) && flags.tsp_enabled {
            transport.push_str(&format!(
                " · {}",
                o.paint(YELLOW, "TSP enabled on the VTA but not advertised")
            ));
        }
    }
    out.push(format!("{}{transport}", o.label("Transport", LABEL)));

    if let Some((url, overridden)) = &v.rest_url {
        let source = if *overridden {
            "(--url override)"
        } else {
            "(from DID)"
        };
        out.push(format!("{}{url} {}", o.label("URL", LABEL), o.dim(source)));
    }
    match &v.auth {
        Some(AuthView::NoSession) => out.push(format!(
            "{}{}",
            o.label("Auth", LABEL),
            o.dim("not authenticated")
        )),
        Some(AuthView::Session { client_did, token }) => {
            out.push(format!(
                "{}{}",
                o.label("Auth", LABEL),
                display_did(client_did, o)
            ));
            if let Some(token) = token {
                out.push(format!(
                    "{cont}{}",
                    match token {
                        Ok(Some(secs)) => format!("{} token valid (expires in {secs}s)", o.ok()),
                        Ok(None) => format!("{} token valid", o.ok()),
                        Err(e) => format!("{} token: {e}", o.fail()),
                    }
                ));
            }
        }
        None => {}
    }

    let reach: Vec<String> = [
        ("TSP", v.reach_tsp.as_ref()),
        ("DIDComm", v.reach_didcomm.as_ref()),
        ("REST", v.reach_rest.as_ref()),
    ]
    .into_iter()
    .filter_map(|(label, p)| p.map(|p| render_probe(label, p, o)))
    .collect();
    if !reach.is_empty() {
        let first = o.label("Reach", LABEL);
        let mut line = first.clone();
        for (i, cell) in reach.iter().enumerate() {
            let sep = if i == 0 { "" } else { "   " };
            if i > 0 && visible_len(&line) + sep.len() + visible_len(cell) > w {
                out.push(line);
                line = format!("{cont}{cell}");
            } else {
                line.push_str(sep);
                line.push_str(cell);
            }
        }
        out.push(line);
    }
    if let Some(probe_did) = &v.probe_did {
        out.push(format!(
            "{cont}{}",
            o.dim(&format!(
                "TSP cold send from a fresh throwaway DID {}",
                display_did(probe_did, o)
            ))
        ));
    }

    if let Some(d) = &v.deployment {
        render_build(out, steps, d, o);
    }
}

/// Cells on one continuation line, separated by three spaces, wrapping when
/// they would overflow.
fn push_cells(out: &mut Vec<String>, cont: &str, cells: &[String], width: usize) {
    let mut line = cont.to_string();
    let mut empty = true;
    for cell in cells {
        if !empty && visible_len(&line) + 3 + visible_len(cell) > width {
            out.push(line);
            line = cont.to_string();
            empty = true;
        }
        if empty && visible_len(&line) + visible_len(cell) > width {
            // Longer than a line by itself: break it at its spaces.
            let mut lines = wrap(&line, &format!("{cont}  "), cell, width);
            line = lines.pop().unwrap_or_default();
            out.extend(lines);
        } else {
            if !empty {
                line.push_str("   ");
            }
            line.push_str(cell);
        }
        empty = false;
    }
    if !empty {
        out.push(line);
    }
}

fn render_build(
    out: &mut Vec<String>,
    steps: &mut Vec<NextStep>,
    d: &DeploymentView,
    o: &RenderOptions,
) {
    let cont = indent(LABEL + 2);
    let w = o.line_width();
    let (health, restore) = match d {
        DeploymentView::CouldNotConnect(e) => {
            for l in wrap(
                &format!(
                    "{}{} ",
                    o.label("Build", LABEL),
                    o.dim("(could not connect:")
                ),
                &cont,
                &o.dim(&format!("{e})")),
                w,
            ) {
                out.push(l);
            }
            return;
        }
        DeploymentView::Report { health, restore } => (health, restore),
    };

    let mut parts: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    match restore {
        RestoreView::Status { version, .. } => parts.push(version.clone()),
        RestoreView::AdminOnly => {}
        RestoreView::Error(e) => notes.push(format!("{} restore status: {e}", o.fail())),
    }
    match health {
        Ok(f) => {
            parts.push(if f.storage_encrypted {
                o.paint(GREEN, "storage encrypted at rest")
            } else {
                "storage not encrypted".to_string()
            });
            parts.push(if f.sealed {
                o.paint(GREEN, "sealed")
            } else {
                "not sealed".to_string()
            });
            if let Some(tee) = &f.tee {
                let state = if tee.detected {
                    o.paint(GREEN, "detected")
                } else {
                    o.paint(RED, "configured but not detected")
                };
                let version = tee
                    .platform_version
                    .as_deref()
                    .map(|v| format!(" {}", o.dim(&format!("({v})"))))
                    .unwrap_or_default();
                parts.push(format!("TEE {} {state}{version}", tee.kind));
            }
        }
        Err(e) => notes.push(format!("{} health details: {e}", o.fail())),
    }
    match restore {
        RestoreView::Status { restore: None, .. } => parts.push("not restored".to_string()),
        RestoreView::Status {
            restore: Some(_), ..
        } => parts.push(o.paint(YELLOW, "restored")),
        RestoreView::AdminOnly => {
            parts.push(o.dim("version and restore record are shown to administrators only"))
        }
        RestoreView::Error(_) => {}
    }

    let label = o.label("Build", LABEL);
    let mut line = label.clone();
    for (i, p) in parts.iter().enumerate() {
        let sep = if i == 0 { "" } else { " · " };
        if i > 0 && visible_len(&line) + visible_len(sep) + visible_len(p) > w {
            out.push(line);
            line = format!("{cont}{p}");
        } else {
            line.push_str(sep);
            line.push_str(p);
        }
    }
    // Whether a line carrying the Build label has been printed yet.
    let mut labelled = false;
    if !parts.is_empty() {
        out.push(line);
        labelled = true;
    }
    for n in notes {
        if labelled {
            out.push(format!("{cont}{n}"));
        } else {
            out.push(format!("{label}{n}"));
            labelled = true;
        }
    }

    if let RestoreView::Status {
        restore: Some(r), ..
    } = restore
    {
        out.extend(wrap(
            &cont,
            &format!("{cont}  "),
            &format!(
                "restored {} → {}, applied {}, staged by {}",
                r.source_environment, r.target_environment, r.applied_at, r.staged_by
            ),
            w,
        ));
        if let Some(src) = &r.source_did {
            out.push(format!("{cont}from {src}"));
        }
        for key in &r.internal_keys_lost {
            out.push(format!(
                "{cont}{} internal key {key}",
                o.paint(YELLOW, "lost")
            ));
        }
        for did in &r.hosted_dids_detached {
            out.push(format!("{cont}{} {did}", o.paint(YELLOW, "detached")));
            steps.push(NextStep {
                what: format!(
                    "Re-register {did}, detached by the restore, with its hosting server \
                     (server ids: `pnm did-mgmt servers list`)"
                ),
                command: vec![
                    "pnm did-mgmt dids register".to_string(),
                    format!("--did {did}"),
                    "--server <server-id>".to_string(),
                ],
                post_quantum: false,
            });
        }
    }
}

fn render_mediator(out: &mut Vec<String>, m: &MediatorView, notes: &[String], o: &RenderOptions) {
    let cont = indent(LABEL + 2);
    let w = o.line_width();
    for n in notes {
        out.extend(wrap("  ", "    ", &o.dim(n), w));
    }
    match m {
        MediatorView::NoSession => out.push(format!("  {}", o.dim("(no session)"))),
        MediatorView::NotConfigured => out.push(format!("  {}", o.dim("(not configured)"))),
        MediatorView::VtaDidError(e) => out.push(format!(
            "{}{} could not resolve VTA DID: {e}",
            o.label("DID", LABEL),
            o.fail()
        )),
        MediatorView::Found {
            did,
            via_status_endpoint,
            resolution,
            pong,
        } => {
            out.push(format!("{}{}", o.label("DID", LABEL), display_did(did, o)));
            let mut cells = Vec::new();
            if let Some(r) = resolution {
                cells.push(resolution_cell(r, o));
            }
            cells.push(match pong {
                Probe::Ok(Some(ms)) => format!("{} pong {ms}", o.ok()),
                Probe::Ok(None) => format!("{} pong", o.ok()),
                Probe::Failed(why) => format!("{} {why}", o.fail()),
                Probe::Skipped(why) => o.dim(why),
            });
            if *via_status_endpoint {
                cells.push(o.dim("discovered via vta/services/get"));
            }
            push_cells(out, &cont, &cells, w);
        }
    }
}

fn level_cell(p: &PartyCrypto) -> String {
    match p.key_assurance_level {
        Some(1) => "1 (single key)".to_string(),
        Some(n) => format!("{n} (key roles)"),
        None => "unreadable".to_string(),
    }
}

fn posture_cell(p: &PartyCrypto) -> String {
    match p.declared_posture {
        Some(d) if d != p.effective_posture => format!("{} (declares {d})", p.effective_posture),
        Some(_) => p.effective_posture.to_string(),
        None => format!("{} (undeclared)", p.effective_posture),
    }
}

fn join_or_none(v: &[impl AsRef<str>]) -> String {
    if v.is_empty() {
        "none".to_string()
    } else {
        v.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(", ")
    }
}

/// The steps that raise one party, as its verdict names them.
fn party_steps(name: &str, whose: &str, p: &PartyCrypto) -> Vec<NextStep> {
    if p.effective_posture != CryptoPosture::Classical {
        return Vec::new();
    }
    let mut steps = Vec::new();
    let suffix = if name == "Mediator" {
        " (on the VTA that manages it)"
    } else {
        ""
    };
    if p.key_assurance_level == Some(1) && !p.key_roles {
        steps.push(if p.upgrade_command_available {
            NextStep {
                what: format!("Raise {whose} DID to key assurance level 2 (key roles){suffix}"),
                command: vec![
                    "pnm did-mgmt dids upgrade".to_string(),
                    format!("--did {}", p.did),
                ],
                post_quantum: true,
            }
        } else {
            NextStep {
                what: format!(
                    "Raise {whose} DID to key assurance level 2 with vta/dids/upgrade \
                     (`pnm did-mgmt dids upgrade` in a newer pnm){suffix}"
                ),
                command: Vec::new(),
                post_quantum: true,
            }
        });
    }
    steps.push(NextStep {
        what: format!("Declare {whose} posture hybrid{suffix}"),
        command: vec![
            "pnm did-mgmt dids posture hybrid".to_string(),
            format!("--did {}", p.did),
        ],
        post_quantum: true,
    });
    steps
}

fn render_crypto(
    out: &mut Vec<String>,
    steps: &mut Vec<NextStep>,
    s: &CryptoSummary,
    o: &RenderOptions,
) {
    let w = o.line_width();
    let parties: Vec<(&str, &str, &PartyCrypto)> = [
        ("VTA", "the VTA's", s.vta.as_ref()),
        ("Mediator", "the mediator's", s.mediator.as_ref()),
    ]
    .into_iter()
    .filter_map(|(n, whose, p)| p.map(|p| (n, whose, p)))
    .collect();

    if !parties.is_empty() {
        let rows: Vec<(&str, Vec<String>)> = vec![
            (
                "Level",
                parties.iter().map(|(_, _, p)| level_cell(p)).collect(),
            ),
            (
                "Posture",
                parties.iter().map(|(_, _, p)| posture_cell(p)).collect(),
            ),
            (
                "Key agreement",
                parties
                    .iter()
                    .map(|(_, _, p)| join_or_none(&p.key_agreement))
                    .collect(),
            ),
            (
                "Signing",
                parties
                    .iter()
                    .map(|(_, _, p)| join_or_none(&p.signing))
                    .collect(),
            ),
            (
                "PQ offered",
                parties
                    .iter()
                    .map(|(_, _, p)| join_or_none(&p.pq.channels()))
                    .collect(),
            ),
        ];
        let col_widths: Vec<usize> = (0..parties.len())
            .map(|i| {
                rows.iter()
                    .map(|(_, cells)| cells[i].chars().count())
                    .chain([parties[i].0.len()])
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let table_width = 2 + CRYPTO_LABEL + col_widths.iter().map(|c| c + 2).sum::<usize>();

        if table_width <= o.width {
            let row = |label: &str, cells: &[String], o: &RenderOptions| {
                let mut line = if label.is_empty() {
                    indent(2 + CRYPTO_LABEL)
                } else {
                    o.label(label, CRYPTO_LABEL)
                };
                for (i, c) in cells.iter().enumerate() {
                    line.push_str(c);
                    if i + 1 < cells.len() {
                        line.push_str(&indent(col_widths[i] + 2 - c.chars().count()));
                    }
                }
                line.trim_end().to_string()
            };
            let header: Vec<String> = parties.iter().map(|(n, _, _)| n.to_string()).collect();
            out.push(row("", &header, o));
            for (label, cells) in &rows {
                out.push(row(label, cells, o));
            }
        } else {
            // Too narrow for the side-by-side table: one block per party.
            for (i, (name, _, _)) in parties.iter().enumerate() {
                out.push(format!("  {}{name}{}", o.c(BOLD), o.c(RESET)));
                for (label, cells) in &rows {
                    out.extend(wrap(
                        &format!(
                            "    {}{label}{}{}",
                            o.c(CYAN),
                            o.c(RESET),
                            indent(CRYPTO_LABEL.saturating_sub(label.len()))
                        ),
                        &indent(4 + CRYPTO_LABEL),
                        &cells[i],
                        w,
                    ));
                }
            }
        }

        // What the table cannot say: why a declared posture is capped, and an
        // unreadable level.
        for (name, _, p) in &parties {
            if let Some(declared) = p.declared_posture
                && declared != p.effective_posture
            {
                out.extend(wrap(
                    &format!("  {}", o.paint(YELLOW, name)),
                    "    ",
                    &format!(
                        "declares {declared} but publishes only {}: {}",
                        p.effective_posture,
                        p.posture_gaps.join("; ")
                    ),
                    w,
                ));
            }
            if let Some(e) = &p.level_declaration_error {
                out.extend(wrap(
                    &format!("  {}", o.paint(YELLOW, name)),
                    "    ",
                    &format!("keyAssurance unreadable: {e}"),
                    w,
                ));
            }
        }
        for (name, whose, p) in &parties {
            steps.extend(party_steps(name, whose, p));
        }
    }

    if !s.legs.is_empty() || s.client.is_some() {
        out.push(String::new());
    }
    if !s.legs.is_empty() {
        let names: Vec<&str> = s
            .legs
            .iter()
            .map(|l| match l.leg {
                "tsp-vta" => "TSP → VTA",
                "didcomm-vta" => "DIDComm → VTA",
                "didcomm-mediator" => "DIDComm → mediator",
                other => other,
            })
            .collect();
        let name_w = names.iter().map(|n| n.chars().count()).max().unwrap_or(0);
        for (i, (l, name)) in s.legs.iter().zip(&names).enumerate() {
            let label = if i == 0 {
                o.label("This run", CRYPTO_LABEL)
            } else {
                indent(2 + CRYPTO_LABEL)
            };
            let prot = l.protection.as_str();
            let painted = match l.protection {
                Protection::Hybrid => o.paint(GREEN, prot),
                Protection::Refused => o.paint(RED, prot),
                Protection::Unknown => o.dim(prot),
                Protection::Classical => prot.to_string(),
            };
            let head = format!(
                "{label}{name}{}  {painted}{}  ",
                indent(name_w - name.chars().count()),
                indent(9 - prot.len())
            );
            // The short form, unless it is all there is to go on: a refused
            // leg (the reason carries the sender's error) or `--verbose`.
            let summary =
                if l.summary.is_empty() || o.full_dids || l.protection == Protection::Refused {
                    &l.reason
                } else {
                    &l.summary
                };
            let summary = format!("({summary})");
            if visible_len(&head) + 24 <= w {
                let hang = indent(visible_len(&head));
                out.extend(wrap(&head, &hang, &summary, w));
            } else {
                // Narrow: the reason goes under the leg, not in a sliver
                // beside it.
                out.push(head.trim_end().to_string());
                let under = indent(2 + CRYPTO_LABEL + 2);
                out.extend(wrap(&under, &under, &summary, w));
            }
        }
    }
    if let Some(c) = &s.client {
        let text = match (c.post_quantum, c.pq_hybrid_didcomm) {
            (true, true) => format!(
                "{} did:{}, Ed25519 + ML-DSA-65 proofs; DIDComm X25519 + ML-KEM-1024",
                o.paint(GREEN, "post-quantum"),
                c.did_method
            ),
            (true, false) => format!(
                "post-quantum did:{}, Ed25519 + ML-DSA-65 proofs; key agreement X25519 only",
                c.did_method
            ),
            (false, _) => format!("classical did:{}, Ed25519", c.did_method),
        };
        out.extend(wrap(
            &o.label("pnm identity", CRYPTO_LABEL),
            &indent(2 + CRYPTO_LABEL),
            &text,
            w,
        ));
        if !(c.post_quantum && c.pq_hybrid_didcomm) {
            steps.push(NextStep {
                what: if c.post_quantum {
                    "Re-mint pnm's identity with an ML-KEM-1024 key".to_string()
                } else {
                    "Give pnm a post-quantum identity (ML-DSA-65 + ML-KEM-1024)".to_string()
                },
                command: vec!["pnm auth upgrade-pq".to_string()],
                post_quantum: true,
            });
        }
    }
}

fn render_steps(out: &mut Vec<String>, steps: &[NextStep], o: &RenderOptions) {
    let w = o.line_width();
    let mut seen: Vec<&[String]> = Vec::new();
    let mut n = 0;
    for step in steps {
        if !step.command.is_empty() {
            if seen.contains(&step.command.as_slice()) {
                continue;
            }
            seen.push(&step.command);
        }
        n += 1;
        let head = format!("  {n}. ");
        let hang = indent(head.len());
        out.extend(wrap(&head, &hang, &step.what, w));
        if step.command.is_empty() {
            continue;
        }
        let cmd_indent = indent(head.len() + 2);
        let one_line = format!("{cmd_indent}{}", step.command.join(" "));
        if visible_len(&one_line) <= o.width {
            out.push(one_line);
        } else {
            // A `\` continuation keeps the command runnable as pasted.
            let last = step.command.len() - 1;
            for (i, seg) in step.command.iter().enumerate() {
                let pre = if i == 0 {
                    cmd_indent.clone()
                } else {
                    indent(head.len() + 4)
                };
                let post = if i < last { " \\" } else { "" };
                out.push(format!("{pre}{seg}{post}"));
            }
        }
    }
}

/// A failed check's name for an operator, and the fix when there is one.
fn describe_failure(section: &str, name: &str) -> (&'static str, Option<String>) {
    let resolver = "Check that the DID is published and that the resolver is reachable \
                    (`resolver_url` in ~/.config/pnm/config.toml, or PNM_RESOLVER_URL)";
    match (section, name) {
        ("vta", "resolution") => ("VTA DID resolution", Some(resolver.to_string())),
        ("vta", "service") => (
            "VTA REST service",
            Some(vta_cli_common::render::network_hint("pnm")),
        ),
        ("authentication", "token") => (
            "REST authentication",
            Some(vta_cli_common::render::reauth_hint("pnm")),
        ),
        ("mediator", "resolution") => ("Mediator DID resolution", Some(resolver.to_string())),
        ("mediator", "trust-ping") => (
            "Mediator trust-ping",
            Some("Check that the mediator the VTA's DID document names is running".to_string()),
        ),
        ("mediator", "setup") => ("DIDComm session with the mediator", None),
        ("mediator", "vta-did") => ("Mediator lookup from the VTA's DID", None),
        ("vta-didcomm", "trust-ping") => (
            "VTA trust-ping over DIDComm",
            Some(
                "The mediator answered, so the VTA did not: check that it is running and \
                 connected to its mediator"
                    .to_string(),
            ),
        ),
        ("vta-tsp", "ping") => (
            "VTA ping over TSP",
            Some(
                "Run `pnm health --fresh` to test a cold TSP send from a throwaway DID".to_string(),
            ),
        ),
        ("vta-tsp", "setup") => ("TSP session with the mediator", None),
        ("vta-tsp", "cold-send") => ("TSP cold send", None),
        _ => ("check", None),
    }
}

fn render_failures(out: &mut Vec<String>, failures: &[FailedCheck], o: &RenderOptions) {
    let w = o.line_width();
    for f in failures {
        let (what, fix) = describe_failure(f.section, f.name);
        let what = if what == "check" {
            format!("{} {}", f.section, f.name)
        } else {
            what.to_string()
        };
        let detail = f.detail.as_deref().unwrap_or("timed out");
        out.extend(wrap(
            &format!("  {} {what}: ", o.fail()),
            "      ",
            detail,
            w,
        ));
        if let Some(fix) = fix {
            out.extend(wrap("    → ", "      ", &o.dim(&fix), w));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::health_crypto::{ClientCrypto, Leg, PqOffer};

    const VTA_DID: &str =
        "did:webvh:QmcAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdeFHJgA:webvh.storm.ws:glenn-vta";
    const MEDIATOR_DID: &str =
        "did:webvh:QmR5zYxWvUtSrQpOnMlKjIhGfEdCbA9876543210zyxwD2mKA:webvh.storm.ws:mediator";

    fn opts(width: usize) -> RenderOptions {
        RenderOptions {
            width,
            full_dids: false,
            color: false,
        }
    }

    fn party(
        did: &str,
        posture: CryptoPosture,
        declared: Option<CryptoPosture>,
        ka: &[&str],
        signing: &[&str],
        pq: PqOffer,
    ) -> PartyCrypto {
        PartyCrypto {
            did: did.to_string(),
            key_assurance_level: Some(2),
            level_declaration_error: None,
            key_roles: true,
            declared_posture: declared,
            effective_posture: posture,
            key_agreement: ka.iter().map(|s| s.to_string()).collect(),
            signing: signing.iter().map(|s| s.to_string()).collect(),
            pq,
            posture_gaps: Vec::new(),
            verdict: "unused by the human rendering".to_string(),
            upgrade_command_available: true,
        }
    }

    fn leg(name: &'static str, summary: &str) -> Leg {
        Leg {
            leg: name,
            protection: Protection::Classical,
            reason: "the long reason, kept for --json".to_string(),
            summary: summary.to_string(),
        }
    }

    /// The approved example: a level-2 VTA in TSP + DIDComm mode, every check
    /// passing.
    fn example() -> HealthView {
        HealthView {
            vta: VtaView {
                has_session: true,
                did: Some(VTA_DID.to_string()),
                resolution: Some(Ok("webvh".to_string())),
                claims: vec!["https://webvh.storm.ws/@glenn-vta".to_string()],
                transport: "TSP + DIDComm".to_string(),
                advertises_tsp: Some(true),
                advertises_messaging: true,
                rest_url: None,
                auth: None,
                reach_tsp: Some(Probe::Ok(Some("94ms".to_string()))),
                reach_didcomm: Some(Probe::Ok(Some("72ms".to_string()))),
                reach_rest: None,
                probe_did: None,
                deployment: Some(DeploymentView::Report {
                    health: Ok(HealthFlags {
                        sealed: false,
                        storage_encrypted: true,
                        tsp_enabled: true,
                        tee: None,
                    }),
                    restore: RestoreView::Status {
                        version: "0.110.0".to_string(),
                        restore: None,
                    },
                }),
            },
            mediator: MediatorView::Found {
                did: MEDIATOR_DID.to_string(),
                via_status_endpoint: false,
                resolution: Some(Ok("webvh".to_string())),
                pong: Probe::Ok(Some("70ms".to_string())),
            },
            mediator_notes: Vec::new(),
            crypto: CryptoSummary {
                vta: Some(party(
                    VTA_DID,
                    CryptoPosture::Classical,
                    None,
                    &["X25519"],
                    &["Ed25519", "ML-DSA-44"],
                    PqOffer {
                        didcomm: false,
                        tsp: false,
                        signing: false,
                        attestation: true,
                    },
                )),
                mediator: Some(party(
                    MEDIATOR_DID,
                    CryptoPosture::Hybrid,
                    Some(CryptoPosture::Hybrid),
                    &["X25519", "ML-KEM-1024", "MLKEM768-X25519"],
                    &["Ed25519", "ML-DSA-65", "ML-DSA-44"],
                    PqOffer {
                        didcomm: true,
                        tsp: true,
                        signing: true,
                        attestation: true,
                    },
                )),
                legs: vec![
                    leg("didcomm-mediator", "your pnm identity has no ML-KEM key"),
                    leg("didcomm-vta", "VTA publishes no hybrid DIDComm key"),
                    leg("tsp-vta", "VTA's TSP key is X25519"),
                ],
                client: Some(ClientCrypto {
                    did_method: "key".to_string(),
                    post_quantum: false,
                    pq_hybrid_didcomm: false,
                    verdict: "unused".to_string(),
                }),
            },
            failures: Vec::new(),
            no_checks: false,
        }
    }

    fn text(view: &HealthView, o: &RenderOptions) -> String {
        render(view, o).join("\n")
    }

    #[test]
    fn the_all_pass_example_renders_as_approved() {
        let got = text(&example(), &opts(120));
        let want = "
── VTA ─────────────────────────────────────────────────────────────────────────────────────────────
  DID        did:webvh:QmcA…FHJgA:webvh.storm.ws:glenn-vta
             ✓ resolves (webvh)   claims (unverified): https://webvh.storm.ws/@glenn-vta
  Transport  TSP + DIDComm (messaging only, no REST)
  Reach      ✓ TSP 94ms   ✓ DIDComm 72ms
  Build      0.110.0 · storage encrypted at rest · not sealed · not restored

── Mediator ────────────────────────────────────────────────────────────────────────────────────────
  DID        did:webvh:QmR5…D2mKA:webvh.storm.ws:mediator
             ✓ resolves (webvh)   ✓ pong 70ms

── Crypto ──────────────────────────────────────────────────────────────────────────────────────────
                 VTA                     Mediator
  Level          2 (key roles)           2 (key roles)
  Posture        classical (undeclared)  hybrid
  Key agreement  X25519                  X25519, ML-KEM-1024, MLKEM768-X25519
  Signing        Ed25519, ML-DSA-44      Ed25519, ML-DSA-65, ML-DSA-44
  PQ offered     attestation             TSP, DIDComm, signing, attestation

  This run       DIDComm → mediator  classical  (your pnm identity has no ML-KEM key)
                 DIDComm → VTA       classical  (VTA publishes no hybrid DIDComm key)
                 TSP → VTA           classical  (VTA's TSP key is X25519)
  pnm identity   classical did:key, Ed25519

── To go post-quantum ──────────────────────────────────────────────────────────────────────────────
  1. Declare the VTA's posture hybrid
       pnm did-mgmt dids posture hybrid \\
         --did did:webvh:QmcAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdeFHJgA:webvh.storm.ws:glenn-vta
  2. Give pnm a post-quantum identity (ML-DSA-65 + ML-KEM-1024)
       pnm auth upgrade-pq";
        assert_eq!(got, want, "\n{got}");
        for line in got.lines() {
            assert!(line.chars().count() <= 120, "wraps at 120: {line}");
        }
        // Nothing the old output repeated.
        for gone in [
            "Checks",
            "PQC:",
            "Legs used",
            "Authentication",
            "Trust-ping",
        ] {
            assert!(!got.contains(gone), "{gone} is back:\n{got}");
        }
    }

    #[test]
    fn verbose_shows_full_dids_and_the_command_fits_on_one_line_when_it_can() {
        let o = RenderOptions {
            full_dids: true,
            ..opts(200)
        };
        let got = text(&example(), &o);
        assert!(got.contains(&format!("  DID        {VTA_DID}\n")), "{got}");
        assert!(
            got.contains(&format!("  DID        {MEDIATOR_DID}\n")),
            "{got}"
        );
        // 200 columns: the posture command is one line, still with the full DID.
        assert!(
            got.contains(&format!(
                "       pnm did-mgmt dids posture hybrid --did {VTA_DID}\n"
            )),
            "{got}"
        );
    }

    #[test]
    fn failures_show_a_cross_in_reach_and_a_list_with_fixes() {
        let mut v = example();
        v.vta.reach_tsp = Some(Probe::Failed("timed out".to_string()));
        v.vta.reach_didcomm = Some(Probe::Failed("failed".to_string()));
        v.failures = vec![
            FailedCheck {
                section: "vta-didcomm",
                name: "trust-ping",
                detail: Some("problem report: no route".to_string()),
            },
            FailedCheck {
                section: "vta-tsp",
                name: "ping",
                detail: None,
            },
        ];
        let got = text(&v, &opts(120));
        assert!(
            got.contains("  Reach      ✗ TSP (timed out)   ✗ DIDComm (failed)\n"),
            "{got}"
        );
        let tail = got.split("── Failed ").nth(1).expect("a Failed section");
        let tail = tail.split_once('\n').expect("the rule, then the list").1;
        let want = "  ✗ VTA trust-ping over DIDComm: problem report: no route
    → The mediator answered, so the VTA did not: check that it is running and connected to its
      mediator
  ✗ VTA ping over TSP: timed out
    → Run `pnm health --fresh` to test a cold TSP send from a throwaway DID";
        assert_eq!(tail, want, "\n{got}");
        // The failure list is the last section.
        assert!(got.ends_with("throwaway DID"), "{got}");
    }

    #[test]
    fn a_failed_didcomm_session_shows_on_the_mediator_line() {
        let mut v = example();
        v.mediator = MediatorView::Found {
            did: MEDIATOR_DID.to_string(),
            via_status_endpoint: false,
            resolution: Some(Err("not found".to_string())),
            pong: Probe::Failed("DIDComm setup timed out".to_string()),
        };
        let got = text(&v, &opts(120));
        assert!(
            got.contains(
                "             ✗ resolution failed: not found   ✗ DIDComm setup timed out\n"
            ),
            "{got}"
        );
    }

    #[test]
    fn a_rest_vta_shows_its_url_authentication_and_service() {
        let mut v = example();
        v.vta.transport = "DIDComm + REST".to_string();
        v.vta.advertises_tsp = Some(false);
        v.vta.rest_url = Some(("https://vta.example.com".to_string(), false));
        v.vta.auth = Some(AuthView::Session {
            client_did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
            token: Some(Ok(Some(3599))),
        });
        v.vta.reach_tsp = None;
        v.vta.reach_rest = Some(Probe::Ok(Some("v0.110.0".to_string())));
        v.crypto.legs.truncate(2);
        let got = text(&v, &opts(120));
        let want = "
── VTA ─────────────────────────────────────────────────────────────────────────────────────────────
  DID        did:webvh:QmcA…FHJgA:webvh.storm.ws:glenn-vta
             ✓ resolves (webvh)   claims (unverified): https://webvh.storm.ws/@glenn-vta
  Transport  DIDComm + REST · TSP enabled on the VTA but not advertised
  URL        https://vta.example.com (from DID)
  Auth       did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK
             ✓ token valid (expires in 3599s)
  Reach      ✓ DIDComm 72ms   ✓ REST v0.110.0
  Build      0.110.0 · storage encrypted at rest · not sealed · not restored
";
        assert!(got.starts_with(want), "\n{got}");
    }

    #[test]
    fn a_narrow_terminal_abbreviates_stacks_the_table_and_wraps() {
        let got = text(&example(), &opts(60));
        for line in got.lines() {
            // The posture command's `--did` line is the one thing never
            // broken: it must stay runnable.
            if line.trim_start().starts_with("--did ") {
                continue;
            }
            assert!(line.chars().count() <= 60, "over 60 columns: {line}");
        }
        assert!(got.contains("── VTA ────"), "{got}");
        assert!(
            got.lines()
                .any(|l| l.chars().count() == 60 && l.starts_with("── VTA")),
            "the rule spans the terminal:\n{got}"
        );
        assert!(
            got.contains("  VTA\n    Level          2 (key roles)"),
            "{got}"
        );
        assert!(got.contains("  Mediator\n"), "{got}");
        assert!(
            got.contains("    Key agreement  X25519, ML-KEM-1024, MLKEM768-X25519"),
            "{got}"
        );
        assert!(
            got.contains(
                "  This run       DIDComm → mediator  classical\n                   (your pnm identity has no ML-KEM key)\n"
            ),
            "{got}"
        );
        // The VTA line wraps its claim onto its own continuation.
        assert!(
            got.contains(
                "             ✓ resolves (webvh)\n             claims (unverified):\n               https://webvh.storm.ws/@glenn-vta\n"
            ),
            "{got}"
        );
        assert!(got.contains(&format!("--did {VTA_DID}")), "{got}");
    }

    #[test]
    fn short_dids_are_left_alone_and_long_ones_keep_their_host() {
        let o = opts(120);
        assert_eq!(
            display_did("did:web:example.com", &o),
            "did:web:example.com"
        );
        assert_eq!(
            display_did(VTA_DID, &o),
            "did:webvh:QmcA…FHJgA:webvh.storm.ws:glenn-vta"
        );
        assert_eq!(
            display_did(
                "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                &opts(60)
            ),
            "did:key:z6Mk…a2doK"
        );
    }

    #[test]
    fn a_single_key_vta_is_upgraded_before_its_posture_is_declared() {
        let mut v = example();
        if let Some(p) = v.crypto.vta.as_mut() {
            p.key_assurance_level = Some(1);
            p.key_roles = false;
        }
        let got = text(&v, &opts(200));
        let steps = got.split("── To go post-quantum").nth(1).unwrap();
        let upgrade = steps.find("dids upgrade --did").expect(&got);
        let posture = steps.find("dids posture hybrid --did").expect(&got);
        assert!(upgrade < posture, "{got}");
    }

    #[test]
    fn a_detached_did_after_restore_makes_the_steps_next_steps() {
        let mut v = example();
        v.vta.deployment = Some(DeploymentView::Report {
            health: Ok(HealthFlags {
                sealed: true,
                storage_encrypted: true,
                tsp_enabled: true,
                tee: Some(TeeView {
                    kind: "nitro".to_string(),
                    detected: true,
                    platform_version: None,
                }),
            }),
            restore: RestoreView::Status {
                version: "0.110.0".to_string(),
                restore: Some(Box::new(RestoreRecord {
                    applied_at: "2026-12-01T00:00:00Z".to_string(),
                    staged_by: "did:key:z6Mkadmin".to_string(),
                    source_did: None,
                    source_environment: "plain".to_string(),
                    target_environment: "tee".to_string(),
                    internal_keys_lost: vec!["jwt".to_string()],
                    hosted_dids_detached: vec!["did:webvh:Qm1:example.com".to_string()],
                })),
            },
        });
        let got = text(&v, &opts(120));
        assert!(
            got.contains(
                "  Build      0.110.0 · storage encrypted at rest · sealed · TEE nitro detected · restored\n"
            ),
            "{got}"
        );
        assert!(got.contains("── Next steps "), "{got}");
        assert!(
            got.contains(
                "pnm did-mgmt dids register --did did:webvh:Qm1:example.com --server <server-id>"
            ),
            "{got}"
        );
    }

    #[test]
    fn no_checks_says_so_instead_of_a_failure_list() {
        let v = HealthView {
            vta: VtaView {
                transport: "(pending DID setup)".to_string(),
                ..VtaView::default()
            },
            mediator: MediatorView::NoSession,
            mediator_notes: Vec::new(),
            crypto: CryptoSummary::default(),
            failures: Vec::new(),
            no_checks: true,
        };
        let got = text(&v, &opts(80));
        assert!(got.contains("  Transport  (pending DID setup)"), "{got}");
        assert!(got.contains("  (no session)"), "{got}");
        assert!(
            got.ends_with("no checks ran — is a VTA configured? (`pnm vta list`)"),
            "{got}"
        );
    }

    #[test]
    fn colour_codes_do_not_count_toward_alignment() {
        let o = RenderOptions {
            color: true,
            ..opts(120)
        };
        let coloured = render(&example(), &o);
        let plain = render(&example(), &opts(120));
        assert_eq!(coloured.len(), plain.len());
        for (c, p) in coloured.iter().zip(&plain) {
            assert_eq!(visible_len(c), p.chars().count(), "{c:?} vs {p:?}");
        }
    }

    #[test]
    fn a_refused_leg_and_verbose_show_the_full_reason() {
        let mut v = example();
        v.crypto.legs[2] = Leg {
            leg: "tsp-vta",
            protection: Protection::Refused,
            reason: "signature scheme refused: pnm's TSP sender signs Ed25519 only (…)".to_string(),
            summary: "short".to_string(),
        };
        let got = text(&v, &opts(200));
        assert!(
            got.contains(
                "TSP → VTA           refused    (signature scheme refused: pnm's TSP sender signs"
            ),
            "{got}"
        );
        assert!(!got.contains("(short)"), "{got}");

        // --verbose: every leg's full reason.
        let o = RenderOptions {
            full_dids: true,
            ..opts(200)
        };
        let got = text(&example(), &o);
        assert!(
            got.contains("DIDComm → mediator  classical  (the long reason, kept for --json)"),
            "{got}"
        );
    }

    #[test]
    fn unread_services_are_not_compared_with_the_vtas_tsp_flag() {
        // An unresolved DID (say, with --url): the document's services were
        // never read, so "not advertised" would be a guess.
        let mut v = example();
        v.vta.advertises_tsp = None;
        v.vta.advertises_messaging = false;
        v.vta.transport = "unknown (could not enumerate services)".to_string();
        let got = text(&v, &opts(120));
        assert!(!got.contains("not advertised"), "{got}");
        assert!(
            got.contains("  Transport  unknown (could not enumerate services)\n"),
            "{got}"
        );
        // Read and absent, it is reported.
        v.vta.advertises_tsp = Some(false);
        let got = text(&v, &opts(120));
        assert!(
            got.contains("TSP enabled on the VTA but not advertised"),
            "{got}"
        );
    }

    #[test]
    fn a_tsp_probe_not_compiled_in_says_so() {
        let mut v = example();
        v.vta.reach_tsp = Some(Probe::Skipped(
            "rebuild pnm with `--features tsp`".to_string(),
        ));
        let got = text(&v, &opts(120));
        assert!(
            got.contains(
                "  Reach      – TSP not probed (rebuild pnm with `--features tsp`)   ✓ DIDComm 72ms\n"
            ),
            "{got}"
        );
    }

    #[test]
    fn a_vta_did_the_mediator_lookup_could_not_read_is_reported() {
        let mut v = example();
        v.mediator = MediatorView::VtaDidError("no DIDCommMessaging service".to_string());
        let got = text(&v, &opts(120));
        assert!(
            got.contains("── Mediator ───")
                && got.contains(
                    "  DID        ✗ could not resolve VTA DID: no DIDCommMessaging service\n"
                ),
            "{got}"
        );
    }

    #[test]
    fn a_vta_that_could_not_be_reached_for_its_report_says_why() {
        let mut v = example();
        v.vta.deployment = Some(DeploymentView::CouldNotConnect(
            "connection refused".to_string(),
        ));
        let got = text(&v, &opts(120));
        assert!(
            got.contains("  Build      (could not connect: connection refused)\n"),
            "{got}"
        );
        // A report whose health half failed labels its first note with Build.
        v.vta.deployment = Some(DeploymentView::Report {
            health: Err("unsupported".to_string()),
            restore: RestoreView::Error("forbidden".to_string()),
        });
        let got = text(&v, &opts(120));
        assert!(
            got.contains(
                "  Build      ✗ restore status: forbidden\n             ✗ health details: unsupported\n"
            ),
            "{got}"
        );
    }

    #[test]
    fn no_token_line_when_no_token_check_was_recorded() {
        let mut v = example();
        v.vta.rest_url = Some(("https://vta.example.com".to_string(), true));
        v.vta.auth = Some(AuthView::Session {
            client_did: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
            token: None,
        });
        let got = text(&v, &opts(120));
        assert!(!got.contains("token"), "{got}");
        assert!(
            got.contains("  URL        https://vta.example.com (--url override)\n"),
            "{got}"
        );
    }
}
