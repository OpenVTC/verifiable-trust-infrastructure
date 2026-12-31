//! `cnm actions {list,show,cancel,watch}` — the community's administrator
//! action list (`docs/05-design-notes/vtc-action-list.md`), and its live
//! channel (`actions_watch`).
//!
//! An operation that needs other administrators' approval is parked by the VTC
//! as an action and completes itself on the approval that reaches its
//! threshold (VTI-APV-017). `cnm actions list` shows what waits for you, what
//! you asked for, and what closed; `cnm consent approve --action <id>` decides
//! one. Every summary is re-derived from the payload that will run before it
//! is shown (`vtc_client::actions::verify_action`).

use std::io::IsTerminal;

use clap::Subcommand;
use serde_json::Value;
use vta_cli_common::render::{BOLD, DIM, GREEN, RED, RESET, YELLOW, bin_name, shown, shown_json};
use vta_cli_common::tell;
use vta_sdk::session::TransportChoice;
use vtc_client::actions::VerifiedAction;

use crate::action_payload;
use crate::vtc::{self, VtcTarget};

type CliResult<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum ActionsCommands {
    /// List actions: those waiting for your approval (the default), those you
    /// asked for, history, or all you may see.
    List {
        #[arg(long, value_enum, default_value = "waiting")]
        view: ListView,
    },
    /// Show one action, its summary re-derived from what will run.
    Show { action_id: String },
    /// Withdraw an open action you asked for.
    Cancel {
        action_id: String,
        /// A note shown to the approvers and kept in the audit record.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Stay connected and print a line whenever something you administer
    /// changes — which topic, and for actions, acknowledgements and join
    /// requests your count. Never what changed: read the topic for that.
    /// HTTPS only (`vtc/admin/events/subscribe/0.6`); Ctrl-C to stop.
    Watch {
        /// Topics to watch (repeatable). Default: every topic you may read.
        #[arg(long = "topic", value_enum)]
        topics: Vec<crate::actions_watch::WatchTopic>,
        /// One JSON object per line instead of text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum ListView {
    Waiting,
    Requested,
    History,
    All,
}

impl ListView {
    fn wire(self) -> &'static str {
        match self {
            Self::Waiting => "waitingForMe",
            Self::Requested => "requestedByMe",
            Self::History => "history",
            Self::All => "all",
        }
    }
}

pub async fn run(
    command: ActionsCommands,
    keyring_key: &str,
    target: &VtcTarget,
    transport: TransportChoice,
) -> CliResult<()> {
    // The live channel is a streamed HTTPS response, signed per subscribe: it
    // needs no authenticated session, and no other transport can carry it.
    if let ActionsCommands::Watch { topics, json } = &command {
        return crate::actions_watch::watch(keyring_key, target, topics, *json).await;
    }
    let vtc = vtc::connect_for_tasks(keyring_key, target, transport).await?;
    let result = async {
        match command {
            ActionsCommands::List { view } => {
                let mut cursor: Option<String> = None;
                let mut first = true;
                // JSON under --json or off a terminal (#2588): every page's
                // actions in one array, with the first page's counts and ext.
                let json = vta_cli_common::render::is_json_output();
                let mut all: Vec<Value> = Vec::new();
                let mut head: Option<Value> = None;
                loop {
                    let page = vtc
                        .client
                        .list_actions(view.wire(), cursor.as_deref())
                        .await?;
                    if json {
                        all.extend(page["actions"].as_array().cloned().unwrap_or_default());
                        if head.is_none() {
                            head = Some(serde_json::json!({
                                "counts": page["counts"],
                                "ext": page["ext"],
                            }));
                        }
                        match page["nextCursor"].as_str() {
                            Some(next) => {
                                cursor = Some(next.to_string());
                                continue;
                            }
                            None => break,
                        }
                    }
                    if first {
                        // VTI-APV-022 item 3: the mode is reported wherever
                        // an administrator reads the action list.
                        if page["ext"]["org.openvtc"]["singleAdminMode"] == true {
                            println!("{}", single_admin_notice());
                        }
                        println!(
                            "{BOLD}{} waiting for you{RESET}, {} requested by you",
                            page["counts"]["waitingForMe"], page["counts"]["requestedByMe"]
                        );
                        first = false;
                    }
                    for action in page["actions"].as_array().into_iter().flatten() {
                        print_line(action);
                    }
                    match page["nextCursor"].as_str() {
                        Some(next) => cursor = Some(next.to_string()),
                        None => break,
                    }
                }
                if json {
                    let mut out = head.unwrap_or_else(|| serde_json::json!({}));
                    out["actions"] = Value::Array(all);
                    vta_cli_common::render::print_json(&out)?;
                }
                Ok(())
            }
            ActionsCommands::Show { action_id } => {
                let raw = vtc.client.show_action(&action_id).await?;
                let json = vta_cli_common::render::is_json_output();
                // An action this program cannot describe is still shown, by
                // its payload; that it cannot be described is the error.
                if let Some(unknown) = vtc_client::actions::unknown_template(&raw) {
                    if json {
                        vta_cli_common::render::print_json(&raw)?;
                    } else {
                        action_payload::print_undescribed(&raw);
                    }
                    return Err(unknown.into());
                }
                // Verified either way: the summary is re-derived from the
                // payload, and JSON output is no excuse to skip that.
                let verified = verified(raw.clone())?;
                if json {
                    vta_cli_common::render::print_json(&raw)?;
                } else {
                    render(&verified);
                    action_payload::print(&verified.action);
                }
                Ok(())
            }
            ActionsCommands::Cancel { action_id, reason } => {
                let action = vtc
                    .client
                    .cancel_action(&action_id, reason.as_deref())
                    .await?;
                println!(
                    "{GREEN}✓ withdrawn{RESET} — {} is {}",
                    action_id, action["status"]
                );
                Ok(())
            }
            ActionsCommands::Watch { .. } => unreachable!("handled before connecting"),
        }
    }
    .await;
    vtc.client.shutdown().await;
    result
}

/// The one-line notice for a community in single-administrator mode
/// (VTI-APV-022).
pub fn single_admin_notice() -> String {
    format!(
        "{YELLOW}! SINGLE ADMIN MODE — approvals are by your own step-up; another \
         administrator's consent is not required (VTI-APV-022){RESET}"
    )
}

/// Whether `action` ran on single-administrator mode's waiver rather than other
/// administrators' consent (VTI-APV-022).
fn consent_waived(action: &Value) -> bool {
    action["ext"]["org.openvtc"]["consentWaived"].is_object()
}

fn print_line(action: &Value) {
    let title = vtc_client::actions::verify_action(action)
        .map(|v| shown(&v.title))
        .unwrap_or_else(|e| format!("{RED}summary refused: {}{RESET}", shown(&e)));
    let action = &shown_json(action);
    let s = |k: &str| action[k].as_str().unwrap_or("?").to_string();
    if consent_waived(action) {
        tell!(
            "  {}  {}  {title}  {DIM}{} · {YELLOW}consent waived (single-administrator mode){RESET}",
            s("actionId"),
            s("status"),
            s("requester"),
        );
        return;
    }
    let progress = match (action["landsAt"].as_str(), action["category"].as_str()) {
        // A cooling-off waits on time, not on decisions (VTI-APV-019).
        (Some(lands), _) => format!("cooling off · {}", lands_in(lands, affinidi_time::now())),
        (None, Some("acknowledge")) => format!(
            "{} acknowledged",
            action["approvals"].as_array().map(Vec::len).unwrap_or(0)
        ),
        _ => format!(
            "{} of {} · expires {}",
            action["approvals"].as_array().map(Vec::len).unwrap_or(0),
            action["threshold"],
            s("expiresAt"),
        ),
    };
    tell!(
        "  {}  {}  {title}  {DIM}{} · {progress}{RESET}",
        s("actionId"),
        s("status"),
        s("requester"),
    );
}

/// "lands in 2 d 4 h", from `now` until a cooling-off's `landsAt` — or
/// "landing now" once it is due (the VTC lands it on its next sweep).
pub fn lands_in(lands_at: &str, now: std::time::SystemTime) -> String {
    let Ok(at) = affinidi_time::parse_rfc3339(lands_at) else {
        return format!("lands at {lands_at}");
    };
    // Whole seconds toward zero; a `landsAt` at or before `now` is due.
    let secs = at
        .duration_since(now)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    if secs <= 0 {
        return "landing now".into();
    }
    let minutes = secs / 60;
    let (days, hours, mins) = (minutes / 1440, (minutes % 1440) / 60, minutes % 60);
    if days > 0 {
        if hours > 0 {
            format!("lands in {days} d {hours} h")
        } else {
            format!("lands in {days} d")
        }
    } else if hours > 0 {
        if mins > 0 {
            format!("lands in {hours} h {mins} m")
        } else {
            format!("lands in {hours} h")
        }
    } else {
        format!("lands in {} m", mins.max(1))
    }
}

/// `action`, its summary re-derived from its payload — or refused. One that
/// this program cannot describe is refused too, once its payload is shown.
pub fn verified(action: Value) -> CliResult<VerifiedAction> {
    if let Some(unknown) = vtc_client::actions::unknown_template(&action) {
        action_payload::print_undescribed(&action);
        return Err(format!("{unknown}. Nothing was decided.").into());
    }
    vtc_client::actions::verify_action(&action).map_err(|e| {
        format!(
            "{RED}refusing this action{RESET}: {e}. What it says is not what would run; do \
             not approve it."
        )
        .into()
    })
}

/// The six-hex-digit code an action's digest gives — the same on the
/// requester's screen, the console's card, and here.
pub fn match_code(v: &VerifiedAction) -> Option<String> {
    vta_sdk::task_consent::match_code(v.action["payloadDigest"].as_str()?).ok()
}

pub fn render(v: &VerifiedAction) {
    // The requester chose what is in it, and this screen is what an administrator approves on:
    // no value may add a line, repaint one or hide one.
    let a = &shown_json(&v.action);
    tell!();
    tell!("  {BOLD}{}{RESET}", shown(&v.title));
    if let Some(effect) = &v.effect {
        tell!("  {YELLOW}! {}{RESET}", shown(effect));
    }
    for (name, value) in &v.fields {
        tell!(
            "  {DIM}{}:{RESET} {}",
            shown(name),
            shown(&value.to_string())
        );
    }
    tell!(
        "  {DIM}action:   {RESET} {}",
        a["actionId"].as_str().unwrap_or("?")
    );
    tell!(
        "  {DIM}task:     {RESET} {}",
        a["typeUri"].as_str().unwrap_or("?")
    );
    tell!(
        "  {DIM}requester:{RESET} {}",
        a["requester"].as_str().unwrap_or("?")
    );
    tell!(
        "  {DIM}status:   {RESET} {}{}",
        a["status"].as_str().unwrap_or("?"),
        a["closedReason"]
            .as_str()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default()
    );
    if let Some(lands) = a["landsAt"].as_str() {
        // VTI-APV-019: nobody approves it; it lands by itself unless its
        // requester cancels it first.
        tell!(
            "  {DIM}cooling-off:{RESET} {} ({lands}) unless {} cancels it",
            lands_in(lands, affinidi_time::now()),
            a["requester"].as_str().unwrap_or("its requester")
        );
        if a["status"] == "open" {
            // §8.2: the subject is suspended until it lands or is cancelled.
            tell!(
                "  {YELLOW}! {} is suspended until then: their entry authorizes nothing, and \
                 cancelling restores it{RESET}",
                a["ext"]["org.openvtc"]["subjectSuspended"]["subject"]
                    .as_str()
                    .unwrap_or("the subject")
            );
        }
        if a["callerRole"] == "subject" {
            tell!(
                "  {RED}! this reduces your own authority; you cannot approve or block it{RESET}"
            );
        }
    } else {
        tell!(
            "  {DIM}approvals:{RESET} {} of {}",
            a["approvals"].as_array().map(Vec::len).unwrap_or(0),
            a["threshold"]
        );
    }
    if let Some(n) = a["requesterOpenActions"].as_u64() {
        tell!("  {DIM}requester has {n} open action(s){RESET}");
    }
    if consent_waived(a) {
        tell!(
            "  {YELLOW}! consent waived — single-administrator mode (VTI-APV-022): every \
             administrator is one person, so the requester's passkey gesture authorized it{RESET}"
        );
    }
    if let Some(by) = a["ext"]["org.openvtc"]["landedNow"]["by"].as_str() {
        tell!(
            "  {YELLOW}! landed now by {by}, without waiting out the cooling-off — \
             single-administrator mode (vtc-action-list.md §8.5){RESET}"
        );
    }
    if a["ext"]["org.openvtc"]["burst"] == true {
        tell!(
            "  {RED}! this requester raised {} actions in the last 10 minutes{RESET}",
            a["ext"]["org.openvtc"]["requesterRecentActions"]
        );
    }
    if let Some(m) = a["ext"]["org.openvtc"]["closedMessage"].as_str() {
        tell!("  {DIM}closed:   {RESET} {m}");
    }
    if let Some(at) = a["ext"]["org.openvtc"]["waitingOn"]["nextAttemptAt"].as_str() {
        tell!("  {DIM}waiting:  {RESET} {}", waits_for_ballot_box(at));
    }
    if let Some(e) = a["expiresAt"].as_str() {
        tell!("  {DIM}expires:  {RESET} {e}");
    }
    if let Some(code) = match_code(v) {
        tell!();
        tell!("      {BOLD}code: {code}{RESET}");
    }
    tell!();
}

/// Approval proceeds only on a code the operator compared.
pub fn confirm_match_code(v: &VerifiedAction, given: Option<&str>) -> CliResult<()> {
    let expected = match_code(v).ok_or("the action carries no digest to compare")?;
    let typed = match given {
        Some(code) => code.to_string(),
        None if std::io::stderr().is_terminal() => dialoguer::Input::<String>::new()
            .with_prompt("Type the code shown beside this action on the requester's screen")
            .interact_text()?,
        None => {
            return Err(
                "approving needs the action's match code: pass `--match-code <code>` after \
                 comparing it with the code above"
                    .into(),
            );
        }
    };
    if !typed.trim().eq_ignore_ascii_case(&expected) {
        return Err(format!(
            "{RED}the code does not match{RESET} — nothing was approved. Deny it with `{} \
             consent deny --action <id>` if you do not recognise it.",
            bin_name()
        )
        .into());
    }
    Ok(())
}

/// What an approved election that could not be created yet waits for.
fn waits_for_ballot_box(next_attempt_at: &str) -> String {
    format!(
        "the election is not created yet: its ballot box did not answer, or a backup is being \
         restored; the community tries again by itself at {next_attempt_at}"
    )
}

pub fn report_decision(r: &vtc_client::actions::decision_v0_2::Response) {
    use vtc_client::actions::decision_v0_2::ResponseStatus;
    let ext = r
        .ext
        .as_ref()
        .and_then(|e| serde_json::to_value(e).ok())
        .map(|e| shown_json(&e))
        .unwrap_or_default();
    match r.status {
        ResponseStatus::Granted if ext["org.openvtc"]["actionStatus"] == "failed" => tell!(
            "{YELLOW}✓ approved — but the operation was refused when it ran{RESET}: {}",
            ext["org.openvtc"]["closedMessage"]
                .as_str()
                .unwrap_or("see `cnm actions show`")
        ),
        ResponseStatus::Granted if ext["org.openvtc"]["actionStatus"] == "waiting" => tell!(
            "{GREEN}✓ approved{RESET} — {}.",
            waits_for_ballot_box(
                ext["org.openvtc"]["waitingOn"]["nextAttemptAt"]
                    .as_str()
                    .unwrap_or("the next attempt")
            )
        ),
        ResponseStatus::Granted => {
            tell!(
                "{GREEN}✓ approved{RESET} — that was the last approval needed; the operation ran."
            )
        }
        ResponseStatus::Pending => tell!(
            "{GREEN}✓ approval recorded{RESET} — {} of {} so far.",
            r.approvals.unwrap_or(0),
            r.needed
                .map(|n| n.get().to_string())
                .unwrap_or_else(|| "?".into()),
        ),
        ResponseStatus::Denied => {
            tell!("{YELLOW}✗ declined{RESET} — the action is closed for everyone.")
        }
        other => tell!("the VTC answered `{other}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An administrator approves on these two screens, and the requester chose the text in them:
    /// whichever value it is in, it adds no line and drives no terminal.
    #[test]
    fn an_action_is_shown_as_nothing_but_text() {
        let action = serde_json::json!({
            "actionId": "act-1", "typeUri": "https://trusttasks.org/spec/policy/upsert/0.3",
            "requester": "did:key:z6MkA", "status": "open", "closedReason": "r",
            "threshold": 2, "approvals": [], "expiresAt": "2026-12-29T00:00:00Z",
            "summary": { "title": "Replace the policy P", "effect": "E" },
            "ext": { "org.openvtc": {
                "closedMessage": "m",
                "waitingOn": { "nextAttemptAt": "2026-12-28T00:00:00Z" },
            } },
        });
        vta_cli_common::test_support::stays_in_its_place(&action, |a| {
            let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
            let v = VerifiedAction {
                title: text(&a["summary"]["title"]),
                effect: Some(text(&a["summary"]["effect"])),
                fields: vec![(text(&a["summary"]["title"]), a["summary"]["title"].clone())],
                action: a.clone(),
            };
            render(&v);
            print_line(a);
        });
    }

    fn at(s: &str) -> std::time::SystemTime {
        affinidi_time::parse_rfc3339(s).unwrap()
    }

    #[test]
    fn a_cooling_off_counts_down_to_its_landing() {
        let now = at("2026-10-03T09:00:00Z");
        assert_eq!(lands_in("2026-10-05T13:00:00Z", now), "lands in 2 d 4 h");
        assert_eq!(lands_in("2026-10-04T09:00:00Z", now), "lands in 1 d");
        assert_eq!(lands_in("2026-10-03T11:30:00Z", now), "lands in 2 h 30 m");
        assert_eq!(lands_in("2026-10-03T09:00:20Z", now), "lands in 1 m");
        assert_eq!(lands_in("2026-10-03T08:00:00Z", now), "landing now");
        assert_eq!(lands_in("2026-10-03T09:00:00.5Z", now), "landing now");
        assert_eq!(lands_in("2026-10-03T11:30:00+02:00", now), "lands in 30 m");
        assert_eq!(lands_in("soon", now), "lands at soon");
    }
}
