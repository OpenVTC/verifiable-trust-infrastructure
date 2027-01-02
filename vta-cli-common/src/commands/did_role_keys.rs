//! `did-mgmt role-keys`: add one key to a role of a key-role identity, and
//! retire or revoke one (`vta/dids/keys/{add,retire,revoke}`).
//!
//! `add` and `retire` replace a key of an identity whose keys a service holds:
//! add the new key, let the service take it, retire the old one. `revoke` is
//! for a key that may be in someone else's hands, and publishes that it may.

use std::io::IsTerminal;

use serde_json::Value;
use vta_sdk::client::{AddRoleKeyRequest, RetireRoleKeyRequest, RevokeRoleKeyRequest};
use vta_sdk::prelude::*;
use vta_sdk::trust_tasks::{
    TASK_VTA_DIDS_KEYS_ADD_1_4, TASK_VTA_DIDS_KEYS_RETIRE_1_5, TASK_VTA_DIDS_KEYS_REVOKE_1_5,
};

use super::did_applied::Applied;
use super::did_raise;
use super::webvh::{APPLY_ANSWER_WAIT, ApprovalHold, await_apply};
use crate::render::{CYAN, DIM, OwnText, RESET, YELLOW, eprint_own, own_text, shown, shown_json};

type Outcome = Result<(), Box<dyn std::error::Error>>;

/// `role-keys add --acknowledge-holder-break`'s long help.
pub const ADD_HOLDER_BREAK_HELP: &str = "Needed when a service, such as a VTC, holds this DID's \
    keys itself, outside the VTA, and the key is `operational` or `messaging`. Without it the VTA \
    refuses, because the service does not have the new key and others may use it as soon as it is \
    published.\n\nThe service cannot take the key before it is published. So first make sure that \
    you can run commands at the service, then add the key, then let the service take it at once: \
    for a VTC, `vtc keys request`, then `vtc keys refresh --take-newest`. Every use is \
    audited.\n\nOn the mediator this VTA connects through it counts only for an ML-KEM-1024 key, \
    and only while the hybrid profile is not advertised (VTI-KEY-231).";

/// `role-keys retire --acknowledge-holder-break`'s long help.
pub const RETIRE_HOLDER_BREAK_HELP: &str = "Retire the key although a service holds this DID's \
    keys outside the VTA. The VTA cannot see which key the service uses, so it asks for this even \
    when the service has switched. Check first that the service runs with the new key: a service \
    that still uses the old one can no longer sign or read with it.\n\nYou are asked which of the \
    two it is, and your answer is sent to the VTA as the reason. Without a terminal, give it here: \
    `--acknowledge-holder-break=switched` or `=not-switched`.";

/// What the operator states about a service that holds the DID's keys, when a
/// key is retired although the VTA cannot see which key the service uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum HolderStatement {
    /// Ask at the terminal.
    #[value(hide = true)]
    Ask,
    /// The service already uses the key's successor.
    Switched,
    /// The service does not use a successor yet, or it is not known.
    NotSwitched,
}

impl HolderStatement {
    /// What is sent as the reason, before the operator's own.
    fn reason(self) -> Option<&'static str> {
        match self {
            Self::Ask => None,
            Self::Switched => Some("the operator states that the holder already uses a successor"),
            Self::NotSwitched => Some(
                "the operator does not state that the holder uses a successor, and accepts that \
                 it loses this key",
            ),
        }
    }

    /// Itself, or the answer given at the terminal. An error where there is
    /// nobody to ask: `--yes` does not answer this.
    fn asked(self, interactive: bool) -> Result<Self, Box<dyn std::error::Error>> {
        if self != Self::Ask {
            return Ok(self);
        }
        if !interactive {
            return Err(
                "say whether the service that holds this DID's keys already uses the \
                        new key: --acknowledge-holder-break=switched or \
                        --acknowledge-holder-break=not-switched"
                    .into(),
            );
        }
        let answers = [Self::NotSwitched, Self::Switched];
        let chosen = dialoguer::Select::new()
            .with_prompt("Which key does the service that holds this DID's keys use?")
            .items([
                "Still this one, or I do not know. Retire it anyway: the service loses it",
                "Its new key already. It no longer needs this one",
            ])
            .default(0)
            .interact()?;
        Ok(answers[chosen])
    }
}

/// `stated`, then the operator's own reason.
fn with_statement(stated: Option<&str>, own: Option<String>) -> Option<String> {
    match (stated, own) {
        (Some(s), Some(o)) => Some(format!("{s}; {o}")),
        (Some(s), None) => Some(s.to_string()),
        (None, own) => own,
    }
}

/// Preview the added key, show it, then publish it once approved.
pub async fn cmd_role_key_add(
    client: &VtaClient,
    mut request: AddRoleKeyRequest,
    yes: bool,
    approve: bool,
) -> Outcome {
    request.dry_run = true;
    let acknowledged = request.acknowledge_holder_break;
    let refused = |e| explain(add_refusal(&e, acknowledged, &acknowledged_command()), e);
    let answer = client.add_role_key(&request).await.map_err(refused)?;
    crate::tell!(
        "Adding a key to the {} role of {}:",
        shown(&request.role),
        shown(&request.did)
    );
    print_changes(&answer["preview"]);
    if !confirmed(yes)? {
        return Ok(());
    }
    request.dry_run = false;
    request.preview_id = preview_id(&answer);
    let mut hold = ApprovalHold::new(approve);
    loop {
        let sent = client.add_role_key(&request);
        match await_apply(&request.did, APPLY_ANSWER_WAIT, sent).await? {
            Ok(answer) => {
                published(client, &request.did, &answer).await;
                println!(
                    "  A service that holds this DID's keys needs the new one before you retire \
                     the old one. For a VTC: `vtc keys request`, then `vtc keys refresh \
                     --take-newest`. Then `role-keys retire`."
                );
                return Ok(());
            }
            Err(VtaError::NextStep(step))
                if step.holds_for_approval_of(TASK_VTA_DIDS_KEYS_ADD_1_4) =>
            {
                let id = request.preview_id.as_deref();
                if !hold
                    .on_hold(client, &step, &[TASK_VTA_DIDS_KEYS_ADD_1_4], id)
                    .await?
                {
                    return Ok(());
                }
            }
            Err(e) => return Err(refused(e).into()),
        }
    }
}

/// Preview the retirement, show it, then publish it once approved. `holder`
/// acknowledges that a service holds the DID's keys, and says what the operator
/// states about it.
pub async fn cmd_role_key_retire(
    client: &VtaClient,
    mut request: RetireRoleKeyRequest,
    holder: Option<HolderStatement>,
    yes: bool,
    approve: bool,
) -> Outcome {
    if let Some(holder) = holder {
        let stated = holder.asked(std::io::stdin().is_terminal())?;
        request.reason = with_statement(stated.reason(), request.reason);
        request.acknowledge_holder_break = true;
    }
    request.dry_run = true;
    let answer = client
        .retire_role_key(&request)
        .await
        .map_err(|e| explain_retire_refusal(e, request.acknowledge_holder_break))?;
    crate::tell!(
        "Retiring {} from the {} role. It leaves the document:",
        shown(&request.verification_method),
        shown(&request.role)
    );
    print_changes(&answer["preview"]);
    if !confirmed(yes)? {
        return Ok(());
    }
    request.dry_run = false;
    request.preview_id = preview_id(&answer);
    let mut hold = ApprovalHold::new(approve);
    loop {
        let sent = client.retire_role_key(&request);
        match await_apply(&request.did, APPLY_ANSWER_WAIT, sent).await? {
            Ok(answer) => {
                published(client, &request.did, &answer).await;
                return Ok(());
            }
            Err(VtaError::NextStep(step))
                if step.holds_for_approval_of(TASK_VTA_DIDS_KEYS_RETIRE_1_5) =>
            {
                let id = request.preview_id.as_deref();
                if !hold
                    .on_hold(client, &step, &[TASK_VTA_DIDS_KEYS_RETIRE_1_5], id)
                    .await?
                {
                    return Ok(());
                }
            }
            Err(e) => {
                return Err(explain_retire_refusal(e, request.acknowledge_holder_break).into());
            }
        }
    }
}

/// Preview the revocation, show it, then publish it once approved.
pub async fn cmd_role_key_revoke(
    client: &VtaClient,
    mut request: RevokeRoleKeyRequest,
    yes: bool,
    approve: bool,
) -> Outcome {
    request.dry_run = true;
    let answer = client.revoke_role_key(&request).await?;
    crate::tell!(
        "Revoking {}. The document will say that it may have been in other hands since {}. This \
         cannot be undone:",
        shown(&request.verification_method),
        shown(&request.compromised_since)
    );
    print_changes(&answer["preview"]);
    if !confirmed(yes)? {
        return Ok(());
    }
    request.dry_run = false;
    request.preview_id = preview_id(&answer);
    let mut hold = ApprovalHold::new(approve);
    loop {
        let sent = client.revoke_role_key(&request);
        match await_apply(&request.did, APPLY_ANSWER_WAIT, sent).await? {
            Ok(answer) => {
                published(client, &request.did, &answer).await;
                return Ok(());
            }
            Err(VtaError::NextStep(step))
                if step.holds_for_approval_of(TASK_VTA_DIDS_KEYS_REVOKE_1_5) =>
            {
                let id = request.preview_id.as_deref();
                if !hold
                    .on_hold(client, &step, &[TASK_VTA_DIDS_KEYS_REVOKE_1_5], id)
                    .await?
                {
                    return Ok(());
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn confirmed(yes: bool) -> Result<bool, Box<dyn std::error::Error>> {
    let go = yes
        || dialoguer::Confirm::new()
            .with_prompt("Publish?")
            .default(false)
            .interact()?;
    if !go {
        eprintln!("Cancelled. Nothing was published.");
    }
    Ok(go)
}

fn preview_id(answer: &Value) -> Option<String> {
    answer["preview"]["previewId"].as_str().map(str::to_string)
}

async fn published(client: &VtaClient, did: &str, answer: &Value) {
    let applied = Applied::new(client, did, answer).await;
    println!("{}", applied.line());
    applied.print_hint();
}

/// Print what the plan changes and warns of, a line each.
fn print_changes(preview: &Value) {
    let changes = shown_json(&preview["changes"]);
    for c in changes.as_array().into_iter().flatten() {
        crate::tell!(
            "  {CYAN}{:<22}{RESET} {:<12} {:<14} {DIM}{}{RESET}",
            c["op"].as_str().unwrap_or("?"),
            c["role"].as_str().unwrap_or(""),
            c["keyType"].as_str().unwrap_or(""),
            c["verificationMethod"].as_str().unwrap_or(""),
        );
    }
    for w in preview["warnings"].as_array().into_iter().flatten() {
        crate::tell!(
            "  {YELLOW}warning:{RESET} {}",
            shown(w.as_str().unwrap_or_default())
        );
    }
}

/// Where the VTA does not retire the key because a service holds it, print what
/// to do; then hand `e` back for the usual rendering.
fn explain_retire_refusal(e: VtaError, acknowledged: bool) -> VtaError {
    let why = retire_refusal(&e, acknowledged, &acknowledged_command());
    explain(why, e)
}

/// Print `why`, what to do about `e`, and hand `e` back.
fn explain(why: Option<OwnText>, e: VtaError) -> VtaError {
    if let Some(why) = why {
        let mut text = own_text!("{YELLOW}");
        text.add(&why);
        text.add(&own_text!("{RESET}"));
        eprint_own(&text);
    }
    e
}

/// Why the VTA does not add the key, and what to do before and after it.
fn add_refusal(e: &VtaError, acknowledged: bool, command: &str) -> Option<OwnText> {
    let overridable = did_raise::held_elsewhere(e).is_some_and(|h| h.overridable);
    if !overridable {
        return did_raise::holder_break_fix(e, acknowledged, command);
    }
    if acknowledged {
        return None;
    }
    Some(own_text!(
        "A service holds this DID's keys itself. It does not have the new key until you give it to \
         it, and others may use the key as soon as it is published.\n  First make sure that you \
         can run commands at the service. Then add the key:\n  {command}\n  Then let the service \
         take it at once. For a VTC: `vtc keys request`, then `vtc keys refresh --take-newest`."
    ))
}

/// Why the VTA does not retire the key, and what to do first.
fn retire_refusal(e: &VtaError, acknowledged: bool, command: &str) -> Option<OwnText> {
    let overridable = did_raise::held_elsewhere(e).is_some_and(|h| h.overridable);
    if !overridable {
        return did_raise::holder_break_fix(e, acknowledged, command);
    }
    if acknowledged {
        return None;
    }
    Some(own_text!(
        "A service holds this DID's keys itself, and the VTA cannot see whether it has switched to \
         the new key. If it still uses the old one, it could no longer sign or read with it.\n  \
         First let the service take the new key and start with it. For a VTC: `vtc keys request`, \
         then `vtc keys refresh --take-newest`.\n  Once it runs with the new key:\n  {command}"
    ))
}

fn acknowledged_command() -> String {
    let argv: Vec<String> = std::env::args().collect();
    did_raise::rerun_acknowledged(&argv, crate::render::bin_name(), &["role-keys"])
        .unwrap_or_else(|| "the same command with --acknowledge-holder-break".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(message: &str) -> VtaError {
        VtaError::Rejected {
            code: "vta/dids:heldElsewhere".into(),
            message: message.into(),
            details: None,
        }
    }

    /// What is sent as the reason is what the operator said, never a guess.
    #[test]
    fn the_operator_says_what_the_holder_uses() {
        use HolderStatement::{Ask, NotSwitched, Switched};
        assert!(Ask.asked(false).is_err());
        assert_eq!(Switched.asked(false).unwrap(), Switched);
        assert_eq!(NotSwitched.asked(false).unwrap(), NotSwitched);
        let sent = with_statement(Switched.reason(), Some("yearly".into())).unwrap();
        assert_eq!(
            sent,
            "the operator states that the holder already uses a successor; yearly"
        );
        assert_ne!(Switched.reason(), NotSwitched.reason());
        assert_eq!(
            with_statement(None, Some("yearly".into())).unwrap(),
            "yearly"
        );
    }

    /// A refused addition gives the command to repeat and what to do after it,
    /// and names the acknowledgement only where it helps.
    #[test]
    fn a_refused_addition_gives_the_command_and_what_follows() {
        // As a VTA answers `keys/add/1.4`, which declares no code for it.
        let held = |m: &str| VtaError::Conflict(format!("vta/dids:heldElsewhere: {m}"));
        let why = add_refusal(&held("held"), false, "COMMAND").unwrap();
        let then = why.find("vtc keys refresh --take-newest").unwrap();
        assert!(why.find("COMMAND").unwrap() < then, "{why}");
        assert!(add_refusal(&held("held"), true, "COMMAND").is_none());
        let never = add_refusal(&held("(VTI-KEY-231)"), false, "COMMAND").unwrap();
        assert!(!never.contains("COMMAND"), "{never}");
        let other = VtaError::Conflict("another change is open".into());
        assert!(add_refusal(&other, false, "COMMAND").is_none());

        let argv = "pnm did-mgmt role-keys add --did did:webvh:x:h.example messaging --key-type \
                    x25519 --yes";
        let argv: Vec<String> = argv.split_whitespace().map(String::from).collect();
        assert_eq!(
            did_raise::rerun_acknowledged(&argv, "pnm", &["role-keys"]).unwrap(),
            format!("{} --acknowledge-holder-break", argv.join(" "))
        );
    }

    /// A refused retirement says what to do first, and names the
    /// acknowledgement only where it helps.
    #[test]
    fn a_refused_retirement_says_what_to_do_first() {
        let why = retire_refusal(&held("held"), false, "COMMAND").unwrap();
        let first = why.find("vtc keys refresh --take-newest").unwrap();
        assert!(first < why.find("COMMAND").unwrap(), "{why}");
        assert!(retire_refusal(&held("held"), true, "COMMAND").is_none());
        let never = retire_refusal(&held("(VTI-KEY-231)"), false, "COMMAND").unwrap();
        assert!(!never.contains("COMMAND"), "{never}");
        let other = VtaError::Conflict("another change is open".into());
        assert!(retire_refusal(&other, false, "COMMAND").is_none());
    }
}
