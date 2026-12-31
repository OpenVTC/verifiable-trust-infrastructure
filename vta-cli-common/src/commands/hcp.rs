//! `pnm hcp management-client …` — the person's Management Client keys, one
//! per device, and the primary the VTA puts grant requests to
//! (`hcp/management-client/{get,set}/0.1`, the suite's questions 74 and 82;
//! hcp.md §4.4).
//!
//! A thin wrapper: the VTA chooses, records and refuses; this prints. The one
//! refusal it explains is `fixedByProvider`, whose remedy is outside the
//! protocol: the operator removes `[hcp] management_client` from the VTA's
//! configuration.

use crate::render::shown;
use serde_json::Value;
use vta_sdk::prelude::*;

use crate::render::{BOLD, DIM, GREEN, RESET, YELLOW, is_json_output, print_json};

/// The configuration key that fixes the Management Client, named in the
/// `fixedByProvider` explanation.
const CONFIG_KEY: &str = "[hcp] management_client";

/// Print an HCP task's answer: under `--json` (or stdout not a terminal) the
/// answer exactly as the VTA gave it, the task's own response payload, and
/// nothing else on stdout; otherwise `human` renders it. Every `pnm hcp`
/// command prints through this, so each supports `--json` the same way:
/// fetch, convert the typed answer to a [`Value`], then call this.
pub fn print_json_or_human(
    response: &Value,
    human: impl FnOnce(&Value),
) -> Result<(), Box<dyn std::error::Error>> {
    if is_json_output() {
        print_json(response)?;
    } else {
        human(response);
    }
    Ok(())
}

/// `management-client get` → `hcp/management-client/get/0.1`.
pub async fn cmd_management_client_get(
    client: &VtaClient,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = serde_json::to_value(client.hcp_management_client_get().await?)?;
    print_json_or_human(&response, print_get)
}

/// The human rendering of a `hcp/management-client/get` answer.
fn print_get(response: &Value) {
    let did = response["managementClient"].as_str();
    let source = response["source"].as_str().unwrap_or("?");
    match did {
        Some(did) => println!(
            "{BOLD}Primary:{RESET} {did} {DIM}({source}){RESET}",
            did = shown(did),
            source = shown(source)
        ),
        None => println!("{BOLD}Management Client:{RESET} none"),
    }
    let keys = response["keys"].as_array().cloned().unwrap_or_default();
    if keys.len() > 1 || keys.iter().any(|k| k["addedAt"].is_string()) {
        println!(
            "{BOLD}Keys{RESET} {DIM}(at most {}){RESET}:",
            response["maxKeys"]
        );
        for k in &keys {
            println!(
                "  {} {DIM}added {} by {}{RESET}",
                shown(k["did"].as_str().unwrap_or("?")),
                shown(k["addedAt"].as_str().unwrap_or("?")),
                shown(k["addedBy"].as_str().unwrap_or("?"))
            );
        }
    }
    if let Some(former) = response["formerKeys"].as_array().filter(|f| !f.is_empty()) {
        println!("{BOLD}Former keys:{RESET}");
        for f in former {
            let mark = match f["compromisedSince"].as_str() {
                Some(since) => format!(" {YELLOW}compromised since {}{RESET}", shown(since)),
                None => String::new(),
            };
            println!(
                "  {} {DIM}{} – {}{RESET}{mark}",
                shown(f["did"].as_str().unwrap_or("?")),
                shown(f["from"].as_str().unwrap_or("?")),
                shown(f["until"].as_str().unwrap_or("?"))
            );
        }
    }
    print_pending(response);
    if let Some(delay) = response["removalDelaySeconds"].as_u64() {
        println!(
            "{DIM}Removing another key waits {}h; a key removing itself leaves at once.{RESET}",
            delay / 3600
        );
    }
    let readiness = &response["readiness"];
    let reason = readiness["reason"].as_str().unwrap_or("?");
    let colour = if readiness["ready"].as_bool() == Some(true) {
        GREEN
    } else {
        YELLOW
    };
    println!(
        "{BOLD}Readiness:{RESET} {colour}{}{RESET}",
        readiness_text(reason)
    );
    match response["reachable"].as_array() {
        Some(seen) if !seen.is_empty() => {
            for s in seen {
                println!(
                    "  {DIM}last seen on{RESET} {} {DIM}at{RESET} {}",
                    shown(s["transport"].as_str().unwrap_or("?")),
                    shown(s["lastSeenAt"].as_str().unwrap_or("?"))
                );
            }
        }
        _ => {}
    }
    if matches!(reason, "noCandidate" | "ambiguous") {
        println!(
            "{DIM}Name one with `pnm hcp management-client set <did>` (an admin unrestricted \
             in scope).{RESET}"
        );
    }
}

/// One change to the Management Client list
/// (`hcp/management-client/set/0.1`'s `action`).
#[derive(Debug, Clone)]
pub enum Change {
    /// `set <did> [--replace]`: the whole list.
    Set {
        /// Replace a different list (as a key on it).
        replace: bool,
    },
    /// `add <did>`: another device's key.
    Add,
    /// `remove <did> [--compromised [--since T]]`.
    Remove {
        /// Mark the key compromised, from `Some(since)` or from when it
        /// joined.
        compromised: Option<Option<std::time::SystemTime>>,
    },
    /// `primary <did>`.
    Primary,
    /// `cancel-removal <did>`: end a pending removal.
    CancelRemoval,
}

/// `management-client set|add|remove|primary|cancel-removal <did>` →
/// `hcp/management-client/set/0.1`.
pub async fn cmd_management_client_change(
    client: &VtaClient,
    did: &str,
    change: Change,
) -> Result<(), Box<dyn std::error::Error>> {
    let sent = match change {
        Change::Set { replace } => client.hcp_management_client_set(did, replace).await,
        Change::Add => client.hcp_management_client_add(did).await,
        Change::Remove { compromised } => {
            client.hcp_management_client_remove(did, compromised).await
        }
        Change::Primary => client.hcp_management_client_primary(did).await,
        Change::CancelRemoval => client.hcp_management_client_cancel_removal(did).await,
    };
    let response = match sent {
        Ok(r) => serde_json::to_value(r)?,
        Err(e) => {
            if let Some(text) = refusal_text(&e) {
                return Err(text.into());
            }
            return Err(e.into());
        }
    };
    print_json_or_human(&response, print_change)
}

/// The human rendering of a `hcp/management-client/set` answer.
fn print_change(response: &Value) {
    if response["changed"].as_bool() == Some(false) {
        println!("{DIM}Nothing changed.{RESET}");
    }
    let primary = response["managementClient"].as_str().unwrap_or("?");
    let keys: Vec<&str> = response["keys"]
        .as_array()
        .map(|k| k.iter().filter_map(|k| k["did"].as_str()).collect())
        .unwrap_or_default();
    println!("{GREEN}Primary:{RESET} {primary}", primary = shown(primary));
    println!("{BOLD}Keys:{RESET} {}", shown(&keys.join(", ")));
    if let Some(previous) = response["previous"].as_str() {
        println!(
            "{DIM}Replaced the list whose primary was {previous}{RESET}",
            previous = shown(previous)
        );
    }
    if let Some(removed) = response["removed"].as_array() {
        let removed: Vec<&str> = removed.iter().filter_map(Value::as_str).collect();
        println!("{DIM}Removed: {}{RESET}", shown(&removed.join(", ")));
    }
    print_pending(response);
}

/// The pending removals a get or set response lists, each with when it takes
/// effect and how to cancel it.
fn print_pending(response: &Value) {
    let Some(pending) = response["pendingRemovals"]
        .as_array()
        .filter(|p| !p.is_empty())
    else {
        return;
    };
    println!("{YELLOW}Pending removals{RESET} {DIM}(any listed key can cancel){RESET}:");
    for p in pending {
        let mark = if p["compromised"].as_bool() == Some(true) {
            format!(
                " {YELLOW}marks it compromised{}{RESET}",
                p["compromisedSince"]
                    .as_str()
                    .map(|s| format!(" since {}", shown(s)))
                    .unwrap_or_default()
            )
        } else {
            String::new()
        };
        let did = p["did"].as_str().unwrap_or("?");
        println!(
            "  {did} {DIM}takes effect {} (asked by {}){RESET}{mark}",
            shown(p["effectiveAt"].as_str().unwrap_or("?")),
            shown(p["requestedBy"].as_str().unwrap_or("?")),
            did = shown(did)
        );
        println!(
            "    {DIM}cancel: pnm hcp management-client cancel-removal {did}{RESET}",
            did = shown(did)
        );
    }
}

/// An operator-facing explanation of a `hcp/management-client/set` refusal
/// whose remedy the code alone does not say.
fn refusal_text(e: &VtaError) -> Option<String> {
    let code = e.rejection_code()?;
    let current = e
        .rejection_details()
        .and_then(|d| d.get("current"))
        .and_then(Value::as_str)
        .unwrap_or("another DID");
    match code.strip_prefix("hcp/management-client/set:")? {
        "fixedByProvider" => Some(format!(
            "The VTA's configuration names the Management Client ({current}), and it wins over \
             any value set. To choose it with this command instead, remove `{CONFIG_KEY}` from \
             the VTA's configuration and restart it. Nothing was changed."
        )),
        "alreadySet" => Some(format!(
            "A Management Client list is in effect (primary {current}), and only a key on it can \
             change it: run the command as one of its keys (`pnm hcp management-client get` \
             lists them). Nothing was changed."
        )),
        "tooManyKeys" => Some(format!(
            "The list already holds the most keys this VTA accepts ({}). Remove one first with \
             `pnm hcp management-client remove <did>`. Nothing was changed.",
            e.rejection_details()
                .and_then(|d| d.get("maxKeys"))
                .and_then(Value::as_u64)
                .unwrap_or(8)
        )),
        "notListed" => Some(
            "That key is not on the Management Client list (`pnm hcp management-client get` \
             lists them). Nothing was changed."
                .to_string(),
        ),
        "lastKey" => Some(
            "The list would be left empty once that removal, and every removal already pending, \
             took effect. Add another key with `pnm hcp management-client add <did>` first, or \
             cancel a pending removal. Nothing was changed."
                .to_string(),
        ),
        "removalPending" => Some(format!(
            "A removal of that key is already pending, taking effect {}. To change it, cancel it \
             with `pnm hcp management-client cancel-removal <did>` and ask again. Nothing was \
             changed.",
            e.rejection_details()
                .and_then(|d| d.get("effectiveAt"))
                .and_then(Value::as_str)
                .unwrap_or("later")
        )),
        "tooManyPendingRemovals" => Some(format!(
            "The most removals this VTA holds pending at once ({}) are pending. Wait for one to \
             take effect, or cancel one. Nothing was changed.",
            e.rejection_details()
                .and_then(|d| d.get("maxPendingRemovals"))
                .and_then(Value::as_u64)
                .unwrap_or(8)
        )),
        "noPendingRemoval" => Some(
            "No removal of that key is pending: none was asked for, or it was cancelled, lapsed \
             or has taken effect (`pnm hcp management-client get` lists those pending). Nothing \
             was changed."
                .to_string(),
        ),
        "otherKeysListed" => Some(
            "Other keys are on the list, and replacing it would take them off at once. Remove \
             them first with `pnm hcp management-client remove <did>` (each waits the removal \
             delay), then replace. Nothing was changed."
                .to_string(),
        ),
        "notEligible" => Some(
            "That DID is not an admin of this VTA unrestricted in scope, so grant requests \
             cannot be put to it. Nothing was changed."
                .to_string(),
        ),
        _ => None,
    }
}

fn readiness_text(reason: &str) -> &'static str {
    match reason {
        "ready" => "ready: grant requests are put to it",
        "notSeen" => "not seen yet: a grant request waits until it next connects",
        "noCandidate" => "no admin unrestricted in scope: grant requests are refused",
        "ambiguous" => {
            "several admins unrestricted in scope and none chosen: grant requests are refused"
        }
        "notServed" => "this VTA does not serve grant requests",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(code: &str, details: Option<Value>) -> VtaError {
        VtaError::Rejected {
            code: code.into(),
            message: "refused".into(),
            details,
        }
    }

    #[test]
    fn fixed_by_provider_names_the_config_key_to_remove() {
        let text = refusal_text(&rejected(
            "hcp/management-client/set:fixedByProvider",
            Some(serde_json::json!({ "current": "did:key:z6MkCurrent" })),
        ))
        .unwrap();
        assert!(text.contains("[hcp] management_client"), "{text}");
        assert!(text.contains("did:key:z6MkCurrent"), "{text}");
    }

    #[test]
    fn already_set_says_only_a_listed_key_changes_the_list() {
        let text = refusal_text(&rejected(
            "hcp/management-client/set:alreadySet",
            Some(serde_json::json!({ "current": "did:key:z6MkCurrent" })),
        ))
        .unwrap();
        assert!(text.contains("key on it") && text.contains("did:key:z6MkCurrent"));
    }

    #[test]
    fn the_key_refusals_say_what_to_do() {
        let full = refusal_text(&rejected(
            "hcp/management-client/set:tooManyKeys",
            Some(serde_json::json!({ "maxKeys": 8 })),
        ))
        .unwrap();
        assert!(full.contains("(8)") && full.contains("remove"));
        let last = refusal_text(&rejected("hcp/management-client/set:lastKey", None)).unwrap();
        assert!(last.contains("add"));
        let unlisted =
            refusal_text(&rejected("hcp/management-client/set:notListed", None)).unwrap();
        assert!(unlisted.contains("get"));
        let pending = refusal_text(&rejected(
            "hcp/management-client/set:removalPending",
            Some(serde_json::json!({ "effectiveAt": "2026-12-06T10:00:00Z" })),
        ))
        .unwrap();
        assert!(pending.contains("2026-12-06T10:00:00Z") && pending.contains("cancel-removal"));
        let many = refusal_text(&rejected(
            "hcp/management-client/set:tooManyPendingRemovals",
            Some(serde_json::json!({ "maxPendingRemovals": 8 })),
        ))
        .unwrap();
        assert!(many.contains("(8)"));
        let none = refusal_text(&rejected(
            "hcp/management-client/set:noPendingRemoval",
            None,
        ))
        .unwrap();
        assert!(none.contains("get"));
        let others =
            refusal_text(&rejected("hcp/management-client/set:otherKeysListed", None)).unwrap();
        assert!(others.contains("remove"));
    }

    #[test]
    fn other_refusals_pass_through() {
        assert!(refusal_text(&rejected("permissionDenied", None)).is_none());
        assert!(refusal_text(&rejected("hcp/grants/request:unavailable", None)).is_none());
    }
}
