//! `pnm hcp management-client …` — which Management Client the VTA puts the
//! person's grant requests to (`hcp/management-client/{get,set}/0.1`, the
//! suite's question 74; hcp.md §4.4).
//!
//! A thin wrapper: the VTA chooses, records and refuses; this prints. The one
//! refusal it explains is `fixedByProvider`, whose remedy is outside the
//! protocol: the operator removes `[hcp] management_client` from the VTA's
//! configuration.

use serde_json::Value;
use vta_sdk::prelude::*;

use crate::render::{BOLD, DIM, GREEN, RESET, YELLOW, is_json_output, print_json};

/// The configuration key that fixes the Management Client, named in the
/// `fixedByProvider` explanation.
const CONFIG_KEY: &str = "[hcp] management_client";

/// `management-client get` → `hcp/management-client/get/0.1`.
pub async fn cmd_management_client_get(
    client: &VtaClient,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = serde_json::to_value(client.hcp_management_client_get().await?)?;
    if is_json_output() {
        print_json(&response)?;
        return Ok(());
    }
    let did = response["managementClient"].as_str();
    let source = response["source"].as_str().unwrap_or("?");
    match did {
        Some(did) => println!("{BOLD}Management Client:{RESET} {did} {DIM}({source}){RESET}"),
        None => println!("{BOLD}Management Client:{RESET} none"),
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
                    s["transport"].as_str().unwrap_or("?"),
                    s["lastSeenAt"].as_str().unwrap_or("?"),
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
    Ok(())
}

/// `management-client set <did> [--replace]` →
/// `hcp/management-client/set/0.1`.
pub async fn cmd_management_client_set(
    client: &VtaClient,
    did: &str,
    replace: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let response = match client.hcp_management_client_set(did, replace).await {
        Ok(r) => serde_json::to_value(r)?,
        Err(e) => {
            if let Some(text) = refusal_text(&e) {
                return Err(text.into());
            }
            return Err(e.into());
        }
    };
    if is_json_output() {
        print_json(&response)?;
        return Ok(());
    }
    let now = response["managementClient"].as_str().unwrap_or(did);
    match response["previous"].as_str() {
        Some(previous) => println!(
            "{GREEN}Management Client is now{RESET} {now} {DIM}(replacing {previous}){RESET}"
        ),
        None => println!("{GREEN}Management Client is{RESET} {now}"),
    }
    Ok(())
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
            "{current} is already the Management Client. Only it can replace itself: send \
             `pnm hcp management-client set <did> --replace` signed as {current}. Nothing was \
             changed."
        )),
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
    fn already_set_names_who_may_replace() {
        let text = refusal_text(&rejected(
            "hcp/management-client/set:alreadySet",
            Some(serde_json::json!({ "current": "did:key:z6MkCurrent" })),
        ))
        .unwrap();
        assert!(text.contains("--replace") && text.contains("did:key:z6MkCurrent"));
    }

    #[test]
    fn other_refusals_pass_through() {
        assert!(refusal_text(&rejected("permissionDenied", None)).is_none());
        assert!(refusal_text(&rejected("hcp/grants/request:unavailable", None)).is_none());
    }
}
