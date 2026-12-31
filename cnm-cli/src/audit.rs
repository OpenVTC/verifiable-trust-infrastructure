//! `cnm audit verify` — check the VTC's audit hash chain.
//!
//! The community's audit log is a community-admin concern (unlike the
//! VTA's own audit tail, which lives on `pnm`), so the verification
//! surface belongs here.
//!
//! It is the `audit/verify/0.1` Trust Task, signed as the profile's own DID
//! and addressed to the VTC — over TSP, DIDComm or HTTPS as the VTC
//! advertises and `--transport` allows — rather than riding the profile's VTA
//! session. The VTC answers it for an unrestricted administrator.

use serde_json::Value;
use vta_cli_common::render::shown;
use vta_cli_common::render::{DIM, GREEN, RED, RESET, bin_name};
use vta_sdk::session::TransportChoice;

use crate::vtc::{self, VtcTarget};

/// `cnm audit verify` — walk the community's audit chain and report.
///
/// Exits non-zero when the chain does not verify, when the checkpoint block is
/// not sound, or when the VTC skipped rows it could not chain-check, so this
/// is usable as a scheduled check (`cnm audit verify || alert`).
pub async fn cmd_verify(
    keyring_key: &str,
    target: &VtcTarget,
    transport: TransportChoice,
) -> Result<(), Box<dyn std::error::Error>> {
    let vtc = vtc::connect_for_tasks(keyring_key, target, transport).await?;
    let outcome = vtc.client.audit_verify().await;
    vtc.client.shutdown().await;
    let body: Value = outcome.map_err(|e| {
        vtc::super_admin_call_error("VTC audit verify", e, &vtc.client_did, bin_name())
    })?;

    // JSON under --json or off a terminal (#2588). The exit decision is the
    // human path's: a broken chain or an unsound checkpoint block still fails,
    // so a script need not parse to notice.
    if vta_cli_common::render::is_json_output() {
        vta_cli_common::render::print_json(&body)?;
        let cp_status = checkpoint_block(&body)["status"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        if body["verified"].as_bool() != Some(true) {
            return Err("audit chain verification failed".into());
        }
        if !matches!(cp_status.as_str(), "consistent" | "noCheckpoints") {
            return Err(format!("audit checkpoints {cp_status}").into());
        }
        return skipped_rows_verdict(&body).map_err(Into::into);
    }
    let verified = body["verified"].as_bool().unwrap_or(false);
    let examined = body["entriesExamined"].as_u64().unwrap_or(0);
    let chain_verified = body["entriesVerified"].as_u64().unwrap_or(0);
    let legacy = body["legacySkipped"].as_u64().unwrap_or(0);
    let unparseable = body["unparseableSkipped"].as_u64().unwrap_or(0);

    if verified {
        println!("{GREEN}✓ audit chain verified{RESET}");
    } else {
        println!("{RED}✗ audit chain BROKEN{RESET}");
    }
    println!("  {DIM}entries examined:{RESET} {examined}");
    println!("  {DIM}chain-verified:  {RESET} {chain_verified}");
    if let Some(head) = body["head"].as_str() {
        println!("  {DIM}chain head:      {RESET} {head}", head = shown(head));
    }

    // Skipped rows are not a pass — they are rows nothing checked.
    // Surface them at the same prominence as a break so a clean-looking
    // "verified" over a log full of skips can't be misread.
    if legacy > 0 {
        println!(
            "  {RED}legacy rows skipped: {legacy}{RESET} \
             {DIM}(pre-v2 rows are not chain-checked — on a store that should\n\
             \x20  have none, this is itself a finding){RESET}"
        );
    }
    if unparseable > 0 {
        println!(
            "  {RED}unparseable rows skipped: {unparseable}{RESET} \
             {DIM}(corrupt or forward-version rows, also unchecked){RESET}"
        );
    }

    // Signed checkpoints (#708) — the half that resists a store-level
    // adversary. Printed after the chain result and *before* the exit
    // decision, because a green chain over a truncated log is precisely the
    // case an operator must not skim past.
    let checkpoints = checkpoint_block(&body);
    let cp_status = checkpoints["status"].as_str().unwrap_or("unknown");
    let cp_detail = checkpoints["detail"].as_str();
    // Anything but a status the VTC is known to report as sound fails the
    // command: a block this client cannot read is not a pass, and reading it
    // as one is how a truncated log would exit 0.
    let cp_broken = !matches!(cp_status, "consistent" | "noCheckpoints");
    println!();
    match cp_status {
        "consistent" => {
            let attested = checkpoints["attestedEntries"].as_u64().unwrap_or(0);
            let unattested = checkpoints["unattestedEntries"].as_u64().unwrap_or(0);
            let count = checkpoints["verifiedCheckpoints"].as_u64().unwrap_or(0);
            println!(
                "{GREEN}✓ signed checkpoints consistent{RESET} {DIM}({count} verified){RESET}"
            );
            println!("  {DIM}attested entries:{RESET} {attested}");
            if let Some(at) = checkpoints["newestCheckpointAt"].as_str() {
                println!("  {DIM}newest checkpoint:{RESET} {at}", at = shown(at));
            }
            if unattested > 0 {
                // Not a failure, but not nothing: this tail is covered by the
                // forgeable chain only, so it is the live truncation window.
                println!(
                    "  {DIM}unattested tail:  {RESET} {unattested}                      {DIM}(written since the last checkpoint — signed by nothing yet){RESET}"
                );
            }
        }
        "noCheckpoints" => {
            println!("{RED}! no signed checkpoints{RESET}");
            if let Some(d) = cp_detail {
                println!("  {DIM}{d}{RESET}");
            }
        }
        _ => {
            println!("{RED}✗ signed checkpoints FAILED ({cp_status}){RESET}");
            if let Some(d) = cp_detail {
                println!("  {RED}{d}{RESET}");
            }
        }
    }

    if let Some(brk) = body.get("chainBreak").filter(|v| !v.is_null()) {
        let kind = brk["kind"].as_str().unwrap_or("?");
        let index = brk["index"].as_u64().unwrap_or(0);
        let event_id = brk["eventId"].as_str().unwrap_or("?");
        println!();
        println!(
            "  {RED}break:{RESET} {kind} at index {index} (event {event_id})",
            kind = shown(kind),
            event_id = shown(event_id)
        );
        match kind {
            "tamperedEntry" => {
                println!("  {DIM}That envelope's content changed after it was written.{RESET}")
            }
            "brokenLink" => println!(
                "  {DIM}An entry was reordered, dropped, or inserted at this point.{RESET}"
            ),
            _ => {}
        }
    }

    if !verified {
        println!();
        println!(
            "{DIM}Note: the chain alone proves internal consistency, not authenticity —\n\
             it is unsigned, so an adversary with store write access can restamp a\n\
             forged suffix. The checkpoint result above is the signed half.{RESET}"
        );
        return Err("audit chain verification failed".into());
    }

    // A broken checkpoint result must fail the command even when the chain
    // verifies — that combination *is* the store-level attack: an internally
    // consistent log that the community key says is missing entries. Exiting
    // 0 here would make `cnm audit verify || alert` silent for the one attack
    // checkpoints exist to catch.
    if cp_broken {
        println!();
        if matches!(cp_status, "truncated" | "headMismatch" | "chainBroken") {
            println!(
                "{RED}The hash chain is internally consistent but contradicts a signature made\n\
                 with the community key. That is what a store-level tamper looks like:\n\
                 the surviving log was re-stamped to look correct.{RESET}"
            );
        } else {
            println!(
                "{RED}The VTC's report carries no checkpoint result this client can read\n\
                 (status `{cp_status}`), so the signed half is unverified. Upgrade `cnm` or\n\
                 the VTC so both speak the same audit/verify report.{RESET}"
            );
        }
        return Err("audit checkpoint verification failed".into());
    }
    skipped_rows_verdict(&body).map_err(Into::into)
}

/// Rows the VTC skipped are rows nothing checked, so a verified chain with
/// skips is still a finding. The sibling `vta audit verify` exits non-zero in
/// the same case; a findings-and-exit-zero report is one nobody wires an
/// alert to (VTI-B010).
fn skipped_rows_verdict(body: &Value) -> Result<(), String> {
    let legacy = body["legacySkipped"].as_u64().unwrap_or(0);
    let unparseable = body["unparseableSkipped"].as_u64().unwrap_or(0);
    if legacy > 0 || unparseable > 0 {
        return Err(format!(
            "audit chain verified but {legacy} legacy and {unparseable} unparseable rows were skipped unchecked"
        ));
    }
    Ok(())
}

/// The signed-checkpoint result in a verify report.
///
/// Under `ext["org.openvtc"].checkpoints` since #1110 — the canonical
/// `audit/verify/0.1` response defines no checkpoint member — and top-level
/// before it. Reading only the old place made every report look like it had no
/// checkpoint result, so a truncated log that the community key contradicts
/// passed as long as its hash chain did.
fn checkpoint_block(body: &Value) -> &Value {
    let ext = &body["ext"]["org.openvtc"]["checkpoints"];
    if ext.is_object() {
        ext
    } else {
        &body["checkpoints"]
    }
}

#[cfg(test)]
mod tests {
    use super::{checkpoint_block, skipped_rows_verdict};
    use serde_json::json;

    #[test]
    fn skipped_rows_fail_the_verdict() {
        assert!(skipped_rows_verdict(&json!({ "verified": true })).is_ok());
        assert!(
            skipped_rows_verdict(
                &json!({ "verified": true, "legacySkipped": 0, "unparseableSkipped": 0 })
            )
            .is_ok()
        );
        assert!(skipped_rows_verdict(&json!({ "verified": true, "legacySkipped": 1 })).is_err());
        assert!(
            skipped_rows_verdict(&json!({ "verified": true, "unparseableSkipped": 3 })).is_err()
        );
    }

    #[test]
    fn checkpoints_are_read_from_ext_and_from_the_old_top_level_place() {
        let current = json!({ "verified": true,
            "ext": { "org.openvtc": { "checkpoints": { "status": "truncated" } } } });
        assert_eq!(checkpoint_block(&current)["status"], "truncated");
        let legacy = json!({ "verified": true, "checkpoints": { "status": "consistent" } });
        assert_eq!(checkpoint_block(&legacy)["status"], "consistent");
        assert!(checkpoint_block(&json!({}))["status"].is_null());
    }
}
