//! `did-mgmt key-changes`: rotate a role's key, and follow, advance or end a
//! rotation that waits for the service holding the keys
//! (`vta/dids/keys/rotate/1.6`, `vta/dids/changes/*`; VTI-KEY-228,
//! VTI-KEY-229).

use serde_json::{Value, json};
use vta_key_roles::plan::{request_digest, step_up_binding};
use vta_sdk::client::RotateRoleRequest;
use vta_sdk::next_step::NextStep;
use vta_sdk::prelude::*;
use vta_sdk::trust_tasks::{
    TASK_VTA_DIDS_CHANGES_ADVANCE_0_1, TASK_VTA_DIDS_CHANGES_ADVANCE_0_3,
    TASK_VTA_DIDS_KEYS_ROTATE_1_6,
};

use super::webvh::{APPLY_ANSWER_WAIT, ApprovalHold, await_apply};
use crate::render::{CYAN, DIM, GREEN, RESET, YELLOW, is_json_output, print_json};

type Outcome = Result<(), Box<dyn std::error::Error>>;

/// Pages read before the listing is taken to have no end.
const MAX_PAGES: usize = 100;

fn typed<T: serde::de::DeserializeOwned>(payload: Value) -> Result<T, VtaError> {
    serde_json::from_value(payload).map_err(|e| VtaError::Validation(e.to_string()))
}

/// Preview the rotation, show it, then apply it, resubmitting the same request
/// while the VTA holds it for the caller's approval.
pub async fn cmd_key_rotate(
    client: &VtaClient,
    mut request: RotateRoleRequest,
    yes: bool,
    approve: bool,
) -> Outcome {
    request.dry_run = true;
    let answer = client.rotate_role_key(&request).await?;
    let preview = &answer["preview"];
    println!("Rotating the {} key of {}:", request.role, request.did);
    for c in preview["changes"].as_array().into_iter().flatten() {
        println!(
            "  {CYAN}{:<22}{RESET} {:<12} {:<14} {DIM}{}{RESET}",
            c["op"].as_str().unwrap_or("?"),
            c["role"].as_str().unwrap_or(""),
            c["keyType"].as_str().unwrap_or(""),
            c["verificationMethod"].as_str().unwrap_or(""),
        );
    }
    for w in preview["warnings"].as_array().into_iter().flatten() {
        println!(
            "  {YELLOW}warning:{RESET} {}",
            w.as_str().unwrap_or_default()
        );
    }
    if !yes {
        let go = dialoguer::Confirm::new()
            .with_prompt("Rotate?")
            .default(false)
            .interact()?;
        if !go {
            eprintln!("Cancelled. Nothing was changed.");
            return Ok(());
        }
    }
    request.dry_run = false;
    request.preview_id = preview["previewId"].as_str().map(str::to_string);
    let mut hold = ApprovalHold::new(approve);
    loop {
        let sent = client.rotate_role_key(&request);
        match await_apply(&request.did, APPLY_ANSWER_WAIT, sent).await? {
            Ok(answer) => {
                if answer["outcome"] == "waitingForHolder" {
                    println!(
                        "{GREEN}Started{RESET}. The new key goes to the service first and is \
                         published once the service proves it has it:"
                    );
                    print!("{}", describe(&answer["change"]));
                    println!(
                        "  Follow it: pnm did-mgmt key-changes list --did {}",
                        request.did
                    );
                } else {
                    println!(
                        "{GREEN}Published{RESET} at {}.",
                        answer["newVersionId"].as_str().unwrap_or("(unchanged)")
                    );
                }
                return Ok(());
            }
            Err(VtaError::NextStep(step))
                if step.holds_for_approval_of(TASK_VTA_DIDS_KEYS_ROTATE_1_6) =>
            {
                let id = request.preview_id.as_deref();
                if !hold
                    .on_hold(client, &step, &[TASK_VTA_DIDS_KEYS_ROTATE_1_6], id)
                    .await?
                {
                    return Ok(());
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Every change the caller may see, with what each waits for.
pub async fn cmd_key_changes_list(
    client: &VtaClient,
    did: Option<String>,
    context: Option<String>,
    all: bool,
) -> Outcome {
    let mut payload = json!({ "includeEnded": all });
    if let Some(did) = did {
        payload["did"] = json!(did);
    }
    if let Some(context) = context {
        payload["contextId"] = json!(context);
    }
    let mut changes: Vec<Value> = Vec::new();
    for _ in 0..MAX_PAGES {
        let page = client
            .list_key_changes_v0_3(&typed(payload.clone())?)
            .await?;
        let page = serde_json::to_value(page)?;
        changes.extend(page["changes"].as_array().cloned().unwrap_or_default());
        match page.get("nextCursor") {
            Some(next) => payload["cursor"] = next.clone(),
            None => {
                if is_json_output() {
                    return Ok(print_json(&json!({ "changes": changes }))?);
                }
                if changes.is_empty() {
                    println!("No key change is waiting.");
                }
                for c in &changes {
                    print!("{}", describe(c));
                }
                return Ok(());
            }
        }
    }
    Err(format!("the list did not end after {MAX_PAGES} pages").into())
}

/// One change, as lines a person can act on.
fn describe(c: &Value) -> String {
    let s = |k: &str| c[k].as_str().unwrap_or("-");
    let state = match s("state") {
        "waitingForHolder" => match s("waitingFor") {
            "loaded" => "waiting for the service to load the new key; nothing is published yet",
            "switched" => "waiting for the service to use the new key; both keys are published",
            "retired" => "waiting for the service to destroy the old key",
            "revoked" => {
                "waiting for the service to destroy a revoked key; the key is refused already"
            }
            "removed" => {
                "waiting for the service to stop using a key that was removed without waiting for it"
            }
            _ => "waiting for the service",
        },
        "publishing" => "being published",
        "waitingForTime" => "waiting for its next step",
        "completed" => "completed",
        "unanswered" if c["kind"] == "removal" => {
            "ended after 90 days: not every service answered. A service that has not answered may \
             still use the removed key"
        }
        "unanswered" => {
            "ended after 90 days: not every service answered. The key is refused, but a service \
             that has not answered may still have it"
        }
        // What a VTA before `changes/list/0.3` says of the same.
        "aborted" if c["kind"] == "revocation" => {
            "ended: not every service said that it destroyed the key"
        }
        "aborted" => "ended before it was published",
        "superseded" => "ended: the identity had changed; start it again",
        other => other,
    };
    let list = |k: &str| {
        c[k].as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut out = format!(
        "{CYAN}{}{RESET}  {state}\n  DID:     {}\n  Role:    {}\n",
        s("changeId"),
        s("did"),
        list("roles")
    );
    for (label, member) in [("New key:", "successors"), ("Old key:", "predecessors")] {
        let keys = list(member);
        if !keys.is_empty() {
            let label = match c["kind"].as_str() {
                Some("revocation") if member == "predecessors" => "Revoked:",
                Some("removal") if member == "predecessors" => "Removed:",
                _ => label,
            };
            out.push_str(&format!("  {label} {keys}\n"));
        }
    }
    for k in c["replaced"].as_array().into_iter().flatten() {
        let id = k["keyId"].as_str().unwrap_or("-");
        out.push_str(&format!("  Replaced: {id} (now another key)\n"));
    }
    for (label, member) in [
        ("Started:", "startedAt"),
        ("Next:   ", "nextStepAfter"),
        ("Ended:  ", "endedAt"),
        ("Reason: ", "reason"),
    ] {
        if let Some(v) = c[member].as_str() {
            out.push_str(&format!("  {label} {v}\n"));
        }
    }
    for h in c["holders"].as_array().into_iter().flatten() {
        let did: Vec<String> = h["confirmations"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|a| {
                let by = match a["confirmedBy"].as_str() {
                    Some("administrator") => " (an administrator's word)",
                    _ => "",
                };
                format!("{}{by}", a["gate"].as_str().unwrap_or("?"))
            })
            .collect();
        let did = if did.is_empty() {
            "has not answered".to_string()
        } else {
            did.join(", ")
        };
        out.push_str(&format!(
            "  Service: {} — {did}\n",
            h["holder"].as_str().unwrap_or("-")
        ));
        // Whoever has done what is waited for needs no notice of it.
        let met = h["confirmations"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| a["gate"] == c["waitingFor"]);
        if c["state"] == "waitingForHolder" && !met {
            let sent = match h["lastNoticeAt"].as_str() {
                Some(at) => format!("last sent {at}"),
                None => "not sent yet".to_string(),
            };
            out.push_str(&format!("  Notice:  {sent}\n"));
        }
    }
    out
}

/// The caller's word that `holder` met `gate`, held for their approval of this
/// very request.
pub async fn cmd_key_change_advance(
    client: &VtaClient,
    did: &str,
    change_id: &str,
    holder: &str,
    gate: &str,
    reason: &str,
    approve: bool,
) -> Outcome {
    let payload = json!({
        "did": did,
        "changeId": change_id,
        "holder": holder,
        "gate": gate,
        "reason": reason,
    });
    let asked = payload.clone();
    let request = typed(payload)?;
    let mut hold = ApprovalHold::new(approve);
    loop {
        match client.advance_key_change_v0_3(&request).await {
            Ok(answer) => {
                println!("{GREEN}Recorded{RESET} as your word, not the service's:");
                print!("{}", describe(&serde_json::to_value(answer)?["change"]));
                return Ok(());
            }
            Err(VtaError::NextStep(step)) => {
                let Some((uri, digest)) = held_as(&step, &asked)? else {
                    return Err(VtaError::NextStep(step).into());
                };
                if !hold.on_hold(client, &step, &[uri], Some(&digest)).await? {
                    return Ok(());
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The version of `vta/dids/changes/advance` that `step` holds `asked` for, and
/// the digest of the request in it, which names the version: the one the step-up
/// is bound to. Where it is bound to neither, the newest, and [`ApprovalHold`]
/// refuses to approve it.
fn held_as(
    step: &NextStep,
    asked: &Value,
) -> Result<Option<(&'static str, String)>, Box<dyn std::error::Error>> {
    let ask = step.approve_request.as_ref();
    let text = |k: &str| ask.and_then(|a| a[k].as_str()).unwrap_or_default();
    let mut newest = None;
    for uri in [
        TASK_VTA_DIDS_CHANGES_ADVANCE_0_3,
        TASK_VTA_DIDS_CHANGES_ADVANCE_0_1,
    ] {
        if !step.holds_for_approval_of(uri) {
            continue;
        }
        let digest = request_digest(uri, asked)?;
        if step_up_binding(uri, &digest, text("challenge"))? == text("boundTo") {
            return Ok(Some((uri, digest)));
        }
        newest.get_or_insert((uri, digest));
    }
    Ok(newest)
}

/// End a change nothing of which is published.
pub async fn cmd_key_change_abort(
    client: &VtaClient,
    did: &str,
    change_id: &str,
    reason: Option<&str>,
) -> Outcome {
    let mut payload = json!({ "did": did, "changeId": change_id });
    if let Some(reason) = reason {
        payload["reason"] = json!(reason);
    }
    let answer = client.abort_key_change(&typed(payload)?).await?;
    println!("{GREEN}Ended{RESET}. The identity keeps its keys; the new ones are destroyed.");
    print!("{}", describe(&serde_json::to_value(answer)?["change"]));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A hold names the approval and not the request, so the version the VTA
    /// took is the one its step-up is bound to.
    #[test]
    fn a_hold_is_answered_in_the_version_it_is_bound_to() {
        let asked = json!({ "did": "did:webvh:Qm:r.example", "gate": "loaded" });
        let held = |bound_to: &str| {
            let step = NextStep {
                thread_id: None,
                continuation: vta_sdk::next_step::Continuation::Resubmit,
                expects: vec![vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8.into()],
                retry_after: None,
                message: None,
                approve_request: Some(json!({ "challenge": "c-1", "boundTo": bound_to })),
            };
            held_as(&step, &asked).unwrap().unwrap()
        };
        for uri in [
            TASK_VTA_DIDS_CHANGES_ADVANCE_0_3,
            TASK_VTA_DIDS_CHANGES_ADVANCE_0_1,
        ] {
            let digest = request_digest(uri, &asked).unwrap();
            let bound = step_up_binding(uri, &digest, "c-1").unwrap();
            assert_eq!(held(&bound), (uri, digest));
        }
        // Bound to another request: what is handed on does not match it either,
        // and is refused there.
        let other = request_digest(TASK_VTA_DIDS_CHANGES_ADVANCE_0_1, &json!({})).unwrap();
        let other = step_up_binding(TASK_VTA_DIDS_CHANGES_ADVANCE_0_1, &other, "c-1").unwrap();
        let (uri, digest) = held(&other);
        assert_ne!(step_up_binding(uri, &digest, "c-1").unwrap(), other);
    }

    #[test]
    fn a_change_says_what_it_waits_for_and_whose_word_it_has() {
        let text = describe(&json!({
            "changeId": "urn:uuid:c",
            "did": "did:webvh:Qm:r.example",
            "roles": ["messaging"],
            "state": "waitingForHolder",
            "waitingFor": "switched",
            "successors": ["did:webvh:Qm:r.example#key-8"],
            "holders": [
                { "holder": "did:key:zA", "confirmations": [
                    { "gate": "loaded", "confirmedBy": "administrator" },
                ]},
                { "holder": "did:key:zB", "confirmations": [] },
            ],
        }));
        assert!(
            text.contains("to use the new key; both keys are published"),
            "{text}"
        );
        assert!(
            text.contains("did:key:zA — loaded (an administrator's word)"),
            "{text}"
        );
        assert!(text.contains("did:key:zB — has not answered"), "{text}");
        assert!(!text.contains("Old key:"), "{text}");
    }

    #[test]
    fn an_open_change_says_whether_each_service_was_sent_its_notice() {
        let mut change = json!({
            "changeId": "urn:uuid:c",
            "kind": "revocation",
            "state": "waitingForHolder",
            "waitingFor": "revoked",
            "holders": [
                { "holder": "did:key:zA", "confirmations": [],
                  "lastNoticeAt": "2027-01-10T09:00:00Z" },
                { "holder": "did:key:zB", "confirmations": [] },
                { "holder": "did:key:zC", "confirmations": [
                    { "gate": "revoked", "confirmedBy": "administrator" },
                ]},
            ],
        });
        let text = describe(&change);
        assert!(
            text.contains(
                "did:key:zA — has not answered\n  Notice:  last sent 2027-01-10T09:00:00Z\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("did:key:zB — has not answered\n  Notice:  not sent yet\n"),
            "{text}"
        );
        assert_eq!(text.matches("Notice:").count(), 2, "{text}");
        change["state"] = json!("aborted");
        assert!(!describe(&change).contains("Notice:"));
    }

    #[test]
    fn a_revocation_says_that_the_key_is_refused_already() {
        let mut change = json!({
            "changeId": "urn:uuid:c",
            "kind": "revocation",
            "state": "waitingForHolder",
            "waitingFor": "revoked",
            "predecessors": ["did:webvh:Qm:r.example#key-3"],
        });
        let text = describe(&change);
        assert!(text.contains("to destroy a revoked key"), "{text}");
        assert!(
            text.contains("Revoked: did:webvh:Qm:r.example#key-3"),
            "{text}"
        );
        for state in ["aborted", "unanswered"] {
            change["state"] = json!(state);
            let text = describe(&change);
            assert!(!text.contains("before it was published"), "{text}");
            assert!(text.contains("not every service"), "{text}");
        }
    }
}
