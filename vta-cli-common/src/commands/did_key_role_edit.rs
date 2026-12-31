//! `did-mgmt dids edit` for a key-role (level 2) identity: `vta/dids/update`.
//! `vta/webvh/dids/update` changes a level-1 identity only.

use serde_json::{Value, json};
use vta_sdk::client::UpdateDidRequest;
use vta_sdk::prelude::*;
use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;
use vta_sdk::trust_tasks::{TASK_VTA_DIDS_UPDATE_1_2, TASK_VTA_DIDS_UPDATE_1_3};

use super::services::{print_redeploy_hint, print_serverless_hint};
use super::webvh::{APPLY_ANSWER_WAIT, ApprovalHold, await_apply};
use crate::render::{CYAN, DIM, GREEN, RESET, YELLOW, shown};
use crate::tell;

const UPDATE: &[&str] = &[TASK_VTA_DIDS_UPDATE_1_3, TASK_VTA_DIDS_UPDATE_1_2];

/// `body`, written for a level-1 identity, as a change of a key-role identity.
/// What only level 1 has is refused by name. Parameters are passed on: the VTA
/// knows which it can change, and says why not.
fn request_of(did: &str, body: UpdateDidWebvhBody) -> Result<UpdateDidRequest, String> {
    let level_one_only = [
        ("the pre-rotation count", body.pre_rotation_count.is_some()),
        // The VTA takes one and records it nowhere.
        ("an audit label", body.label.is_some()),
        ("scidAlsoKnownAs", body.scid_also_known_as.is_some()),
        ("xwingKeyAgreement", body.xwing_key_agreement.is_some()),
        (
            "mlKem1024KeyAgreement",
            body.ml_kem_1024_key_agreement.is_some(),
        ),
        ("pqHybridDidcomm", body.pq_hybrid_didcomm.is_some()),
        (
            "acknowledgeHolderBreak",
            body.acknowledge_holder_break.is_some(),
        ),
    ];
    if let Some((what, _)) = level_one_only.iter().find(|(_, set)| *set) {
        return Err(format!(
            "{did} has key roles (level 2): `dids edit` does not take {what} for it. Its keys \
             change with `did-mgmt key-changes` and `did-mgmt dids posture`"
        ));
    }
    let mut parameters = serde_json::Map::new();
    if let Some(ttl) = body.ttl {
        parameters.insert("ttlSeconds".into(), json!(ttl));
    }
    if let Some(watchers) = body.watchers {
        parameters.insert("watchers".into(), json!(watchers));
    }
    if let Some(witnesses) = body.witnesses {
        parameters.insert("witnesses".into(), witnesses);
    }
    let mut request = UpdateDidRequest::new(did);
    request.document = body.document;
    request.method_parameters = (!parameters.is_empty()).then_some(Value::Object(parameters));
    request.expected_version_id = body.expected_version_id;
    Ok(request)
}

/// What `next` changes in `prior`, in full: for each member of the document the
/// value before and the value after. An approver must see every change
/// (VTI-KEY-180), and a name alone hides one.
fn change_lines(prior: &Value, next: &Value) -> Result<Vec<String>, String> {
    let (Some(prior), Some(next)) = (prior.as_object(), next.as_object()) else {
        return Err(
            "the VTA's preview shows no document, so the change can't be shown. Nothing was \
             published"
                .into(),
        );
    };
    let names: std::collections::BTreeSet<&String> = prior.keys().chain(next.keys()).collect();
    let mut lines = Vec::new();
    for name in names {
        let (before, after) = (prior.get(name), next.get(name));
        if before == after {
            continue;
        }
        let what = match (before, after) {
            (None, _) => "added",
            (_, None) => "removed",
            _ => "changed",
        };
        lines.push(format!("{what} {}:", shown(name)));
        for (sign, value) in [('-', before), ('+', after)] {
            let Some(value) = value else { continue };
            let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
            lines.extend(text.lines().map(|l| format!("  {sign} {}", shown(l))));
        }
    }
    if lines.is_empty() {
        lines.push("(the document stays as it is)".into());
    }
    Ok(lines)
}

/// What became of an applied change. `own` is the VTA's own DID, whose log it
/// serves itself; another self-hosted one is not published until its log is
/// installed where it is served from.
fn applied_line(applied: &Value, own: bool) -> String {
    let version = shown(applied["newVersionId"].as_str().unwrap_or("(unchanged)"));
    if self_published(applied) && !own {
        format!("{YELLOW}Written{RESET} as {version}, and not published yet.")
    } else {
        format!("{GREEN}Published{RESET} at {version}.")
    }
}

fn self_published(applied: &Value) -> bool {
    applied["publication"]["selfPublish"] == true
}

/// Preview the change, show it, then apply it, resubmitting the same request
/// while the VTA holds it for the caller's approval. `prior` is the document at
/// `version`, and the change is made to that version only.
pub(super) async fn edit(
    client: &VtaClient,
    did: &str,
    (prior, version): (&Value, String),
    body: UpdateDidWebvhBody,
    yes: bool,
    approve: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut request = request_of(did, body)?;
    // Else a change made meanwhile would be undone and not shown.
    request.expected_version_id.get_or_insert(version);
    request.dry_run = true;
    let answer = client.update_did(&request).await?;
    let preview = &answer["preview"];
    tell!("Changing {}, which has key roles:", shown(did));
    for line in change_lines(prior, &preview["document"])? {
        tell!("  {}", shown(&line));
    }
    for c in preview["changes"].as_array().into_iter().flatten() {
        tell!(
            "  {CYAN}{:<22}{RESET} {DIM}{}{RESET}",
            shown(c["op"].as_str().unwrap_or("?")),
            shown(c["role"].as_str().unwrap_or("")),
        );
    }
    for w in preview["warnings"].as_array().into_iter().flatten() {
        tell!(
            "  {YELLOW}warning:{RESET} {}",
            shown(w.as_str().unwrap_or_default())
        );
    }
    if !yes {
        let go = dialoguer::Confirm::new()
            .with_prompt("Publish?")
            .default(false)
            .interact()?;
        if !go {
            eprintln!("Cancelled. Nothing was published.");
            return Ok(());
        }
    }
    request.dry_run = false;
    request.preview_id = preview["previewId"].as_str().map(str::to_string);
    let mut hold = ApprovalHold::new(approve);
    loop {
        match await_apply(did, APPLY_ANSWER_WAIT, client.update_did(&request)).await? {
            Ok(applied) => {
                let own = client.vta_did() == Some(did);
                println!("{}", applied_line(&applied, own));
                if own {
                    print_serverless_hint(self_published(&applied), did);
                } else {
                    print_redeploy_hint(self_published(&applied), did);
                }
                return Ok(());
            }
            Err(VtaError::NextStep(step))
                if UPDATE.iter().any(|t| step.holds_for_approval_of(t)) =>
            {
                let id = request.preview_id.as_deref();
                if !hold.on_hold(client, &step, UPDATE, id).await? {
                    return Ok(());
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::super::webvh::cmd_webvh_did_edit;
    use super::super::webvh_edit::EditFlags;
    use super::*;

    const DID: &str = "did:webvh:QmScid:host.example:shop";

    /// A VTA with one DID that records what it is asked. Its newest update task
    /// is 1.2 where `older`.
    struct Vta {
        level: u8,
        older: bool,
        asked: Mutex<Vec<(String, Value)>>,
    }

    impl vta_sdk::client::loopback::LoopbackSink for Vta {
        fn dispatch(&self, uri: &str, payload: &Value) -> Result<Value, VtaError> {
            self.asked
                .lock()
                .unwrap()
                .push((uri.to_string(), payload.clone()));
            let document = json!({ "id": DID, "keyAssurance": { "level": self.level } });
            if self.older && uri == TASK_VTA_DIDS_UPDATE_1_3 {
                return Err(VtaError::UnsupportedTaskType {
                    type_uri: uri.into(),
                    served_versions: vec![],
                });
            }
            if UPDATE.contains(&uri) {
                if !payload["methodParameters"].is_null() {
                    return Err(VtaError::Rejected {
                        code: "vta/dids:methodParameterUnsupported".into(),
                        message: "`ttlSeconds`: the preview cannot show it".into(),
                        details: None,
                    });
                }
                return Ok(if payload["dryRun"] == true {
                    json!({ "did": DID, "outcome": "preview", "preview": {
                        "previewId": "preview-0123456789", "method": "webvh",
                        "expiresAt": "2027-01-01T00:00:00Z",
                        "changes": [{ "op": "rotateUpdateKey", "role": "update" }],
                        "document": payload["document"], "updateKeyRotates": true,
                    }})
                } else {
                    json!({ "did": DID, "outcome": "applied", "newVersionId": "4-QmNew" })
                });
            }
            if uri.contains("vta/webvh/dids/update/") {
                return Ok(json!({
                    "did": DID, "newVersionId": "4-QmNew", "newScid": "QmScid",
                    "newLogEntry": "{}", "updateKeysCount": 1,
                    "preRotationKeyCount": 1, "serverless": false,
                }));
            }
            let entry = json!({ "versionId": "3-QmHead", "state": document });
            Ok(json!({ "log": entry.to_string(), "record": {
                "did": DID, "contextId": "shop", "serverId": "h", "mnemonic": "shop",
                "scid": "QmScid", "portable": false, "logEntryCount": 3,
                "createdAt": "2026-12-30T00:00:00Z", "updatedAt": "2026-12-30T00:00:00Z",
            }}))
        }
    }

    async fn run(level: u8, older: bool, ttl: Option<u32>) -> (Vec<(String, Value)>, String) {
        let vta = Arc::new(Vta {
            level,
            older,
            asked: Mutex::default(),
        });
        let file = std::env::temp_dir().join(format!("pnm-edit-{}.json", rand::random::<u64>()));
        let document = json!({ "id": DID, "keyAssurance": { "level": level }, "service": [] });
        std::fs::write(&file, document.to_string()).unwrap();
        let flags = EditFlags {
            document_file: ttl.is_none().then(|| file.clone()),
            ttl,
            ..EditFlags::default()
        };
        let client = VtaClient::loopback(vta.clone());
        let error = cmd_webvh_did_edit(&client, DID, flags, true, false)
            .await
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        std::fs::remove_file(file).unwrap();
        let asked = vta.asked.lock().unwrap().clone();
        (asked, error)
    }

    fn updates(asked: &[(String, Value)]) -> Vec<&(String, Value)> {
        asked
            .iter()
            .filter(|(uri, _)| uri.contains("dids/update/"))
            .collect()
    }

    /// The defect: `edit` sent the level-1 task whatever the DID was.
    #[tokio::test]
    async fn a_did_with_key_roles_is_previewed_and_then_changed_by_its_own_task() {
        let (asked, error) = run(2, false, None).await;
        assert_eq!(error, "");
        let updates = updates(&asked);
        assert_eq!(updates.len(), 2, "{updates:?}");
        for (uri, payload) in &updates {
            assert_eq!(uri, TASK_VTA_DIDS_UPDATE_1_3);
            assert_eq!(payload["document"]["service"], json!([]));
            assert_eq!(payload["expectedVersionId"], "3-QmHead");
        }
        assert_eq!(updates[0].1["dryRun"], true);
        assert_eq!(updates[1].1["previewId"], "preview-0123456789");
        assert!(updates[1].1.get("dryRun").is_none());
    }

    #[tokio::test]
    async fn an_older_vta_is_asked_the_version_before() {
        let (asked, error) = run(2, true, None).await;
        assert_eq!(error, "");
        assert_eq!(updates(&asked).last().unwrap().0, TASK_VTA_DIDS_UPDATE_1_2);
    }

    #[tokio::test]
    async fn a_level_one_did_is_changed_as_before() {
        let (asked, error) = run(1, false, None).await;
        assert_eq!(error, "");
        let updates = updates(&asked);
        assert_eq!(updates.len(), 1, "{updates:?}");
        assert!(updates[0].0.contains("vta/webvh/dids/update/"));
    }

    /// What the VTA can't change here is shown in its own words.
    #[tokio::test]
    async fn a_refused_parameter_shows_what_the_vta_says() {
        let (_, error) = run(2, false, Some(300)).await;
        assert!(error.contains("the preview cannot show it"), "{error}");
    }

    /// The names of the changed members alone did not say what is approved.
    #[test]
    fn a_changed_address_is_shown_before_and_after() {
        let at = |uri: &str| json!({ "id": "#a", "type": "T", "serviceEndpoint": uri });
        let prior = json!({ "id": DID, "kept": 1, "gone": "v",
            "service": [at("https://old.example")] });
        let next = json!({ "id": DID, "kept": 1, "new\nline": true,
            "service": [at("https://new.example")] });
        let text = change_lines(&prior, &next).unwrap().join("\n");
        for expected in [
            "changed service:",
            "-     \"serviceEndpoint\": \"https://old.example\"",
            "+     \"serviceEndpoint\": \"https://new.example\"",
            "removed gone:",
            "added new\\nline:",
        ] {
            assert!(text.contains(expected), "no `{expected}` in:\n{text}");
        }
        assert!(!text.contains("kept"), "{text}");
        assert!(change_lines(&prior, &Value::Null).is_err());
    }

    /// A self-hosted DID is published by whoever serves it, not by the VTA.
    #[test]
    fn a_self_hosted_did_is_not_called_published() {
        let applied = |own_host: bool| {
            json!({ "newVersionId": "4-QmNew",
                "publication": { "selfPublish": own_host } })
        };
        assert!(applied_line(&applied(true), false).contains("not published yet"));
        for (own_host, own) in [(true, true), (false, false)] {
            let line = applied_line(&applied(own_host), own);
            assert!(line.contains("Published"), "{line}");
        }
    }

    #[test]
    fn an_audit_label_is_refused_and_not_lost() {
        let body = UpdateDidWebvhBody {
            label: Some("move".into()),
            ..Default::default()
        };
        let e = request_of(DID, body).unwrap_err();
        assert!(e.contains("audit label"), "{e}");
    }

    #[test]
    fn a_level_one_parameter_is_refused_by_name() {
        let body = UpdateDidWebvhBody {
            pre_rotation_count: Some(2),
            ..Default::default()
        };
        let e = request_of(DID, body).unwrap_err();
        assert!(e.contains("pre-rotation count"), "{e}");
    }
}
