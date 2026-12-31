//! The approver's side of the VTC's administrator action list
//! (`vtc/admin/actions/*`, `task-consent/decision/0.2`).
//!
//! An action carries the exact payload that will execute, its digest, and a
//! summary whose every field is a JSON Pointer into that payload. Before an
//! approver decides, [`verify_action`] recomputes the digest, checks that the
//! words around the fields are the ones released with this client, and
//! re-derives each field, refusing on any mismatch (VTI-APV-011 / -013): what
//! the approver reads is derived from what will run, not asserted beside it.
//! [`decision_for`] builds the decision over this approver's own challenge.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// `task-consent/decision/0.2`'s generated types, for a caller that decides.
pub use vti_specs::task_consent::decision::v0_2 as decision_v0_2;

/// Domain tag of the challenge-salted digest an approver signs —
/// `vti_common::task_consent`'s, which the VTC and VTA share.
const DIGEST_DOMAIN: &[u8] = b"vta/task-consent/v1\0";

fn multihash(bytes: &[u8]) -> String {
    let mut mh = vec![0x12, 0x20];
    mh.extend_from_slice(&Sha256::digest(bytes));
    multibase::encode(multibase::Base::Base58Btc, mh)
}

fn jcs(payload: &Value) -> Result<String, String> {
    serde_json_canonicalizer::to_string(payload).map_err(|e| e.to_string())
}

/// An action's `payloadDigest`: SHA-256 over the payload's RFC 8785
/// canonicalisation, as a base58btc multihash.
pub fn payload_digest(payload: &Value) -> Result<String, String> {
    Ok(multihash(jcs(payload)?.as_bytes()))
}

/// The digest an approver's decision echoes: the type URI and canonical
/// payload, length-prefixed, salted with that approver's challenge.
pub fn wire_digest(type_uri: &str, payload: &Value, challenge: &str) -> Result<String, String> {
    let canonical = jcs(payload)?;
    let mut h = Sha256::new();
    h.update(DIGEST_DOMAIN);
    h.update((type_uri.len() as u64).to_be_bytes());
    h.update(type_uri.as_bytes());
    h.update((canonical.len() as u64).to_be_bytes());
    h.update(canonical.as_bytes());
    h.update(challenge.as_bytes());
    let mut mh = vec![0x12, 0x20];
    mh.extend_from_slice(&h.finalize());
    Ok(multibase::encode(multibase::Base::Base58Btc, mh))
}

/// An action whose summary was re-derived from its payload.
#[derive(Debug, Clone)]
pub struct VerifiedAction {
    /// The title, its placeholders filled from the re-derived fields. One line of plain text:
    /// control, line-break and format characters are escaped, here and in the effect.
    pub title: String,
    /// The effect, likewise.
    pub effect: Option<String>,
    /// Each field's name and re-derived value, in name order. As they are in the payload: escape
    /// them before showing them.
    pub fields: Vec<(String, Value)>,
    /// The action as the VTC sent it.
    pub action: Value,
}

fn display(v: &Value) -> String {
    match v {
        Value::Null => "—".into(),
        Value::String(s) => s.clone(),
        Value::Array(items) if items.is_empty() => "none".into(),
        Value::Array(items) => items.iter().map(display).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// `template` with each `{name}` replaced by that field's value, as one line of plain text. In one
/// pass: a value that itself reads `{name}` stays as it is.
fn fill(template: &str, fields: &[(String, Value)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];
        let named = rest.find('}').and_then(|close| {
            let (_, value) = fields.iter().find(|(name, _)| *name == rest[1..close])?;
            Some((value, close + 1))
        });
        let len = match named {
            Some((value, len)) => {
                out.push_str(&display(value));
                len
            }
            None => {
                out.push('{');
                1
            }
        };
        rest = &rest[len..];
    }
    out.push_str(rest);
    vta_sdk::untrusted_text::sanitize_display_bounded(&out, usize::MAX)
}

/// Recompute `payloadDigest` and re-derive every summary field from
/// `payload`. Refused on any mismatch: an action whose summary does not
/// follow from its payload must not be decided.
///
/// Refused too when the words are not ones this client was released with
/// ([`unknown_template`] tells that case apart).
pub fn verify_action(action: &Value) -> Result<VerifiedAction, String> {
    let payload = &action["payload"];
    let claimed = action["payloadDigest"].as_str().unwrap_or_default();
    if payload_digest(payload)? != claimed {
        return Err("the action's payloadDigest does not match its payload".into());
    }
    if let Some(unknown) = unknown_template(action) {
        return Err(unknown.to_string());
    }
    if action["summary"]["templateDigest"] != template_digest(action)? {
        return Err("the action's description is not the one its templateDigest names".into());
    }
    let summary = &action["summary"];
    let mut fields = Vec::new();
    if let Some(map) = summary["fields"].as_object() {
        for (name, field) in map {
            let pointer = field["pointer"].as_str().unwrap_or_default();
            let derived = payload.pointer(pointer).cloned().unwrap_or(Value::Null);
            if derived != field["value"] {
                return Err(format!(
                    "the summary's {name} does not match the payload at {pointer}"
                ));
            }
            fields.push((name.clone(), derived));
        }
    }
    Ok(VerifiedAction {
        title: fill(summary["title"].as_str().unwrap_or_default(), &fields),
        effect: summary["effect"].as_str().map(|e| fill(e, &fields)),
        fields,
        action: action.clone(),
    })
}

/// The digest of the template `action` is described with, over what a renderer takes from it:
/// kind, task type, title, effect, and each field's name, pointer and format.
fn template_digest(action: &Value) -> Result<String, String> {
    let summary = &action["summary"];
    let fields: serde_json::Map<String, Value> = summary["fields"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, f)| {
            let def = json!({ "pointer": f["pointer"], "format": f["format"] });
            (name.clone(), def)
        })
        .collect();
    payload_digest(&json!({
        "kind": action["kind"],
        "typeUri": action["typeUri"],
        "title": summary["title"],
        "effect": summary.get("effect").cloned().unwrap_or_else(|| json!("")),
        "fields": fields,
    }))
}

/// A description this client was not released with, so it cannot vouch that the words say what
/// the payload does.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "this program does not know the description that the community sent for `{kind}` \
     ({type_uri}), so it cannot check that the description says what would run. A community on a \
     newer release can have descriptions that this program lacks: upgrade this program and look \
     again"
)]
pub struct UnknownTemplate {
    /// The action's `kind`, as the community sent it.
    pub kind: String,
    /// The task the payload would run as.
    pub type_uri: String,
}

/// `Some` when all that stands in the way of [`verify_action`] is a description this client does
/// not know: the payload is the one its digest names, and can be shown as it is. Such an action
/// must not be approved from here; declining it is safe.
#[must_use]
pub fn unknown_template(action: &Value) -> Option<UnknownTemplate> {
    let digest = payload_digest(&action["payload"]).ok()?;
    if action["payloadDigest"] != digest {
        return None;
    }
    let template = template_digest(action).ok()?;
    if action["summary"]["templateDigest"] != template
        || crate::action_templates::is_known(&template)
    {
        return None;
    }
    let text = |k: &str| action[k].as_str().unwrap_or("?").to_string();
    Some(UnknownTemplate {
        kind: text("kind"),
        type_uri: text("typeUri"),
    })
}

/// The `task-consent/decision/0.2` payload deciding `action`, over the
/// challenge this approver was shown. `None` when the action offers this
/// caller no challenge — they may not decide it now.
pub fn decision_for(
    action: &Value,
    approve: bool,
    reason: Option<&str>,
) -> Result<Option<vti_specs::task_consent::decision::v0_2::Payload>, String> {
    let Some(challenge) = action["challenge"].as_str() else {
        return Ok(None);
    };
    let type_uri = action["typeUri"].as_str().unwrap_or_default();
    let mut payload = json!({
        "challenge": challenge,
        "payloadDigest": wire_digest(type_uri, &action["payload"], challenge)?,
        "decision": if approve { "approve" } else { "deny" },
        "actionId": action["actionId"],
    });
    if let Some(r) = reason {
        payload["reason"] = json!(r);
    }
    serde_json::from_value(payload)
        .map(Some)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action() -> Value {
        let payload =
            json!({ "subject": "did:key:z6MkSubject", "fromRole": "member", "toRole": "admin" });
        json!({
            "actionId": "act-0123456789abcdef",
            "kind": "acl.grant.authority",
            "typeUri": concat!("https://trusttasks.org/spec/", "acl/change-role/0.1"),
            "payload": payload,
            "payloadDigest": payload_digest(&payload).unwrap(),
            "challenge": "c".repeat(64),
            "summary": {
                "title": "Promote {subject} from {fromRole} to unrestricted administrator",
                "effect": "{subject} will be able to grant and remove any authority in this \
                           community, including yours.",
                "templateDigest": "zQmQX9Dx7cDqLtcoTNuDSWWo5nJTGecB9CqRLKgpd4es1c9",
                "fields": {
                    "subject": { "pointer": "/subject", "format": "did", "value": "did:key:z6MkSubject" },
                    "fromRole": { "pointer": "/fromRole", "format": "text", "value": "member" },
                    "toRole": { "pointer": "/toRole", "format": "text", "value": "admin" },
                },
            },
        })
    }

    #[test]
    fn a_summary_that_follows_from_its_payload_verifies() {
        let v = verify_action(&action()).unwrap();
        assert_eq!(
            v.title,
            "Promote did:key:z6MkSubject from member to unrestricted administrator"
        );
    }

    #[test]
    fn a_title_is_one_line_of_plain_text_and_filled_once() {
        let fields = [
            (
                "name".to_string(),
                json!("join\n\u{1b}[2J\u{202e}\u{2028} {reason}"),
            ),
            ("reason".to_string(), json!("tidy up")),
        ];
        assert_eq!(
            fill("Replace {name} {other}: {reason}", &fields),
            r"Replace join\n\u{1b}[2J\u{202e}\u{2028} {reason} {other}: tidy up"
        );
    }

    #[test]
    fn a_summary_that_does_not_is_refused() {
        let mut a = action();
        a["summary"]["fields"]["subject"]["value"] = json!("did:key:z6MkSomeoneElse");
        assert!(verify_action(&a).is_err());
        let mut a = action();
        a["payload"]["toRole"] = json!("moderator");
        assert!(verify_action(&a).is_err(), "digest no longer matches");
    }

    /// `action`, its `templateDigest` the one its own words give: what a community that made up
    /// the words would send.
    fn restated(change: impl FnOnce(&mut Value)) -> Value {
        let mut a = action();
        change(&mut a);
        a["summary"]["templateDigest"] = json!(template_digest(&a).unwrap());
        a
    }

    #[test]
    fn words_other_than_the_released_ones_are_refused_under_the_released_digest() {
        type Change = fn(&mut Value);
        let changes: [Change; 7] = [
            |a| a["summary"]["title"] = json!("Rename {subject}"),
            |a| a["summary"]["effect"] = json!("Nothing changes."),
            |a| drop(a["summary"].as_object_mut().unwrap().remove("effect")),
            // The new role is left out, or goes by another name.
            |a| {
                drop(
                    a["summary"]["fields"]
                        .as_object_mut()
                        .unwrap()
                        .remove("toRole"),
                )
            },
            |a| {
                let fields = a["summary"]["fields"].as_object_mut().unwrap();
                let role = fields.remove("toRole").unwrap();
                fields.insert("formerRole".into(), role);
            },
            |a| a["summary"]["fields"]["subject"]["format"] = json!("text"),
            |a| a["kind"] = json!("acl.reduce.authority"),
        ];
        for (n, change) in changes.into_iter().enumerate() {
            let mut a = action();
            change(&mut a);
            let e = verify_action(&a).unwrap_err();
            assert!(e.contains("templateDigest"), "{n}: {e}");
            assert_eq!(unknown_template(&a), None, "{n}");
            // With the digest of its own words, it is a description nobody released.
            let a = restated(change);
            let e = verify_action(&a).unwrap_err();
            assert!(e.contains("upgrade this program"), "{n}: {e}");
            assert!(unknown_template(&a).is_some(), "{n}");
        }
    }

    #[test]
    fn an_action_without_a_description_is_refused() {
        let mut a = action();
        a.as_object_mut().unwrap().remove("summary");
        assert!(verify_action(&a).is_err());
    }

    #[test]
    fn a_payload_that_its_digest_does_not_name_is_not_only_an_unknown_description() {
        let mut a = restated(|a| a["summary"]["title"] = json!("Do something new"));
        assert!(unknown_template(&a).is_some());
        a["payload"]["toRole"] = json!("moderator");
        assert_eq!(unknown_template(&a), None);
        assert!(verify_action(&a).unwrap_err().contains("payloadDigest"));
    }

    #[test]
    fn the_decision_echoes_the_salted_digest() {
        let a = action();
        let d = decision_for(&a, true, Some("ok")).unwrap().unwrap();
        let v = serde_json::to_value(&d).unwrap();
        assert_eq!(v["decision"], "approve");
        assert_eq!(v["actionId"], "act-0123456789abcdef");
        assert_ne!(v["payloadDigest"], a["payloadDigest"], "salted");
        let mut no = a.clone();
        no.as_object_mut().unwrap().remove("challenge");
        assert!(decision_for(&no, true, None).unwrap().is_none());
    }
}
