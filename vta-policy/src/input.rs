//! Assemble a [`PolicyInput`] for a task about to be dispatched.
//!
//! The caller supplies the authoritative [`TaskClass`] it looked up from the
//! compiled dispatch table (`class_for`); this module never reads the registry.
//! An unclassified task (`class == None`) gets [`TaskClass::floor`] — the
//! fail-safe maximum — so an unknown task is treated as maximally consequential
//! rather than waved through.
//!
//! Subject and context are best-effort extractions from the payload's common
//! fields. A future refinement carries an explicit `subjectPath` per task (as
//! the registry does) rather than probing well-known field names.

use serde_json::Value;

use super::types::{Consumer, PolicyInput, PolicyRequest, TaskClass};

/// Payload fields that commonly identify the subject a task acts on, in
/// precedence order. Best-effort until an explicit per-task subjectPath exists.
const SUBJECT_FIELDS: &[&str] = &["did", "mnemonic", "subject", "target", "credentialId", "id"];

/// Payload fields that carry the trust-context id.
const CONTEXT_FIELDS: &[&str] = &["contextId", "context_id"];

/// The identifier the task acts on, by the same precedence `PolicyInput` uses —
/// so the subject a policy authorized is the subject an approver is shown.
pub fn subject_of(payload: &Value) -> Option<String> {
    first_string(payload, SUBJECT_FIELDS).map(str::to_string)
}

/// Framework `ext` key under which an enrolled consumer records the origin of the
/// page that proposed a task. Written by the *device*, from the value its runtime
/// attested — never by the page about itself.
pub const ORIGIN_EXT_KEY: &str = "openvtc.origin";

/// The web origin that proposed this task, if it came from a relying party.
///
/// Read from `payload.ext`, which means it is inside the payload digest: the
/// origin an approver is shown is bound to the payload that executes, and cannot
/// be swapped after the approval. It is only as trustworthy as the enrolled
/// device that stamped it — which is exactly the trust the VTA already places in
/// that device by authenticating it, and no more.
pub fn origin_of(payload: &Value) -> Option<String> {
    payload
        .get("ext")
        .and_then(|e| e.get(ORIGIN_EXT_KEY))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Payload field carrying the list of contexts a task acts in (`acl/grant`
/// 0.1, `acl/update` 0.1, …).
const CONTEXTS_FIELD: &str = "contexts";

/// The authority-scope members an ACL write sets (`acl/grant` 0.3 under
/// `entry`, `acl/update` 0.3 at the top level): `{"scope": "all" | "none" |
/// "contexts", "contexts": [...]}`.
const SCOPE_FIELDS: &[&str] = &["act", "approve"];

/// Where a task reaches, as its payload says (VTI-APV-001, VTI-APV-006).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperationReach {
    /// Every context the payload names, in order, without repeats: its
    /// `contextId`, each entry of its `contexts` list, and each context an act
    /// or approve scope it sets names.
    pub contexts: Vec<String>,
    /// The payload sets an act or approve scope of `all`: it creates or widens
    /// unrestricted scope (VTI-APV-014), which reaches every context.
    pub unrestricted: bool,
}

impl OperationReach {
    /// Whether the task reaches every context of the node or none: it names
    /// no context, or sets an unrestricted scope (VTI-APV-006).
    pub fn node_wide(&self) -> bool {
        self.unrestricted || self.contexts.is_empty()
    }
}

/// Where the task whose payload is `payload` reaches ([`OperationReach`]).
///
/// An operation that reaches several contexts must satisfy the approval rule
/// that applies in each (VTI-APV-001), and its approvers must hold approve
/// authority covering each (VTI-APV-006); one that reaches every context or
/// none needs every applicable rule and approve scope `all`.
pub fn reach_of(payload: &Value) -> OperationReach {
    let mut reach = OperationReach::default();
    let mut push = |c: &str| {
        if !c.is_empty() && !reach.contexts.iter().any(|o| o == c) {
            reach.contexts.push(c.to_string());
        }
    };
    if let Some(c) = first_string(payload, CONTEXT_FIELDS) {
        push(c);
    }
    if let Some(list) = payload.get(CONTEXTS_FIELD).and_then(Value::as_array) {
        for c in list.iter().filter_map(Value::as_str) {
            push(c);
        }
    }
    let mut unrestricted = false;
    for holder in [Some(payload), payload.get("entry")].into_iter().flatten() {
        for field in SCOPE_FIELDS {
            let Some(scope) = holder.get(*field) else {
                continue;
            };
            if scope.get("scope").and_then(Value::as_str) == Some("all") {
                unrestricted = true;
            }
            if let Some(list) = scope.get(CONTEXTS_FIELD).and_then(Value::as_array) {
                for c in list.iter().filter_map(Value::as_str) {
                    push(c);
                }
            }
        }
    }
    reach.unrestricted = unrestricted;
    reach
}

fn first_string<'a>(payload: &'a Value, fields: &[&str]) -> Option<&'a str> {
    fields
        .iter()
        .find_map(|f| payload.get(*f).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
}

/// Build the [`PolicyInput`] the evaluator consumes.
///
/// - `class` is the authoritative classification from `class_for`; `None`
///   applies the fail-safe [`TaskClass::floor`].
/// - `caller_did` is the authenticated consumer's DID (from the auth claims).
/// - `caller_acr` / `caller_amr` are the session's assurance level + method
///   references (from the auth claims), so a policy can gate on step-up state.
///   An empty `caller_acr` is treated as "unset" (omitted).
/// - `payload` is the inbound task payload, probed for subject + context.
pub fn build_policy_input(
    type_uri: &str,
    payload: &Value,
    caller_did: &str,
    caller_acr: &str,
    caller_amr: &[String],
    class: Option<TaskClass>,
) -> PolicyInput {
    let class = class.unwrap_or_else(TaskClass::floor);
    // PolicyInput.contextId is required (minLength 1); fall back to "default"
    // so an untagged task still evaluates against the all-contexts policy.
    let context_id = first_string(payload, CONTEXT_FIELDS)
        .unwrap_or("default")
        .to_string();

    PolicyInput {
        request: PolicyRequest {
            type_uri: type_uri.to_string(),
            kind: None,
            subject: first_string(payload, SUBJECT_FIELDS).map(str::to_string),
            payload_digest: None,
            side_effects: class.side_effects,
            exposure: class.exposure,
        },
        site: None,
        context_id,
        consumer: Consumer {
            did: caller_did.to_string(),
            kind: None,
            device_id: None,
            last_user_verification_at: None,
            network_class: None,
            // A session that has not stepped up is `aal1`, not "no assurance".
            // This used to omit the field when the claim was empty, and while
            // the `[auth.step_up]` floors did the gating that was harmless.
            // They are gone, so the rules are the only trigger — and the
            // natural rule an operator writes,
            // `input.consumer.acr != "aal2" => requireStepUp`, is *undefined*
            // rather than true against an absent `acr`. It would silently fail
            // to fire for exactly the un-elevated sessions it was written to
            // catch. Absence reads as the most restrictive value instead.
            acr: Some(if caller_acr.is_empty() {
                "aal1".to_string()
            } else {
                caller_acr.to_string()
            }),
            amr: caller_amr.to_vec(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Discloses, SideEffectLevel};
    use serde_json::json;

    /// VTI-APV-001, VTI-APV-006: every context a task names is one it
    /// reaches; naming none, or setting an `all` scope, reaches every context.
    #[test]
    fn vti_apv_006_reach_lists_every_named_context_once() {
        let r = reach_of(&json!({ "contextId": "a", "contexts": ["b", "a", "", 3, "c"] }));
        assert_eq!(r.contexts, vec!["a", "b", "c"]);
        assert!(!r.node_wide());
        assert_eq!(reach_of(&json!({ "contexts": ["x"] })).contexts, vec!["x"]);
        assert!(reach_of(&json!({ "did": "did:key:z" })).node_wide());
        assert!(reach_of(&json!({ "contexts": [] })).node_wide());

        // acl/grant 0.3: the entry's act and approve scopes.
        let grant = reach_of(&json!({ "entry": {
            "act": { "scope": "contexts", "contexts": ["acme/eng"] },
            "approve": { "scope": "contexts", "contexts": ["acme/ops"] },
        }}));
        assert_eq!(grant.contexts, vec!["acme/eng", "acme/ops"]);
        assert!(!grant.node_wide());
        // acl/update 0.3 widening to unrestricted act scope (VTI-APV-014).
        let widen = reach_of(&json!({ "subject": "did:key:z", "act": { "scope": "all" } }));
        assert!(widen.unrestricted && widen.node_wide());
        let none = reach_of(&json!({ "contextId": "a", "act": { "scope": "none" } }));
        assert!(!none.node_wide());
    }

    #[test]
    fn uses_supplied_class_and_extracts_subject_and_context() {
        let payload = json!({ "did": "did:webvh:abc", "contextId": "ctxA", "foo": 1 });
        let class = Some(TaskClass::new(
            SideEffectLevel::Destructive,
            Discloses::None,
            false,
        ));
        let input = build_policy_input(
            "https://…/delete/0.1",
            &payload,
            "did:key:zCaller",
            "",
            &[],
            class,
        );

        assert_eq!(input.request.side_effects, SideEffectLevel::Destructive);
        assert_eq!(input.request.subject.as_deref(), Some("did:webvh:abc"));
        assert_eq!(input.context_id, "ctxA");
        assert_eq!(input.consumer.did, "did:key:zCaller");
    }

    /// An un-elevated session is `aal1` on the wire, never an absent field.
    ///
    /// The rules are the only thing that gates a task now, and the rule an
    /// operator naturally writes is `input.consumer.acr != "aal2"`. Against an
    /// *absent* `acr` that expression is undefined, not true — so the rule
    /// would fail to fire for precisely the sessions it was written to catch,
    /// and it would fail silently. Absence must read as the most restrictive
    /// value.
    #[test]
    fn an_unelevated_session_reports_aal1_rather_than_nothing() {
        let input = build_policy_input(
            "https://…/grant/0.1",
            &json!({}),
            "did:key:zCaller",
            "", // no acr claim on the session
            &[],
            None,
        );
        assert_eq!(input.consumer.acr.as_deref(), Some("aal1"));

        // A real value passes through untouched.
        let elevated = build_policy_input(
            "https://…/grant/0.1",
            &json!({}),
            "did:key:zCaller",
            "aal2",
            &[],
            None,
        );
        assert_eq!(elevated.consumer.acr.as_deref(), Some("aal2"));
    }

    #[test]
    fn unclassified_task_gets_the_fail_safe_floor() {
        let input = build_policy_input(
            "https://…/unknown/0.1",
            &json!({}),
            "did:key:z",
            "",
            &[],
            None,
        );
        // floor = mutating / secret / actsAsSubject — maximally consequential.
        assert_eq!(input.request.side_effects, SideEffectLevel::Mutating);
        assert_eq!(input.request.exposure.discloses, Discloses::Secret);
        assert!(input.request.exposure.acts_as_subject);
        assert_eq!(
            input.context_id, "default",
            "missing context falls back to default"
        );
        assert!(input.request.subject.is_none());
    }

    #[test]
    fn subject_precedence_prefers_did_over_mnemonic() {
        let payload = json!({ "mnemonic": "alice", "did": "did:webvh:xyz" });
        let input = build_policy_input("t", &payload, "c", "", &[], Some(TaskClass::floor()));
        assert_eq!(input.request.subject.as_deref(), Some("did:webvh:xyz"));
    }
}
