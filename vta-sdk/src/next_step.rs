//! Reading a `trust-task-next-step` reply (SPEC §8.6).
//!
//! A next step is neither a success nor a failure: the recipient understood the
//! request, cannot complete it in isolation, and names what it expects first. The
//! task stays open on its `threadId`. A client must therefore **never** read a
//! next step as the request's result — its payload is not the `#response` shape,
//! and a caller deserialising it would report a missing field instead of "your
//! request is waiting on somebody".
//!
//! [`NextStep::from_document`] recognises one and reads the members a client acts
//! on. [`VtaClient`](crate::client::VtaClient) turns every next step it receives
//! into [`VtaError::NextStep`](crate::error::VtaError::NextStep), and
//! `dispatch_trust_task_held` resubmits a held request as its continuation asks.

use std::time::Duration;

/// The Type URI prefix of every `trust-task-next-step` version. Matched by prefix
/// so a later version is recognised as a next step, not mistaken for a result.
pub const NEXT_STEP_TYPE_PREFIX: &str = "https://trusttasks.org/spec/trust-task-next-step/";

/// The framework bounds on an `hcp/*` hold's `hint.retryAfter`, in seconds
/// (`hcp/grants/request/0.1#next-step-hint`).
const RETRY_AFTER_BOUNDS: std::ops::RangeInclusive<u64> = 1..=3600;

/// What happens once the expected task completes (`trust-task-next-step`
/// `continuation`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Continuation {
    /// The expected task is a prerequisite: the requester re-issues the original
    /// request — a **new document with a fresh `id` and the same `threadId`**, which
    /// SPEC §8.4 distinguishes from a retry (a retry is bit-for-bit identical).
    Resubmit,
    /// The expected task *is* the continuation; the original request is not
    /// re-issued.
    Proceed,
    /// A value this client does not know. Never resubmitted on.
    Other(String),
}

/// A `trust-task-next-step` reply, as far as a requester acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextStep {
    /// The thread the task stays open on — the request's `threadId` (or `id`).
    pub thread_id: Option<String>,
    /// What happens once an expected task completes.
    pub continuation: Continuation,
    /// The Type URIs the recipient will accept next, in its order of preference.
    /// More than one entry means alternatives.
    pub expects: Vec<String>,
    /// How long to wait before resubmitting, when the entry naming the original
    /// request carried a valid `hint.retryAfter`. `None` when there was none, or
    /// when the hint failed its definition (a hint that fails is ignored, as if
    /// absent).
    pub retry_after: Option<Duration>,
    /// The recipient's human-readable reason, if it gave one. Non-normative.
    pub message: Option<String>,
    /// The `hint` of the entry expecting `auth/step-up/approve-response`: the
    /// `approve-request` payload an inline step-up asks the caller to answer
    /// (subject, challenge, `boundTo`, reason, accepted evidence). Unchecked
    /// here; [`VtaClient::approve_step_up`](crate::client::VtaClient) checks it
    /// against its schema before answering.
    pub approve_request: Option<serde_json::Value>,
}

impl NextStep {
    /// Whether `doc` is a `trust-task-next-step` document.
    pub fn is_next_step(doc: &serde_json::Value) -> bool {
        doc.get("type")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|t| t.starts_with(NEXT_STEP_TYPE_PREFIX))
    }

    /// Read `doc` as the next step answering a request of `request_type`, or
    /// `None` when it is not a next step.
    ///
    /// `retry_after` is read only from the `expects` entry naming `request_type`
    /// (with or without a `#request` fragment), and only as
    /// `hcp/grants/request/0.1#next-step-hint` defines it: an object holding
    /// exactly `retryAfter`, a whole number of seconds from 1 to 3600. Any other
    /// shape is ignored, as the definition requires.
    pub fn from_document(doc: &serde_json::Value, request_type: &str) -> Option<Self> {
        if !Self::is_next_step(doc) {
            return None;
        }
        let payload = doc.get("payload");
        let str_at = |v: Option<&serde_json::Value>, k: &str| {
            v.and_then(|v| v.get(k))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        // `resubmit` is the specification's default when the member is absent.
        let continuation = match str_at(payload, "continuation").as_deref() {
            None | Some("resubmit") => Continuation::Resubmit,
            Some("proceed") => Continuation::Proceed,
            Some(other) => Continuation::Other(other.to_string()),
        };
        let entries: Vec<&serde_json::Value> = payload
            .and_then(|p| p.get("expects"))
            .and_then(serde_json::Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        let expects = entries
            .iter()
            .filter_map(|e| e.get("typeUri").and_then(serde_json::Value::as_str))
            .map(str::to_string)
            .collect();
        let retry_after = entries
            .iter()
            .find(|e| {
                e.get("typeUri")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|t| bare(t) == bare(request_type))
            })
            .and_then(|e| e.get("hint"))
            .and_then(hold_hint);
        let approve_request = entries
            .iter()
            .find(|e| {
                e.get("typeUri")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(names_step_up_approval)
            })
            .and_then(|e| e.get("hint"))
            .filter(|h| h.is_object())
            .cloned();
        Some(Self {
            thread_id: doc
                .get("threadId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            continuation,
            expects,
            retry_after,
            message: str_at(payload, "message"),
            approve_request,
        })
    }

    /// Whether this next step asks for `request_type` to be re-issued: a
    /// `resubmit` continuation whose `expects` names that request.
    pub fn asks_resubmission_of(&self, request_type: &str) -> bool {
        self.continuation == Continuation::Resubmit
            && self.expects.iter().any(|t| bare(t) == bare(request_type))
    }

    /// Whether this next step holds `request_type` for a step-up: a
    /// `resubmit` continuation that names the request itself, or that expects
    /// the approver's `auth/step-up/approve-response` before the caller
    /// resubmits. Either way the caller's move is the same — wait, then
    /// re-issue the request.
    pub fn holds_for_approval_of(&self, request_type: &str) -> bool {
        self.asks_resubmission_of(request_type)
            || (self.continuation == Continuation::Resubmit
                && self.expects.iter().any(|t| names_step_up_approval(t)))
    }
}

/// Whether `type_uri` names a version of `auth/step-up/approve-response` this
/// SDK knows: 0.7, or 0.8, which a holder names beside it so that an approver
/// at key level 2 or 3 is never asked only for a version it may not sign
/// (VTI-KEY-234; approve-response/0.8 consumer item 6a).
fn names_step_up_approval(type_uri: &str) -> bool {
    [
        crate::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7,
        crate::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8,
    ]
    .iter()
    .any(|v| bare(type_uri) == bare(v))
}

impl std::fmt::Display for NextStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let continuation = match &self.continuation {
            Continuation::Resubmit => "resubmit",
            Continuation::Proceed => "proceed",
            Continuation::Other(o) => o.as_str(),
        };
        write!(
            f,
            "the task is open, waiting on a next step ({continuation}; expects {})",
            if self.expects.is_empty() {
                "nothing named".to_string()
            } else {
                self.expects.join(" or ")
            }
        )?;
        if let Some(wait) = self.retry_after {
            write!(f, "; resubmit after {}s", wait.as_secs())?;
        }
        if let Some(message) = &self.message {
            write!(f, ": {message}")?;
        }
        Ok(())
    }
}

/// A Type URI without its fragment (`#request`, `#response`).
fn bare(type_uri: &str) -> &str {
    type_uri.split('#').next().unwrap_or(type_uri)
}

/// `hcp/grants/request/0.1#next-step-hint`: `{ "retryAfter": 1..=3600 }`, no other
/// member (`additionalProperties: false`). Anything else is ignored.
fn hold_hint(hint: &serde_json::Value) -> Option<Duration> {
    let obj = hint.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let secs = obj.get("retryAfter")?.as_u64()?;
    RETRY_AFTER_BOUNDS
        .contains(&secs)
        .then(|| Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REQ: &str = "https://trusttasks.org/spec/hcp/grants/request/0.1";

    fn held(hint: serde_json::Value) -> serde_json::Value {
        json!({
            "id": "urn:uuid:n",
            "type": "https://trusttasks.org/spec/trust-task-next-step/0.1",
            "threadId": "urn:uuid:t",
            "payload": {
                "continuation": "resubmit",
                "expects": [{ "typeUri": format!("{REQ}#request"), "hint": hint }],
                "message": "waiting for the person",
            },
        })
    }

    #[test]
    fn a_hold_is_read_with_its_retry_after() {
        let step = NextStep::from_document(&held(json!({ "retryAfter": 5 })), REQ).unwrap();
        assert_eq!(step.thread_id.as_deref(), Some("urn:uuid:t"));
        assert_eq!(step.continuation, Continuation::Resubmit);
        assert_eq!(step.retry_after, Some(Duration::from_secs(5)));
        assert!(step.asks_resubmission_of(REQ));
        assert!(step.to_string().contains("resubmit after 5s"));
    }

    /// A step-up hold names the approver's `approve-response`, not the request:
    /// the caller still waits and resubmits (`pnm did-mgmt dids upgrade`
    /// exited on this instead of waiting for the approval).
    #[test]
    fn a_step_up_hold_is_a_hold_for_the_request() {
        let doc = json!({
            "id": "urn:uuid:n",
            "type": "https://trusttasks.org/spec/trust-task-next-step/0.1",
            "threadId": "urn:uuid:t",
            "payload": {
                "continuation": "resubmit",
                "expects": [{
                    "typeUri": "https://trusttasks.org/spec/auth/step-up/approve-response/0.7"
                }],
            },
        });
        let step = NextStep::from_document(&doc, REQ).unwrap();
        assert!(!step.asks_resubmission_of(REQ));
        assert!(step.holds_for_approval_of(REQ));
        // A different task's hold is not one.
        let other = held(json!({}));
        let step = NextStep::from_document(&other, REQ).unwrap();
        assert!(!step.holds_for_approval_of("https://trusttasks.org/spec/vta/dids/upgrade/1.3"));
    }

    /// The hint's definition is strict; a hint that fails it is ignored, as if
    /// absent — never clamped into range.
    #[test]
    fn a_hint_outside_its_definition_is_ignored() {
        for hint in [
            json!({ "retryAfter": 0 }),
            json!({ "retryAfter": 3601 }),
            json!({ "retryAfter": "5" }),
            json!({ "retryAfter": 1.5 }),
            json!({ "retryAfter": 5, "extra": true }),
            json!([5]),
        ] {
            let step = NextStep::from_document(&held(hint.clone()), REQ).unwrap();
            assert_eq!(step.retry_after, None, "{hint}");
        }
    }

    #[test]
    fn a_result_or_an_error_is_not_a_next_step() {
        assert!(
            NextStep::from_document(&json!({ "type": format!("{REQ}#response") }), REQ).is_none()
        );
        assert!(
            NextStep::from_document(
                // Composed from the prefix, not written out, so the VTC's
                // manifest scan does not read a test fixture as a binding.
                &json!({ "type": format!("{}0.6", crate::inbound::TRUST_TASK_ERROR_PREFIX) }),
                REQ
            )
            .is_none()
        );
    }

    #[test]
    fn proceed_or_another_task_is_not_a_resubmission() {
        let mut doc = held(json!({ "retryAfter": 5 }));
        doc["payload"]["continuation"] = json!("proceed");
        assert!(
            !NextStep::from_document(&doc, REQ)
                .unwrap()
                .asks_resubmission_of(REQ)
        );

        let mut doc = held(json!({ "retryAfter": 5 }));
        doc["payload"]["expects"][0]["typeUri"] =
            json!("https://trusttasks.org/spec/task-consent/decision/0.2");
        let step = NextStep::from_document(&doc, REQ).unwrap();
        assert!(!step.asks_resubmission_of(REQ));
        // The hint belongs to the entry naming the request, and there is none.
        assert_eq!(step.retry_after, None);
    }

    #[test]
    fn an_absent_continuation_is_resubmit() {
        let mut doc = held(json!({ "retryAfter": 5 }));
        doc["payload"]
            .as_object_mut()
            .unwrap()
            .remove("continuation");
        assert!(
            NextStep::from_document(&doc, REQ)
                .unwrap()
                .asks_resubmission_of(REQ)
        );
    }
}
