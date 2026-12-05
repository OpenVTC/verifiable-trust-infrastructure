//! Human Context Protocol client methods (`hcp/*`, the current version of each,
//! a VTA built with its `hcp` feature; docs/05-design-notes/hcp.md).
//!
//! Each takes the generated payload type and answers the generated response type
//! (`vti_specs::hcp`), through the same Trust Task dispatcher as every other
//! method. Two things are particular to the family:
//!
//! - **Every request carries a `threadId`.** The provider keys a held grant
//!   request by (`threadId`, `issuer`); the client starts a thread per request
//!   (`build_task_document`).
//! - **A held request is resubmitted, never returned.** While the person decides,
//!   the provider answers `hcp/grants/request` with a `trust-task-next-step`
//!   (`continuation: resubmit`, `hint.retryAfter` in seconds).
//!   [`VtaClient::hcp_grants_request`] waits that long and re-issues the request
//!   as the continuation asks — a **new document, fresh `id`, same `threadId`**
//!   (SPEC §8.4, §8.6) — until the provider answers with the grant or a refusal.
//!   A next step is never handed back as the result: any dispatch that receives
//!   one answers [`VtaError::NextStep`].
//!
//! # Resubmission is not a retry
//!
//! The one owner of *retrying* an operation is [`VtaClient::idempotent`]: a lost
//! reply, the same operation again under the same key. Resubmission answers a
//! reply that **arrived** and asked for the request again once a prerequisite is
//! met; it repeats nothing that failed, and a transport fault inside the loop is
//! returned at once, never resubmitted. So the two compose: wrap the call in
//! `idempotent` to have transient faults retried, and the hold is followed inside
//! each attempt.
//!
//! The token a grant answers with is the client's to keep out of logs and model
//! context (HCP 10.5); nothing here logs a payload or a response.

use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::VtaClient;
use crate::error::VtaError;
use crate::next_step::NextStep;
use crate::trust_tasks;
use vti_specs::hcp::audit::read::v0_1 as audit_read;
use vti_specs::hcp::context_sources::get::v0_1 as context_sources_get;
use vti_specs::hcp::context_sources::set::v0_1 as context_sources_set;
use vti_specs::hcp::directives::set::v0_1 as directives_set;
use vti_specs::hcp::disclosures::summary::v0_2 as disclosures_summary;
use vti_specs::hcp::entries::create::v0_2 as entries_create;
use vti_specs::hcp::entries::query::v0_1 as entries_query;
use vti_specs::hcp::grants::elect::v0_1 as grants_elect;
use vti_specs::hcp::grants::fetch_request::v0_1 as grants_fetch_request;
use vti_specs::hcp::grants::renew::v0_1 as grants_renew;
use vti_specs::hcp::grants::request::v0_3 as grants_request;
use vti_specs::hcp::grants::revoke::v0_1 as grants_revoke;
use vti_specs::hcp::management_client::get::v0_1 as management_client_get;
use vti_specs::hcp::management_client::set::v0_1 as management_client_set;

/// Round-trip timeout (seconds) for one `hcp/*` exchange.
const HCP_TT_TIMEOUT: u64 = 30;

/// Round-trip timeout (seconds) for `hcp/grants/fetch-request`: the provider
/// answers only after it has fetched the site's request (its leg B), which it
/// bounds at 30 seconds, so the exchange needs room beyond the usual budget.
const HCP_FETCH_TIMEOUT: u64 = 60;

/// How long a held request is followed.
///
/// `max_wait` bounds the whole hold from the first answer, not one wait: a next
/// step whose wait would carry the hold past it is returned as
/// [`VtaError::NextStep`] instead of slept on. The default, fifteen minutes, is
/// how long the VTA keeps a pending consent request; a provider that holds
/// longer answers each resubmission with a further next step, so a caller
/// willing to wait longer raises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HoldPolicy {
    /// The longest the hold is followed, from the first answer.
    pub max_wait: Duration,
    /// The wait before resubmitting when the next step gave no valid
    /// `hint.retryAfter`.
    pub default_retry_after: Duration,
}

impl HoldPolicy {
    /// Follow a hold for at most `max_wait`, waiting five seconds between
    /// resubmissions when the provider names no wait of its own.
    pub fn new(max_wait: Duration) -> Self {
        Self {
            max_wait,
            default_retry_after: Duration::from_secs(5),
        }
    }

    /// Never follow a hold: the first next step is returned as
    /// [`VtaError::NextStep`], for a caller that resubmits on its own schedule.
    pub fn none() -> Self {
        Self::new(Duration::ZERO)
    }

    /// The wait to use when a next step gives none.
    #[must_use]
    pub fn with_default_retry_after(mut self, wait: Duration) -> Self {
        self.default_retry_after = wait;
        self
    }
}

impl Default for HoldPolicy {
    fn default() -> Self {
        Self::new(Duration::from_secs(15 * 60))
    }
}

impl VtaClient {
    /// Send `payload` as a `type_uri` request and follow a hold on it: while the
    /// peer answers with a `trust-task-next-step` asking for this request again
    /// (`continuation: resubmit`, `expects` naming it), wait its
    /// `hint.retryAfter` and re-issue the request on the same thread, as a new
    /// document.
    ///
    /// Answers the result's payload, or the refusal as an error. Answers
    /// [`VtaError::NextStep`] when the hold cannot be followed: a `proceed`
    /// continuation, a next step expecting another task, or a hold that would
    /// outlast `hold.max_wait`. Never answers a next step as the result.
    pub async fn dispatch_trust_task_held(
        &self,
        type_uri: &str,
        payload: Value,
        timeout: u64,
        hold: &HoldPolicy,
    ) -> Result<Value, VtaError> {
        Self::check_payload_conforms(type_uri, &payload)?;

        #[cfg(feature = "test-loopback")]
        if let Some(sink) = &self.loopback {
            return sink.dispatch(type_uri, &payload);
        }

        let thread = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        let reply = follow_hold(type_uri, hold, || {
            self.exchange_trust_task_in(type_uri, payload.clone(), timeout, Some(&thread))
        })
        .await?;
        Self::extract_trust_task_payload(reply)
    }

    /// `hcp/grants/request/0.2` — the Context Client asks the person for a grant
    /// (HCP 6.1). Sent by the agent client, which holds no ACL entry, over TSP
    /// or DIDComm (the VTA refuses `hcp/*` over REST).
    ///
    /// The provider holds the request while the person decides; this follows the
    /// hold under `hold` ([`dispatch_trust_task_held`](Self::dispatch_trust_task_held))
    /// and answers the grant and its access token — or the refusal: a decline, or
    /// a hold that lapsed, is `permissionDenied`.
    ///
    /// A request asking for a persistent grant (`grantType: persistent`) is also
    /// held after the person approves, until they elect persistence or decline
    /// it, or the election window closes (HCP 6.1.4); the response's `election`
    /// says which. Its token is short-lived: renew it with
    /// [`hcp_grants_renew`](Self::hcp_grants_renew).
    ///
    /// Sent as 0.3: a provider that cannot choose the person's Management
    /// Client refuses at once with `hcp/grants/request:managementClientNotConfigured`
    /// ([`VtaError::Rejected`], `details.reason` `none` or `ambiguous`), rather
    /// than holding a request no one can be asked about.
    pub async fn hcp_grants_request(
        &self,
        payload: &grants_request::Payload,
        hold: &HoldPolicy,
    ) -> Result<grants_request::Response, VtaError> {
        let value = self
            .dispatch_trust_task_held(
                trust_tasks::TASK_HCP_GRANTS_REQUEST_0_3,
                to_value(payload)?,
                HCP_TT_TIMEOUT,
                hold,
            )
            .await?;
        from_value(trust_tasks::TASK_HCP_GRANTS_REQUEST_0_3, value)
    }

    /// `hcp/grants/fetch-request/0.1` (leg A) — the person's Management Client,
    /// after the person scanned a site's code, asks its provider to fetch the
    /// site's signed grant request (`sitePeerDid`, `requestId`). The provider
    /// fetches it from the site, holds it for the person's consent as a
    /// request whose issuer is the site, and answers `requestThreadId`: the
    /// `parentThreadId` of the consent request that follows. The grant goes to
    /// the site (`hcp/grants/issued`), never to the Management Client.
    ///
    /// The refusals are [`VtaError::Rejected`] with the task's own codes:
    /// `notFetched` (retryable: the site did not answer, or refused),
    /// `invalidRequest` (what the site returned cannot be held) and
    /// `managementClientNotConfigured` (`details.reason`, `details.setWith`).
    pub async fn hcp_grants_fetch_request(
        &self,
        payload: &grants_fetch_request::Payload,
    ) -> Result<grants_fetch_request::Response, VtaError> {
        let value = self
            .dispatch_trust_task(
                trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
                to_value(payload)?,
                HCP_FETCH_TIMEOUT,
            )
            .await?;
        from_value(trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_1, value)
    }

    /// `hcp/entries/query/0.1` — the Context Client reads the person's context
    /// under its grant (HCP 5.2.1); the access token rides in the payload.
    pub async fn hcp_entries_query(
        &self,
        payload: &entries_query::Payload,
    ) -> Result<entries_query::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_QUERY_0_1, payload)
            .await
    }

    /// `hcp/entries/create/0.2` — a Context Client writes under its grant, or,
    /// with no access token, the person writes through the Management Client.
    /// Every write names its `purpose`.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent) to have a lost
    /// reply retried without a second entry.
    pub async fn hcp_entries_create(
        &self,
        payload: &entries_create::Payload,
    ) -> Result<entries_create::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_CREATE_0_2, payload)
            .await
    }

    /// `hcp/grants/renew/0.1` — the Context Client renews a persistent grant's
    /// token (HCP 13.4), signed by its own key and presenting no token (HCP 13.6).
    /// Only the client the grant was issued to may; a revoked grant, an expired
    /// one or a lapsed renewal horizon is refused, never retryable.
    pub async fn hcp_grants_renew(
        &self,
        payload: &grants_renew::Payload,
    ) -> Result<grants_renew::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_GRANTS_RENEW_0_1, payload)
            .await
    }

    /// `hcp/grants/elect/0.1` — the Management Client records the person's
    /// election on an approved request that asked for persistence (HCP 6.1.4),
    /// by the request's `requestThreadId`. Elected once: a second election is
    /// `alreadyElected`, one after the window `electionClosed`.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent) to have a lost
    /// reply retried.
    pub async fn hcp_grants_elect(
        &self,
        payload: &grants_elect::Payload,
    ) -> Result<grants_elect::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_GRANTS_ELECT_0_1, payload)
            .await
    }

    /// `hcp/grants/revoke/0.1` — the Management Client revokes a grant (HCP 6.2).
    /// A repeat revoke succeeds.
    pub async fn hcp_grants_revoke(
        &self,
        payload: &grants_revoke::Payload,
    ) -> Result<grants_revoke::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_GRANTS_REVOKE_0_1, payload)
            .await
    }

    /// `hcp/audit/read/0.1` — the Management Client reads the person's HCP audit
    /// record.
    pub async fn hcp_audit_read(
        &self,
        payload: &audit_read::Payload,
    ) -> Result<audit_read::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_AUDIT_READ_0_1, payload)
            .await
    }

    /// `hcp/disclosures/summary/0.2` — the Management Client reads what each
    /// grant disclosed, the state of the most recent revocation notice, and
    /// for each revoked grant how its notice is being delivered (`notice`).
    pub async fn hcp_disclosures_summary(
        &self,
        payload: &disclosures_summary::Payload,
    ) -> Result<disclosures_summary::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_DISCLOSURES_SUMMARY_0_2, payload)
            .await
    }

    /// `hcp/management-client/get/0.1` — an administrator reads the
    /// Management Client keys, the primary grant requests are put to, the
    /// keys that left (`formerKeys`, with any compromise mark), where the
    /// choice comes from (`config`, `store`, `soleAdmin` or `none`), when the
    /// primary was last seen on each transport, and whether a request could
    /// reach it now.
    pub async fn hcp_management_client_get(
        &self,
    ) -> Result<management_client_get::Response, VtaError> {
        self.hcp_call(
            trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
            &management_client_get::Payload::default(),
        )
        .await
    }

    /// `hcp/management-client/set/0.1` — an administrator unrestricted in
    /// scope names `did` the whole Management Client list and its primary
    /// (`action: set`). `replace` asks to replace a different list, which
    /// only a key on it may do.
    ///
    /// The refusals are [`VtaError::Rejected`] with the task's own codes:
    /// `notEligible` (not an unrestricted admin), `alreadySet` and
    /// `fixedByProvider` (each with `details.current`).
    pub async fn hcp_management_client_set(
        &self,
        did: &str,
        replace: bool,
    ) -> Result<management_client_set::Response, VtaError> {
        let mut payload = serde_json::json!({ "did": did });
        if replace {
            payload["replace"] = Value::Bool(true);
        }
        self.hcp_call(trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1, &payload)
            .await
    }

    /// `hcp/management-client/set/0.1`, `action: add` — a key on the list
    /// appends `did` (another device's key, an unrestricted admin). With no
    /// list set, a first set. Refusals as for a set, and `tooManyKeys`
    /// (`details.maxKeys`).
    pub async fn hcp_management_client_add(
        &self,
        did: &str,
    ) -> Result<management_client_set::Response, VtaError> {
        let payload = serde_json::json!({ "action": "add", "did": did });
        self.hcp_call(trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1, &payload)
            .await
    }

    /// `hcp/management-client/set/0.1`, `action: remove` — a key on the list
    /// takes `did` off. `compromised` (`Some`) marks it compromised, from
    /// the instant given or, `Some(None)`, from when it joined, so its writes
    /// since stop counting as the person's; it may name a key removed
    /// earlier. Refusals: `notListed`, `lastKey`, `alreadySet`.
    pub async fn hcp_management_client_remove(
        &self,
        did: &str,
        compromised: Option<Option<chrono::DateTime<chrono::Utc>>>,
    ) -> Result<management_client_set::Response, VtaError> {
        let mut payload = serde_json::json!({ "action": "remove", "did": did });
        if let Some(since) = compromised {
            payload["compromised"] = Value::Bool(true);
            if let Some(since) = since {
                payload["compromisedSince"] =
                    Value::String(since.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            }
        }
        self.hcp_call(trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1, &payload)
            .await
    }

    /// `hcp/management-client/set/0.1`, `action: primary` — a key on the
    /// list makes `did`, already on it, the primary that grant requests are
    /// put to. Refusals: `notListed`, `alreadySet`.
    pub async fn hcp_management_client_primary(
        &self,
        did: &str,
    ) -> Result<management_client_set::Response, VtaError> {
        let payload = serde_json::json!({ "action": "primary", "did": did });
        self.hcp_call(trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1, &payload)
            .await
    }

    /// `hcp/management-client/set/0.1`, `action: cancelRemoval` — any key on
    /// the list, the target included, cancels the pending removal of `did`
    /// (trust-tasks-tf #1506). Refusals: `noPendingRemoval`, `alreadySet`.
    pub async fn hcp_management_client_cancel_removal(
        &self,
        did: &str,
    ) -> Result<management_client_set::Response, VtaError> {
        let payload = serde_json::json!({ "action": "cancelRemoval", "did": did });
        self.hcp_call(trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1, &payload)
            .await
    }

    /// `hcp/directives/set/0.1` — the Management Client sets a directive the
    /// person gives Context Clients, delivered with query results.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent) to have a lost
    /// reply retried without a second directive.
    pub async fn hcp_directives_set(
        &self,
        payload: &directives_set::Payload,
    ) -> Result<directives_set::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_DIRECTIVES_SET_0_1, payload)
            .await
    }

    /// `hcp/context-sources/set/0.1` — the Management Client names which VTA
    /// context is the person's HCP context and how its keys map to HCP
    /// categories, replacing the setting whole. Nothing is deleted when a
    /// context leaves it; setting it back restores that context's entries.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent) to have a lost
    /// reply retried.
    pub async fn hcp_context_sources_set(
        &self,
        payload: &context_sources_set::Payload,
    ) -> Result<context_sources_set::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_CONTEXT_SOURCES_SET_0_1, payload)
            .await
    }

    /// `hcp/context-sources/get/0.1` — the Management Client, or an
    /// administrator, reads the person's HCP context sources.
    pub async fn hcp_context_sources_get(
        &self,
        payload: &context_sources_get::Payload,
    ) -> Result<context_sources_get::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_CONTEXT_SOURCES_GET_0_1, payload)
            .await
    }

    /// One `hcp/*` request, its generated payload in and generated response out.
    /// A next step is an error here ([`VtaError::NextStep`]): only a grant
    /// request is held.
    async fn hcp_call<P: Serialize, R: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: &P,
    ) -> Result<R, VtaError> {
        let value = self
            .dispatch_trust_task(type_uri, to_value(payload)?, HCP_TT_TIMEOUT)
            .await?;
        from_value(type_uri, value)
    }
}

/// Follow a hold on a `type_uri` request: `exchange` sends one new document on the
/// request's thread and answers the reply document.
///
/// The loop owns only resubmission. An error from `exchange` — a transport fault,
/// a refusal — is returned as it is: retrying a lost reply is
/// [`VtaClient::idempotent`]'s, and a refusal is final.
async fn follow_hold<F, Fut>(
    type_uri: &str,
    hold: &HoldPolicy,
    mut exchange: F,
) -> Result<Value, VtaError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Value, VtaError>>,
{
    let started = tokio::time::Instant::now();
    loop {
        let reply = exchange().await?;
        let Some(step) = NextStep::from_document(&reply, type_uri) else {
            return Ok(reply);
        };
        if !step.asks_resubmission_of(type_uri) {
            return Err(VtaError::NextStep(Box::new(step)));
        }
        let wait = step.retry_after.unwrap_or(hold.default_retry_after);
        if started.elapsed() + wait > hold.max_wait {
            return Err(VtaError::NextStep(Box::new(step)));
        }
        tokio::time::sleep(wait).await;
    }
}

fn to_value<P: Serialize>(payload: &P) -> Result<Value, VtaError> {
    serde_json::to_value(payload).map_err(VtaError::Serialization)
}

fn from_value<R: DeserializeOwned>(type_uri: &str, value: Value) -> Result<R, VtaError> {
    serde_json::from_value(value).map_err(|e| {
        VtaError::Protocol(format!(
            "the answer to `{type_uri}` is not its specification's response: {e}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    const REQ: &str = trust_tasks::TASK_HCP_GRANTS_REQUEST_0_3;

    fn next_step(continuation: &str, expects: &str, hint: Value) -> Value {
        json!({
            "id": "urn:uuid:n",
            "type": "https://trusttasks.org/spec/trust-task-next-step/0.1",
            "threadId": "urn:uuid:t",
            "payload": {
                "continuation": continuation,
                "expects": [{ "typeUri": expects, "hint": hint }],
            },
        })
    }

    fn response() -> Value {
        json!({ "type": format!("{REQ}#response"), "threadId": "urn:uuid:t", "payload": { "ok": true } })
    }

    /// A scripted peer: answers each exchange with the next reply, and records
    /// when it was asked.
    struct Peer {
        replies: Mutex<Vec<Result<Value, VtaError>>>,
        asked_at: Mutex<Vec<tokio::time::Instant>>,
    }

    impl Peer {
        fn new(replies: Vec<Result<Value, VtaError>>) -> Arc<Self> {
            let mut replies = replies;
            replies.reverse();
            Arc::new(Self {
                replies: Mutex::new(replies),
                asked_at: Mutex::new(Vec::new()),
            })
        }

        async fn exchange(self: Arc<Self>) -> Result<Value, VtaError> {
            self.asked_at
                .lock()
                .unwrap()
                .push(tokio::time::Instant::now());
            self.replies
                .lock()
                .unwrap()
                .pop()
                .expect("a scripted reply")
        }

        fn gaps(&self) -> Vec<Duration> {
            let at = self.asked_at.lock().unwrap();
            at.windows(2).map(|w| w[1] - w[0]).collect()
        }
    }

    /// A held request is resubmitted after each `retryAfter`, and the result —
    /// never the next step — is what comes back.
    #[tokio::test(start_paused = true)]
    async fn a_hold_is_resubmitted_after_its_retry_after_until_answered() {
        let peer = Peer::new(vec![
            Ok(next_step(
                "resubmit",
                &format!("{REQ}#request"),
                json!({ "retryAfter": 5 }),
            )),
            Ok(next_step("resubmit", REQ, json!({ "retryAfter": 7 }))),
            Ok(response()),
        ]);
        let p = peer.clone();
        let got = follow_hold(REQ, &HoldPolicy::default(), || p.clone().exchange())
            .await
            .unwrap();
        assert_eq!(got, response());
        assert_eq!(
            peer.gaps(),
            vec![Duration::from_secs(5), Duration::from_secs(7)]
        );
    }

    /// A hint that fails its definition is ignored: the policy's default wait.
    #[tokio::test(start_paused = true)]
    async fn an_invalid_hint_falls_back_to_the_default_wait() {
        let peer = Peer::new(vec![
            Ok(next_step("resubmit", REQ, json!({ "retryAfter": 0 }))),
            Ok(response()),
        ]);
        let p = peer.clone();
        let hold = HoldPolicy::default().with_default_retry_after(Duration::from_secs(3));
        follow_hold(REQ, &hold, || p.clone().exchange())
            .await
            .unwrap();
        assert_eq!(peer.gaps(), vec![Duration::from_secs(3)]);
    }

    /// `proceed`, or a next step expecting another task, is not a request to
    /// resubmit: it is returned, typed, and nothing is re-sent.
    #[tokio::test(start_paused = true)]
    async fn a_next_step_that_is_not_a_resubmission_is_returned() {
        for step in [
            next_step("proceed", REQ, json!({ "retryAfter": 5 })),
            next_step(
                "resubmit",
                "https://trusttasks.org/spec/task-consent/decision/0.2",
                json!({}),
            ),
        ] {
            let peer = Peer::new(vec![Ok(step)]);
            let p = peer.clone();
            let err = follow_hold(REQ, &HoldPolicy::default(), || p.clone().exchange())
                .await
                .unwrap_err();
            assert!(matches!(err, VtaError::NextStep(_)), "{err}");
            assert_eq!(peer.asked_at.lock().unwrap().len(), 1);
        }
    }

    /// A hold that would outlast `max_wait` is returned rather than slept on.
    #[tokio::test(start_paused = true)]
    async fn a_hold_longer_than_max_wait_is_returned() {
        let peer = Peer::new(vec![
            Ok(next_step("resubmit", REQ, json!({ "retryAfter": 5 }))),
            Ok(next_step("resubmit", REQ, json!({ "retryAfter": 5 }))),
        ]);
        let p = peer.clone();
        let err = follow_hold(REQ, &HoldPolicy::new(Duration::from_secs(8)), || {
            p.clone().exchange()
        })
        .await
        .unwrap_err();
        let VtaError::NextStep(step) = err else {
            panic!("a next step")
        };
        assert_eq!(step.retry_after, Some(Duration::from_secs(5)));
        assert_eq!(peer.asked_at.lock().unwrap().len(), 2);

        let peer = Peer::new(vec![Ok(next_step(
            "resubmit",
            REQ,
            json!({ "retryAfter": 5 }),
        ))]);
        let p = peer.clone();
        assert!(matches!(
            follow_hold(REQ, &HoldPolicy::none(), || p.clone().exchange()).await,
            Err(VtaError::NextStep(_))
        ));
    }

    /// The loop owns resubmission only: a fault inside it is returned at once,
    /// never resubmitted (retrying is `idempotent`'s).
    #[tokio::test(start_paused = true)]
    async fn a_fault_is_returned_not_resubmitted() {
        let peer = Peer::new(vec![
            Ok(next_step("resubmit", REQ, json!({ "retryAfter": 5 }))),
            Err(VtaError::Protocol("lost".into())),
        ]);
        let p = peer.clone();
        let err = follow_hold(REQ, &HoldPolicy::default(), || p.clone().exchange())
            .await
            .unwrap_err();
        assert!(matches!(err, VtaError::Protocol(_)));
        assert_eq!(peer.asked_at.lock().unwrap().len(), 2);
    }

    /// Any dispatch that receives a next step answers `NextStep`, never its
    /// payload as the result.
    #[test]
    fn a_next_step_is_never_extracted_as_a_result() {
        let err = VtaClient::extract_trust_task_payload(next_step(
            "resubmit",
            REQ,
            json!({ "retryAfter": 5 }),
        ))
        .unwrap_err();
        assert!(matches!(err, VtaError::NextStep(_)), "{err}");
    }

    /// An HCP request starts its own thread; a resubmission continues the
    /// caller's, with a fresh `id`; other families and an acknowledgement
    /// (`#response`) get no thread of their own.
    #[test]
    fn an_hcp_request_carries_a_thread() {
        let doc = super::super::build_task_document(REQ, json!({}), None, None);
        assert_eq!(doc["threadId"], doc["id"]);

        let a = super::super::build_task_document(REQ, json!({}), None, Some("urn:uuid:t"));
        let b = super::super::build_task_document(REQ, json!({}), None, Some("urn:uuid:t"));
        assert_eq!(a["threadId"], "urn:uuid:t");
        assert_eq!(b["threadId"], "urn:uuid:t");
        assert_ne!(a["id"], b["id"], "a resubmission is a new document");

        let other = super::super::build_task_document(
            trust_tasks::TASK_VTA_MEMORY_LIST_0_1,
            json!({}),
            None,
            None,
        );
        assert!(other.get("threadId").is_none());
        let ack = super::super::build_task_document(
            &format!("{}#response", trust_tasks::TASK_HCP_GRANTS_REVOKED_0_1),
            json!({}),
            None,
            None,
        );
        assert!(ack.get("threadId").is_none());
    }
}
