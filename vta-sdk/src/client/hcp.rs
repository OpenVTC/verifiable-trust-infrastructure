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
//! # Coverage
//!
//! There is a method for every `hcp/*` task a client sends, at its current
//! pinned version (`every_client_sent_hcp_task_has_a_typed_method` holds it);
//! a superseded version is still served, and is reached through
//! [`VtaClient::dispatch_trust_task`] by its Type URI. Where one task serves
//! both the Context Client and the Management Client (`hcp/entries/{get,
//! revise,withdraw}`, `hcp/grants/list`), one method serves both: a payload
//! with an `accessToken` is a grant's request, one without is the Management
//! Client's. The chunked export and import are in `hcp_transfer`.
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
use vti_specs::hcp::directives::list::v0_1 as directives_list;
use vti_specs::hcp::directives::remove::v0_1 as directives_remove;
use vti_specs::hcp::directives::set::v0_1 as directives_set;
use vti_specs::hcp::disclosures::summary::v0_2 as disclosures_summary;
use vti_specs::hcp::entries::confirm::v0_1 as entries_confirm;
use vti_specs::hcp::entries::create::v0_2 as entries_create;
use vti_specs::hcp::entries::get::v0_3 as entries_get;
use vti_specs::hcp::entries::hard_delete::v0_1 as entries_hard_delete;
use vti_specs::hcp::entries::query::v0_1 as entries_query;
use vti_specs::hcp::entries::restrict_purposes::v0_1 as entries_restrict_purposes;
use vti_specs::hcp::entries::revise::v0_3 as entries_revise;
use vti_specs::hcp::entries::set_categories::v0_1 as entries_set_categories;
use vti_specs::hcp::entries::withdraw::v0_3 as entries_withdraw;
use vti_specs::hcp::export::v0_1 as export;
use vti_specs::hcp::grants::elect::v0_1 as grants_elect;
use vti_specs::hcp::grants::fetch_request::v0_2 as grants_fetch_request;
use vti_specs::hcp::grants::list::v0_1 as grants_list;
use vti_specs::hcp::grants::read_own::v0_1 as grants_read_own;
use vti_specs::hcp::grants::relinquish::v0_1 as grants_relinquish;
use vti_specs::hcp::grants::renew::v0_1 as grants_renew;
use vti_specs::hcp::grants::request::v0_3 as grants_request;
use vti_specs::hcp::grants::revoke::v0_1 as grants_revoke;
use vti_specs::hcp::import::v0_2 as import;
use vti_specs::hcp::management_client::get::v0_3 as management_client_get;
use vti_specs::hcp::management_client::set::v0_3 as management_client_set;
use vti_specs::hcp::rules::list::v0_1 as rules_list;
use vti_specs::hcp::rules::remove::v0_1 as rules_remove;
use vti_specs::hcp::rules::set::v0_1 as rules_set;
use vti_specs::hcp::shares::report::v0_1 as shares_report;

/// Round-trip timeout (seconds) for one `hcp/*` exchange.
const HCP_TT_TIMEOUT: u64 = 30;

/// Round-trip timeout (seconds) for `hcp/grants/fetch-request`: the provider
/// answers only after it has fetched the site's request (its leg B), which it
/// bounds at 30 seconds, so the exchange needs room beyond the usual budget.
const HCP_FETCH_TIMEOUT: u64 = 60;

/// Round-trip timeout (seconds) for a whole export or import in one document
/// (`hcp/export`, `hcp/import`, `hcp/import/finalize`): the provider builds or
/// applies the person's whole context before it answers.
pub(super) const HCP_BULK_TIMEOUT: u64 = 120;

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

    /// `hcp/grants/fetch-request/0.2` (leg A) — the person's Management Client,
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
        self.hcp_call_or_earlier(
            &[
                trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_2,
                trust_tasks::TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
            ],
            payload,
            HCP_FETCH_TIMEOUT,
        )
        .await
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

    /// `hcp/management-client/get/0.3` — an administrator reads the
    /// Management Client keys, the primary grant requests are put to, the
    /// keys that left (`formerKeys`, with any compromise mark), where the
    /// choice comes from (`config`, `store`, `soleAdmin` or `none`), when the
    /// primary was last seen on each transport, and whether a request could
    /// reach it now.
    pub async fn hcp_management_client_get(
        &self,
    ) -> Result<management_client_get::Response, VtaError> {
        self.hcp_call_or_earlier(
            &[
                trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_3,
                trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_2,
                trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
            ],
            &management_client_get::Payload::default(),
            HCP_TT_TIMEOUT,
        )
        .await
    }

    /// `hcp/management-client/set/0.3` — an administrator unrestricted in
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
        self.management_client_set(&payload).await
    }

    /// `hcp/management-client/set/0.3`, `action: add` — a key on the list
    /// appends `did` (another device's key, an unrestricted admin). With no
    /// list set, a first set. Refusals as for a set, and `tooManyKeys`
    /// (`details.maxKeys`).
    pub async fn hcp_management_client_add(
        &self,
        did: &str,
    ) -> Result<management_client_set::Response, VtaError> {
        let payload = serde_json::json!({ "action": "add", "did": did });
        self.management_client_set(&payload).await
    }

    /// `hcp/management-client/set/0.3`, `action: remove` — a key on the list
    /// takes `did` off. `compromised` (`Some`) marks it compromised, from
    /// the instant given or, `Some(None)`, from when it joined, so its writes
    /// since stop counting as the person's; it may name a key removed
    /// earlier. Refusals: `notListed`, `lastKey`, `alreadySet`.
    pub async fn hcp_management_client_remove(
        &self,
        did: &str,
        compromised: Option<Option<std::time::SystemTime>>,
    ) -> Result<management_client_set::Response, VtaError> {
        let mut payload = serde_json::json!({ "action": "remove", "did": did });
        if let Some(since) = compromised {
            payload["compromised"] = Value::Bool(true);
            if let Some(since) = since {
                let since = crate::tt_time::rfc3339_secs(since)
                    .map_err(|e| VtaError::Validation(format!("compromisedSince: {e}")))?;
                payload["compromisedSince"] = Value::String(since);
            }
        }
        self.management_client_set(&payload).await
    }

    /// `hcp/management-client/set/0.3`, `action: primary` — a key on the
    /// list makes `did`, already on it, the primary that grant requests are
    /// put to. Refusals: `notListed`, `alreadySet`.
    pub async fn hcp_management_client_primary(
        &self,
        did: &str,
    ) -> Result<management_client_set::Response, VtaError> {
        let payload = serde_json::json!({ "action": "primary", "did": did });
        self.management_client_set(&payload).await
    }

    /// `hcp/management-client/set/0.3`, `action: cancelRemoval` — any key on
    /// the list, the target included, cancels the pending removal of `did`
    /// (trust-tasks-tf #1506). Refusals: `noPendingRemoval`, `alreadySet`.
    pub async fn hcp_management_client_cancel_removal(
        &self,
        did: &str,
    ) -> Result<management_client_set::Response, VtaError> {
        let payload = serde_json::json!({ "action": "cancelRemoval", "did": did });
        self.management_client_set(&payload).await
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

    /// `hcp/entries/get/0.3` — read one entry by `entryId` or `ref` (HCP
    /// 5.2.2). A Context Client sends it under its grant (`accessToken`,
    /// `purpose` naming a purpose the grant permits); the Management Client
    /// sends it with no token, or with a Management Client token, and may
    /// omit `purpose`. One method serves both senders: the payload decides.
    pub async fn hcp_entries_get(
        &self,
        payload: &entries_get::Payload,
    ) -> Result<entries_get::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_GET_0_3, payload)
            .await
    }

    /// `hcp/entries/revise/0.3` — write a new version of an entry, provided
    /// `expectedVersion` is still current (HCP 5.2.4); a stale one is
    /// `versionConflict`. Sent by a Context Client under its grant or by the
    /// Management Client (no token, or its own). A revision that committed
    /// but whose result can no longer be released under current authority
    /// answers `completion` in place of `entry` (HCP 5.6).
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent) to have a lost
    /// reply retried without a second version.
    pub async fn hcp_entries_revise(
        &self,
        payload: &entries_revise::Payload,
    ) -> Result<entries_revise::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_REVISE_0_3, payload)
            .await
    }

    /// `hcp/entries/withdraw/0.3` — withdraw an entry (HCP 5.2.5), by a
    /// Context Client under its grant or by the Management Client. A repeat
    /// withdrawal succeeds with the same result. May answer `completion`
    /// (HCP 5.6), as a revision does.
    pub async fn hcp_entries_withdraw(
        &self,
        payload: &entries_withdraw::Payload,
    ) -> Result<entries_withdraw::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_WITHDRAW_0_3, payload)
            .await
    }

    /// `hcp/entries/hard-delete/0.1` — the Management Client erases an entry
    /// and every version of it (HCP 5.2.6). Not reversible; a chunked export
    /// still holding the entry is ended.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_entries_hard_delete(
        &self,
        payload: &entries_hard_delete::Payload,
    ) -> Result<entries_hard_delete::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_HARD_DELETE_0_1, payload)
            .await
    }

    /// `hcp/entries/confirm/0.1` — the person confirms or rejects an entry's
    /// current version (`disposition`, HCP 3.8, 9.4.9), named by
    /// `expectedVersion`.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_entries_confirm(
        &self,
        payload: &entries_confirm::Payload,
    ) -> Result<entries_confirm::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_CONFIRM_0_1, payload)
            .await
    }

    /// `hcp/entries/set-categories/0.1` — the person replaces an entry's
    /// categories whole (HCP 9.4.10).
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_entries_set_categories(
        &self,
        payload: &entries_set_categories::Payload,
    ) -> Result<entries_set_categories::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1, payload)
            .await
    }

    /// `hcp/entries/restrict-purposes/0.1` — the person sets the purposes an
    /// entry may be used for; absent `permittedPurposes` lifts the limit.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_entries_restrict_purposes(
        &self,
        payload: &entries_restrict_purposes::Payload,
    ) -> Result<entries_restrict_purposes::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1, payload)
            .await
    }

    /// `hcp/grants/read-own/0.1` — a Context Client reads the grant its token
    /// stands for, and the directives that apply to it.
    pub async fn hcp_grants_read_own(
        &self,
        payload: &grants_read_own::Payload,
    ) -> Result<grants_read_own::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_GRANTS_READ_OWN_0_1, payload)
            .await
    }

    /// `hcp/grants/relinquish/0.1` — a Context Client gives up its own grant
    /// (`grantId`), presenting its token.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_grants_relinquish(
        &self,
        payload: &grants_relinquish::Payload,
    ) -> Result<grants_relinquish::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_GRANTS_RELINQUISH_0_1, payload)
            .await
    }

    /// `hcp/grants/list/0.1` — the Management Client lists the person's
    /// grants by `status` (absent: `active`), a page at a time
    /// (`cursor`, `nextCursor`). A Context Client's own token lists its own
    /// grant alone.
    pub async fn hcp_grants_list(
        &self,
        payload: &grants_list::Payload,
    ) -> Result<grants_list::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_GRANTS_LIST_0_1, payload)
            .await
    }

    /// `hcp/shares/report/0.1` — a Context Client reports, under its grant,
    /// that it told an organization (`recipient`) what entries (`refs`) said
    /// (HCP 5.2.8).
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_shares_report(
        &self,
        payload: &shares_report::Payload,
    ) -> Result<shares_report::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_SHARES_REPORT_0_1, payload)
            .await
    }

    /// `hcp/directives/list/0.1` — the Management Client lists the directives
    /// the person has set.
    pub async fn hcp_directives_list(
        &self,
        payload: &directives_list::Payload,
    ) -> Result<directives_list::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_DIRECTIVES_LIST_0_1, payload)
            .await
    }

    /// `hcp/directives/remove/0.1` — the Management Client removes a
    /// directive by `directiveId`.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_directives_remove(
        &self,
        payload: &directives_remove::Payload,
    ) -> Result<directives_remove::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_DIRECTIVES_REMOVE_0_1, payload)
            .await
    }

    /// `hcp/rules/set/0.1` — the Management Client sets a standing rule
    /// (HCP 6.3): which operators and categories a grant request is refused
    /// for without asking the person.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent) to have a lost
    /// reply retried without a second rule.
    pub async fn hcp_rules_set(
        &self,
        payload: &rules_set::Payload,
    ) -> Result<rules_set::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_RULES_SET_0_1, payload)
            .await
    }

    /// `hcp/rules/list/0.1` — the Management Client lists the standing rules.
    pub async fn hcp_rules_list(
        &self,
        payload: &rules_list::Payload,
    ) -> Result<rules_list::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_RULES_LIST_0_1, payload)
            .await
    }

    /// `hcp/rules/remove/0.1` — the Management Client removes a standing rule
    /// by `ruleId`.
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_rules_remove(
        &self,
        payload: &rules_remove::Payload,
    ) -> Result<rules_remove::Response, VtaError> {
        self.hcp_call(trust_tasks::TASK_HCP_RULES_REMOVE_0_1, payload)
            .await
    }

    /// `hcp/export/0.1` — the Management Client exports the person's context
    /// in one response (HCP 5.4.1). An export too large for one document is
    /// refused `tooLarge`: move it in chunks with
    /// [`hcp_export_chunked`](Self::hcp_export_chunked).
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_export(
        &self,
        payload: &export::Payload,
    ) -> Result<export::Response, VtaError> {
        self.hcp_call_within(trust_tasks::TASK_HCP_EXPORT_0_1, payload, HCP_BULK_TIMEOUT)
            .await
    }

    /// `hcp/import/0.2` — the Management Client imports an HCP export in one
    /// request (HCP 5.4.3), or with `dryRun` asks what an import would do.
    /// One past the request's size bound goes in chunks with
    /// [`hcp_import_chunked`](Self::hcp_import_chunked).
    ///
    /// A keyed task: wrap it in [`idempotent`](Self::idempotent).
    pub async fn hcp_import(
        &self,
        payload: &import::Payload,
    ) -> Result<import::Response, VtaError> {
        self.hcp_call_within(trust_tasks::TASK_HCP_IMPORT_0_2, payload, HCP_BULK_TIMEOUT)
            .await
    }

    /// One `hcp/*` request, its generated payload in and generated response out.
    /// A next step is an error here ([`VtaError::NextStep`]): only a grant
    /// request is held.
    pub(super) async fn hcp_call<P: Serialize, R: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: &P,
    ) -> Result<R, VtaError> {
        self.hcp_call_within(type_uri, payload, HCP_TT_TIMEOUT)
            .await
    }

    /// `hcp/management-client/set`: 0.3, or the newest earlier version the VTA
    /// serves (0.2 bounds its DIDs at 4,096 characters rather than 8,192, 0.1
    /// at 2,048).
    async fn management_client_set(
        &self,
        payload: &Value,
    ) -> Result<management_client_set::Response, VtaError> {
        self.hcp_call_or_earlier(
            &[
                trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_3,
                trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2,
                trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
            ],
            payload,
            HCP_TT_TIMEOUT,
        )
        .await
    }

    /// Ask `versions` in turn, the newest first, with the same payload: the
    /// next one only at a VTA that does not serve the one before
    /// ([`VtaError::UnsupportedTaskType`]). The versions answer alike
    /// (trust-tasks-tf #1543 and #1648 change only the bounds of their DIDs),
    /// so the answer is read as the newest's.
    async fn hcp_call_or_earlier<P: Serialize, R: DeserializeOwned>(
        &self,
        versions: &[&str],
        payload: &P,
        timeout: u64,
    ) -> Result<R, VtaError> {
        let (last, newer) = versions
            .split_last()
            .ok_or_else(|| VtaError::Validation("no task version to ask".into()))?;
        for uri in newer {
            match self.hcp_call_within(uri, payload, timeout).await {
                Err(VtaError::UnsupportedTaskType { .. }) => {}
                other => return other,
            }
        }
        self.hcp_call_within(last, payload, timeout).await
    }

    /// [`hcp_call`](Self::hcp_call) with its own round-trip timeout (seconds).
    pub(super) async fn hcp_call_within<P: Serialize, R: DeserializeOwned>(
        &self,
        type_uri: &str,
        payload: &P,
        timeout: u64,
    ) -> Result<R, VtaError> {
        let value = self
            .dispatch_trust_task(type_uri, to_value(payload)?, timeout)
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

pub(super) fn to_value<P: Serialize>(payload: &P) -> Result<Value, VtaError> {
    serde_json::to_value(payload).map_err(VtaError::Serialization)
}

pub(super) fn from_value<R: DeserializeOwned>(type_uri: &str, value: Value) -> Result<R, VtaError> {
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

    /// Each typed method's payload serializes to the shape its pinned schema
    /// requires: camelCase members, an unset option absent (never `null`),
    /// and the request conforms (`check_payload_conforms`, the gate every
    /// dispatch runs). The JSON round-trips through the generated type the
    /// method takes, so a method bound to the wrong version fails here.
    #[test]
    fn each_typed_hcp_request_has_its_specification_shape() {
        const ENTRY: &str = "urn:uuid:3f2504e0-4f89-41d3-9a0c-0305e82c3301";
        const PURPOSE: &str = "https://example.org/purposes/scheduling";
        fn shape<P: Serialize + DeserializeOwned>(uri: &str, sample: Value) {
            let typed: P = serde_json::from_value(sample.clone())
                .unwrap_or_else(|e| panic!("{uri}: the sample is not its payload: {e}"));
            let sent = to_value(&typed).unwrap();
            assert_eq!(sent, sample, "{uri}: the payload does not round-trip");
            VtaClient::check_payload_conforms(uri, &sent).unwrap_or_else(|e| panic!("{e}"));
        }
        use trust_tasks as t;
        shape::<entries_get::Payload>(t::TASK_HCP_ENTRIES_GET_0_3, json!({ "entryId": ENTRY }));
        shape::<entries_get::Payload>(
            t::TASK_HCP_ENTRIES_GET_0_3,
            json!({ "accessToken": "tok", "entryId": ENTRY, "purpose": PURPOSE }),
        );
        shape::<entries_revise::Payload>(
            t::TASK_HCP_ENTRIES_REVISE_0_3,
            json!({ "entryId": ENTRY, "expectedVersion": 2, "purpose": PURPOSE,
                    "reason": "moved", "content": { "profile": "https://hcp.example/spec/profiles/general-context/2.0", "value": "x" } }),
        );
        shape::<entries_withdraw::Payload>(
            t::TASK_HCP_ENTRIES_WITHDRAW_0_3,
            json!({ "entryId": ENTRY, "purpose": PURPOSE, "reason": "stale" }),
        );
        shape::<entries_hard_delete::Payload>(
            t::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
            json!({ "entryId": ENTRY }),
        );
        shape::<entries_confirm::Payload>(
            t::TASK_HCP_ENTRIES_CONFIRM_0_1,
            json!({ "entryId": ENTRY, "disposition": "confirmed", "expectedVersion": 1 }),
        );
        shape::<entries_set_categories::Payload>(
            t::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
            json!({ "entryId": ENTRY, "categories": ["general_preferences"], "expectedVersion": 1 }),
        );
        shape::<entries_restrict_purposes::Payload>(
            t::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
            json!({ "entryId": ENTRY, "expectedVersion": 1, "permittedPurposes": [PURPOSE] }),
        );
        shape::<grants_read_own::Payload>(
            t::TASK_HCP_GRANTS_READ_OWN_0_1,
            json!({ "accessToken": "tok" }),
        );
        shape::<grants_relinquish::Payload>(
            t::TASK_HCP_GRANTS_RELINQUISH_0_1,
            json!({ "accessToken": "tok", "grantId": ENTRY }),
        );
        shape::<grants_list::Payload>(t::TASK_HCP_GRANTS_LIST_0_1, json!({}));
        shape::<grants_list::Payload>(
            t::TASK_HCP_GRANTS_LIST_0_1,
            json!({ "status": "revoked", "limit": 10, "cursor": "c1" }),
        );
        shape::<shares_report::Payload>(
            t::TASK_HCP_SHARES_REPORT_0_1,
            json!({ "accessToken": "tok", "purpose": PURPOSE,
                    "recipient": { "domain": "example.org", "name": "Example" },
                    "refs": ["r1"], "sharedAt": "2026-12-05T00:00:00Z" }),
        );
        shape::<directives_list::Payload>(t::TASK_HCP_DIRECTIVES_LIST_0_1, json!({}));
        shape::<directives_remove::Payload>(
            t::TASK_HCP_DIRECTIVES_REMOVE_0_1,
            json!({ "directiveId": ENTRY }),
        );
        shape::<rules_set::Payload>(
            t::TASK_HCP_RULES_SET_0_1,
            json!({ "operators": ["example.org"], "categories": ["health_context"] }),
        );
        shape::<rules_list::Payload>(t::TASK_HCP_RULES_LIST_0_1, json!({}));
        shape::<rules_remove::Payload>(t::TASK_HCP_RULES_REMOVE_0_1, json!({ "ruleId": ENTRY }));
        shape::<export::Payload>(t::TASK_HCP_EXPORT_0_1, json!({ "includeVersions": true }));
        shape::<vti_specs::hcp::export::initiate::v0_1::Payload>(
            t::TASK_HCP_EXPORT_INITIATE_0_1,
            json!({ "includeAudit": true }),
        );
        shape::<import::Payload>(
            t::TASK_HCP_IMPORT_0_2,
            json!({ "dryRun": true, "export": {
                "@context": ["https://hcp.example/contexts/v2"],
                "type": "ContextExport",
                "schema": "https://hcp.example/spec/export/2.0",
                "subject": { "id": "did:example:person" },
                "exportedBy": "did:example:provider",
                "exportedAt": "2026-12-05T00:00:00Z",
                "entries": [],
                "rules": [],
            } }),
        );
        let bundle = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
        shape::<vti_specs::hcp::transfer::get_chunk::v0_1::Payload>(
            t::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
            json!({ "bundleId": bundle, "index": 0 }),
        );
        shape::<vti_specs::hcp::transfer::end::v0_1::Payload>(
            t::TASK_HCP_TRANSFER_END_0_1,
            json!({ "bundleId": bundle }),
        );
        shape::<vti_specs::hcp::import::finalize::v0_1::Payload>(
            t::TASK_HCP_IMPORT_FINALIZE_0_1,
            json!({ "bundleId": bundle }),
        );
    }

    /// Census: every `hcp/*` task a client sends has a typed method at its
    /// current pinned version. A task pinned later fails here until it gets
    /// one, or is named below as one a client never sends.
    #[test]
    fn every_client_sent_hcp_task_has_a_typed_method() {
        /// Sent by the provider to a client, never by a client.
        const PROVIDER_SENT: &[&str] = &[
            "hcp/grants/revoked",
            "hcp/grants/issued",
            "hcp/management-client/removal-notice",
        ];
        let source = concat!(include_str!("hcp.rs"), include_str!("hcp_transfer.rs"));
        let mut current: std::collections::BTreeMap<&str, (&str, &str)> = Default::default();
        for uri in trust_tasks::HCP_URIS {
            let rest = uri.strip_prefix("https://trusttasks.org/spec/").unwrap();
            let (slug, version) = rest.rsplit_once('/').unwrap();
            let newer = current.get(slug).is_none_or(|(v, _)| {
                let parse = |v: &str| {
                    let (a, b) = v.split_once('.').unwrap();
                    (a.parse::<u32>().unwrap(), b.parse::<u32>().unwrap())
                };
                parse(version) > parse(v)
            });
            if newer {
                current.insert(slug, (version, uri));
            }
        }
        let mut missing = Vec::new();
        for (slug, (version, _)) in &current {
            if PROVIDER_SENT.contains(slug) {
                continue;
            }
            let constant = format!(
                "TASK_{}_{}",
                slug.replace(['/', '-'], "_").to_uppercase(),
                version.replace('.', "_")
            );
            let needle = format!("trust_tasks::{constant}");
            let named = source.match_indices(&needle).any(|(at, _)| {
                source[at + needle.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
            });
            if !named {
                missing.push(constant);
            }
        }
        assert!(missing.is_empty(), "no typed method sends {missing:?}");
    }
}
