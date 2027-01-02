// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! The `hcp/*` tasks on the spine (feature `hcp`; task A8 of
//! `docs/05-design-notes/hcp-tasks.md`, design in `docs/05-design-notes/hcp.md`).
//!
//! The VTA is the HCP Provider and Authorization Service. The provider itself
//! is the `vta-hcp` crate, installed in `AppState.hcp` (`VtaHcp`); this module
//! is the spine's half: it authenticates and the provider decides (hcp.md §3,
//! §4).
//!
//! Requirements: VTI-ACL-001 (the context-client hook, a declared divergence),
//! VTI-TRN-002 and VTI-OPS-092 (`hcp/*` refused over REST, declared),
//! VTI-TRN-029 (revocation exempt from the operation budget, declared),
//! VTI-APV-004 (the consent bound to the payload digest, single-use),
//! VTI-AUD-003 (every refusal leaves a row); HCP 6.1.6, 6.2.1–6.2.4; the
//! suite's questions 39, 52, 53 and 56.
//!
//! # The hold (task A3)
//!
//! A first `hcp/grants/request` is held: the provider stores the hold and
//! returns a [`ConsentAsk`], and this module puts it to the person as a
//! pending `task-consent/request` bound to the Management Client
//! ([`raise_consent`]), then answers `trust-task-next-step`. A resubmission
//! reads the person's decision from that record ([`consent_status`]), and the
//! `task-consent/decision` handler hands the decision itself to the provider
//! ([`consent_decided`]), which registers the client on approval.
//!
//! # Who reaches which task
//!
//! | Task | Sender | Authority this module establishes |
//! |---|---|---|
//! | `hcp/grants/request` | the agent client, no ACL entry | none: zero-authority admission ([`is_context_client_task`], hcp.md §4.3) |
//! | `hcp/entries/query` | the agent client, no ACL entry | the per-request check ([`vta_hcp::check::verify_grant`]) on its token |
//! | the `hcp/grants/revoked` acknowledgement | the agent client, no ACL entry | none ([`is_context_client_task`]) |
//! | `hcp/entries/create` with no `accessToken` | Keyring, the admin DID | the admin role through `act_scope()`, then [`ManagementAuthority::from_listed_key`] against the resolved Management Client list ([`enrolled`], hcp.md §4.4) |
//! | `hcp/entries/create` with an `accessToken` | the agent client under a write grant (no ACL entry needed, [`is_context_client_task`]), or Keyring with a Management Client token | the per-request check (`write` on every category), or [`management_by_token`] |
//! | `hcp/entries/{get,revise,withdraw}` | the agent client under a grant, or Keyring with a Management Client token (by `entryId`) | the per-request check, or [`management_by_token`] |
//! | `hcp/grants/revoke`, `hcp/audit/read`, `hcp/disclosures/summary`, `hcp/directives/{set,list,remove}`, `hcp/export` | Keyring, the admin DID | the admin role and [`ManagementAuthority`] against the resolved Management Client — the DID a held request is put to, and no other admin — proven by the request alone, or by a Management Client token in `accessToken` ([`management_by_token`]); a Context Client's token is refused |
//! | `hcp/grants/list` | Keyring, or the agent client under its own token | as the row above for Keyring; a Context Client's own token is checked as for `hcp/grants/read-own` and lists its own grant alone (the suite's question 19), so the agent is admitted beside its other tasks ([`is_context_client_task`]) |
//!
//! The agent client holds no ACL entry: an entry confers authority under
//! VTI-ACL-001, and its authority is meant to be the grant and nothing else.
//! `messaging::auth::resolve_trust_task_sender` admits it through
//! [`is_context_client_task`] only after the ACL refused the sender, on a claim
//! that reaches nothing; this module reads that claim only for the proven
//! sender DID.
//!
//! # Refusals
//!
//! - `hcp/*` over REST is refused `permissionDenied`: REST carries no sender
//!   binding (hcp.md §4.2, §11 decision 5).
//! - A request with no proof never reaches a handler: every `hcp/*` request
//!   specification makes the proof REQUIRED, which the spine's
//!   specification-policy check enforces on every transport, and DIDComm and
//!   TSP bind every document to its sender by its proof first (the suite's
//!   question 53).
//! - An [`HcpError`] reaches the wire only through [`HcpError::refusal`]: a
//!   code the answered task declares goes out with the `retryable` the task
//!   declares for it (`helpers::reject_declared_as_declared`), a standard code
//!   through the standard path. Never `scope-denied` or `invalid-token`.
//! - Every refusal this module makes leaves an audit row through
//!   [`vta_hcp::events`]: the task's HCP 8.1 event with outcome `denied`. The
//!   two governance reads have no HCP 8.1 event, so theirs is the spine's own
//!   `task.refused` row, for the provider's refusals of them too (a cursor it
//!   cannot honour). Every other refusal the provider makes is recorded by the
//!   provider (`HcpProvider`'s contract), never twice. A successful read of
//!   the log or the summary is recorded as an `audit.read` VTA operation
//!   (VTI-AUD-006), never as an HCP event (HCP 8.1 lists none).
//!
//! # No token is retained
//!
//! A `hcp/grants/request` response carries a plaintext access token, and every
//! other served request carries one in `accessToken` (hcp.md §3, "Retained
//! copies"):
//!
//! - The duplicate-execution record never keeps a response that carries a
//!   token ([`response_carries_token`], read by `records_response`), so a
//!   re-delivered `hcp/grants/request` reaches its handler again
//!   ([`reissued_on_redelivery`]) and is answered with a newly minted token for
//!   the same grant (hcp.md §5.2). The record keeps the request's digest only.
//! - The idempotency cache never keys `hcp/grants/request`
//!   (`vta_sdk::retry_safety` classes it `RetrySafe`), so it never caches its
//!   response.
//! - No log quotes a payload of a task that carries a token
//!   ([`carries_token`], read by the payload-schema check).
//!
//! `hcp_token_census` (in this module's tests) holds all three, by scanning the
//! stores and the log for the token after a grant, a re-delivery, a query and
//! a create.

use serde_json::Value;
use sha2::Digest;
use trust_tasks_rs::{StandardCode, TrustTask, TrustTaskCode};

use vta_hcp::check::{Demand, verify_grant};
use vta_hcp::error::NotPermittedCause;
use vta_hcp::events::{self, HcpEvent, HcpEventKind};
use vta_hcp::model::ConsentEvidence;
use vta_hcp::model::NoticeId;
use vta_hcp::provider::{
    ConsentAsk, ConsentDecision, ConsentStatus, EntryAuthor, GrantRequest, GrantRequestOutcome,
    NoticeAnswer,
};
use vta_hcp::{
    AccessToken, HcpCtx, HcpError, ManagementAuthority, RefusalCode, RequestOrigin, Transport, Vid,
};
use vti_specs::hcp::audit::read::v0_1 as audit_read;
use vti_specs::hcp::context_sources::get::v0_1 as context_sources_get;
use vti_specs::hcp::context_sources::set::v0_1 as context_sources_set;
use vti_specs::hcp::directives::list::v0_1 as directives_list;
use vti_specs::hcp::directives::remove::v0_1 as directives_remove;
use vti_specs::hcp::directives::set::v0_1 as directives_set;
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
use vti_specs::hcp::disclosures::summary::v0_1 as disclosures_summary_0_1;
use vti_specs::hcp::disclosures::summary::v0_2 as disclosures_summary;
use vti_specs::hcp::entries::confirm::v0_1 as entries_confirm;
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
use vti_specs::hcp::entries::create::v0_1 as entries_create;
use vti_specs::hcp::entries::create::v0_2 as entries_create_0_2;
use vti_specs::hcp::entries::get::v0_1 as entries_get;
#[allow(deprecated)] // 0.2 is superseded by 0.3 and still served.
use vti_specs::hcp::entries::get::v0_2 as entries_get_0_2;
use vti_specs::hcp::entries::get::v0_3 as entries_get_0_3;
use vti_specs::hcp::entries::hard_delete::v0_1 as entries_hard_delete;
use vti_specs::hcp::entries::query::v0_1 as entries_query;
use vti_specs::hcp::entries::restrict_purposes::v0_1 as entries_restrict_purposes;
use vti_specs::hcp::entries::revise::v0_1 as entries_revise;
use vti_specs::hcp::entries::revise::v0_2 as entries_revise_0_2;
use vti_specs::hcp::entries::revise::v0_3 as entries_revise_0_3;
use vti_specs::hcp::entries::set_categories::v0_1 as entries_set_categories;
use vti_specs::hcp::entries::withdraw::v0_1 as entries_withdraw;
use vti_specs::hcp::entries::withdraw::v0_2 as entries_withdraw_0_2;
use vti_specs::hcp::entries::withdraw::v0_3 as entries_withdraw_0_3;
use vti_specs::hcp::export::v0_1 as export;
use vti_specs::hcp::grants::elect::v0_1 as grants_elect;
use vti_specs::hcp::grants::list::v0_1 as grants_list;
use vti_specs::hcp::grants::read_own::v0_1 as grants_read_own;
use vti_specs::hcp::grants::relinquish::v0_1 as grants_relinquish;
use vti_specs::hcp::grants::renew::v0_1 as grants_renew;
use vti_specs::hcp::grants::request::v0_3 as grants_request;
use vti_specs::hcp::grants::revoke::v0_1 as grants_revoke;
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
use vti_specs::hcp::import::v0_1 as import;
use vti_specs::hcp::import::v0_2 as import_0_2;
use vti_specs::hcp::management_client::set::v0_3 as management_client_set;
use vti_specs::hcp::rules::list::v0_1 as rules_list;
use vti_specs::hcp::rules::remove::v0_1 as rules_remove;
use vti_specs::hcp::rules::set::v0_1 as rules_set;
use vti_specs::hcp::shares::report::v0_1 as shares_report;

use vta_sdk::trust_tasks::{
    TASK_HCP_AUDIT_READ_0_1, TASK_HCP_DIRECTIVES_LIST_0_1, TASK_HCP_DIRECTIVES_REMOVE_0_1,
    TASK_HCP_DIRECTIVES_SET_0_1, TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    TASK_HCP_DISCLOSURES_SUMMARY_0_2, TASK_HCP_ENTRIES_CONFIRM_0_1, TASK_HCP_ENTRIES_CREATE_0_1,
    TASK_HCP_ENTRIES_CREATE_0_2, TASK_HCP_ENTRIES_GET_0_1, TASK_HCP_ENTRIES_GET_0_2,
    TASK_HCP_ENTRIES_GET_0_3, TASK_HCP_ENTRIES_HARD_DELETE_0_1, TASK_HCP_ENTRIES_QUERY_0_1,
    TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1, TASK_HCP_ENTRIES_REVISE_0_1,
    TASK_HCP_ENTRIES_REVISE_0_2, TASK_HCP_ENTRIES_REVISE_0_3, TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
    TASK_HCP_ENTRIES_WITHDRAW_0_1, TASK_HCP_ENTRIES_WITHDRAW_0_2, TASK_HCP_ENTRIES_WITHDRAW_0_3,
    TASK_HCP_EXPORT_0_1, TASK_HCP_EXPORT_INITIATE_0_1, TASK_HCP_GRANTS_ELECT_0_1,
    TASK_HCP_GRANTS_FETCH_REQUEST_0_1, TASK_HCP_GRANTS_FETCH_REQUEST_0_2, TASK_HCP_GRANTS_LIST_0_1,
    TASK_HCP_GRANTS_READ_OWN_0_1, TASK_HCP_GRANTS_RELINQUISH_0_1, TASK_HCP_GRANTS_RENEW_0_1,
    TASK_HCP_GRANTS_REQUEST_0_1, TASK_HCP_GRANTS_REQUEST_0_2, TASK_HCP_GRANTS_REQUEST_0_3,
    TASK_HCP_GRANTS_REVOKE_0_1, TASK_HCP_GRANTS_REVOKED_0_1, TASK_HCP_IMPORT_0_1,
    TASK_HCP_IMPORT_0_2, TASK_HCP_IMPORT_INITIATE_0_1, TASK_HCP_RULES_LIST_0_1,
    TASK_HCP_RULES_REMOVE_0_1, TASK_HCP_RULES_SET_0_1, TASK_HCP_SHARES_REPORT_0_1,
};

use crate::auth::AuthClaims;
use crate::server::AppState;

use super::helpers::{
    TrustTaskOutcome, next_step_response, parse_payload, reject_declared_as_declared,
    reject_declared_with_details, reject_with, reject_with_code, silence, success_response,
};

/// The bare request Type URI of `type_uri` (no `#request`).
fn bare(type_uri: &str) -> &str {
    type_uri.strip_suffix("#request").unwrap_or(type_uri)
}

/// The tasks the agent client sends this VTA with **no ACL entry**: dispatched on
/// a zero-authority claim when the ACL refuses the sender
/// (`messaging::auth::resolve_trust_task_sender`, hcp.md §4.3, §11 decision 6).
///
/// `hcp/grants/request` (authority: the person's decision on the held request),
/// `hcp/grants/renew` (authority: the grant, held by the request's proven
/// issuer; C9),
/// the token-carrying context tasks (authority: the grant token):
/// `hcp/entries/{query,get,revise,withdraw}`, `hcp/grants/{read-own,relinquish}`
/// and `hcp/shares/report` (H1), `hcp/grants/list` (a Context Client's own
/// token lists its own grant, the suite's question 19), and the acknowledgement of a
/// `hcp/grants/revoked` notice (§8). Never `PUBLIC_URIS`: these mutate and
/// require a proof.
///
/// `hcp/entries/create` (0.1 and 0.2) too: the agent writes under a grant
/// that lets it write every category it names (the suite's
/// `hcp/entries/create`, "Authorization"; HCP 5.2.3). Admission confers
/// nothing: with no `accessToken` the create is the Management Client's and a
/// zero-authority sender is refused `permissionDenied`; with one, the
/// per-request check demands `write` on each category ([`create_author`]), so
/// a read-only grant is refused too. The write rules are unchanged: a
/// `model-inferred` create is refused (HCP 15.1, `entries::MODEL_INFERRED_REFUSED`).
pub(crate) fn is_context_client_task(type_uri: &str) -> bool {
    let uri = bare(type_uri);
    [
        TASK_HCP_GRANTS_REQUEST_0_1,
        TASK_HCP_GRANTS_REQUEST_0_2,
        TASK_HCP_GRANTS_REQUEST_0_3,
        TASK_HCP_GRANTS_RENEW_0_1,
        TASK_HCP_ENTRIES_QUERY_0_1,
        TASK_HCP_ENTRIES_CREATE_0_1,
        TASK_HCP_ENTRIES_CREATE_0_2,
        TASK_HCP_ENTRIES_GET_0_1,
        TASK_HCP_ENTRIES_GET_0_2,
        TASK_HCP_ENTRIES_GET_0_3,
        TASK_HCP_ENTRIES_REVISE_0_1,
        TASK_HCP_ENTRIES_REVISE_0_2,
        TASK_HCP_ENTRIES_REVISE_0_3,
        TASK_HCP_ENTRIES_WITHDRAW_0_1,
        TASK_HCP_ENTRIES_WITHDRAW_0_2,
        TASK_HCP_ENTRIES_WITHDRAW_0_3,
        TASK_HCP_GRANTS_READ_OWN_0_1,
        TASK_HCP_GRANTS_RELINQUISH_0_1,
        TASK_HCP_SHARES_REPORT_0_1,
        TASK_HCP_GRANTS_LIST_0_1,
    ]
    .contains(&uri)
        || is_notice_answer(uri)
}

/// Whether `type_uri` is `trust-task-discovery/0.4`, which the agent client —
/// holding no ACL entry — asks to learn the `hcp/*` tasks this VTA serves
/// (hcp.md §9.4, decision 26: they are advertised through discovery, and there
/// is no HCP discovery document before V2). Admitted beside
/// [`is_context_client_task`], on the same zero-authority claim; a caller with
/// no ACL entry is answered [`stranger_may_invoke`] only.
pub(crate) fn is_context_client_discovery(type_uri: &str) -> bool {
    bare(type_uri) == vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_4
}

/// The served tasks a caller with no ACL entry is told of in a discovery
/// answer: the `hcp/*` tasks, discovery itself, and the public tasks
/// (`PUBLIC_URIS`). An ACL holder is told every served task, as before.
pub(crate) fn stranger_may_invoke(type_uri: &str) -> bool {
    type_uri.starts_with("https://trusttasks.org/spec/hcp/")
        || is_context_client_discovery(type_uri)
        || super::is_public_task(type_uri)
}

/// Whether `type_uri` is a client's acknowledgement of a `hcp/grants/revoked`
/// notice, of an `hcp/grants/issued` push, or of an
/// `hcp/management-client/removal-notice`: its `#response`. The spine dispatches it rather than dropping it as
/// a reply nobody waits on (a notice is retried for up to 24 hours, long after
/// any waiter).
pub(crate) fn is_notice_answer(type_uri: &str) -> bool {
    type_uri.strip_suffix("#response") == Some(TASK_HCP_GRANTS_REVOKED_0_1)
        || fetch::is_issued_answer(type_uri)
        || is_removal_notice_answer(type_uri)
}

/// Whether `type_uri` is a key's acknowledgement of an
/// `hcp/management-client/removal-notice`: its `#response`.
fn is_removal_notice_answer(type_uri: &str) -> bool {
    type_uri.strip_suffix("#response").is_some_and(|u| {
        u == vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1
            || u == vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2
            || u == vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3
    })
}

/// Whether a request or response of `type_uri` carries an access token: every
/// served `hcp/*` request but `hcp/grants/request` and `hcp/grants/renew` has an
/// `accessToken` member, and their responses carry the minted one. Its payload is
/// never quoted in a log.
pub(crate) fn carries_token(type_uri: &str) -> bool {
    let uri = type_uri.split('#').next().unwrap_or(type_uri);
    [
        TASK_HCP_GRANTS_REQUEST_0_1,
        TASK_HCP_GRANTS_REQUEST_0_2,
        TASK_HCP_GRANTS_REQUEST_0_3,
        TASK_HCP_GRANTS_RENEW_0_1,
        TASK_HCP_GRANTS_ELECT_0_1,
        TASK_HCP_GRANTS_REVOKE_0_1,
        TASK_HCP_ENTRIES_QUERY_0_1,
        TASK_HCP_ENTRIES_CREATE_0_1,
        TASK_HCP_ENTRIES_CREATE_0_2,
        TASK_HCP_AUDIT_READ_0_1,
        TASK_HCP_DISCLOSURES_SUMMARY_0_1,
        TASK_HCP_DISCLOSURES_SUMMARY_0_2,
        TASK_HCP_DIRECTIVES_SET_0_1,
        TASK_HCP_ENTRIES_GET_0_1,
        TASK_HCP_ENTRIES_GET_0_2,
        TASK_HCP_ENTRIES_GET_0_3,
        TASK_HCP_ENTRIES_REVISE_0_1,
        TASK_HCP_ENTRIES_REVISE_0_2,
        TASK_HCP_ENTRIES_REVISE_0_3,
        TASK_HCP_ENTRIES_WITHDRAW_0_1,
        TASK_HCP_ENTRIES_WITHDRAW_0_2,
        TASK_HCP_ENTRIES_WITHDRAW_0_3,
        TASK_HCP_GRANTS_READ_OWN_0_1,
        TASK_HCP_GRANTS_RELINQUISH_0_1,
        TASK_HCP_SHARES_REPORT_0_1,
        TASK_HCP_EXPORT_0_1,
        TASK_HCP_IMPORT_0_1,
        TASK_HCP_IMPORT_0_2,
        TASK_HCP_ENTRIES_HARD_DELETE_0_1,
        TASK_HCP_ENTRIES_CONFIRM_0_1,
        TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
        TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
        TASK_HCP_GRANTS_LIST_0_1,
        TASK_HCP_DIRECTIVES_LIST_0_1,
        TASK_HCP_DIRECTIVES_REMOVE_0_1,
        TASK_HCP_RULES_SET_0_1,
        TASK_HCP_RULES_LIST_0_1,
        TASK_HCP_RULES_REMOVE_0_1,
        TASK_HCP_EXPORT_INITIATE_0_1,
        TASK_HCP_IMPORT_INITIATE_0_1,
    ]
    .contains(&uri)
}

/// Whether a successful response to `type_uri` carries a plaintext access token,
/// and so is never kept in the duplicate-execution record (hcp.md §3, "Retained
/// copies"). The `response_record_census` holds every dispatched response with a
/// token member to `records_response`; `hcp_token_census` holds this one by
/// value.
///
/// The spine's own counterpart of `trust_tasks_rs::Delivery::withhold_response`
/// (dtgwg-trust-tasks-tf #1423): that acts only inside the library's consume
/// pipelines, and the spine keeps its own duplicate-execution record
/// (`AppState::accepted_ids`, keyed by the document's digest), so it is wired
/// here by type instead, with the same effect — the `id` stays executed, the
/// response is not kept, and a duplicate reaches the handler again
/// ([`reissued_on_redelivery`]).
pub(crate) fn response_carries_token(type_uri: &str) -> bool {
    type_uri.split('#').next().is_some_and(|uri| {
        [
            TASK_HCP_GRANTS_REQUEST_0_1,
            TASK_HCP_GRANTS_REQUEST_0_2,
            TASK_HCP_GRANTS_REQUEST_0_3,
            TASK_HCP_GRANTS_RENEW_0_1,
        ]
        .contains(&uri)
    })
}

/// Whether a duplicate of an answered `type_uri` reaches its handler again
/// rather than being absorbed. Its response was never recorded
/// ([`response_carries_token`]), and the protocol answers a re-delivered copy
/// with a newly minted token for the same grant (hcp.md §5.2, "A re-delivered
/// copy with the same `id`"): the provider keys the request by (`threadId`,
/// `issuer`), so the copy reads as a resubmission within the hour. A
/// re-delivered `hcp/grants/renew` is a renewal like any other (its "Repeated
/// requests").
pub(crate) fn reissued_on_redelivery(type_uri: &str) -> bool {
    response_carries_token(type_uri)
}

/// The completion-only result to answer a duplicate of `type_uri` with in
/// place of its recorded response `prior` (the stored response document), or
/// `None` to replay `prior` as recorded. HCP 5.6 and the suite's question 71: a
/// re-delivered `hcp/entries/create/0.2` or `hcp/entries/revise/0.3` whose
/// saved response discloses the entry is never replayed at or after that
/// disclosure's `useUntil`; the write committed, and the copy is told only
/// that. A response with no `useUntil` (the Management Client's own entry) and
/// every earlier version's are replayed unchanged.
pub(crate) fn completion_on_replay(
    type_uri: &str,
    prior: &Value,
    now: std::time::SystemTime,
) -> Option<Value> {
    let uri = type_uri.split('#').next().unwrap_or(type_uri);
    if ![TASK_HCP_ENTRIES_CREATE_0_2, TASK_HCP_ENTRIES_REVISE_0_3].contains(&uri) {
        return None;
    }
    let until = prior
        .pointer("/payload/entry/useUntil")
        .and_then(Value::as_str)
        .and_then(crate::clock::parse)?;
    (now >= until).then(|| {
        serde_json::json!({
            "completion": { "outcome": "committed", "representation": "not-included" }
        })
    })
}

/// The HCP 8.1 event a refusal of `type_uri` is recorded under, or `None` for
/// the governance reads (`hcp/audit/read`, `hcp/disclosures/summary`,
/// `hcp/grants/list`, `hcp/directives/list`, `hcp/rules/list`),
/// `hcp/grants/read-own` and `hcp/management-client/{get,set}`, which have
/// none.
fn event_kind(type_uri: &str) -> Option<HcpEventKind> {
    match bare(type_uri) {
        u if u == TASK_HCP_GRANTS_REQUEST_0_1
            || u == TASK_HCP_GRANTS_REQUEST_0_2
            || u == TASK_HCP_GRANTS_REQUEST_0_3
            || u == TASK_HCP_GRANTS_ELECT_0_1
            || u == TASK_HCP_GRANTS_RENEW_0_1
            || u == TASK_HCP_GRANTS_FETCH_REQUEST_0_1
            || u == TASK_HCP_GRANTS_FETCH_REQUEST_0_2 =>
        {
            Some(HcpEventKind::GrantIssued)
        }
        u if u == TASK_HCP_ENTRIES_QUERY_0_1 => Some(HcpEventKind::ContextRead),
        u if u == TASK_HCP_ENTRIES_CREATE_0_1 || u == TASK_HCP_ENTRIES_CREATE_0_2 => {
            Some(HcpEventKind::ContextCreated)
        }
        u if u == TASK_HCP_GRANTS_REVOKE_0_1 => Some(HcpEventKind::GrantRevoked),
        u if u == TASK_HCP_DIRECTIVES_SET_0_1 => Some(HcpEventKind::DirectiveSet),
        u if u == TASK_HCP_ENTRIES_GET_0_1
            || u == TASK_HCP_ENTRIES_GET_0_2
            || u == TASK_HCP_ENTRIES_GET_0_3 =>
        {
            Some(HcpEventKind::ContextRead)
        }
        u if u == TASK_HCP_ENTRIES_REVISE_0_1
            || u == TASK_HCP_ENTRIES_REVISE_0_2
            || u == TASK_HCP_ENTRIES_REVISE_0_3 =>
        {
            Some(HcpEventKind::ContextRevised)
        }
        u if u == TASK_HCP_ENTRIES_WITHDRAW_0_1
            || u == TASK_HCP_ENTRIES_WITHDRAW_0_2
            || u == TASK_HCP_ENTRIES_WITHDRAW_0_3 =>
        {
            Some(HcpEventKind::ContextWithdrawn)
        }
        u if u == TASK_HCP_GRANTS_RELINQUISH_0_1 => Some(HcpEventKind::GrantRevoked),
        u if u == TASK_HCP_SHARES_REPORT_0_1 => Some(HcpEventKind::ContextShared),
        u if u == TASK_HCP_EXPORT_0_1 => Some(HcpEventKind::ContextExported),
        u if u == TASK_HCP_IMPORT_0_1 || u == TASK_HCP_IMPORT_0_2 => {
            Some(HcpEventKind::ContextImported)
        }
        // Chunked: initiating is authorized as the task it moves.
        u if u == TASK_HCP_EXPORT_INITIATE_0_1 => Some(HcpEventKind::ContextExported),
        u if u == TASK_HCP_IMPORT_INITIATE_0_1 => Some(HcpEventKind::ContextImported),
        u if u == TASK_HCP_ENTRIES_HARD_DELETE_0_1 => Some(HcpEventKind::ContextHardDeleted),
        u if u == TASK_HCP_ENTRIES_CONFIRM_0_1 => Some(HcpEventKind::ContextConfirmed),
        u if u == TASK_HCP_ENTRIES_SET_CATEGORIES_0_1 => Some(HcpEventKind::ContextRecategorized),
        u if u == TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1 => Some(HcpEventKind::ContextRestricted),
        u if u == TASK_HCP_DIRECTIVES_REMOVE_0_1 => Some(HcpEventKind::DirectiveRemoved),
        u if u == TASK_HCP_RULES_SET_0_1 => Some(HcpEventKind::RuleSet),
        u if u == TASK_HCP_RULES_REMOVE_0_1 => Some(HcpEventKind::RuleRemoved),
        _ => None,
    }
}

/// What the spine proved about `doc`: the transport-authenticated sender
/// (`auth.did`), the issuer only when its proof verified (`dispatch_claimed`
/// refuses a proof that does not verify, or verifies as anyone but the issuer,
/// and an issuer that is not the sender), the transport and the ids.
fn origin_of(auth: &AuthClaims, doc: &TrustTask<Value>) -> RequestOrigin {
    let transport = match super::transport::binding() {
        Some("tsp") => Transport::Tsp,
        Some("didcomm") => Transport::Didcomm,
        // REST, or a path that recorded no binding: no sender binding either way.
        _ => Transport::Rest,
    };
    let proven_issuer = doc
        .proof
        .as_ref()
        .and(doc.issuer.as_deref())
        .map(|i| Vid::new(i.split('#').next().unwrap_or(i)));
    RequestOrigin::new(
        Vid::new(auth.did.clone()),
        proven_issuer,
        transport,
        doc.id.clone(),
        doc.thread_id.clone(),
    )
}

/// The provider policy for this request, naming the VTA's DID as it is now.
///
/// The policy is built at boot, but a VTA whose DID is set up later (deferred
/// setup, `vta_did` patched at run time) would otherwise keep reporting the
/// boot-time value as `recordedByProvider` and the audit provider until a
/// restart. Borrowed when it already matches; cloned with the live DID when not.
pub(crate) async fn live_policy(state: &AppState) -> std::borrow::Cow<'_, vta_hcp::HcpPolicy> {
    let live = state.config.read().await.vta_did.clone();
    if live.is_none() || state.hcp.policy.provider_id == live {
        std::borrow::Cow::Borrowed(&*state.hcp.policy)
    } else {
        let mut policy = (*state.hcp.policy).clone();
        policy.provider_id = live;
        std::borrow::Cow::Owned(policy)
    }
}

fn ctx<'a>(
    state: &'a AppState,
    policy: &'a vta_hcp::HcpPolicy,
    origin: &'a RequestOrigin,
) -> HcpCtx<'a> {
    HcpCtx::new(
        &state.hcp.stores,
        &state.audit_sink,
        &*state.hcp.keys,
        policy,
        origin,
        std::time::SystemTime::now(),
    )
    // VC Evidence (HCP 14): credentials are verified through the VTA's own
    // DID resolver and status-list resolver.
    .with_credentials(crate::operations::hcp::credential_sources(
        state.trust_task_vm_resolver(),
        state.status_list_resolver.clone(),
    ))
}

/// [`ctx`] for a request that writes what it has another party vouch for: a
/// credential's issuer, or who serves its status, is asked first, and `auth` is
/// asked about again after it.
fn ctx_asking<'a>(
    state: &'a AppState,
    auth: &'a AuthClaims,
    policy: &'a vta_hcp::HcpPolicy,
    origin: &'a RequestOrigin,
) -> HcpCtx<'a> {
    ctx(state, policy, origin).with_standing(SenderStanding { state, auth })
}

/// The standing of `auth`, whom a request is run for.
struct SenderStanding<'a> {
    state: &'a AppState,
    auth: &'a AuthClaims,
}

#[async_trait::async_trait]
impl vta_hcp::Standing for SenderStanding<'_> {
    async fn recheck(&self, by: Option<&ManagementAuthority>) -> Result<(), HcpError> {
        use vti_common::error::AppError;
        let changed = || HcpError::NotPermitted(NotPermittedCause::AccessChanged);
        crate::auth::standing::recheck(self.auth)
            .await
            .map_err(|e| match e {
                AppError::Forbidden(_) | AppError::Unauthorized(_) => changed(),
                e => HcpError::Internal(format!("the sender's standing: {e}")),
            })?;
        let Some(by) = by else {
            return Ok(());
        };
        match enrolled(self.state).await {
            Ok(e) if e.listed.contains(by.admin()) && e.person == *by.person() => Ok(()),
            Ok(_) | Err(HcpError::ManagementClientNotConfigured { .. }) => Err(changed()),
            Err(e) => Err(e),
        }
    }
}

/// `err` on the wire, answering `doc`: through [`HcpError::refusal`], a declared
/// code with its declared `retryable`, a standard code through the standard
/// path. Records nothing (the provider recorded its own refusal; this module's
/// own go through [`refuse`]).
fn to_wire(doc: &TrustTask<Value>, err: &HcpError) -> TrustTaskOutcome {
    if let HcpError::Internal(cause) = err {
        // The cause is for the log only; it names a store or encoding fault,
        // never a token.
        tracing::error!(type_uri = %doc.type_uri, cause, "hcp task failed");
    }
    let refusal = err.refusal(bare(&doc.type_uri.for_routing().to_string()));
    match refusal.code() {
        RefusalCode::Declared(code) => match err.refusal_details() {
            Some(details) => reject_declared_with_details(doc, code, refusal.message(), details),
            None => reject_declared_as_declared(doc, code, refusal.message()),
        },
        // HCP's "rate limited" (5.5): `unavailable` with `retryAfter`, as the
        // task's Errors table maps it.
        RefusalCode::Standard(code) => match refusal.retry_after() {
            Some(wait) => {
                let when = crate::clock::retry_at(crate::clock::now(), wait);
                let payload = trust_tasks_rs::ErrorPayload::new(TrustTaskCode::Standard(code))
                    .with_message(refusal.message())
                    .with_retry_after(vta_sdk::tt_time::stamp(when));
                let routed = doc.reject_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
                super::helpers::error_response(routed)
            }
            None => reject_with_code(doc, TrustTaskCode::Standard(code), refusal.message(), None),
        },
        // `RefusalCode` is non-exhaustive: a code this build does not know is
        // not sent.
        _ => reject_with_code(
            doc,
            TrustTaskCode::Standard(StandardCode::InternalError),
            "internal error",
            None,
        ),
    }
}

/// Refuse `doc` with `err`, recording the refusal first: the task's HCP 8.1
/// event with outcome `denied` (a wrong-VID token also logs
/// `security_alert = true`), or the spine's `task.refused` row for a task with
/// no HCP event. Best effort: a refusal is never turned into another answer by
/// a failed audit write, and the failure is itself reported.
async fn refuse(
    state: &AppState,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
    err: HcpError,
) -> TrustTaskOutcome {
    let type_uri = doc.type_uri.for_routing().to_string();
    match event_kind(&type_uri) {
        Some(kind) => {
            let ev = HcpEvent::denied(kind, &err).with_client(ctx.origin().sender());
            // On the heap (VTI-08): every handler awaits a refusal, and inline
            // this one future was most of each handler's.
            super::boxed_task(|| events::record_best_effort(ctx, &ev)).await;
        }
        None => {
            let refusal = err.refusal(bare(&type_uri));
            let outcome = format!("denied:{}", refusal.trust_task_code());
            let cause = format!("{err:?}");
            vta_audit::record_with_detail_best_effort(
                &state.audit_sink,
                "task.refused",
                ctx.origin().sender().as_str(),
                Some(bare(&type_uri)),
                &outcome,
                Some(ctx.origin().transport().as_str()),
                None,
                Some(&cause),
            )
            .await;
        }
    }
    to_wire(doc, &err)
}

/// [`refuse`] for a refusal by the per-request check of `token`: the HCP 8.1
/// `denied` row also names, for a wrong-VID token, the grant whose token
/// leaked (`vta_hcp::check::denied_event`; review I1). The answer is
/// [`refuse`]'s, from the error alone.
async fn refuse_token(
    state: &AppState,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
    token: &AccessToken,
    err: HcpError,
) -> TrustTaskOutcome {
    let type_uri = doc.type_uri.for_routing().to_string();
    let Some(kind) = event_kind(&type_uri) else {
        return refuse(state, ctx, doc, err).await;
    };
    let ev = vta_hcp::check::denied_event(ctx, kind, token, &err)
        .await
        .with_client(ctx.origin().sender());
    events::record_best_effort(ctx, &ev).await;
    to_wire(doc, &err)
}

/// `hcp/*` over REST is refused (hcp.md §4.2, §11 decision 5): REST carries no
/// sender binding, so neither a token's binding nor the Management Client's
/// identity can be checked.
async fn refuse_unbound(
    state: &AppState,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
) -> Option<TrustTaskOutcome> {
    match ctx.origin().transport() {
        Transport::Tsp | Transport::Didcomm => None,
        _ => Some(
            refuse(
                state,
                ctx,
                doc,
                HcpError::NotPermitted(NotPermittedCause::UnboundTransport),
            )
            .await,
        ),
    }
}

/// The person's Management Client (hcp.md §4.4, §11 decision 7): the ACL admin
/// role through `act_scope()` (an admin whose act scope is unrestricted), and
/// then the sender and the proven issuer are one **key on the Management
/// Client list in effect** ([`enrolled`]; the suite's
/// `hcp/management-client/set`, Definitions: any listed key qualifies). Any
/// other caller, another unrestricted admin included, is `permissionDenied`;
/// so is every caller while no Management Client can be resolved.
async fn management_authority(
    state: &AppState,
    auth: &AuthClaims,
    origin: &RequestOrigin,
) -> Result<ManagementAuthority, HcpError> {
    let not_permitted = || HcpError::NotPermitted(NotPermittedCause::NotManagementClient);
    if !auth.is_super_admin() {
        return Err(not_permitted());
    }
    let enrolled = match enrolled(state).await {
        Ok(e) => e,
        // No person is enrolled, so nobody manages: the same refusal as any
        // other caller gets. `enrolled` has logged what to set.
        Err(HcpError::ManagementClientNotConfigured { .. }) => return Err(not_permitted()),
        Err(e) => return Err(e),
    };
    ManagementAuthority::from_listed_key(origin, &enrolled.listed, &enrolled.person)
}

/// The Management Client a presented token makes the requester, if it is a
/// Management Client token at all (hcp.md §4.4, "Management tokens"):
/// `Ok(None)` for any other token, which the caller treats as it always has.
///
/// A Management Client token is honoured only from the DID it was minted for,
/// proven, while that DID is the resolved Management Client
/// ([`vta_hcp::management::authority`]), and, as for the proof-only path, only
/// with the admin role through `act_scope()`. The Management Client is
/// resolved only for a token that is one, so a Context Client's request costs
/// no ACL listing.
async fn management_by_token(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &HcpCtx<'_>,
    token: &AccessToken,
) -> Result<Option<ManagementAuthority>, HcpError> {
    if ctx
        .stores()
        .management_token(&token.hash())
        .await?
        .is_none()
    {
        return Ok(None);
    }
    let enrolled = match enrolled(state).await {
        Ok(e) => Some(e),
        Err(HcpError::ManagementClientNotConfigured { .. }) => None,
        Err(e) => return Err(e),
    };
    let by = vta_hcp::management::authority(ctx, token, enrolled.as_ref()).await?;
    if by.is_some() && !auth.is_super_admin() {
        return Err(HcpError::NotPermitted(
            NotPermittedCause::NotManagementClient,
        ));
    }
    Ok(by)
}

/// Hex SHA-256 of the payload's canonical JSON (RFC 8785): the hold's identity
/// check and the task-consent binding.
fn payload_digest(payload: &Value) -> Result<String, HcpError> {
    let canonical = serde_json_canonicalizer::to_vec(payload)
        .map_err(|e| HcpError::Internal(format!("payload canonicalisation: {e}")))?;
    Ok(hex::encode(sha2::Sha256::digest(&canonical)))
}

/// The approver-set label a held request's `task-consent/request` carries. Not
/// a policy set: the request is bound to one approver, the person's Management
/// Client ([`management_client`]), and the decision handler accepts that
/// approver's decision and no other (`remote_approval`'s pattern, hcp.md §5.1,
/// decision 3).
pub(crate) const HCP_APPROVER_SET: &str = "org.openvtc.hcp-management-client";

/// What a held request's task-consent record is keyed by: the hold
/// (`threadId`, proven `issuer`) and the payload digest, under the
/// `hcp/grants/request` Type URI. The approval binds to exactly this request
/// (VTI-APV-004); a changed payload, thread or issuer is another key.
struct ConsentKey {
    requester: String,
    task_payload: Value,
    internal: String,
}

fn consent_key(origin: &RequestOrigin, payload_digest: &str) -> Option<ConsentKey> {
    let issuer = origin.proven_issuer()?;
    let thread = origin.thread_id()?;
    let task_payload = serde_json::json!({
        "threadId": thread,
        "issuer": issuer.as_str(),
        "payloadDigest": payload_digest,
    });
    let internal =
        crate::policy::consent::payload_digest(TASK_HCP_GRANTS_REQUEST_0_1, &task_payload).ok()?;
    Some(ConsentKey {
        requester: issuer.as_str().to_owned(),
        task_payload,
        internal,
    })
}

fn now_secs() -> u64 {
    crate::clock::now_secs_u64()
}

/// Where the person's decision on this request's hold stands, from the
/// task-consent record bound to (`threadId`, `issuer`) and the payload digest
/// (hcp.md §5.2):
///
/// - an approval's single-use consent grant is **consumed here**, so of two
///   resubmissions racing on one approval exactly one is answered with the
///   grant (VTI-APV-004); it is returned too, so the caller can put it back
///   if the provider then fails to issue ([`handle_grants_request`]);
/// - a bound request marked denied is `Declined`;
/// - a live pending is `Pending`;
/// - a request raised and no longer pending (lapsed, or approved and spent) is
///   `Expired`, which the provider reads only for a hold still pending;
/// - nothing raised is `NotRaised`.
async fn consent_status(
    state: &AppState,
    origin: &RequestOrigin,
    payload_digest: &str,
) -> Result<
    (
        ConsentStatus,
        Option<crate::policy::consent::TaskConsentGrant>,
    ),
    HcpError,
> {
    use crate::policy::consent;
    let Some(key) = consent_key(origin, payload_digest) else {
        return Ok((ConsentStatus::NotRaised, None));
    };
    let ks = &state.task_consent_ks;
    let now = now_secs();
    let internal = |e: crate::error::AppError| HcpError::Internal(format!("task consent: {e}"));
    if let Some(grant) = consent::consume_grant(
        ks,
        &key.requester,
        TASK_HCP_GRANTS_REQUEST_0_1,
        &key.internal,
        now,
    )
    .await
    .map_err(internal)?
    {
        let decided_at = i64::try_from(grant.granted_at)
            .ok()
            .and_then(crate::clock::from_unix_secs)
            .unwrap_or_else(crate::clock::now);
        let evidence = ConsentEvidence {
            modality: vta_hcp::request::TASK_CONSENT_MODALITY.to_owned(),
            acr: None,
            decided_at,
        };
        return Ok((ConsentStatus::Approved(evidence), Some(grant)));
    }
    let Some(mark) = consent::get_bound_mark(ks, &key.requester, &key.internal)
        .await
        .map_err(internal)?
    else {
        return Ok((ConsentStatus::NotRaised, None));
    };
    if mark.denied {
        return Ok((ConsentStatus::Declined, None));
    }
    if consent::get_pending(ks, &key.internal, now)
        .await
        .map_err(internal)?
        .is_some()
    {
        return Ok((ConsentStatus::Pending, None));
    }
    Ok((ConsentStatus::Expired, None))
}

/// The admins unrestricted in scope (through `act_scope()`, never an empty
/// context list) and unexpired: the candidates for the person's Management
/// Client (the suite's `hcp/management-client/set`, Definitions).
pub(crate) async fn management_candidates(state: &AppState) -> Result<Vec<Vid>, HcpError> {
    crate::operations::hcp::management_candidates_in(&state.acl_ks).await
}

/// The DID that `did`'s holder has rotated its ACL entry to (VTI-CLT-025), if
/// it has and that entry stands (`operations::acl_move::rotated_to`).
pub(crate) async fn rotated_to(state: &AppState, did: &Vid) -> Result<Option<Vid>, HcpError> {
    Ok(
        crate::operations::acl_move::rotated_to(&state.acl_ks, did.as_str())
            .await
            .map_err(|e| HcpError::Internal(format!("acl: {e}")))?
            .map(Vid::new),
    )
}

/// Whether `did` is one of the VTA's admins, in any scope, unexpired: who may
/// read `hcp/management-client/get`.
async fn is_administrator(state: &AppState, did: &str) -> Result<bool, HcpError> {
    let now = now_secs();
    for e in crate::acl::list_acl_entries(&state.acl_ks)
        .await
        .map_err(|e| HcpError::Internal(format!("acl: {e}")))?
    {
        if e.role == crate::acl::Role::Admin
            && e.did == did
            && vti_common::acl::entry_stands(&state.acl_ks, &e, now).await
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The Management Client in effect (the suite's `hcp/management-client/set`,
/// "Choosing the Management Client"): `[hcp] management_client`, else the DID
/// set through `hcp/management-client/set` while it is still a candidate,
/// else the only candidate, else none.
async fn resolve_management_client(
    state: &AppState,
) -> Result<vta_hcp::management_client::Resolution, HcpError> {
    let configured = state.config.read().await.hcp.management_client.clone();
    let candidates = management_candidates(state).await?;
    vta_hcp::management_client::resolve(&state.hcp.stores, configured.as_deref(), &candidates).await
}

/// [`resolve_management_client`] on a mutating path: a listed key that has
/// rotated is followed (`operations::hcp::ListWrite::candidates`), and one that
/// is no longer a candidate is dropped from the stored list, its events told.
/// An error following a rotation is returned, and nothing is dropped.
async fn settled_management_client(
    state: &AppState,
) -> Result<vta_hcp::management_client::Resolution, HcpError> {
    let resolution = resolve_management_client(state).await?;
    if resolution.dropped.is_empty() {
        return Ok(resolution);
    }
    let list = crate::operations::hcp::ListWrite::begin().await;
    let configured = state.config.read().await.hcp.management_client.clone();
    let candidates = list.candidates(state).await?;
    let resolution =
        vta_hcp::management_client::resolve(&state.hcp.stores, configured.as_deref(), &candidates)
            .await?;
    let events = vta_hcp::management_client::drop_stale(&state.hcp.stores, &resolution).await;
    drop(list);
    crate::operations::hcp::notify_removal_events(state, &events).await;
    Ok(resolution)
}

/// Who a `vta/memory` write into the person's HCP context source is, for the
/// one store (`docs/05-design-notes/hcp-memory-one-store.md` §5, §10
/// questions 9 and 10): the person when `did` is a key of the Management
/// Client list in effect now, else not — and not, failing closed, when none
/// resolves. Read only, so no stale key is dropped here.
pub(crate) async fn memory_writer(
    state: &AppState,
    did: &str,
) -> crate::operations::hcp_one_store::MemoryWriter {
    let resolution = resolve_management_client(state).await.ok();
    let person = resolution.as_ref().is_some_and(|r| r.lists(&Vid::new(did)));
    let anchor = resolution
        .as_ref()
        .and_then(|r| r.person.clone().or_else(|| r.primary.clone()));
    let subject_id = match anchor {
        Some(a) => state
            .hcp
            .keys
            .pairwise_subject_id(&a)
            .await
            .unwrap_or_else(|_| UNENROLLED_SUBJECT.to_owned()),
        None => UNENROLLED_SUBJECT.to_owned(),
    };
    crate::operations::hcp_one_store::MemoryWriter {
        did: did.to_owned(),
        person,
        subject_id,
    }
}

/// Whether `did` is a key of the person's Management Client list in effect
/// now: who, beside an entry's writer, may withdraw it through
/// `vta/memory/delete` (`docs/05-design-notes/hcp-memory-one-store.md` §10
/// item 22). An error resolving the list is returned, so the delete fails
/// closed; with no list in effect, no key is listed.
pub(crate) async fn is_management_key(state: &AppState, did: &str) -> Result<bool, HcpError> {
    Ok(resolve_management_client(state)
        .await?
        .lists(&Vid::new(did)))
}

/// The `subject.id` of an entry written while no person is enrolled.
const UNENROLLED_SUBJECT: &str = "urn:vti:hcp:subject:unenrolled";

/// The key in effect when no Management Client list is stored (`config` or
/// the sole admin), which the key history has no period for
/// (`vta_hcp::context_sources::provenance`), and the person's `subject.id`.
pub(crate) async fn unstored_and_subject(state: &AppState) -> (Option<String>, String) {
    let w = memory_writer(state, "").await;
    let unstored = resolve_management_client(state).await.ok().and_then(|r| {
        matches!(
            r.source,
            vta_hcp::management_client::Source::Config
                | vta_hcp::management_client::Source::SoleAdmin
        )
        .then(|| r.primary.as_ref().map(ToString::to_string))
        .flatten()
    });
    (unstored, w.subject_id)
}

/// The one store at boot, awaited before anything is served: every hard
/// delete a crash left half done is finished (`OneStore::finish_erasures`:
/// both stores and each marker's address, HCP 5.4.2), then
/// [`materialize_sources`], then every per-client count rebuilt from the
/// heads (`OneStore::recount`, the `[hcp] max_entries_per_client` cap).
/// Logged on failure, never fatal.
pub(crate) async fn boot_one_store(state: &AppState) {
    match crate::operations::hcp::one_store(state)
        .finish_erasures()
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::info!(n, "hcp: finished hard deletes a crash left half done"),
        Err(e) => {
            tracing::warn!(error = %e, "hcp: hard deletes not finished; retrying at the next boot")
        }
    }
    materialize_sources(state).await;
    match crate::operations::hcp::one_store(state).recount().await {
        Ok(0) => {}
        Ok(n) => tracing::info!(n, "hcp: per-client entry counts corrected"),
        Err(e) => {
            tracing::warn!(error = %e, "hcp: per-client entry counts not rebuilt; retrying at the next boot")
        }
    }
}

/// Freeze, as entries, the source items that have no sidecar yet
/// (`OneStore::materialize`): after every changed `hcp/context-sources/set`
/// and at boot. Logged on failure, never fatal: the next run finishes it.
pub(crate) async fn materialize_sources(state: &AppState) {
    materialize_sources_with(state, true).await;
}

/// [`materialize_sources`], with the phase 3 migration only when `migrate`:
/// the run before a set changes the setting freezes the old map's items and
/// need not move `hcp_entries` (the run after does).
async fn materialize_sources_with(state: &AppState, migrate: bool) {
    // Phase 3: the entries recorded in `hcp_entries` move into the source.
    if !migrate {
        // Only the items.
    } else if let Err(e) = crate::operations::hcp::one_store(state)
        .migrate_legacy()
        .await
        .map(|n| {
            if n > 0 {
                tracing::info!(
                    entries = n,
                    "hcp: entries moved from hcp_entries into the source"
                );
            }
        })
    {
        tracing::warn!(error = %e, "hcp: hcp_entries not migrated; retrying at the next set or boot");
    }
    let (unstored, subject) = unstored_and_subject(state).await;
    match crate::operations::hcp::one_store(state)
        .materialize(unstored.as_deref(), &subject)
        .await
    {
        Ok(0) => {}
        Ok(n) => tracing::info!(entries = n, "hcp: source items became entries"),
        Err(e) => {
            tracing::warn!(error = %e, "hcp: source items not classified; retrying at the next set or boot")
        }
    }
}

/// The primary of the person's Management Client list, to whom a held request
/// is put (governance is accepted from any listed key, [`enrolled`]), as
/// [`resolve_management_client`] chooses it. With none — no candidate, or
/// several and none set — no person can be asked:
/// [`HcpError::ManagementClientNotConfigured`], which a 0.3 grant request
/// answers as `managementClientNotConfigured` and 0.1 and 0.2 as
/// `unavailable` (HCP 5.5 `subject-unavailable`). A stored value that is no
/// longer a candidate is dropped here, on the mutating paths.
async fn management_client(state: &AppState) -> Result<String, HcpError> {
    enrolled(state).await.map(|e| e.primary.to_string())
}

/// The Management Client list in effect: every key, which any act of the
/// person's may come from, the primary, to which the provider puts things,
/// and the person's anchor. Refused and logged as [`management_client`] is.
pub(crate) async fn enrolled(
    state: &AppState,
) -> Result<vta_hcp::management_client::Enrolled, HcpError> {
    let resolution = settled_management_client(state).await?;
    match resolution.enrolled() {
        Ok(e) => Ok(e),
        Err(e) => {
            tracing::warn!(
                reason = ?resolution.unresolved,
                "an hcp/grants/request cannot be put to the person: name the Management \
                 Client with hcp/management-client/set (pnm hcp management-client set <did>)"
            );
            Err(e)
        }
    }
}

/// Put a newly held request to the person (hcp.md §5.2, steps 5 and 7): a
/// pending `task-consent/request` bound to the request's digest and to the
/// Management Client, with the HCP 6.1.6 items as its effects and
/// `parentThreadId` equal to the held `threadId`, signed by the VTA and pushed
/// to Keyring. Raised once per hold: a request already raised is left alone, so
/// a resubmission never re-rings the phone.
async fn raise_consent(
    state: &AppState,
    origin: &RequestOrigin,
    payload_digest: &str,
    ask: &ConsentAsk,
) -> Result<(), HcpError> {
    use crate::policy::consent;
    let internal = |e: crate::error::AppError| HcpError::Internal(format!("task consent: {e}"));
    let key = consent_key(origin, payload_digest)
        .ok_or(HcpError::Malformed("a grant request carries a threadId"))?;
    let approver = management_client(state).await?;
    let now = now_secs();
    let expires_at = u64::try_from(affinidi_time::unix_seconds(ask.expires_at)).unwrap_or(now);
    // 256 bits: the replay nonce and the wire digest's salt.
    let challenge = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let pending = consent::PendingTaskConsent {
        digest: key.internal.clone(),
        wire_digest: consent::wire_digest(
            TASK_HCP_GRANTS_REQUEST_0_1,
            &key.task_payload,
            &challenge,
        )
        .map_err(internal)?,
        correlator: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri: TASK_HCP_GRANTS_REQUEST_0_1.to_owned(),
        requester_did: key.requester.clone(),
        approver_set: HCP_APPROVER_SET.to_owned(),
        min_approvals: 1,
        exclude_requester: true,
        challenge,
        approvals: Vec::new(),
        state_pin: None,
        guards: Default::default(),
        subject_context: None,
        requester_authorized: true,
        bound_approver: Some(approver.clone()),
        approval_reach: None,
        created_at: now,
        expires_at,
    };
    // The mark outlives the hold by the resubmission window, so a decline is
    // still read as one when the client next resubmits.
    let keep_until = expires_at + state.hcp.policy.resubmit_window.as_secs();
    if !consent::store_bound_pending(&state.task_consent_ks, &pending, keep_until)
        .await
        .map_err(internal)?
    {
        return Ok(());
    }
    let sent = async {
        state
            .hcp
            .stores
            .put_consent_hold(&key.internal, &ask.hold)
            .await?;
        let effects: Vec<crate::policy::effects::Effect> = ask
            .effects
            .iter()
            .map(|e| serde_json::from_value(e.clone()))
            .collect::<Result<_, _>>()
            .map_err(|e| HcpError::Internal(format!("hcp effect: {e}")))?;
        let class = super::class_for(TASK_HCP_GRANTS_REQUEST_0_1)
            .ok_or_else(|| HcpError::Internal("hcp/grants/request is unclassified".into()))?;
        // The suite's `hcp/grants/elect`, "The election", rule 2: the
        // Management Client is told `electBy`, and its presence that the
        // request asked for persistence.
        let ext = ask.elect_by.map(|t| {
            serde_json::json!({
                "vnd.trusttasks.hcp-carriage": {
                    "electBy": crate::clock::rfc3339_secs(t),
                }
            })
        });
        super::consent_request::mint_signed_requests(
            state,
            &pending,
            std::slice::from_ref(&approver),
            class,
            &effects,
            None,
            None,
            Some(&ask.parent_thread_id),
            ext.as_ref(),
        )
        .await
        .map_err(internal)
    }
    .await;
    match sent {
        Ok(requests) => {
            // On the heap (VTI-08): the push resolves the approver's DID, the
            // deepest stack on the hcp path.
            super::boxed_task(|| super::consent_request::push_signed_requests(state, &requests))
                .await;
            Ok(())
        }
        Err(e) => {
            // Nobody was asked: withdraw it, so the next resubmission raises it
            // again rather than waiting out a request no phone will see.
            if let Err(d) = consent::discard_bound_pending(&state.task_consent_ks, &pending).await {
                tracing::warn!(error = %d, "hcp consent request not withdrawn");
            }
            Err(e)
        }
    }
}

/// The answer to a held request (hcp.md §5.2, decision 4; the suite's rules 1
/// and 5): a `trust-task-next-step` naming this task's request Type URI, with
/// `continuation: resubmit` and `hint.retryAfter` in whole seconds — never an
/// error.
///
/// A hold awaiting the person's election (`elect_by`, after their approval)
/// says so in the entry's `reason` at every version; a 0.3 request also gets
/// `hint.electBy` (the suite's rule 7, question 75), which 0.1 and 0.2 do not
/// define.
fn held_next_step(
    doc: &TrustTask<Value>,
    retry_after: std::num::NonZeroU32,
    elect_by: Option<std::time::SystemTime>,
    version: RequestVersion,
) -> TrustTaskOutcome {
    let elect_by = elect_by.map(crate::clock::rfc3339_secs);
    let reason = match &elect_by {
        Some(t) => format!("The person approved; a persistence choice is pending until {t}."),
        None => "The request is with the person, who has not decided yet.".to_owned(),
    };
    let mut hint = serde_json::json!({ "retryAfter": retry_after.get() });
    if version == RequestVersion::V0_3
        && let Some(t) = &elect_by
    {
        hint["electBy"] = serde_json::json!(t);
    }
    let payload = serde_json::json!({
        "expects": [{
            "typeUri": format!("{}#request", bare(&doc.type_uri.for_routing().to_string())),
            "reason": reason,
            "hint": hint,
        }],
        "continuation": "resubmit",
        "inResponseTo": {
            "typeUri": doc.type_uri.to_string(),
            "id": doc.id,
        },
    });
    match serde_json::from_value(payload) {
        Ok(p) => next_step_response(doc, &p),
        Err(e) => to_wire(doc, &HcpError::Internal(format!("next step: {e}"))),
    }
}

/// The person's decision on a held request, from the `task-consent/decision`
/// handler once it has recorded it (hcp.md §5.2, step 12): delivered to the
/// provider, which registers the client on approval (decision 10) and ends the
/// hold on a decline. Best effort: the consent record is already durable, and
/// the next resubmission is answered from it either way.
pub(crate) async fn consent_decided(
    state: &AppState,
    pending: &crate::policy::consent::PendingTaskConsent,
    approver: &str,
    approved: bool,
) {
    if pending.approver_set != HCP_APPROVER_SET {
        return;
    }
    let hold = match state.hcp.stores.consent_hold(&pending.digest).await {
        Ok(Some(h)) => h,
        Ok(None) => {
            tracing::warn!(digest = %pending.digest, "hcp consent decided for no recorded hold");
            return;
        }
        Err(e) => {
            tracing::warn!(error = %e, "hcp consent hold not read");
            return;
        }
    };
    let origin = RequestOrigin::new(
        Vid::new(approver),
        Some(Vid::new(approver)),
        match super::transport::binding() {
            Some("tsp") => Transport::Tsp,
            Some("didcomm") => Transport::Didcomm,
            _ => Transport::Rest,
        },
        pending.correlator.clone(),
        Some(hold.thread_id.clone()),
    );
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let decision = if approved {
        ConsentDecision::Approved {
            evidence: ConsentEvidence {
                modality: vta_hcp::request::TASK_CONSENT_MODALITY.to_owned(),
                acr: None,
                decided_at: ctx.now(),
            },
            confirmed_name: vta_hcp::request::shown_client_name(&hold),
        }
    } else {
        ConsentDecision::Declined
    };
    if let Err(e) = state
        .hcp
        .provider
        .record_decision(&ctx, &hold, decision)
        .await
    {
        tracing::warn!(error = %e, "hcp consent decision not recorded by the provider");
        return;
    }
    // A request the provider fetched (`hcp/grants/fetch-request`): the site is
    // not resubmitting, so its grant is issued and pushed now.
    fetch::decided(state, &hold, approved).await;
}

/// `hcp/grants/request/0.1` (HCP 6.1): from the agent client, on a
/// zero-authority claim. The provider holds a first submission, answers a
/// resubmission from the person's decision, and within the hour after approval
/// mints a new token for the same grant. Superseded by 0.2, whose response
/// alone differs; one hold serves both.
pub(super) async fn handle_grants_request(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    grants_request_at(state, auth, doc, RequestVersion::V0_1).await
}

/// `hcp/grants/request/0.2` (HCP 6.1, 6.1.4; C9): 0.1's request, whose
/// response says how a persistence election ended (`election`).
pub(super) async fn handle_grants_request_0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    grants_request_at(state, auth, doc, RequestVersion::V0_2).await
}

/// `hcp/grants/request/0.3` (the suite's rules 7 and 8, questions 74 and 75):
/// 0.2's request, refused at once with `managementClientNotConfigured` when
/// no Management Client can be chosen, rather than held; its next step names
/// `electBy` while the person's election is pending.
pub(super) async fn handle_grants_request_0_3(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    grants_request_at(state, auth, doc, RequestVersion::V0_3).await
}

/// The `hcp/grants/request` version answered: the response shape, the refusal
/// with no Management Client and the hint differ; one hold serves all three.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestVersion {
    V0_1,
    V0_2,
    V0_3,
}

/// The suite's rule 8 for a 0.3 request: a first submission — no hold on its
/// (`threadId`, proven `issuer`) yet — is refused at once when no Management
/// Client can be chosen, so nothing is held and nobody is asked. A
/// resubmission of a request already held is answered from its hold: whether
/// to refuse is decided when the request arrives.
async fn refuse_unaskable(state: &AppState, origin: &RequestOrigin) -> Result<(), HcpError> {
    let (Some(thread), Some(issuer)) = (origin.thread_id(), origin.proven_issuer()) else {
        // The provider refuses a request with neither.
        return Ok(());
    };
    if !vta_hcp::model::is_key_segment(thread) {
        // Not a key the holds can be read by: the provider refuses it
        // (`malformedRequest`), with its audit row.
        return Ok(());
    }
    let key = vta_hcp::model::HoldKey {
        thread_id: thread.to_owned(),
        issuer: issuer.clone(),
    };
    if state.hcp.stores.hold(&key).await?.is_some() {
        return Ok(());
    }
    management_client(state).await.map(|_| ())
}

async fn grants_request_at(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    version: RequestVersion,
) -> TrustTaskOutcome {
    // The payload is the same at every version; it is read as 0.3's, the
    // provider's wire type, after the spine validated it against the schema
    // of the version sent.
    let payload: grants_request::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    if version == RequestVersion::V0_3
        && let Err(e) = refuse_unaskable(state, &origin).await
    {
        return refuse(state, &ctx, &doc, e).await;
    }
    let digest = match payload_digest(&doc.payload) {
        Ok(d) => d,
        Err(e) => return to_wire(&doc, &e),
    };
    let (consent, taken) = match consent_status(state, &origin, &digest).await {
        Ok(c) => c,
        Err(e) => return to_wire(&doc, &e),
    };
    let request = GrantRequest {
        payload: &payload,
        payload_digest: &digest,
        consent,
    };
    let outcome = state.hcp.provider.request_grant(&ctx, request).await;
    // The approval was spent to issue the grant. If issuing failed, put it
    // back, so the person's decision is collected by the next resubmission
    // rather than read as lapsed and the thread ended for good (the review's
    // M1); the provider has put the hold back to pending.
    if outcome.is_err()
        && let Some(grant) = taken
        && let Err(e) = crate::policy::consent::store_grant(&state.task_consent_ks, &grant).await
    {
        tracing::warn!(error = %e, "an hcp approval could not be put back after a failed issue");
    }
    match outcome {
        // The one place the plaintext token is copied out (`IssuedGrant::
        // into_response`); the response goes to the sender and nowhere else.
        Ok(GrantRequestOutcome::Issued(issued)) => match version {
            RequestVersion::V0_3 => match issued.into_response() {
                Ok(response) => success_response(&doc, response),
                Err(e) => to_wire(&doc, &e),
            },
            RequestVersion::V0_2 => match issued.into_response_0_2() {
                Ok(response) => success_response(&doc, response),
                Err(e) => to_wire(&doc, &e),
            },
            RequestVersion::V0_1 => match issued.into_response_0_1() {
                Ok(response) => success_response(&doc, response),
                Err(e) => to_wire(&doc, &e),
            },
        },
        // A held request answers `trust-task-next-step`, never an error
        // (hcp.md §5.2, decision 4); a newly held one is put to the person
        // first, so the next step is never sent for a request nobody was asked.
        Ok(GrantRequestOutcome::Held {
            retry_after,
            elect_by,
            ask,
        }) => {
            if let Some(ask) = &ask
                && let Err(e) = raise_consent(state, &origin, &digest, ask).await
            {
                return refuse(state, &ctx, &doc, e).await;
            }
            held_next_step(&doc, retry_after, elect_by, version)
        }
        Ok(_) => to_wire(
            &doc,
            &HcpError::Internal("unknown grant request outcome".into()),
        ),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/query/0.1` (HCP 5.2.1): from the agent client, on a
/// zero-authority claim. Its authority is the per-request check on its token.
pub(super) async fn handle_entries_query(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_query::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    let categories = payload
        .categories
        .as_ref()
        .map(|cs| cs.iter().map(|c| c.to_string()).collect());
    let demand = Demand::read(categories, payload.purpose.as_str().to_owned());
    let grant = match verify_grant(&ctx, &token, &demand).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    };
    match state
        .hcp
        .provider
        .query_entries(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/create/0.1` (HCP 5.2.2). With no `accessToken`, the person's own
/// write through the Management Client (hcp.md §4.4; the suite's question 56):
/// the admin role and the enrolled admin DID. With one, a client's write under
/// its grant, through the per-request check on every category it writes.
#[allow(deprecated)] // the superseded version, still served beside its successor.
pub(super) async fn handle_entries_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_create::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx_asking(state, auth, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let categories: Vec<String> = payload
        .classification
        .categories
        .iter()
        .map(|c| c.to_string())
        .collect();
    let author = match create_author(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
        &categories,
        None,
    )
    .await
    {
        Ok(author) => author,
        Err(out) => return out,
    };
    if let Some(out) = refuse_permitted_purposes(state, &ctx, &doc).await {
        return out;
    }
    match state.hcp.provider.create_entry(&ctx, author, payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/create/0.2` (HCP 324c4ee): 0.1 with a required `purpose`. A
/// client's write is checked under that purpose on every category it writes
/// (`Demand::write_for`, HCP 6.1.5.2); the Management Client's is not, and its
/// purpose is recorded only (the suite's question 70). The provider answers the
/// completion-only result where the entry committed but its ordinary result
/// may not be released (HCP 5.6; question 71 for a re-delivered copy).
pub(super) async fn handle_entries_create_0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_create_0_2::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx_asking(state, auth, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let categories: Vec<String> = payload
        .classification
        .categories
        .iter()
        .map(|c| c.to_string())
        .collect();
    let author = match create_author(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
        &categories,
        Some(payload.purpose.as_str()),
    )
    .await
    {
        Ok(author) => author,
        Err(out) => return out,
    };
    if let Some(out) = refuse_permitted_purposes(state, &ctx, &doc).await {
        return out;
    }
    match state
        .hcp
        .provider
        .create_entry_0_2(&ctx, author, payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// Who writes a created entry. With no `accessToken`, the person through the
/// Management Client (the admin role and the enrolled admin DID). With one, a
/// Management Client token, or a client's grant through the per-request check
/// on every category it writes — under `purpose` where the version states one
/// (create 0.2, HCP 6.1.5.2).
async fn create_author(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
    presented: Option<&str>,
    categories: &[String],
    purpose: Option<&str>,
) -> Result<EntryAuthor, TrustTaskOutcome> {
    let Some(presented) = presented else {
        return match management_authority(state, auth, ctx.origin()).await {
            Ok(by) => Ok(EntryAuthor::Person(by)),
            Err(e) => Err(refuse(state, ctx, doc, e).await),
        };
    };
    let token = AccessToken::presented(presented);
    match management_by_token(state, auth, ctx, &token).await {
        Ok(Some(by)) => return Ok(EntryAuthor::Person(by)),
        Ok(None) => {}
        Err(e) => return Err(refuse_token(state, ctx, doc, &token, e).await),
    }
    let mut verified = None;
    for category in categories {
        let demand = match purpose {
            Some(p) => Demand::write_for(category.clone(), p),
            None => Demand::write(category.clone()),
        };
        match verify_grant(ctx, &token, &demand).await {
            Ok(g) => verified = verified.or(Some(g)),
            Err(e) => return Err(refuse_token(state, ctx, doc, &token, e).await),
        }
    }
    match verified {
        Some(g) => Ok(EntryAuthor::Grant(Box::new(g))),
        None => Err(to_wire(
            doc,
            &HcpError::Malformed("an entry names at least one category"),
        )),
    }
}

/// Only the Authorizing Principal sets `permittedPurposes`, by a governance
/// operation (HCP 4.2.1, 4.2.6; the suite's question 7). The generated payload
/// type keeps only declared members, so the document as received is the one
/// place it can be seen.
async fn refuse_permitted_purposes(
    state: &AppState,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
) -> Option<TrustTaskOutcome> {
    if doc
        .payload
        .pointer("/classification/permittedPurposes")
        .is_some()
    {
        return Some(
            refuse(
                state,
                ctx,
                doc,
                HcpError::Malformed(vta_hcp::entries::PERMITTED_PURPOSES_REFUSED),
            )
            .await,
        );
    }
    None
}

/// The governance tasks' common gate (hcp.md §4.4): the Management Client,
/// proven by the request alone (no `accessToken`, the suite's question 56) or
/// presenting a Management Client token ([`management_by_token`]). A Context
/// Client's token is refused whatever it names (HCP 6.1.9; `hcp/grants/revoke`,
/// "Authorization").
async fn governance(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
    presented: Option<&str>,
) -> Result<ManagementAuthority, TrustTaskOutcome> {
    if let Some(out) = refuse_unbound(state, ctx, doc).await {
        return Err(out);
    }
    if let Some(presented) = presented {
        let token = AccessToken::presented(presented);
        return match management_by_token(state, auth, ctx, &token).await {
            Ok(Some(by)) => Ok(by),
            Ok(None) => Err(refuse(
                state,
                ctx,
                doc,
                HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance),
            )
            .await),
            Err(e) => Err(refuse_token(state, ctx, doc, &token, e).await),
        };
    }
    match management_authority(state, auth, ctx.origin()).await {
        Ok(by) => Ok(by),
        Err(e) => Err(refuse(state, ctx, doc, e).await),
    }
}

/// `hcp/grants/elect/0.1` (HCP 6.1.4; C9): the person's election of
/// persistence for a request they approved, from the Management Client, as a
/// governance task. The grant is issued with the type elected; the client
/// collects its token by resubmitting the held request.
pub(super) async fn handle_grants_elect(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_elect::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.elect_grant(&ctx, &by, &payload).await {
        Ok(elected) => match elected.into_response() {
            Ok(response) => success_response(&doc, response),
            Err(e) => to_wire(&doc, &e),
        },
        Err(e) => refuse(state, &ctx, &doc, e).await,
    }
}

/// `hcp/grants/renew/0.1` (HCP 13.4, 13.6; C9): a new access token under a
/// grant the request's proven issuer holds, in place of a refresh token. From
/// the agent client, on a zero-authority claim; no token is presented, so the
/// provider checks the grant against the proven issuer. Its response carries a
/// token and is never recorded ([`response_carries_token`]).
pub(super) async fn handle_grants_renew(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_renew::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    match state.hcp.provider.renew_grant(&ctx, &payload).await {
        Ok(response) => success_response(&doc, response),
        // The provider recorded its own refusal.
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/grants/revoke/0.1` (HCP 6.2): the Management Client revokes a grant.
/// Takes effect at once, never refused by an operation budget or an operator's
/// policy (`super::UNCONDITIONED_URIS`), and pushes the notice it owes.
pub(super) async fn handle_grants_revoke(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_revoke::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.revoke_grant(&ctx, &by, &payload).await {
        Ok(outcome) => {
            // The revocation has taken effect; the notice it may owe is sent
            // after, and its failure never changes this answer (HCP 6.2.3).
            if let Some(plan) = &outcome.notice {
                match send_notice(state, plan).await {
                    Ok(push) => tracing::info!(
                        notice = %plan.notice_id,
                        push = %push,
                        "hcp revocation notice queued"
                    ),
                    Err(e) => tracing::warn!(
                        notice = %plan.notice_id,
                        error = %e,
                        "hcp revocation notice not queued; the push sweep queues it again"
                    ),
                }
            }
            match grants_revoke::Response::builder().try_into() {
                Ok(response) => {
                    let response: grants_revoke::Response = response;
                    success_response(&doc, response)
                }
                Err(e) => to_wire(&doc, &HcpError::Internal(format!("revoke response: {e}"))),
            }
        }
        Err(e) => to_wire(&doc, &e),
    }
}

/// Sign and push an attempt at a revocation notice (hcp.md §8): a
/// `hcp/grants/revoked` document to the client's registered VID, its
/// `threadId` the `noticeId`, through the push engine's one retry loop, which
/// sends every further attempt as a fresh document until the client answers or
/// the plan's `gives_up_at` (24 hours after the first attempt) passes.
/// `Ok` is the push id: queued, not delivered (delivered means the client
/// acknowledged). A notice that could not be queued stays pending with no push
/// carrying it, and [`requeue_notices`] queues it again on the next sweep.
async fn send_notice(
    state: &AppState,
    plan: &vta_hcp::provider::NoticePlan,
) -> Result<String, String> {
    let Some(vta_did) = state.config.read().await.vta_did.clone() else {
        return Err("no VTA DID".into());
    };
    let deliver_by = plan
        .gives_up_at
        .duration_since(crate::clock::now())
        .map_err(|_| "past its 24 hours".to_string())?;
    let mut doc = serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": TASK_HCP_GRANTS_REVOKED_0_1,
        "issuer": vta_did,
        "recipient": plan.recipient.as_str(),
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "threadId": plan.notice_id.as_str(),
        "payload": {
            "noticeId": plan.notice_id.as_str(),
            "grantId": plan.grant_id.as_str(),
            "revokedAt": crate::clock::rfc3339_secs(plan.revoked_at),
        },
    });
    if !super::sign_outbound_request(state, &mut doc).await {
        return Err("the notice could not be signed".into());
    }
    notice_attempted(state, &doc).await;
    crate::messaging::push::push_trust_task_until_answered(
        state,
        plan.recipient.as_str(),
        doc,
        deliver_by,
    )
    .await
    .map_err(|e| e.to_string())
}

/// Queue again every revocation notice still owed that no push carries: its
/// first attempt could not be queued (no VTA DID yet, a signing failure, no
/// transport), or a restore brought the notice back without its push (review
/// L5). Run on the push engine's sweep, through the same engine, so the engine
/// stays the one retry owner; not a second retry loop. A notice whose queueing
/// fails again is tried on the next pass, until its 24 hours end and
/// [`expire_notices`] abandons it.
pub(crate) async fn requeue_notices(state: &AppState) {
    let in_flight =
        match vti_common::trust_task_push::unsettled_threads(&state.trust_task_pushes_ks).await {
            Ok(threads) => threads,
            Err(e) => {
                tracing::warn!(error = %e, "push records not read; hcp notices not re-queued");
                return;
            }
        };
    let unsent =
        match vta_hcp::notify::unsent(&state.hcp.stores, std::time::SystemTime::now(), |n| {
            in_flight.contains(n.as_str())
        })
        .await
        {
            Ok(unsent) => unsent,
            Err(e) => {
                tracing::warn!(error = %e, "hcp notices not read; none re-queued");
                return;
            }
        };
    for plan in unsent {
        match send_notice(state, &plan).await {
            Ok(push) => tracing::info!(
                notice = %plan.notice_id,
                push = %push,
                "hcp revocation notice re-queued"
            ),
            // Logged at debug: it is tried every pass while it is owed.
            Err(e) => tracing::debug!(
                notice = %plan.notice_id,
                error = %e,
                "hcp revocation notice still not queued; retrying next pass"
            ),
        }
    }
}

/// The notice a pushed `hcp/grants/revoked` document belongs to, or `None`
/// for any other document.
fn notice_of(document: &Value) -> Option<NoticeId> {
    let ty = document.get("type").and_then(Value::as_str)?;
    if bare(ty) != TASK_HCP_GRANTS_REVOKED_0_1 {
        return None;
    }
    document
        .pointer("/payload/noticeId")
        .and_then(Value::as_str)
        .map(NoticeId::new)
}

/// Whether the push engine should make another attempt at `document` (its
/// [`PushReissuer::still_owed`](vti_common::trust_task_push::PushReissuer)):
/// for a revocation notice, only while the provider holds it pending and
/// inside its 24 hours; for a removal notice, only while its delivery row is
/// pending and inside its 24 hours. Any other document is owed as ever.
pub(crate) async fn notice_still_owed(state: &AppState, document: &Value) -> bool {
    if let Some(owed) = crate::operations::hcp::removal_notice_still_owed(state, document).await {
        return owed;
    }
    let Some(notice) = notice_of(document) else {
        return true;
    };
    match vta_hcp::notify::still_owed(&state.hcp.stores, &notice, std::time::SystemTime::now())
        .await
    {
        Ok(owed) => owed,
        Err(e) => {
            // A store fault is not an answer: keep the notice going.
            tracing::warn!(notice = %notice, error = %e, "hcp notice state not read");
            true
        }
    }
}

/// Count an attempt at a revocation notice as it is signed.
pub(crate) async fn notice_attempted(state: &AppState, document: &Value) {
    if let Some(notice) = notice_of(document)
        && let Err(e) =
            vta_hcp::notify::attempted(&state.hcp.stores, &notice, std::time::SystemTime::now())
                .await
    {
        tracing::warn!(notice = %notice, error = %e, "hcp notice attempt not counted");
    }
}

/// Record how an attempt at a revocation notice settled, the per-grant
/// `notice.lastOutcome` of `hcp/disclosures/summary` 0.2. A receipt and a
/// REST reply are delivery to the agent; collection from this VTA's mediator
/// is reported as such.
pub(crate) async fn notice_settled(
    state: &AppState,
    document: &Value,
    evidence: vti_common::trust_task_push::AttemptEvidence,
) {
    use vta_hcp::model::DeliveryEvidence;
    use vti_common::trust_task_push::AttemptEvidence;
    let Some(notice) = notice_of(document) else {
        return;
    };
    let outcome = match evidence {
        AttemptEvidence::Receipt | AttemptEvidence::Reply => DeliveryEvidence::Delivered,
        AttemptEvidence::Collected => DeliveryEvidence::Collected,
        AttemptEvidence::Unconfirmable => DeliveryEvidence::Unconfirmable,
        _ => DeliveryEvidence::None,
    };
    if let Err(e) = vta_hcp::notify::attempt_settled(&state.hcp.stores, &notice, outcome).await {
        tracing::warn!(notice = %notice, error = %e, "hcp notice outcome not recorded");
    }
}

/// Abandon every revocation notice unanswered 24 hours after its first attempt,
/// recording `revocation.notified` (`abandoned`) for each (HCP 6.2.4). Run on
/// the push engine's sweep, which has stopped sending them; not a second retry
/// loop.
pub(crate) async fn expire_notices(state: &AppState) {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default();
    let origin = RequestOrigin::new(
        Vid::new(vta_did.clone()),
        Some(Vid::new(vta_did)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    match vta_hcp::notify::expire_due(&ctx).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            abandoned = n,
            "hcp revocation notices abandoned unanswered after 24 hours"
        ),
        Err(e) => tracing::warn!(error = %e, "hcp revocation notices not checked for expiry"),
    }
}

/// Re-check the status of every VC Evidence credential an entry rests on,
/// refreshing the cached lists and recording `context.credentialStatus` for
/// each change (HCP 14.7, [`vta_hcp::vc_status::refresh_statuses`]). Run on
/// the HCP sweep, as the provider; a failure is logged and the next pass
/// tries again (an entry whose list ages out is withheld meanwhile).
pub(crate) async fn refresh_credential_statuses(state: &AppState) {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default();
    let origin = RequestOrigin::new(
        Vid::new(vta_did.clone()),
        Some(Vid::new(vta_did)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    match vta_hcp::vc_status::refresh_statuses(&ctx).await {
        Ok(o) if o.changed == 0 && o.unknown == 0 => {}
        Ok(o) => tracing::info!(
            checked = o.checked,
            changed = o.changed,
            unknown = o.unknown,
            "hcp credential statuses re-checked"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "hcp credential statuses not re-checked; retrying next pass")
        }
    }
}

/// Set `deleted` the entries whose recorded withdrawal left them as they were
/// ([`vta_hcp::withdrawals::carry_through`]), once per store. Run on the HCP
/// sweep, as the provider, whose DID its events name: without one it waits.
pub(crate) async fn carry_through_withdrawals(state: &AppState, now: std::time::SystemTime) {
    let Some(vta_did) = state.config.read().await.vta_did.clone() else {
        return;
    };
    let origin = RequestOrigin::new(
        Vid::new(vta_did.clone()),
        Some(Vid::new(vta_did)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let policy = live_policy(state).await;
    let ctx = HcpCtx::new(
        &state.hcp.stores,
        &state.audit_sink,
        &*state.hcp.keys,
        &policy,
        &origin,
        now,
    );
    match vta_hcp::withdrawals::carry_through(&ctx).await {
        Ok(None) => {}
        Ok(Some(o)) if o == vta_hcp::withdrawals::Outcome::default() => {}
        Ok(Some(o)) => {
            let revised_since: Vec<&str> = o.revised_since.iter().map(|id| id.as_str()).collect();
            tracing::info!(
                corrected = o.corrected,
                unsettled = o.unsettled,
                revised_since = revised_since.join(" "),
                "hcp entries withdrawn earlier are marked deleted now; those revised since their \
                 withdrawal are left for the person to withdraw again or keep"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "hcp withdrawals not carried through; retrying next pass")
        }
    }
}

/// Record a `grant.revoked` for each grant a restore ended and has none yet
/// ([`vta_hcp::revoke::record_restore_revocations`]). Run on every boot once
/// the audit sink exists, since the restore itself runs before there is one;
/// a failure is logged and made up by the next boot.
pub(crate) async fn record_restore_revocations(state: &AppState) {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default();
    let origin = RequestOrigin::new(
        Vid::new(vta_did.clone()),
        Some(Vid::new(vta_did)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    match vta_hcp::revoke::record_restore_revocations(&ctx).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            recorded = n,
            "hcp: recorded grant.revoked for the grants a restore ended"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "hcp: restore revocations not recorded yet; retried next boot")
        }
    }
}

/// A client's `trust-task-error` on a revocation notice's thread (hcp.md §8;
/// `hcp/grants/revoked`, "Errors"): a non-retryable one abandons delivery; a
/// retryable one (`unavailable`) leaves the notice to be retried. Honoured only
/// from the transport-authenticated sender the notice went to (the provider
/// checks), and only with that sender's proof (`error_is_proven`): without one
/// the notice stays owed until its 24 hours end. `true` when the error answered
/// a notice, so the spine consumes it.
pub(crate) async fn notice_error(state: &AppState, sender: &str, body: &[u8]) -> bool {
    let Ok(doc) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let Some(thread) = doc.get("threadId").and_then(Value::as_str) else {
        return false;
    };
    // A site refusing a pushed grant (`hcp/grants/issued`, "Errors").
    if fetch::error(state, sender, &doc).await {
        return true;
    }
    // A key refusing a removal notice (`hcp/management-client/removal-notice`,
    // "Errors").
    if let Some(consumed) =
        crate::operations::hcp::removal_notice_error(state, sender, thread, &doc).await
    {
        return consumed;
    }
    let notice = NoticeId::new(thread);
    let record = match state.hcp.stores.notice(&notice).await {
        Ok(Some(record)) => record,
        _ => return false,
    };
    let retryable = doc
        .pointer("/payload/retryable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let code = doc
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if retryable || code == "unavailable" {
        tracing::info!(notice = %notice, code, "client asked for the hcp notice to be retried");
        return true;
    }
    if record.notice_vid.as_str() == sender && !super::error_is_proven(state, sender, &doc).await {
        return true;
    }
    let transport = match super::transport::binding() {
        Some("tsp") => Transport::Tsp,
        _ => Transport::Didcomm,
    };
    let origin = RequestOrigin::new(
        Vid::new(sender),
        None,
        transport,
        doc.get("id").and_then(Value::as_str).unwrap_or_default(),
        Some(thread.to_owned()),
    );
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Err(e) = state
        .hcp
        .provider
        .notice_answered(&ctx, &notice, NoticeAnswer::Refused)
        .await
    {
        tracing::warn!(notice = %notice, error = %e, "hcp notice refusal not recorded");
    }
    true
}

/// `hcp/audit/read/0.1` (HCP 8.1): the Management Client reads the HCP audit log.
pub(super) async fn handle_audit_read(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: audit_read::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.read_audit(&ctx, &by, &payload).await {
        Ok(response) => {
            record_read(state, &ctx, &doc).await;
            success_response(&doc, response)
        }
        // The read has no HCP 8.1 event, so the provider records none of its
        // refusals (a cursor it cannot honour, say): `refuse` writes the
        // spine's `task.refused` row.
        Err(e) => refuse(state, &ctx, &doc, e).await,
    }
}

/// Record a governance read of the HCP log as an ordinary VTA operation
/// (VTI-AUD-006: reading the trail is itself audited), best effort. Not an
/// `hcp.*` action: HCP 8.1 lists no event for reading the log or the summary,
/// so it never reaches the HCP index or the person's log.
async fn record_read(state: &AppState, ctx: &HcpCtx<'_>, doc: &TrustTask<Value>) {
    let type_uri = doc.type_uri.for_routing().to_string();
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        "audit.read",
        ctx.origin().sender().as_str(),
        Some(bare(&type_uri)),
        "success",
        Some(ctx.origin().transport().as_str()),
        None,
        None,
    )
    .await;
}

/// `hcp/disclosures/summary/0.1` (HCP 6.2.4): the Management Client reads what
/// each client received, with each one's notice state. Superseded by 0.2 and
/// still served: 0.2's summary without the per-grant `notice`.
pub(super) async fn handle_disclosures_summary(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    disclosures_summary_at(state, auth, doc, false).await
}

/// `hcp/disclosures/summary/0.2` (the suite's question 76): 0.1's summary,
/// each revoked grant carrying its notice's delivery (`notice`).
pub(super) async fn handle_disclosures_summary_0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    disclosures_summary_at(state, auth, doc, true).await
}

async fn disclosures_summary_at(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    with_notice: bool,
) -> TrustTaskOutcome {
    // The payload is the same at both versions; it is read as 0.2's after
    // the spine validated it against the schema of the version sent.
    let payload: disclosures_summary::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .disclosures_summary(&ctx, &by, &payload)
        .await
    {
        Ok(response) => {
            record_read(state, &ctx, &doc).await;
            if with_notice {
                return success_response(&doc, response);
            }
            match summary_0_1(&response) {
                Ok(response) => success_response(&doc, response),
                Err(e) => to_wire(&doc, &e),
            }
        }
        Err(e) => refuse(state, &ctx, &doc, e).await,
    }
}

/// A 0.2 summary as 0.1 answers it: every member but the per-grant `notice`,
/// which 0.1 does not define.
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
fn summary_0_1(
    response: &disclosures_summary::Response,
) -> Result<disclosures_summary_0_1::Response, HcpError> {
    let mut value = serde_json::to_value(response)
        .map_err(|e| HcpError::Internal(format!("disclosure summary: {e}")))?;
    if let Some(clients) = value.get_mut("clients").and_then(Value::as_array_mut) {
        for grant in clients
            .iter_mut()
            .filter_map(|c| c.get_mut("grants").and_then(Value::as_array_mut))
            .flatten()
        {
            if let Some(g) = grant.as_object_mut() {
                g.remove("notice");
            }
        }
    }
    serde_json::from_value(value)
        .map_err(|e| HcpError::Internal(format!("disclosure summary 0.1: {e}")))
}

/// `hcp/management-client/get/0.1` to `0.3` (the suite's question 74; hcp.md §4.4):
/// the Management Client in effect, where the choice comes from, and whether
/// a grant request could reach it now. Any administrator, in any scope, over a
/// binding that authenticates its sender, with the issuer proven. A read: a
/// stored value that is no longer a candidate is reported as not in effect
/// and left in place.
pub(super) async fn handle_management_client_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    if let Err(e) = require_administrator(state, &origin, false).await {
        return refuse(state, &ctx, &doc, e).await;
    }
    match management_client_view(state).await {
        Ok(response) => success_within_asked(
            &doc,
            response,
            vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_GET_0_3,
            "ask hcp/management-client/get/0.3",
        ),
        Err(e) => refuse(state, &ctx, &doc, e).await,
    }
}

/// Answer `response` at the version `doc` asked, or, where that is an earlier
/// version whose response schema cannot carry it, refuse naming `current`.
///
/// `hcp/management-client/{get,set}` 0.1 bound every DID at 2,048 characters,
/// 0.2 at 4,096 (trust-tasks-tf #1543) and 0.3 at 8,192 (#1648); the answer is
/// the same otherwise. A list naming a longer DID is never answered with a
/// member the asked version cannot carry or with a key left out, which would
/// misreport who governs. For a `set` the change is recorded by then, and its
/// removal events told.
///
/// `otherwise` is the refusal's text after "the answer names a DID longer than
/// … carries": what the caller does to read it.
fn success_within_asked<R: serde::Serialize>(
    doc: &TrustTask<Value>,
    response: R,
    current: &str,
    otherwise: &str,
) -> TrustTaskOutcome {
    let asked = doc.type_uri.to_string();
    if asked != current {
        let fits = serde_json::to_value(&response).ok().and_then(|answer| {
            vti_specs::schema_index::schema_for(&format!("{asked}#response"))
                .map(|schema| vta_sdk::schema_cache::check(schema, &answer).is_ok())
        });
        if fits != Some(true) {
            return reject_with(
                doc,
                trust_tasks_rs::RejectReason::TaskFailed {
                    reason: format!(
                        "the answer names a DID longer than {asked} carries; {otherwise}"
                    ),
                    details: None,
                },
            );
        }
    }
    success_response(doc, response)
}

/// `hcp/management-client/set/0.1` to `0.3` (the suite's question 74; hcp.md §4.4):
/// name the person's Management Client. Signed by an administrator
/// unrestricted in scope, over a binding that authenticates its sender; the
/// rules are [`vta_hcp::management_client::set`]'s.
pub(super) async fn handle_management_client_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // The schema validated both members; they are read from the document
    // below so the generated, non-exhaustive type is not reached into.
    if let Err(resp) = parse_payload::<management_client_set::Payload>(&doc) {
        return resp;
    }
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    if !auth.is_super_admin() {
        return refuse(
            state,
            &ctx,
            &doc,
            HcpError::NotPermitted(NotPermittedCause::NotAdministrator),
        )
        .await;
    }
    if let Err(e) = require_administrator(state, &origin, true).await {
        return refuse(state, &ctx, &doc, e).await;
    }
    let req = match set_request(&doc) {
        Ok(r) => r,
        Err(e) => return to_wire(&doc, &e),
    };
    let request = match serde_json::to_value(&doc) {
        Ok(v) => v,
        Err(e) => {
            return to_wire(
                &doc,
                &HcpError::Internal(format!("management-client set: {e}")),
            );
        }
    };
    let list = crate::operations::hcp::ListWrite::begin().await;
    let configured = state.config.read().await.hcp.management_client.clone();
    let candidates = match list.candidates(state).await {
        Ok(c) => c,
        Err(e) => return refuse(state, &ctx, &doc, e).await,
    };
    let done =
        vta_hcp::management_client::set(&ctx, configured.as_deref(), &candidates, &req, &request)
            .await;
    drop(list);
    let mut done = match done {
        Ok(done) => done,
        Err(e) => return refuse(state, &ctx, &doc, e).await,
    };
    // The change is recorded, so each removal event it made is told now to
    // the person's keys and the target, best effort, whatever becomes of the
    // answer below.
    let events = std::mem::take(&mut done.events);
    crate::operations::hcp::notify_removal_events(state, &events).await;
    // An answer the asked version cannot carry must not read as a change that
    // failed: the caller would ask again.
    let otherwise = if done.changed {
        "the change is recorded: read the list with hcp/management-client/get/0.3"
    } else {
        "the list already was as asked: read it with hcp/management-client/get/0.3"
    };
    match done.into_response() {
        Ok(response) => success_within_asked(
            &doc,
            response,
            vta_sdk::trust_tasks::TASK_HCP_MANAGEMENT_CLIENT_SET_0_3,
            otherwise,
        ),
        // Not `refuse`: nothing was refused, the change stands.
        Err(e) => to_wire(&doc, &e),
    }
}

/// The `hcp/management-client/set` request as the schema validated it, read
/// from the document so the generated, non-exhaustive type is not reached
/// into: `replace` and `compromised` kept as given or absent, so a member
/// given with the wrong action is `malformedRequest`.
fn set_request(doc: &TrustTask<Value>) -> Result<vta_hcp::management_client::SetRequest, HcpError> {
    use vta_hcp::management_client::{Action, SetRequest};
    let p = &doc.payload;
    let action = Action::parse(p.get("action").and_then(Value::as_str)).ok_or(
        HcpError::Malformed("action is set, add, remove, primary or cancelRemoval"),
    )?;
    let did = p
        .get("did")
        .and_then(Value::as_str)
        .ok_or(HcpError::Malformed("did is required"))?;
    let compromised_since = match p.get("compromisedSince").and_then(Value::as_str) {
        Some(t) => Some(crate::clock::parse(t).ok_or(HcpError::Malformed(
            "compromisedSince is an RFC 3339 instant",
        ))?),
        None => None,
    };
    let mut req = SetRequest::new(action, Vid::new(did))
        .issued_at(doc.issued_at.as_ref().map(|t| t.system_time()));
    req.replace = p.get("replace").and_then(Value::as_bool);
    req.compromised = p.get("compromised").and_then(Value::as_bool);
    req.compromised_since = compromised_since;
    Ok(req)
}

/// Require that the proven issuer, which must also be the sender, is an
/// administrator: in any scope, or, with `unrestricted`, one of the
/// candidates for the Management Client.
async fn require_administrator(
    state: &AppState,
    origin: &RequestOrigin,
    unrestricted: bool,
) -> Result<(), HcpError> {
    let issuer = origin.proven_issuer().ok_or(HcpError::ProofRequired)?;
    let denied = || HcpError::NotPermitted(NotPermittedCause::NotAdministrator);
    if issuer != origin.sender() {
        return Err(denied());
    }
    let admitted = if unrestricted {
        management_candidates(state).await?.contains(issuer)
    } else {
        is_administrator(state, issuer.as_str()).await?
    };
    if admitted { Ok(()) } else { Err(denied()) }
}

/// The `hcp/management-client/get/0.1` response: the resolution, without
/// dropping a stale stored value, and the Management Client's sightings
/// ([`vti_common::tsp_reach`]), most recent first, to the second and never
/// later than the real one.
async fn management_client_view(state: &AppState) -> Result<Value, HcpError> {
    use vta_hcp::management_client::{Source, Unresolved};
    let resolution = resolve_management_client(state).await?;
    let reachable: Vec<Value> = resolution
        .primary
        .as_ref()
        .map(|did| state.tsp_reach.sightings(did.as_str()))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(on, ms)| {
            let transport = match on {
                crate::messaging::tsp_reach::SeenOn::Tsp => "tsp",
                crate::messaging::tsp_reach::SeenOn::Didcomm => "didcomm",
                // A binding this build does not name is not reported.
                #[allow(unreachable_patterns)]
                _ => return None,
            };
            let at = crate::clock::from_unix_secs(i64::try_from(ms / 1000).ok()?)?;
            Some(serde_json::json!({
                "transport": transport,
                "lastSeenAt": crate::clock::rfc3339_secs(at),
            }))
        })
        .collect();
    let reason = match (resolution.source, resolution.unresolved) {
        (Source::None, Some(Unresolved::Ambiguous)) => "ambiguous",
        (Source::None, _) => "noCandidate",
        _ if reachable.is_empty() => "notSeen",
        _ => "ready",
    };
    Ok(serde_json::json!({
        "managementClient": resolution.primary.as_ref().map(Vid::as_str),
        "keys": vta_hcp::management_client::keys_json(&resolution.keys),
        "maxKeys": vta_hcp::management_client::MAX_KEYS,
        "removalDelaySeconds": state.hcp.policy.removal_delay().as_secs(),
        "maxPendingRemovals": vta_hcp::management_client::MAX_PENDING_REMOVALS,
        "pendingRemovals": vta_hcp::management_client::pending_json(&resolution.pending),
        "formerKeys": vta_hcp::management_client::former_keys_json(&resolution.former),
        "source": resolution.source.as_str(),
        // This handler is reached only where hcp/grants/request is served.
        "hcpServed": true,
        "reachable": reachable,
        "readiness": {
            "ready": matches!(reason, "ready" | "notSeen"),
            "reason": reason,
        },
    }))
}

/// `hcp/directives/set/0.1` (HCP 6.4, A7): the Management Client sets a
/// directive for the person, delivered from then on with every query result
/// it applies to. A governance task: Keyring, the admin DID, with no
/// `accessToken`. The provider records `directive.set` before storing it,
/// failing closed, and records its own refusals.
pub(super) async fn handle_directives_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: directives_set::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.set_directive(&ctx, &by, &payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/rules/set/0.1` (HCP 6.3): the Management Client sets a standing rule.
/// A governance task: Keyring, DID-proven with no token or with a Management
/// Client token; a Context Client's token is refused. The provider records
/// `rule.set` before storing the rule, failing closed; a live grant every
/// category of which the rules now deny is revoked, and the notice each owes is
/// pushed after the answer, never changing it (HCP 6.2.3).
pub(super) async fn handle_rules_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: rules_set::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.set_rule(&ctx, &by, &payload).await {
        Ok(outcome) => {
            for plan in &outcome.notices {
                match send_notice(state, plan).await {
                    Ok(push) => tracing::info!(
                        notice = %plan.notice_id,
                        push = %push,
                        "hcp revocation notice queued (a standing rule ended the grant)"
                    ),
                    Err(e) => tracing::warn!(
                        notice = %plan.notice_id,
                        error = %e,
                        "hcp revocation notice not queued; the push sweep queues it again"
                    ),
                }
            }
            success_response(&doc, outcome.response)
        }
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/context-sources/set/0.1` (trust-tasks-tf #1503; design
/// `docs/05-design-notes/hcp-memory-one-store.md` §4): the Management Client in
/// effect names which VTA context is the person's HCP context and how its keys
/// map to categories, replacing the setting whole.
///
/// Only the Management Client in effect ([`management_authority`], proof
/// alone: the payload carries no token); every other caller, another admin
/// included, is the one `permissionDenied`. The checks run in the
/// specification's order and refuse the first failure, changing nothing
/// ([`vta_hcp::context_sources::check_sources`]). A setting equal to the one in
/// effect answers `changed: false` and writes nothing. Otherwise a
/// `context_sources.set` audit row is written first, failing closed, and the
/// setting is stored in one row with the signed request. Nothing is deleted
/// when a context leaves: its items stay memory items, and setting it back
/// makes them entries again.
pub(super) async fn handle_context_sources_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(resp) = parse_payload::<context_sources_set::Payload>(&doc) {
        return resp;
    }
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(state, auth, &ctx, &doc, None).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    let sources = match vta_hcp::context_sources::sources_from_json(&doc.payload["sources"]) {
        Ok(s) => s,
        Err(e) => return to_wire(&doc, &e),
    };
    // Which named contexts this VTA holds, read before the checks so they run
    // in the specification's order over one answer.
    let mut held = std::collections::HashSet::new();
    for s in &sources {
        match crate::contexts::get_context(&state.contexts_ks, &s.context_id).await {
            Ok(Some(_)) => {
                held.insert(s.context_id.clone());
            }
            Ok(None) => {}
            Err(e) => return to_wire(&doc, &HcpError::Internal(format!("contexts: {e}"))),
        }
    }
    if let Err(e) = vta_hcp::context_sources::check_sources(&sources, |c| held.contains(c)) {
        return refuse(state, &ctx, &doc, e).await;
    }
    let current = match ctx.stores().context_sources().await {
        Ok(rec) => rec.map(|r| r.sources).unwrap_or_default(),
        Err(e) => return to_wire(&doc, &e),
    };
    let (changed, previous) = vta_hcp::context_sources::change(&current, &sources);
    if changed {
        let type_uri = doc.type_uri.for_routing().to_string();
        let detail = format!("sources={} left={}", sources.len(), previous.len());
        if vta_audit::record_with_detail(
            &state.audit_sink,
            "context_sources.set",
            by.admin().as_str(),
            Some(bare(&type_uri)),
            "success",
            Some(ctx.origin().transport().as_str()),
            sources.first().map(|s| s.context_id.as_str()),
            Some(&detail),
        )
        .await
        .is_err()
        {
            return to_wire(&doc, &HcpError::AuditUnavailable);
        }
        let record = vta_hcp::context_sources::ContextSourcesRecord {
            sources: sources.clone(),
            set_by: by.admin().as_str().to_owned(),
            set_at: ctx.now(),
            request: serde_json::to_value(&doc).ok(),
        };
        // Items still without a sidecar are classified under the map they
        // became entries under, before it changes; then the items the new
        // setting makes entries are, under it ("Classifying items" rule 3).
        materialize_sources_with(state, false).await;
        if let Err(e) = ctx.stores().put_context_sources(&record).await {
            return to_wire(&doc, &e);
        }
        materialize_sources(state).await;
    }
    let mut body = serde_json::json!({ "sources": sources, "changed": changed });
    if changed && !previous.is_empty() {
        body["previous"] = serde_json::json!(previous);
    }
    match serde_json::from_value::<context_sources_set::Response>(body) {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &HcpError::Internal(format!("response: {e}"))),
    }
}

/// `hcp/context-sources/get/0.1` (trust-tasks-tf #1503): the setting in
/// effect, to the Management Client in effect or to any administrator of the
/// VTA, in any scope, each proven by the request (the issuer is the sender).
/// A Context Client, and any other caller, is the one `permissionDenied`. The
/// provider exclusions (`credential/`) are always reported, as
/// `providerExcludedPrefixes` (trust-tasks-tf #1504).
pub(super) async fn handle_context_sources_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(resp) = parse_payload::<context_sources_get::Payload>(&doc) {
        return resp;
    }
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let proven_admin = auth.role == crate::acl::Role::Admin
        && ctx.origin().proven_issuer() == Some(ctx.origin().sender());
    if !proven_admin {
        // Not an admin: only the Management Client in effect may read it
        // (which is itself an admin today, so this refuses).
        if let Err(e) = management_authority(state, auth, ctx.origin()).await {
            return refuse(state, &ctx, &doc, e).await;
        }
    }
    let sources = match ctx.stores().context_sources().await {
        Ok(rec) => rec.map(|r| r.sources).unwrap_or_default(),
        Err(e) => return to_wire(&doc, &e),
    };
    let body = serde_json::json!({
        "sources": sources,
        "maxSources": vta_hcp::context_sources::MAX_SOURCES,
        "providerExcludedPrefixes": vta_hcp::context_sources::PROVIDER_EXCLUDED_PREFIXES,
    });
    match serde_json::from_value::<context_sources_get::Response>(body) {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &HcpError::Internal(format!("response: {e}"))),
    }
}

/// `hcp/rules/list/0.1` (HCP 6.3): the Management Client reads the standing
/// rules. A governance read with no HCP 8.1 event: a refusal is the spine's
/// `task.refused` row.
pub(super) async fn handle_rules_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: rules_list::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.list_rules(&ctx, &by, &payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => refuse(state, &ctx, &doc, e).await,
    }
}

/// `hcp/rules/remove/0.1` (HCP 6.3): the Management Client removes a standing
/// rule. The provider records `rule.removed` before removing it, failing
/// closed; an unknown or already-removed `ruleId` is `permissionDenied`
/// (question 27). Removing a rule restores nothing it already ended.
pub(super) async fn handle_rules_remove(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: rules_remove::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.remove_rule(&ctx, &by, &payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/export/0.1` (HCP 5.4.1): the Management Client's export of the
/// person's context, every entry in every state with its `id`, so Keyring can
/// name an entry by `entryId`. A governance task: Keyring, DID-proven with no
/// token or with a Management Client token; a Context Client's token is
/// refused. The provider records `context.exported` before answering, failing
/// closed, and records its own refusals; an export too large for one document
/// is `hcp/export:tooLarge` and records nothing.
pub(super) async fn handle_export(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: export::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.export(&ctx, &by, &payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/import/0.1` (HCP 5.4.3): the Management Client loads an HCP export
/// into the person's instance — by its proof alone, or a Management Client
/// token. The provider reads the export from the payload as received (never a
/// generated type, which would normalise what it parses); a standing rule the
/// import applies may end a grant, whose notice is sent as `hcp/rules/set`'s
/// is.
pub(super) async fn handle_import(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    import_as(state, auth, doc, |response| {
        serde_json::to_value(response)
            .map_err(|e| HcpError::Internal(format!("write the import response: {e}")))
    })
    .await
}

/// [`handle_import`] and [`handle_import_0_2`]: the request read as 0.1 (0.2
/// adds nothing to it), the 0.1 result answered in the received version's
/// shape by `answer`.
#[allow(deprecated)] // import 0.1 is superseded by 0.2 and still served; 0.2 runs through it.
async fn import_as(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    answer: impl FnOnce(import::Response) -> Result<Value, HcpError>,
) -> TrustTaskOutcome {
    let payload: import::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx_asking(state, auth, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .import(&ctx, &by, &payload, &doc.payload)
        .await
    {
        Ok(outcome) => {
            for plan in &outcome.notices {
                match send_notice(state, plan).await {
                    Ok(push) => tracing::info!(
                        notice = %plan.notice_id,
                        push = %push,
                        "hcp revocation notice queued (an imported standing rule ended the grant)"
                    ),
                    Err(e) => tracing::warn!(
                        notice = %plan.notice_id,
                        error = %e,
                        "hcp revocation notice not queued; the push sweep queues it again"
                    ),
                }
            }
            match answer(outcome.response) {
                Ok(response) => success_response(&doc, response),
                Err(e) => to_wire(&doc, &e),
            }
        }
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/import/0.2` (HCP 324c4ee): 0.1's import, its result able to be the
/// completion-only answer instead (HCP 5.6). An import is only ever the
/// Management Client's, which reads every entry and holds no grant to end, so
/// its ordinary result is always released and this is 0.1 read both ways.
pub(super) async fn handle_import_0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(resp) = parse_payload::<import_0_2::Payload>(&doc) {
        return resp;
    }
    import_as(state, auth, doc, |response| {
        reread::<_, import_0_2::Response>(&response).and_then(|r| {
            serde_json::to_value(r)
                .map_err(|e| HcpError::Internal(format!("write the import 0.2 response: {e}")))
        })
    })
    .await
}

/// `hcp/grants/list/0.1` (HCP 9.4.6): the Management Client lists the person's
/// grants by status — by its proof alone, or a Management Client token. A
/// Context Client presenting its own token is listed its own grant, where it
/// has the status asked for (the suite's question 19), so the agent is
/// admitted here on a zero-authority claim beside its other tasks. Reading a
/// grant list records no event (HCP 6.1.5).
pub(super) async fn handle_grants_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_list::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    if let Some(presented) = payload.access_token.as_ref() {
        let token = AccessToken::presented(presented.as_str());
        match management_by_token(state, auth, &ctx, &token).await {
            Ok(Some(by)) => {
                return match state.hcp.provider.list_grants(&ctx, &by, &payload).await {
                    Ok(response) => success_response(&doc, response),
                    Err(e) => to_wire(&doc, &e),
                };
            }
            Ok(None) => {}
            Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
        }
        let grant = match verify_grant(&ctx, &token, &Demand::grant_only()).await {
            Ok(g) => g,
            Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
        };
        return match state
            .hcp
            .provider
            .list_own_grant(&ctx, &grant, &payload)
            .await
        {
            Ok(response) => success_response(&doc, response),
            Err(e) => to_wire(&doc, &e),
        };
    }
    let by = match management_authority(state, auth, ctx.origin()).await {
        Ok(by) => by,
        Err(e) => return refuse(state, &ctx, &doc, e).await,
    };
    match state.hcp.provider.list_grants(&ctx, &by, &payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/directives/list/0.1` (HCP 6.4, 9.4.15): the Management Client reads
/// every directive held. A governance read: Keyring, DID-proven with no token
/// or with a Management Client token; a Context Client's token is refused. No
/// event (HCP 8.1 lists none).
pub(super) async fn handle_directives_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: directives_list::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .list_directives(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/directives/remove/0.1` (HCP 6.4, 9.4.15): the Management Client
/// removes a directive. A governance task, gated as `hcp/directives/set`. An
/// unknown or already-removed `directiveId` is `permissionDenied` (question
/// 27); the provider records `directive.removed` before forgetting it.
pub(super) async fn handle_directives_remove(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: directives_remove::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .remove_directive(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/hard-delete/0.1` (HCP 5.4.2): the Management Client erases an
/// entry, in any status, with every version; nothing returns it again. A governance task: Keyring,
/// DID-proven with no token or with a Management Client token; a Context
/// Client's token is refused. The provider records the event before the change,
/// failing closed, and records its own refusals.
pub(super) async fn handle_entries_hard_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_hard_delete::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .hard_delete_entry(&ctx, &by, &payload)
        .await
    {
        Ok(response) => {
            forget_disclosures_of(state, payload.entry_id.as_str()).await;
            // A staged export or import result naming the entry is a copy of
            // it: the transfer ends now, not at its expiry (HCP 5.4.2).
            transfer::end_transfers_holding(state, payload.entry_id.as_str()).await;
            success_response(&doc, response)
        }
        Err(e) => to_wire(&doc, &e),
    }
}

/// After a hard delete: strip from the duplicate-execution record every stored
/// `hcp/*` response that may carry the erased entry, so a redelivery inside the
/// acceptance window is absorbed with no body rather than answered with the
/// content (HCP 5.4.2: "never returned again, by any operation"). The record
/// itself stays, so nothing runs twice.
///
/// Matched: any stored `hcp/*` response naming the entry's id (get, revise,
/// create, withdraw, the governance answers, `hcp/export`), and every stored
/// `hcp/entries/query` response, which names entries by a grant-scoped `ref`
/// and so cannot be matched by id. `hcp/export` answers a redelivery with its
/// original response (hcp/export/0.1, *Repeated requests*); after a hard
/// delete erasure wins, and that copy is answered with no body (hcp.md §12).
///
/// The entry is already erased when this runs, so a failure here cannot undo
/// the delete or be retried by the caller: it is logged as a security alert and
/// the delete still answers success.
async fn forget_disclosures_of(state: &AppState, entry_id: &str) {
    let quoted = format!("\"{entry_id}\"");
    let matches = |response: &Value| {
        let Some(ty) = response.get("type").and_then(Value::as_str) else {
            return false;
        };
        let bare = ty.split('#').next().unwrap_or(ty);
        if !bare.starts_with("https://trusttasks.org/spec/hcp/") {
            return false;
        }
        bare.starts_with("https://trusttasks.org/spec/hcp/entries/query/")
            || response.to_string().contains(&quoted)
    };
    match state.accepted_ids().forget_responses(matches).await {
        Ok(0) => {}
        Ok(stripped) => tracing::info!(
            stripped,
            "hcp: a hard delete stripped stored responses that could disclose the entry"
        ),
        Err(e) => tracing::error!(
            security_alert = true,
            error = %e,
            "hcp: a hard delete could not strip stored responses; a redelivery inside \
             the acceptance window may still disclose the erased entry"
        ),
    }
}

/// `hcp/entries/confirm/0.1` (HCP 3.8): the person confirms or rejects the
/// current version of an entry. A governance task: Keyring,
/// DID-proven with no token or with a Management Client token; a Context
/// Client's token is refused. The provider records the event before the change,
/// failing closed, and records its own refusals.
pub(super) async fn handle_entries_confirm(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_confirm::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.confirm_entry(&ctx, &by, &payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/set-categories/0.1` (HCP 4.2.1, 4.5): the person replaces an
/// entry's categories, and with them which grants reach it. A governance task: Keyring,
/// DID-proven with no token or with a Management Client token; a Context
/// Client's token is refused. The provider records the event before the change,
/// failing closed, and records its own refusals.
pub(super) async fn handle_entries_set_categories(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_set_categories::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .set_entry_categories(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/restrict-purposes/0.1` (HCP 4.2.6): the person narrows an
/// entry's purposes, or removes the narrowing. A governance task: Keyring,
/// DID-proven with no token or with a Management Client token; a Context
/// Client's token is refused. The provider records the event before the change,
/// failing closed, and records its own refusals.
pub(super) async fn handle_entries_restrict_purposes(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_restrict_purposes::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match governance(
        state,
        auth,
        &ctx,
        &doc,
        payload.access_token.as_ref().map(|t| t.as_str()),
    )
    .await
    {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .restrict_entry_purposes(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// A client's acknowledgement of a `hcp/grants/revoked` notice (the empty
/// `#response`, hcp.md §8): from the agent client, on a zero-authority claim.
/// Delivered to the provider, which records `revocation.notified` once and stops
/// the retries. Answered with nothing: it is itself an answer.
///
/// The notice is named by the acknowledgement's `threadId`: every attempt at one
/// notice carries the same `threadId`, the notice's `noticeId`. A client's
/// non-retryable error to a notice arrives as a `trust-task-error` and is routed
/// by [`notice_error`].
pub(super) async fn handle_notice_answer(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if fetch::is_issued_answer(&doc.type_uri.to_string()) {
        return fetch::handle_issued_answer(state, auth, doc).await;
    }
    let origin = origin_of(auth, &doc);
    if !matches!(origin.transport(), Transport::Tsp | Transport::Didcomm) {
        return silence();
    }
    let Some(thread) = doc.thread_id.as_deref() else {
        tracing::info!(id = %doc.id, "hcp notice acknowledgement with no threadId — dropped");
        return silence();
    };
    if is_removal_notice_answer(&doc.type_uri.to_string()) {
        crate::operations::hcp::removal_notice_acknowledged(state, origin.sender(), thread).await;
        return silence();
    }
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Err(e) = state
        .hcp
        .provider
        .notice_answered(&ctx, &NoticeId::new(thread), NoticeAnswer::Acknowledged)
        .await
    {
        tracing::warn!(error = %e, "hcp notice acknowledgement not recorded");
    }
    silence()
}

#[cfg(all(test, any(feature = "didcomm", feature = "tsp")))]
#[path = "hcp_tests.rs"]
mod tests;

/// The one-scan start for a site's grant request (`hcp/grants/fetch-request`,
/// `hcp/grants/issued`; the suite's questions 77 and 78).
#[path = "hcp_fetch.rs"]
pub(crate) mod fetch;
pub(super) use fetch::handle_grants_fetch_request;

/// Chunked export and import (`hcp/export/initiate`, `hcp/import/initiate`,
/// `hcp/import/finalize`, `hcp/transfer/*`).
#[path = "hcp_transfer.rs"]
pub(crate) mod transfer;

/// `payload` read as the other version of its task. `hcp/entries/{get,revise,withdraw}`
/// 0.1 and 0.2 differ only in 0.2's `accessToken` being optional (the suite's
/// question 56), so a 0.1 payload always reads as 0.2, and a 0.2 payload that
/// carries a token always reads as 0.1.
fn reread<T: serde::Serialize, U: serde::de::DeserializeOwned>(payload: &T) -> Result<U, HcpError> {
    serde_json::to_value(payload)
        .and_then(serde_json::from_value)
        .map_err(|e| HcpError::Internal(format!("re-read an entry task's payload: {e}")))
}

/// The Management Client's tokenless request (`hcp/entries/{get,revise,withdraw}/0.2`,
/// the suite's question 56): proven by the request alone, as the enrolled admin
/// DID with the admin role ([`management_authority`]), as the governance tasks
/// are. Any other issuer is `permissionDenied` with the same refusal as every
/// caller who is not authorized; REST is refused as for every `hcp/*` task.
async fn tokenless_management(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
) -> Result<ManagementAuthority, TrustTaskOutcome> {
    if let Some(out) = refuse_unbound(state, ctx, doc).await {
        return Err(out);
    }
    match management_authority(state, auth, ctx.origin()).await {
        Ok(by) => Ok(by),
        Err(e) => Err(refuse(state, ctx, doc, e).await),
    }
}

/// `hcp/entries/get/0.1` (HCP 5.2.2): from the agent client, on a zero-authority claim. Its
/// authority is the per-request check on its token (a read, every granted category, under the
/// stated purpose), or a Management Client token.
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
pub(super) async fn handle_entries_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_get::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    entries_get_with_token(state, auth, &doc, payload).await
}

/// `hcp/entries/get/0.2`: with a token, exactly 0.1; with none, the Management
/// Client reads the entry it names by `entryId`, in any state, whole
/// ([`tokenless_management`]). Superseded by 0.3, still served.
#[allow(deprecated)] // 0.2 is superseded by 0.3 and still served.
pub(super) async fn handle_entries_get_0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_get_0_2::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if payload.access_token.is_some() {
        return match reread(&payload) {
            Ok(p) => entries_get_with_token(state, auth, &doc, p).await,
            Err(e) => to_wire(&doc, &e),
        };
    }
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match tokenless_management(state, auth, &ctx, &doc).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    // A 0.2 payload always reads as 0.3, and the two responses are one shape.
    let managed = match reread::<_, entries_get_0_3::Payload>(&payload) {
        Ok(p) => p,
        Err(e) => return to_wire(&doc, &e),
    };
    match state
        .hcp
        .provider
        .get_entry_managed(&ctx, &by, &managed)
        .await
        .and_then(|r| reread::<_, entries_get_0_2::Response>(&r))
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/get/0.3`: as 0.2, but `purpose` is optional (the suite's
/// question 60). With a token it is still required — a token request without
/// one is `malformedRequest` — and the request is then exactly 0.1; with none,
/// the Management Client reads the entry it names by `entryId`
/// ([`tokenless_management`]), and a stated purpose is recorded on the
/// `context.read` event, never checked.
pub(super) async fn handle_entries_get_0_3(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_get_0_3::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if payload.access_token.is_some() {
        if payload.purpose.is_none() {
            return to_wire(
                &doc,
                &HcpError::Malformed(vta_hcp::entry_ops::PURPOSE_WITH_TOKEN),
            );
        }
        return match reread(&payload) {
            Ok(p) => entries_get_with_token(state, auth, &doc, p).await,
            Err(e) => to_wire(&doc, &e),
        };
    }
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match tokenless_management(state, auth, &ctx, &doc).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .get_entry_managed(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

#[allow(deprecated)] // 0.1 is superseded by 0.3 and still served.
async fn entries_get_with_token(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    payload: entries_get::Payload,
) -> TrustTaskOutcome {
    let origin = origin_of(auth, doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    match management_by_token(state, auth, &ctx, &token).await {
        Ok(Some(by)) => {
            // A 0.1 payload always reads as 0.3; the response, one shape at
            // every version, is answered as the version asked.
            let managed = match reread::<_, entries_get_0_3::Payload>(&payload) {
                Ok(p) => p,
                Err(e) => return to_wire(doc, &e),
            };
            return match state
                .hcp
                .provider
                .get_entry_managed(&ctx, &by, &managed)
                .await
                .and_then(|r| reread::<_, entries_get::Response>(&r))
            {
                Ok(response) => success_response(doc, response),
                Err(e) => to_wire(doc, &e),
            };
        }
        Ok(None) => {}
        Err(e) => return refuse_token(state, &ctx, doc, &token, e).await,
    }
    let grant = match verify_grant(
        &ctx,
        &token,
        &Demand::read(None, payload.purpose.as_str().to_owned()),
    )
    .await
    {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, doc, &token, e).await,
    };
    match state.hcp.provider.get_entry(&ctx, &grant, &payload).await {
        Ok(response) => success_response(doc, response),
        Err(e) => to_wire(doc, &e),
    }
}

/// `hcp/entries/revise/0.1` (HCP 5.2.4): from the agent client, on a zero-authority claim. Its
/// authority is the per-request check on its token (`write`; the provider holds the entry's
/// categories to it), or a Management Client token.
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
pub(super) async fn handle_entries_revise(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_revise::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    entries_revise_with_token(state, auth, &doc, payload).await
}

/// `hcp/entries/revise/0.2`: with a token, exactly 0.1; with none, the
/// Management Client writes the next version of the entry it names by
/// `entryId`, as the person's write under no grant ([`tokenless_management`]).
#[allow(deprecated)] // the superseded version, still served beside its successor.
pub(super) async fn handle_entries_revise_0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_revise_0_2::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if payload.access_token.is_some() {
        return match reread(&payload) {
            Ok(p) => entries_revise_with_token(state, auth, &doc, p).await,
            Err(e) => to_wire(&doc, &e),
        };
    }
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx_asking(state, auth, &policy, &origin);
    let by = match tokenless_management(state, auth, &ctx, &doc).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .revise_entry_managed(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
async fn entries_revise_with_token(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    payload: entries_revise::Payload,
) -> TrustTaskOutcome {
    let origin = origin_of(auth, doc);
    let policy = live_policy(state).await;
    let ctx = ctx_asking(state, auth, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    match management_by_token(state, auth, &ctx, &token).await {
        Ok(Some(by)) => {
            let managed = match reread::<_, entries_revise_0_2::Payload>(&payload) {
                Ok(p) => p,
                Err(e) => return to_wire(doc, &e),
            };
            return match state
                .hcp
                .provider
                .revise_entry_managed(&ctx, &by, &managed)
                .await
            {
                Ok(response) => success_response(doc, response),
                Err(e) => to_wire(doc, &e),
            };
        }
        Ok(None) => {}
        Err(e) => return refuse_token(state, &ctx, doc, &token, e).await,
    }
    let grant = match verify_grant(&ctx, &token, &Demand::write_any()).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, doc, &token, e).await,
    };
    match state
        .hcp
        .provider
        .revise_entry(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(doc, response),
        Err(e) => to_wire(doc, &e),
    }
}

/// `hcp/entries/revise/0.3` (HCP 324c4ee): 0.2 with a required `purpose`. With a
/// client's token the write is checked under that purpose
/// (`Demand::write_any_for`, HCP 6.1.5.2) and the completion-only result answers a revision committed but no longer releasable (HCP 5.6); the Management
/// Client's write — tokenless by `entryId`, or by a Management Client token —
/// records its purpose and is not checked against a grant (the suite's
/// question 70).
pub(super) async fn handle_entries_revise_0_3(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_revise_0_3::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx_asking(state, auth, &policy, &origin);
    let Some(presented) = payload.access_token.as_ref() else {
        let by = match tokenless_management(state, auth, &ctx, &doc).await {
            Ok(by) => by,
            Err(out) => return out,
        };
        return match state
            .hcp
            .provider
            .revise_entry_managed_0_3(&ctx, &by, &payload)
            .await
        {
            Ok(response) => success_response(&doc, response),
            Err(e) => to_wire(&doc, &e),
        };
    };
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let token = AccessToken::presented(presented.as_str());
    match management_by_token(state, auth, &ctx, &token).await {
        Ok(Some(by)) => {
            return match state
                .hcp
                .provider
                .revise_entry_managed_0_3(&ctx, &by, &payload)
                .await
            {
                Ok(response) => success_response(&doc, response),
                Err(e) => to_wire(&doc, &e),
            };
        }
        Ok(None) => {}
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    }
    let demand = Demand::write_any_for(payload.purpose.as_str());
    let grant = match verify_grant(&ctx, &token, &demand).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    };
    match state
        .hcp
        .provider
        .revise_entry_0_3(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/withdraw/0.1` (HCP 5.2.5): from the agent client, on a zero-authority claim. Its
/// authority is the per-request check on its token (`write`; the provider holds the entry's
/// categories to it), or a Management Client token.
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
pub(super) async fn handle_entries_withdraw(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_withdraw::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    entries_withdraw_with_token(state, auth, &doc, payload).await
}

/// `hcp/entries/withdraw/0.2`: with a token, exactly 0.1; with none, the
/// Management Client sets the entry it names by `entryId` `deleted`, never a
/// hard delete ([`tokenless_management`]).
#[allow(deprecated)] // the superseded version, still served beside its successor.
pub(super) async fn handle_entries_withdraw_0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_withdraw_0_2::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if payload.access_token.is_some() {
        return match reread(&payload) {
            Ok(p) => entries_withdraw_with_token(state, auth, &doc, p).await,
            Err(e) => to_wire(&doc, &e),
        };
    }
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let by = match tokenless_management(state, auth, &ctx, &doc).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .withdraw_entry_managed(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

#[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
async fn entries_withdraw_with_token(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    payload: entries_withdraw::Payload,
) -> TrustTaskOutcome {
    let origin = origin_of(auth, doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    match management_by_token(state, auth, &ctx, &token).await {
        Ok(Some(by)) => {
            let managed = match reread::<_, entries_withdraw_0_2::Payload>(&payload) {
                Ok(p) => p,
                Err(e) => return to_wire(doc, &e),
            };
            return match state
                .hcp
                .provider
                .withdraw_entry_managed(&ctx, &by, &managed)
                .await
            {
                Ok(response) => success_response(doc, response),
                Err(e) => to_wire(doc, &e),
            };
        }
        Ok(None) => {}
        Err(e) => return refuse_token(state, &ctx, doc, &token, e).await,
    }
    let grant = match verify_grant(&ctx, &token, &Demand::write_any()).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, doc, &token, e).await,
    };
    match state
        .hcp
        .provider
        .withdraw_entry(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(doc, response),
        Err(e) => to_wire(doc, &e),
    }
}

/// `hcp/entries/withdraw/0.3` (HCP 324c4ee): 0.2 with a required `purpose`. With a
/// client's token the write is checked under that purpose
/// (`Demand::write_any_for`, HCP 6.1.5.2) and the completion-only result answers a withdrawal committed after the grant ended (HCP 5.6); the Management
/// Client's write — tokenless by `entryId`, or by a Management Client token —
/// records its purpose and is not checked against a grant (the suite's
/// question 70).
pub(super) async fn handle_entries_withdraw_0_3(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_withdraw_0_3::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let Some(presented) = payload.access_token.as_ref() else {
        let by = match tokenless_management(state, auth, &ctx, &doc).await {
            Ok(by) => by,
            Err(out) => return out,
        };
        return match state
            .hcp
            .provider
            .withdraw_entry_managed_0_3(&ctx, &by, &payload)
            .await
        {
            Ok(response) => success_response(&doc, response),
            Err(e) => to_wire(&doc, &e),
        };
    };
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let token = AccessToken::presented(presented.as_str());
    match management_by_token(state, auth, &ctx, &token).await {
        Ok(Some(by)) => {
            return match state
                .hcp
                .provider
                .withdraw_entry_managed_0_3(&ctx, &by, &payload)
                .await
            {
                Ok(response) => success_response(&doc, response),
                Err(e) => to_wire(&doc, &e),
            };
        }
        Ok(None) => {}
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    }
    let demand = Demand::write_any_for(payload.purpose.as_str());
    let grant = match verify_grant(&ctx, &token, &demand).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    };
    match state
        .hcp
        .provider
        .withdraw_entry_0_3(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/grants/read-own/0.1` (HCP 5.2.6): from the agent client, on a zero-authority claim. Its
/// authority is the per-request check on its token (the grant alone).
pub(super) async fn handle_grants_read_own(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_read_own::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    let grant = match verify_grant(&ctx, &token, &Demand::grant_only()).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    };
    match state.hcp.provider.read_own_grant(&ctx, &grant).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// The per-grant budget key for an `hcp/grants/relinquish` from a sender
/// without standing, when its token is one the VTA minted for the grant it
/// names (`super::separate_budget_key`; the suite's question 62). Only a hash
/// lookup: the handler's per-request check still decides the request.
pub(super) async fn relinquish_budget_key(
    state: &AppState,
    doc: &TrustTask<Value>,
) -> Option<String> {
    let task = vta_sdk::trust_tasks::TASK_HCP_GRANTS_RELINQUISH_0_1;
    if doc.type_uri.to_string().split('#').next() != Some(task) {
        return None;
    }
    let payload: grants_relinquish::Payload = serde_json::from_value(doc.payload.clone()).ok()?;
    let token = AccessToken::presented(&payload.access_token);
    let row = state.hcp.stores.token(&token.hash()).await.ok()??;
    let named = payload.grant_id.to_string();
    (row.grant_id.as_str() == named).then(|| format!("{task}:{named}"))
}

/// `hcp/grants/relinquish/0.1` (HCP 5.2.7; never conditioned, `super::UNCONDITIONED_URIS`): from the agent client, on a zero-authority claim. Its
/// authority is the per-request check on its token (the grant alone).
pub(super) async fn handle_grants_relinquish(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_relinquish::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    let grant = match verify_grant(&ctx, &token, &Demand::grant_only()).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    };
    match state
        .hcp
        .provider
        .relinquish_grant(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/shares/report/0.1` (HCP 5.2.8): from the agent client, on a zero-authority claim. Its
/// authority is the per-request check on its token (the grant alone; the provider decides whether it allowed the share).
pub(super) async fn handle_shares_report(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: shares_report::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    let grant = match verify_grant(&ctx, &token, &Demand::grant_only()).await {
        Ok(g) => g,
        Err(e) => return refuse_token(state, &ctx, &doc, &token, e).await,
    };
    match state
        .hcp
        .provider
        .report_share(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}
