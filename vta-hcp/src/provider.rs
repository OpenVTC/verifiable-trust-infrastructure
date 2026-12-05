//! [`HcpProvider`]: the operations the spine calls, one per served `hcp/*`
//! task (task A2; hcp.md §3).
//!
//! Requirements: HCP 6.1 (grants), 6.2 (revocation), 5.2.1–5.2.2 (entries),
//! 8.1 (audit), 6.2.4 (the disclosure summary); VTI-AUD-003 (every method
//! audits its own outcome, refusals included).
//!
//! # Who does what
//!
//! The spine (`vta-service/src/trust_tasks/hcp.rs`, A8) receives the
//! document, verifies transport and proof, builds the
//! [`RequestOrigin`](crate::RequestOrigin) and the
//! [`HcpCtx`], and then, per task:
//!
//! | Task | Authority the spine establishes | Provider method |
//! |---|---|---|
//! | `hcp/grants/request` | none (zero-authority admission, hcp.md §4.3) | [`request_grant`](HcpProvider::request_grant) |
//! | `task-consent/decision` on a held request | the decision's own checks | [`record_decision`](HcpProvider::record_decision) |
//! | `hcp/entries/query` | [`verify_grant`](crate::check::verify_grant) | [`query_entries`](HcpProvider::query_entries) |
//! | `hcp/entries/create` | `verify_grant`, or [`ManagementAuthority`] with no token | [`create_entry`](HcpProvider::create_entry) |
//! | `hcp/grants/revoke` | [`ManagementAuthority`] | [`revoke_grant`](HcpProvider::revoke_grant) |
//! | the `hcp/grants/revoked` acknowledgement | none (zero-authority admission) | [`notice_answered`](HcpProvider::notice_answered) |
//! | `hcp/audit/read` | [`ManagementAuthority`] | [`read_audit`](HcpProvider::read_audit) |
//! | `hcp/disclosures/summary` | [`ManagementAuthority`] | [`disclosures_summary`](HcpProvider::disclosures_summary) |
//! | `hcp/directives/set` | [`ManagementAuthority`] | [`set_directive`](HcpProvider::set_directive) |
//! | `hcp/rules/{set,list,remove}` | [`ManagementAuthority`] | [`set_rule`](HcpProvider::set_rule), [`list_rules`](HcpProvider::list_rules), [`remove_rule`](HcpProvider::remove_rule) |
//! | `hcp/entries/get` | `verify_grant` (read, every granted category, the purpose) | [`get_entry`](HcpProvider::get_entry) |
//! | `hcp/entries/revise`, `hcp/entries/withdraw` | `verify_grant` (write, every granted category) | [`revise_entry`](HcpProvider::revise_entry), [`withdraw_entry`](HcpProvider::withdraw_entry) |
//! | `hcp/grants/read-own`, `hcp/grants/relinquish`, `hcp/shares/report` | `verify_grant` (the grant alone) | [`read_own_grant`](HcpProvider::read_own_grant), [`relinquish_grant`](HcpProvider::relinquish_grant), [`report_share`](HcpProvider::report_share) |
//!
//! A method that needs a grant takes a [`VerifiedGrant`], so it cannot be
//! called without the check; a governance method takes a
//! [`ManagementAuthority`]. Each method records its own event through
//! [`crate::events`], refusals included, and returns [`HcpError`], which the
//! spine maps with [`HcpError::refusal`].
//!
//! # Leaf modules
//!
//! The real provider implements each method by calling one function of a task
//! module (A3 `request`, A4 `entries`, A5 `revoke` and `notify`, A6 `audit` and
//! `disclosures`), which needs only this trait's types, the [`HcpCtx`], the
//! [`HcpStores`](crate::HcpStores) and [`crate::events`]. [`StubHcp`](crate::StubHcp)
//! answers every method from fixtures, for the clients' fakes and for tests;
//! the real provider ([`VtaHcp`](crate::VtaHcp)) never calls it.
//!
//! The trait is object-safe (`#[async_trait]`), so `vta-service` holds an
//! `Arc<dyn HcpProvider>` in its `AppState` and swaps the stub for the real
//! provider without touching the spine.

use std::fmt;
use std::num::NonZeroU32;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority, Vid};
use crate::error::HcpError;
use crate::import::ImportOutcome;
use crate::model::{ConsentEvidence, ElectionOutcome, GrantId, HoldKey, NoticeId};
use crate::rules::RuleSetOutcome;
use crate::token::AccessToken;
use crate::wire::{
    audit_read, directives_list, directives_remove, directives_set, disclosures_summary,
    entries_confirm, entries_create, entries_create_0_2, entries_get, entries_get_0_3,
    entries_hard_delete, entries_query, entries_restrict_purposes, entries_revise,
    entries_revise_0_2, entries_revise_0_3, entries_set_categories, entries_withdraw,
    entries_withdraw_0_2, entries_withdraw_0_3, export, grants_elect, grants_list, grants_read_own,
    grants_relinquish, grants_renew, grants_request, grants_request_0_1, grants_request_0_2,
    grants_revoke, import, rules_list, rules_remove, rules_set, shares_report,
};

/// The answer of a provider that does not serve an H1 task.
fn not_served(task: &str) -> HcpError {
    HcpError::Internal(format!("{task} is not served by this provider"))
}

/// An `hcp/grants/request` as the provider sees it.
#[derive(Debug)]
pub struct GrantRequest<'a> {
    /// The payload.
    pub payload: &'a grants_request::Payload,
    /// Hex SHA-256 of the payload's canonical JSON (RFC 8785), as the spine
    /// computed it: the hold's identity check (a resubmission whose payload
    /// differs is `malformedRequest`) and the task-consent binding.
    pub payload_digest: &'a str,
    /// Where the person's decision on this request's hold stands, as the spine
    /// read it from its task-consent record. [`ConsentStatus::NotRaised`] for a
    /// first submission.
    pub consent: ConsentStatus,
}

/// Where the person's decision stands, as the spine's task-consent machinery
/// knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsentStatus {
    /// No pending consent for this hold yet.
    NotRaised,
    /// Raised and undecided.
    Pending,
    /// Approved; the single-use consent grant is consumed by this request.
    Approved(ConsentEvidence),
    /// Declined.
    Declined,
    /// The pending request expired undecided.
    Expired,
}

/// What the spine must ask the person: the pending `task-consent/request` to
/// raise for a newly held request (hcp.md §5.1, §5.2; A3).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConsentAsk {
    /// The hold it decides.
    pub hold: HoldKey,
    /// `parentThreadId` for the consent request: the held request's
    /// `threadId` (§11 decision 19).
    pub parent_thread_id: String,
    /// The HCP 6.1.6 items, as task-consent `Effect`s of the kinds hcp.md
    /// §5.1 publishes (`hcpClient`, `hcpCategory`, `hcpPurpose`,
    /// `hcpUseUntil`, `hcpGrantTerm`, `hcpDirectives`), as JSON values the
    /// spine places in the request's `effects`.
    pub effects: Vec<serde_json::Value>,
    /// When the hold times out undecided (the producer's own `expiresAt`).
    pub expires_at: DateTime<Utc>,
    /// For a request that asked for persistence, until when the person's
    /// election is accepted: the spine tells the Management Client it in the
    /// consent request's `ext["vnd.trusttasks.hcp-carriage"].electBy` (the
    /// suite's `hcp/grants/elect`, "The election", rule 2). `None` otherwise.
    pub elect_by: Option<DateTime<Utc>>,
}

/// A grant issued for a response: the wire grant and the plaintext token.
///
/// `Debug` redacts the token (through [`AccessToken`]'s own `Debug`).
pub struct IssuedGrant {
    /// The grant, as issued.
    pub grant: grants_request::Grant,
    /// The newly minted token. Its hash is already stored.
    pub token: AccessToken,
    /// `tokenExpiresAt`: the grant's `expiresAt` (§11 decision 21), or for a
    /// persistent grant the token's own end, 24 hours after minting (HCP 13.4).
    pub token_expires_at: DateTime<Utc>,
    /// How the person's election ended, for a request that asked for
    /// persistence: the 0.2 response's `election`. `None` for one that did not.
    pub election: Option<ElectionOutcome>,
}

impl fmt::Debug for IssuedGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedGrant")
            .field("grant_id", &self.grant.grant_id)
            .field("token", &self.token)
            .field("token_expires_at", &self.token_expires_at)
            .finish()
    }
}

impl IssuedGrant {
    /// The wire response. The one place the token's plaintext is copied out;
    /// the spine must keep the result out of every retained copy (hcp.md §3,
    /// "Retained copies").
    ///
    /// The `hcp/grants/request/0.3` response, with `election` where the
    /// request asked for persistence.
    pub fn into_response(self) -> Result<grants_request::Response, HcpError> {
        serde_json::from_value(self.response_json())
            .map_err(|e| HcpError::Internal(format!("grant response: {e}")))
    }

    /// The superseded `hcp/grants/request/0.2` response: the same members.
    #[allow(deprecated)] // 0.2 is superseded by 0.3 and still served.
    pub fn into_response_0_2(self) -> Result<grants_request_0_2::Response, HcpError> {
        serde_json::from_value(self.response_json())
            .map_err(|e| HcpError::Internal(format!("grant response: {e}")))
    }

    fn response_json(self) -> serde_json::Value {
        let mut response = serde_json::json!({
            "accessToken": self.token.expose(),
            "tokenExpiresAt": self
                .token_expires_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "grant": self.grant,
        });
        if let Some(outcome) = self.election {
            response["election"] = serde_json::json!(outcome.as_str());
        }
        response
    }

    /// The superseded `hcp/grants/request/0.1` response: the same, without
    /// `election`, which 0.1 does not carry.
    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served.
    pub fn into_response_0_1(self) -> Result<grants_request_0_1::Response, HcpError> {
        let response = serde_json::json!({
            "accessToken": self.token.expose(),
            "tokenExpiresAt": self
                .token_expires_at
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "grant": self.grant,
        });
        serde_json::from_value(response)
            .map_err(|e| HcpError::Internal(format!("grant response: {e}")))
    }
}

/// A grant the person's election issued (`hcp/grants/elect`): what the
/// Management Client is answered. It carries no token; the client collects
/// one by resubmitting its held request.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ElectedGrant {
    /// The grant issued.
    pub grant_id: GrantId,
    /// Whether it was issued persistent.
    pub persistent: bool,
    /// Its `expiresAt`; `None` for a persistent grant.
    pub expires_at: Option<DateTime<Utc>>,
}

impl ElectedGrant {
    /// The `hcp/grants/elect/0.1` response.
    pub fn into_response(self) -> Result<grants_elect::Response, HcpError> {
        serde_json::from_value(serde_json::json!({
            "grantId": self.grant_id.as_str(),
            "grantType": if self.persistent { "persistent" } else { "temporary" },
            "expiresAt": self
                .expires_at
                .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        }))
        .map_err(|e| HcpError::Internal(format!("elect response: {e}")))
    }
}

/// How an `hcp/grants/request` is answered.
#[derive(Debug)]
#[non_exhaustive]
pub enum GrantRequestOutcome {
    /// Held: answer `trust-task-next-step` with `continuation: resubmit` and
    /// `hint.retryAfter` (never an error; hcp.md §11 decision 4).
    Held {
        /// `hint.retryAfter`, whole seconds, 1 to 3600.
        retry_after: NonZeroU32,
        /// For a hold awaiting the person's election (the person approved a
        /// request asking for persistence), its `electBy`: the 0.3 hint's
        /// `electBy` (the suite's rule 7). `None` before approval, and for a
        /// request that asked for no persistence.
        elect_by: Option<DateTime<Utc>>,
        /// The consent to raise, `Some` only when this request newly raised
        /// the hold, so a resubmission never re-rings the phone.
        ask: Option<ConsentAsk>,
    },
    /// Approved: the grant and a newly minted token.
    Issued(Box<IssuedGrant>),
}

/// The person's decision on a held request, delivered by the spine's
/// `task-consent/decision` handler.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ConsentDecision {
    /// Approved. The client registration is recorded now (hcp.md §5.2, §11
    /// decision 10), with the name the person confirmed.
    Approved {
        /// The person's act.
        evidence: ConsentEvidence,
        /// The client's name as the person confirmed it.
        confirmed_name: String,
    },
    /// Declined.
    Declined,
}

/// Who writes an `hcp/entries/create`.
#[derive(Debug)]
#[non_exhaustive]
pub enum EntryAuthor {
    /// A Context Client under a grant (`accessToken` present).
    Grant(Box<VerifiedGrant>),
    /// The person through the Management Client (no `accessToken`).
    Person(ManagementAuthority),
}

/// The notice a revocation must send (A5): the spine pushes
/// `hcp/grants/revoked` through `push_trust_task_until_answered`, a fresh document per
/// attempt with this stable `noticeId`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NoticePlan {
    /// The stable notice id.
    pub notice_id: NoticeId,
    /// The revoked grant.
    pub grant_id: GrantId,
    /// The VID the client registered for notices.
    pub recipient: Vid,
    /// The notice's `revokedAt`.
    pub revoked_at: DateTime<Utc>,
    /// When nothing more is sent: 24 hours after the notice's first attempt
    /// ([`crate::notify::gives_up_at`]). A push of the notice ends here.
    pub gives_up_at: DateTime<Utc>,
}

/// How an `hcp/grants/revoke` came out. The wire response is empty either way.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RevokeOutcome {
    /// `true` when this request revoked the grant; `false` for a repeat (no
    /// second event, no second notice).
    pub revoked_now: bool,
    /// The notice to send, when the client holds a disclosed entry and this
    /// request revoked the grant.
    pub notice: Option<NoticePlan>,
}

/// A client's answer to one `hcp/grants/revoked` attempt.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum NoticeAnswer {
    /// The empty `#response`: delivered.
    Acknowledged,
    /// A non-retryable error: abandoned.
    Refused,
}

/// The HCP provider.
#[async_trait]
pub trait HcpProvider: Send + Sync {
    /// `hcp/grants/request` (A3): hold a first submission, answer a
    /// resubmission from the decision, and within the hour after approval mint
    /// a new token for the same grant.
    async fn request_grant(
        &self,
        ctx: &HcpCtx<'_>,
        request: GrantRequest<'_>,
    ) -> Result<GrantRequestOutcome, HcpError>;

    /// The person's decision on `hold` (A3). On approval, records the client
    /// registration.
    async fn record_decision(
        &self,
        ctx: &HcpCtx<'_>,
        hold: &HoldKey,
        decision: ConsentDecision,
    ) -> Result<(), HcpError>;

    /// `hcp/entries/query` (A4).
    async fn query_entries(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_query::Payload,
    ) -> Result<entries_query::Response, HcpError>;

    /// `hcp/entries/create` (A4). `person-declared` only (§11 decision 11).
    #[allow(deprecated)] // the superseded version, still served beside its successor.
    async fn create_entry(
        &self,
        ctx: &HcpCtx<'_>,
        author: EntryAuthor,
        payload: entries_create::Payload,
    ) -> Result<entries_create::Response, HcpError>;

    /// `hcp/grants/revoke` (A5). Never refused for an audit failure or a rate
    /// limit (HCP 6.2.1).
    async fn revoke_grant(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &grants_revoke::Payload,
    ) -> Result<RevokeOutcome, HcpError>;

    /// A client's answer to a notice attempt (A5): records
    /// `revocation.notified` once, and stops the retries.
    async fn notice_answered(
        &self,
        ctx: &HcpCtx<'_>,
        notice: &NoticeId,
        answer: NoticeAnswer,
    ) -> Result<(), HcpError>;

    /// `hcp/audit/read` (A6).
    async fn read_audit(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &audit_read::Payload,
    ) -> Result<audit_read::Response, HcpError>;

    /// `hcp/disclosures/summary` (A6), with each client's notice state.
    async fn disclosures_summary(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &disclosures_summary::Payload,
    ) -> Result<disclosures_summary::Response, HcpError>;

    /// `hcp/directives/set` (A7): store a directive the person set, delivered
    /// from then on with every query result it applies to (HCP 6.4).
    ///
    /// Defaults to `internalError` for a provider that does not serve
    /// directives, so adding the method breaks no other implementation.
    async fn set_directive(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &directives_set::Payload,
    ) -> Result<directives_set::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(HcpError::Internal(
            "hcp/directives/set is not served by this provider".into(),
        ))
    }

    /// `hcp/entries/get` (H1): one entry the client was disclosed, by its
    /// `ref`, for a purpose (HCP 5.2.2).
    ///
    /// The H1 methods default to `internalError` for a provider that does not
    /// serve them, so adding them breaks no other implementation.
    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn get_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_get::Payload,
    ) -> Result<entries_get::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/entries/get"))
    }

    /// `hcp/entries/revise` (H1): a new version of an entry, if the version
    /// named is still current (HCP 5.2.4).
    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn revise_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_revise::Payload,
    ) -> Result<entries_revise::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/entries/revise"))
    }

    /// `hcp/entries/withdraw` (H1): the entry becomes `deleted` (HCP 5.2.5).
    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn withdraw_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_withdraw::Payload,
    ) -> Result<entries_withdraw::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/entries/withdraw"))
    }

    /// `hcp/entries/get` from the Management Client (H0): by a management
    /// token at 0.1, or with no token, DID-proven, at 0.2 or 0.3 (question
    /// 56). The payload is the 0.3 shape, which a 0.1 or 0.2 payload always
    /// fits: `purpose` optional, recorded on the `context.read` event where
    /// present and never checked (question 60). The entry is an entry by its
    /// `id`, in any state, whole, with no directives (HCP 4.2.4, 5.2.2, 9.4.2).
    ///
    /// The Management Client methods default to `internalError`, so adding
    /// them breaks no other implementation.
    async fn get_entry_managed(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_get_0_3::Payload,
    ) -> Result<entries_get_0_3::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/get by entryId"))
    }

    /// `hcp/entries/revise` from the Management Client: the next version of
    /// an entry named by `id`, under no grant (HCP 5.2.4).
    #[allow(deprecated)] // the superseded version, still served beside its successor.
    async fn revise_entry_managed(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_revise_0_2::Payload,
    ) -> Result<entries_revise_0_2::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/revise by entryId"))
    }

    /// `hcp/entries/withdraw` from the Management Client: the entry named by
    /// `id` becomes `deleted` (HCP 5.2.5).
    #[allow(deprecated)] // the superseded version, still served beside its successor.
    async fn withdraw_entry_managed(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_withdraw_0_2::Payload,
    ) -> Result<entries_withdraw_0_2::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/withdraw by entryId"))
    }

    /// `hcp/entries/create/0.2` (HCP 324c4ee): as 0.1, with the required
    /// `purpose` recorded on `context.created` (for an agent the spine checked
    /// it against the grant, HCP 6.1.5.2; for the Management Client it is
    /// recorded and not checked, the suite's question 70), and the
    /// completion-only answer where the entry was committed but its ordinary
    /// result may not be released (HCP 5.6, question 71).
    ///
    /// The 324c4ee methods default to `internalError`, so adding them breaks
    /// no other implementation.
    async fn create_entry_0_2(
        &self,
        ctx: &HcpCtx<'_>,
        author: EntryAuthor,
        payload: entries_create_0_2::Payload,
    ) -> Result<entries_create_0_2::Response, HcpError> {
        let _ = (ctx, author, payload);
        Err(not_served("hcp/entries/create/0.2"))
    }

    /// `hcp/entries/revise/0.3` under a token: 0.1's revision, `purpose`
    /// recorded, the completion-only answer where the result is withheld.
    async fn revise_entry_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_revise_0_3::Payload,
    ) -> Result<entries_revise_0_3::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/entries/revise/0.3"))
    }

    /// `hcp/entries/withdraw/0.3` under a token: 0.1's withdrawal, `purpose`
    /// recorded, the completion-only answer where the grant ended after the
    /// commit.
    async fn withdraw_entry_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_withdraw_0_3::Payload,
    ) -> Result<entries_withdraw_0_3::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/entries/withdraw/0.3"))
    }

    /// `hcp/entries/revise/0.3` from the Management Client: 0.2's revision
    /// by `entryId`, `purpose` recorded and not checked (question 70).
    async fn revise_entry_managed_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_revise_0_3::Payload,
    ) -> Result<entries_revise_0_3::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/revise/0.3 by entryId"))
    }

    /// `hcp/entries/withdraw/0.3` from the Management Client: 0.2's
    /// withdrawal by `entryId`, `purpose` recorded and not checked
    /// (question 70).
    async fn withdraw_entry_managed_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_withdraw_0_3::Payload,
    ) -> Result<entries_withdraw_0_3::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/withdraw/0.3 by entryId"))
    }

    /// `hcp/grants/read-own` (H1): the grant the client acts under, with its
    /// directives (HCP 5.2.6).
    async fn read_own_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
    ) -> Result<grants_read_own::Response, HcpError> {
        let _ = (ctx, grant);
        Err(not_served("hcp/grants/read-own"))
    }

    /// `hcp/grants/relinquish` (H1): the client gives up its own grant
    /// (HCP 5.2.7). Never refused for an audit failure or a rate limit
    /// (HCP 6.2.1).
    async fn relinquish_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &grants_relinquish::Payload,
    ) -> Result<grants_relinquish::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/grants/relinquish"))
    }

    /// `hcp/grants/elect` (C9): the person's election of persistence for a
    /// held request they approved, from their Management Client (HCP 6.1.4).
    /// Issues the grant with the type elected.
    async fn elect_grant(
        &self,
        ctx: &HcpCtx<'_>,
        authority: &ManagementAuthority,
        payload: &grants_elect::Payload,
    ) -> Result<ElectedGrant, HcpError> {
        let _ = (ctx, authority, payload);
        Err(not_served("hcp/grants/elect"))
    }

    /// `hcp/grants/renew` (C9): a new access token under a grant held by the
    /// request's proven issuer, in place of a refresh token (HCP 13.4).
    async fn renew_grant(
        &self,
        ctx: &HcpCtx<'_>,
        payload: &grants_renew::Payload,
    ) -> Result<grants_renew::Response, HcpError> {
        let _ = (ctx, payload);
        Err(not_served("hcp/grants/renew"))
    }

    /// `hcp/shares/report` (H1): a share the client made, recorded whether or
    /// not the grant allowed it (HCP 5.2.8).
    async fn report_share(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &shares_report::Payload,
    ) -> Result<shares_report::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/shares/report"))
    }

    /// `hcp/export` (HCP 5.4.1): the Management Client's export of the
    /// person's context, recording `context.exported`. Defaults to
    /// `internalError`, so adding it breaks no other implementation.
    async fn export(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &export::Payload,
    ) -> Result<export::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/export"))
    }

    /// `hcp/import` (HCP 5.4.3): the Management Client loads an export into
    /// the person's instance, one outcome per entry, recording
    /// `context.imported`. `received` is the request payload as received; the
    /// export is read from it. Defaults to `internalError`, so adding it
    /// breaks no other implementation.
    #[allow(deprecated)] // the superseded version, still served beside its successor.
    async fn import(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &import::Payload,
        received: &serde_json::Value,
    ) -> Result<ImportOutcome, HcpError> {
        let _ = (ctx, by, payload, received);
        Err(not_served("hcp/import"))
    }

    /// `hcp/entries/hard-delete`: the Management Client erases an entry and every version, recording `context.hardDeleted` (HCP 5.4.2). A governance operation. Defaults to `internalError`, so
    /// adding it breaks no other implementation.
    async fn hard_delete_entry(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_hard_delete::Payload,
    ) -> Result<entries_hard_delete::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/hard-delete"))
    }

    /// `hcp/entries/confirm`: the person's decision on the current version, recording `context.confirmed` (HCP 3.8). A governance operation. Defaults to `internalError`, so
    /// adding it breaks no other implementation.
    async fn confirm_entry(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_confirm::Payload,
    ) -> Result<entries_confirm::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/confirm"))
    }

    /// `hcp/entries/set-categories`: the person replaces an entry's categories, recording `context.recategorized` (HCP 4.2.1). A governance operation. Defaults to `internalError`, so
    /// adding it breaks no other implementation.
    async fn set_entry_categories(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_set_categories::Payload,
    ) -> Result<entries_set_categories::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/set-categories"))
    }

    /// `hcp/entries/restrict-purposes`: the person narrows an entry's purposes or removes the narrowing, recording `context.restricted` (HCP 4.2.6). A governance operation. Defaults to `internalError`, so
    /// adding it breaks no other implementation.
    async fn restrict_entry_purposes(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_restrict_purposes::Payload,
    ) -> Result<entries_restrict_purposes::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/entries/restrict-purposes"))
    }

    /// `hcp/grants/list` (HCP 9.4.6), the Management Client's list of the
    /// person's grants, with the status asked for. Defaults to
    /// `internalError`, so adding it breaks no other implementation.
    async fn list_grants(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &grants_list::Payload,
    ) -> Result<grants_list::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/grants/list"))
    }

    /// `hcp/grants/list` from a Context Client presenting its own token: its
    /// own grant alone (the suite's question 19).
    async fn list_own_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &grants_list::Payload,
    ) -> Result<grants_list::Response, HcpError> {
        let _ = (ctx, grant, payload);
        Err(not_served("hcp/grants/list"))
    }

    /// `hcp/directives/list` (HCP 6.4, 9.4.15): every directive held.
    async fn list_directives(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &directives_list::Payload,
    ) -> Result<directives_list::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/directives/list"))
    }

    /// `hcp/directives/remove` (HCP 6.4, 9.4.15): forget one directive,
    /// recording `directive.removed`.
    async fn remove_directive(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &directives_remove::Payload,
    ) -> Result<directives_remove::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/directives/remove"))
    }

    /// `hcp/rules/set` (HCP 6.3): the Management Client sets a standing rule,
    /// recording `rule.set`; a live grant every category of which the rules
    /// now deny is revoked, and the notices that owes are returned for the
    /// spine to push. Defaults to `internalError`, so adding it breaks no
    /// other implementation.
    async fn set_rule(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &rules_set::Payload,
    ) -> Result<RuleSetOutcome, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/rules/set"))
    }

    /// `hcp/rules/list` (HCP 6.3): every standing rule held. Records nothing.
    /// Defaults to `internalError`.
    async fn list_rules(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &rules_list::Payload,
    ) -> Result<rules_list::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/rules/list"))
    }

    /// `hcp/rules/remove` (HCP 6.3): the Management Client removes a standing
    /// rule, recording `rule.removed`. Defaults to `internalError`.
    async fn remove_rule(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &rules_remove::Payload,
    ) -> Result<rules_remove::Response, HcpError> {
        let _ = (ctx, by, payload);
        Err(not_served("hcp/rules/remove"))
    }
}
