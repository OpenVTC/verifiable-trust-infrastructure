//! [`StubHcp`]: an [`HcpProvider`] that answers every served task from
//! fixtures, so the spine wiring (A8) and the clients' fakes can be built
//! before the task modules (A3–A6) land (hcp-plan.md §3.4, "A8 starts on
//! `StubHcp`").
//!
//! The stub is honest about authority: the per-request check, the token store
//! and the tombstones are the real ones, so a stub grant's token is refused
//! exactly as a real one is once revoked or expired. What it fixes are the
//! task behaviours:
//!
//! - `hcp/grants/request` is approved at once (no hold): a real grant and token
//!   are stored, built from [`fixtures::grant`] for the request's `access`.
//! - `hcp/entries/query` answers [`fixtures::query_response`].
//! - `hcp/entries/create` stores the entry and answers
//!   [`fixtures::create_response`].
//! - `hcp/grants/revoke` tombstones the grant; no notice.
//! - `hcp/audit/read` and `hcp/disclosures/summary` answer their fixtures.
//!
//! Every fixture validates against its task's pinned response schema
//! (checked by this module's tests).

use async_trait::async_trait;

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::error::HcpError;
use crate::model::{HoldKey, NoticeId};
use crate::provider::{
    ConsentDecision, EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider, NoticeAnswer,
    RevokeOutcome,
};
use crate::wire::{audit_read, disclosures_summary, entries_create, entries_query, grants_revoke};

/// The fixture provider.
#[derive(Debug, Default, Clone, Copy)]
pub struct StubHcp;

#[async_trait]
impl HcpProvider for StubHcp {
    async fn request_grant(
        &self,
        ctx: &HcpCtx<'_>,
        request: GrantRequest<'_>,
    ) -> Result<GrantRequestOutcome, HcpError> {
        let _ = (ctx, request);
        todo!("A2 phase 2")
    }

    async fn record_decision(
        &self,
        ctx: &HcpCtx<'_>,
        hold: &HoldKey,
        decision: ConsentDecision,
    ) -> Result<(), HcpError> {
        let _ = (ctx, hold, decision);
        todo!("A2 phase 2")
    }

    async fn query_entries(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_query::Payload,
    ) -> Result<entries_query::Response, HcpError> {
        let _ = (ctx, grant, payload);
        todo!("A2 phase 2")
    }

    async fn create_entry(
        &self,
        ctx: &HcpCtx<'_>,
        author: EntryAuthor,
        payload: entries_create::Payload,
    ) -> Result<entries_create::Response, HcpError> {
        let _ = (ctx, author, payload);
        todo!("A2 phase 2")
    }

    async fn revoke_grant(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &grants_revoke::Payload,
    ) -> Result<RevokeOutcome, HcpError> {
        let _ = (ctx, by, payload);
        todo!("A2 phase 2")
    }

    async fn notice_answered(
        &self,
        ctx: &HcpCtx<'_>,
        notice: &NoticeId,
        answer: NoticeAnswer,
    ) -> Result<(), HcpError> {
        let _ = (ctx, notice, answer);
        todo!("A2 phase 2")
    }

    async fn read_audit(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &audit_read::Payload,
    ) -> Result<audit_read::Response, HcpError> {
        let _ = (ctx, by, payload);
        todo!("A2 phase 2")
    }

    async fn disclosures_summary(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &disclosures_summary::Payload,
    ) -> Result<disclosures_summary::Response, HcpError> {
        let _ = (ctx, by, payload);
        todo!("A2 phase 2")
    }
}

/// The stub's canned answers, built with the generated types.
pub mod fixtures {
    use chrono::{DateTime, Utc};

    use crate::ctx::Vid;
    use crate::error::HcpError;
    use crate::model::GrantId;
    use crate::wire::{
        audit_read, disclosures_summary, entries_create, entries_query, grants_request,
    };

    /// A temporary grant for `client`, as the person approved `access`,
    /// issued at `now` and expiring at `expires_at`.
    pub fn grant(
        grant_id: &GrantId,
        client: &Vid,
        subject_id: &str,
        access: &[grants_request::AccessRequest],
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<grants_request::Grant, HcpError> {
        let _ = (grant_id, client, subject_id, access, now, expires_at);
        todo!("A2 phase 2")
    }

    /// One `person-declared` disclosure.
    pub fn query_response(now: DateTime<Utc>) -> Result<entries_query::Response, HcpError> {
        let _ = now;
        todo!("A2 phase 2")
    }

    /// The created entry's response.
    pub fn create_response(now: DateTime<Utc>) -> Result<entries_create::Response, HcpError> {
        let _ = now;
        todo!("A2 phase 2")
    }

    /// An audit page with one `grant.issued` event.
    pub fn audit_response(now: DateTime<Utc>) -> Result<audit_read::Response, HcpError> {
        let _ = now;
        todo!("A2 phase 2")
    }

    /// A summary with one client, notification `none`.
    pub fn summary_response(now: DateTime<Utc>) -> Result<disclosures_summary::Response, HcpError> {
        let _ = now;
        todo!("A2 phase 2")
    }
}
