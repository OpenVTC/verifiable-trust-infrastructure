//! [`VtaHcp`]: the real [`HcpProvider`], one task module per method group.
//!
//! Requirements: as each task module states (HCP 6.1 in [`crate::request`],
//! 6.2 in [`crate::revoke`] and [`crate::notify`], 5.2.1 and 5.2.3 in
//! [`crate::query`] and [`crate::entries`], 8.3 and 8.6 in [`crate::audit`]
//! and [`crate::disclosures`]).
//!
//! Each method calls the leaf module that implements its task (hcp.md §3;
//! hcp-tasks.md):
//!
//! | Methods | Module | Task |
//! |---|---|---|
//! | `request_grant`, `record_decision` | [`crate::request`] | A3 |
//! | `revoke_grant`, `notice_answered` | [`crate::revoke`], [`crate::notify`] | A5 |
//! | `query_entries`, `create_entry` | [`crate::query`], [`crate::entries`] | A4 |
//! | `read_audit`, `disclosures_summary` | [`crate::audit`], [`crate::disclosures`] | A6 |
//! | `set_directive` | [`crate::directives`] | A7 |
//!
//! No method delegates to [`StubHcp`](crate::StubHcp) any more; the stub's
//! fixtures stay the clients' fakes and serve tests.

use async_trait::async_trait;

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::error::HcpError;
use crate::model::{HoldKey, NoticeId};
use crate::provider::{
    ConsentDecision, EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider, NoticeAnswer,
    RevokeOutcome,
};
use crate::wire::{
    audit_read, directives_set, disclosures_summary, entries_create, entries_query, grants_revoke,
};

/// The VTA's HCP provider: one task module per method group.
#[derive(Debug, Default, Clone, Copy)]
pub struct VtaHcp;

#[async_trait]
impl HcpProvider for VtaHcp {
    async fn request_grant(
        &self,
        ctx: &HcpCtx<'_>,
        request: GrantRequest<'_>,
    ) -> Result<GrantRequestOutcome, HcpError> {
        crate::request::request_grant(ctx, request).await
    }

    async fn record_decision(
        &self,
        ctx: &HcpCtx<'_>,
        hold: &HoldKey,
        decision: ConsentDecision,
    ) -> Result<(), HcpError> {
        crate::request::record_decision(ctx, hold, decision).await
    }

    async fn query_entries(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_query::Payload,
    ) -> Result<entries_query::Response, HcpError> {
        crate::query::query(ctx, grant, payload).await
    }

    async fn create_entry(
        &self,
        ctx: &HcpCtx<'_>,
        author: EntryAuthor,
        payload: entries_create::Payload,
    ) -> Result<entries_create::Response, HcpError> {
        crate::entries::create(ctx, author, payload).await
    }

    async fn revoke_grant(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &grants_revoke::Payload,
    ) -> Result<RevokeOutcome, HcpError> {
        crate::revoke::revoke_grant(ctx, by, payload).await
    }

    async fn notice_answered(
        &self,
        ctx: &HcpCtx<'_>,
        notice: &NoticeId,
        answer: NoticeAnswer,
    ) -> Result<(), HcpError> {
        crate::notify::notice_answered(ctx, notice, answer).await
    }

    async fn read_audit(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &audit_read::Payload,
    ) -> Result<audit_read::Response, HcpError> {
        crate::audit::read(ctx, by, payload).await
    }

    async fn disclosures_summary(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &disclosures_summary::Payload,
    ) -> Result<disclosures_summary::Response, HcpError> {
        crate::disclosures::summary(ctx, by, payload).await
    }

    async fn set_directive(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &directives_set::Payload,
    ) -> Result<directives_set::Response, HcpError> {
        crate::directives::set(ctx, by, payload).await
    }
}
