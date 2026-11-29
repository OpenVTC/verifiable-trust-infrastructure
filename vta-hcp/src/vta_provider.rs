//! [`VtaHcp`]: the real [`HcpProvider`], one task module per method group.
//!
//! Requirements: as each task module states (HCP 6.1 in [`crate::request`],
//! 6.2 in [`crate::revoke`] and [`crate::notify`]); the stub's for A4 and A6
//! until they land.
//!
//! Each method calls the leaf module that implements its task (hcp.md §3;
//! hcp-tasks.md):
//!
//! | Methods | Module | Task |
//! |---|---|---|
//! | `request_grant`, `record_decision` | [`crate::request`] | A3 |
//! | `revoke_grant`, `notice_answered` | [`crate::revoke`], [`crate::notify`] | A5 |
//! | `query_entries`, `create_entry` | [`StubHcp`] until A4 | A4 |
//! | `read_audit`, `disclosures_summary` | [`StubHcp`] until A6 | A6 |
//!
//! A task still on the stub keeps the stub's behaviour exactly, so a module
//! drops in by replacing one delegation here and nothing else; the stub's
//! fixtures stay the clients' fakes.

use async_trait::async_trait;

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::error::HcpError;
use crate::model::{HoldKey, NoticeId};
use crate::provider::{
    ConsentDecision, EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider, NoticeAnswer,
    RevokeOutcome,
};
use crate::stub::StubHcp;
use crate::wire::{audit_read, disclosures_summary, entries_create, entries_query, grants_revoke};

/// The VTA's HCP provider: the task modules that have landed, and [`StubHcp`]
/// for the ones that have not.
#[derive(Debug, Default, Clone, Copy)]
pub struct VtaHcp {
    stub: StubHcp,
}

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

    // A4 replaces this delegation with `entries::query`.
    async fn query_entries(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_query::Payload,
    ) -> Result<entries_query::Response, HcpError> {
        self.stub.query_entries(ctx, grant, payload).await
    }

    // A4 replaces this delegation with `entries::create`.
    async fn create_entry(
        &self,
        ctx: &HcpCtx<'_>,
        author: EntryAuthor,
        payload: entries_create::Payload,
    ) -> Result<entries_create::Response, HcpError> {
        self.stub.create_entry(ctx, author, payload).await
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

    // A6 replaces this delegation with `audit::read`.
    async fn read_audit(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &audit_read::Payload,
    ) -> Result<audit_read::Response, HcpError> {
        self.stub.read_audit(ctx, by, payload).await
    }

    // A6 replaces this delegation with `disclosures::summary`.
    async fn disclosures_summary(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &disclosures_summary::Payload,
    ) -> Result<disclosures_summary::Response, HcpError> {
        self.stub.disclosures_summary(ctx, by, payload).await
    }
}
