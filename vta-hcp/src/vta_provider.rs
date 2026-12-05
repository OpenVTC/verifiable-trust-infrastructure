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
//! | `set_rule`, `list_rules`, `remove_rule` | `rules` |
//! | `set_directive` | [`crate::directives`] | A7 |
//! | `get_entry`, `revise_entry`, `withdraw_entry` | [`crate::entry_ops`] | H1 |
//! | `get_entry_managed`, `revise_entry_managed`, `withdraw_entry_managed` | [`crate::entry_ops`] | H0 (management tokens) |
//! | `read_own_grant`, `relinquish_grant` | [`crate::own_grant`] | H1 |
//! | `report_share` | [`crate::shares`] | H1 |
//! | `export` | [`crate::export`] | export, pulled forward from V2 |
//! | `import` | [`crate::import`] | import, pulled forward from V2 |
//! | `list_grants`, `list_own_grant` | [`crate::grant_list`] | grants/list, pulled forward from V2 |
//! | `list_directives`, `remove_directive` | [`crate::directives`] | directives/{list,remove}, pulled forward from V2 |
//!
//! No method delegates to [`StubHcp`](crate::StubHcp) any more; the stub's
//! fixtures stay the clients' fakes and serve tests.

use async_trait::async_trait;

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::error::HcpError;
use crate::import::ImportOutcome;
use crate::model::{HoldKey, NoticeId};
use crate::provider::{
    ConsentDecision, ElectedGrant, EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider,
    NoticeAnswer, RevokeOutcome,
};
use crate::rules::RuleSetOutcome;
use crate::wire::{
    audit_read, directives_list, directives_remove, directives_set, disclosures_summary,
    entries_confirm, entries_create, entries_create_0_2, entries_get, entries_get_0_3,
    entries_hard_delete, entries_query, entries_restrict_purposes, entries_revise,
    entries_revise_0_2, entries_revise_0_3, entries_set_categories, entries_withdraw,
    entries_withdraw_0_2, entries_withdraw_0_3, export, grants_elect, grants_list, grants_read_own,
    grants_relinquish, grants_renew, grants_revoke, import, rules_list, rules_remove, rules_set,
    shares_report,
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

    #[allow(deprecated)] // the superseded version, still served beside its successor.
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

    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn get_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_get::Payload,
    ) -> Result<entries_get::Response, HcpError> {
        crate::entry_ops::get(ctx, grant, payload).await
    }

    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn revise_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_revise::Payload,
    ) -> Result<entries_revise::Response, HcpError> {
        crate::entry_ops::revise(ctx, grant, payload).await
    }

    #[allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).
    async fn withdraw_entry(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_withdraw::Payload,
    ) -> Result<entries_withdraw::Response, HcpError> {
        crate::entry_ops::withdraw(ctx, grant, payload).await
    }

    async fn get_entry_managed(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_get_0_3::Payload,
    ) -> Result<entries_get_0_3::Response, HcpError> {
        crate::entry_ops::get_managed(ctx, by, payload).await
    }

    #[allow(deprecated)] // the superseded version, still served beside its successor.
    async fn revise_entry_managed(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_revise_0_2::Payload,
    ) -> Result<entries_revise_0_2::Response, HcpError> {
        crate::entry_ops::revise_managed(ctx, by, payload).await
    }

    #[allow(deprecated)] // the superseded version, still served beside its successor.
    async fn withdraw_entry_managed(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_withdraw_0_2::Payload,
    ) -> Result<entries_withdraw_0_2::Response, HcpError> {
        crate::entry_ops::withdraw_managed(ctx, by, payload).await
    }

    async fn create_entry_0_2(
        &self,
        ctx: &HcpCtx<'_>,
        author: EntryAuthor,
        payload: entries_create_0_2::Payload,
    ) -> Result<entries_create_0_2::Response, HcpError> {
        crate::entries::create_0_2(ctx, author, payload).await
    }

    async fn revise_entry_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_revise_0_3::Payload,
    ) -> Result<entries_revise_0_3::Response, HcpError> {
        crate::entry_ops::revise_0_3(ctx, grant, payload).await
    }

    async fn withdraw_entry_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &entries_withdraw_0_3::Payload,
    ) -> Result<entries_withdraw_0_3::Response, HcpError> {
        crate::entry_ops::withdraw_0_3(ctx, grant, payload).await
    }

    async fn revise_entry_managed_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_revise_0_3::Payload,
    ) -> Result<entries_revise_0_3::Response, HcpError> {
        crate::entry_ops::revise_managed_0_3(ctx, by, payload).await
    }

    async fn withdraw_entry_managed_0_3(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_withdraw_0_3::Payload,
    ) -> Result<entries_withdraw_0_3::Response, HcpError> {
        crate::entry_ops::withdraw_managed_0_3(ctx, by, payload).await
    }

    async fn read_own_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
    ) -> Result<grants_read_own::Response, HcpError> {
        crate::own_grant::read_own(ctx, grant).await
    }

    async fn relinquish_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &grants_relinquish::Payload,
    ) -> Result<grants_relinquish::Response, HcpError> {
        crate::own_grant::relinquish(ctx, grant, payload).await
    }

    async fn elect_grant(
        &self,
        ctx: &HcpCtx<'_>,
        authority: &ManagementAuthority,
        payload: &grants_elect::Payload,
    ) -> Result<ElectedGrant, HcpError> {
        crate::request::elect(ctx, authority, payload).await
    }

    async fn renew_grant(
        &self,
        ctx: &HcpCtx<'_>,
        payload: &grants_renew::Payload,
    ) -> Result<grants_renew::Response, HcpError> {
        crate::renew::renew(ctx, payload).await
    }

    async fn report_share(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &shares_report::Payload,
    ) -> Result<shares_report::Response, HcpError> {
        crate::shares::report(ctx, grant, payload).await
    }

    async fn export(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &export::Payload,
    ) -> Result<export::Response, HcpError> {
        crate::export::export(ctx, by, payload).await
    }

    #[allow(deprecated)] // the superseded version, still served beside its successor.
    async fn import(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &import::Payload,
        received: &serde_json::Value,
    ) -> Result<ImportOutcome, HcpError> {
        crate::import::import(ctx, by, payload, received).await
    }

    async fn hard_delete_entry(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_hard_delete::Payload,
    ) -> Result<entries_hard_delete::Response, HcpError> {
        crate::entry_governance::hard_delete(ctx, by, payload).await
    }

    async fn confirm_entry(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_confirm::Payload,
    ) -> Result<entries_confirm::Response, HcpError> {
        crate::entry_governance::confirm(ctx, by, payload).await
    }

    async fn set_entry_categories(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_set_categories::Payload,
    ) -> Result<entries_set_categories::Response, HcpError> {
        crate::entry_governance::set_categories(ctx, by, payload).await
    }

    async fn restrict_entry_purposes(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &entries_restrict_purposes::Payload,
    ) -> Result<entries_restrict_purposes::Response, HcpError> {
        crate::entry_governance::restrict_purposes(ctx, by, payload).await
    }

    async fn list_grants(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &grants_list::Payload,
    ) -> Result<grants_list::Response, HcpError> {
        crate::grant_list::list(ctx, by, payload).await
    }

    async fn list_own_grant(
        &self,
        ctx: &HcpCtx<'_>,
        grant: &VerifiedGrant,
        payload: &grants_list::Payload,
    ) -> Result<grants_list::Response, HcpError> {
        crate::grant_list::list_own(ctx, grant, payload).await
    }

    async fn list_directives(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &directives_list::Payload,
    ) -> Result<directives_list::Response, HcpError> {
        crate::directives::list(ctx, by, payload).await
    }

    async fn remove_directive(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &directives_remove::Payload,
    ) -> Result<directives_remove::Response, HcpError> {
        crate::directives::remove(ctx, by, payload).await
    }

    async fn set_rule(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &rules_set::Payload,
    ) -> Result<RuleSetOutcome, HcpError> {
        crate::rules::set(ctx, by, payload).await
    }

    async fn list_rules(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &rules_list::Payload,
    ) -> Result<rules_list::Response, HcpError> {
        crate::rules::list(ctx, by, payload).await
    }

    async fn remove_rule(
        &self,
        ctx: &HcpCtx<'_>,
        by: &ManagementAuthority,
        payload: &rules_remove::Payload,
    ) -> Result<rules_remove::Response, HcpError> {
        crate::rules::remove(ctx, by, payload).await
    }
}
