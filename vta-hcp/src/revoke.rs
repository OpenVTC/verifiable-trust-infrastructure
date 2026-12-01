//! `hcp/grants/revoke` (task A5; hcp.md §8; the suite's `hcp/grants/revoke`
//! 0.1, "Repeated requests", and `hcp/grants/revoked`, "Delivery rules carried
//! from HCP").
//!
//! - **Immediate** (HCP 6.2.2): the tombstone is written first, and the
//!   per-request check refuses the grant's tokens from then on.
//! - **Never refused for want of an audit row** (HCP 6.2.1, 6.2.3): the
//!   `grant.revoked` event is recorded best-effort, after the tombstone, so
//!   exactly one is recorded however many revokes race.
//! - **Repeats** (question 15): revoking a revoked or expired grant succeeds,
//!   with no second event and no second notice; an unknown `grantId`, or a
//!   request carrying a Context Client's token, is `permissionDenied` with a
//!   row.
//! - **Who is told**: only a client holding entries disclosed under the grant
//!   ([`holds_disclosed_entries`]) and registered with a notice VID. The
//!   notice itself — its record and its schedule — is [`crate::notify`]'s.

use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{GrantId, GrantRecord, Tombstone};
use crate::provider::RevokeOutcome;
use crate::wire::grants_revoke;

/// Whether the grant's client holds an entry disclosed under it: a successful
/// `context.read` under the grant that disclosed at least one `ref`, or a
/// `context.created` or `context.revised` under it (each answers with the
/// entry it wrote).
/// Read from the HCP index, which holds what the chain holds (§7): a
/// disclosure is audited before it is made (VTI-AUD-003), so none is missed.
pub async fn holds_disclosed_entries(
    ctx: &HcpCtx<'_>,
    grant: &GrantRecord,
) -> Result<bool, HcpError> {
    let id = grant.grant_id();
    Ok(events::index_rows(ctx.stores()).await?.iter().any(|r| {
        let e = &r.event;
        e.outcome == EventOutcome::Success
            && e.grant_id.as_ref() == Some(&id)
            && e.client.as_ref() == Some(&grant.client)
            && match e.kind {
                HcpEventKind::ContextRead => !e.refs.is_empty(),
                HcpEventKind::ContextCreated | HcpEventKind::ContextRevised => true,
                _ => false,
            }
    }))
}

/// The latest `useUntil` among the copies disclosed to the grant's client
/// under it (HCP 6.2.4's `lastUseUntil`): every entry a successful
/// `context.read` under the grant disclosed, and every `context.created` under
/// it (a create answers with the entry it wrote, carrying a `useUntil`). `None`
/// when nothing was disclosed. Read from the HCP index, as
/// [`holds_disclosed_entries`] is.
pub async fn last_use_until(
    ctx: &HcpCtx<'_>,
    grant_id: &GrantId,
    client: &crate::Vid,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, HcpError> {
    Ok(events::index_rows(ctx.stores())
        .await?
        .iter()
        .filter(|r| {
            let e = &r.event;
            e.outcome == EventOutcome::Success
                && e.grant_id.as_ref() == Some(grant_id)
                && e.client.as_ref() == Some(client)
        })
        .flat_map(|r| {
            let e = &r.event;
            match e.kind {
                HcpEventKind::ContextRead => e
                    .disclosed
                    .iter()
                    .map(|d| d.use_until)
                    .chain(e.use_until)
                    .collect::<Vec<_>>(),
                HcpEventKind::ContextCreated | HcpEventKind::ContextRevised => {
                    e.use_until.into_iter().collect()
                }
                _ => Vec::new(),
            }
        })
        .max())
}

/// Refuse a revoke of `grant_id` for `cause`, recording the refusal best
/// effort (a refusal is never turned into another answer by the audit trail).
async fn refuse(
    ctx: &HcpCtx<'_>,
    grant_id: &GrantId,
    cause: NotPermittedCause,
) -> Result<RevokeOutcome, HcpError> {
    let err = HcpError::NotPermitted(cause);
    events::record_best_effort(
        ctx,
        &HcpEvent::denied(HcpEventKind::GrantRevoked, &err).with_grant(grant_id),
    )
    .await;
    Err(err)
}

/// [`HcpProvider::revoke_grant`](crate::HcpProvider::revoke_grant) (A5).
pub async fn revoke_grant(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &grants_revoke::Payload,
) -> Result<RevokeOutcome, HcpError> {
    let grant_id = GrantId::new(payload.grant_id.to_string());
    let stores = ctx.stores();
    if payload.access_token.is_some() {
        return refuse(ctx, &grant_id, NotPermittedCause::ContextClientOnGovernance).await;
    }
    let Some(grant) = stores.grant(&grant_id).await? else {
        return refuse(ctx, &grant_id, NotPermittedCause::UnknownGrant).await;
    };
    let unchanged = RevokeOutcome {
        revoked_now: false,
        notice: None,
    };
    // An expired grant has already ended: nothing to revoke, no event, no
    // notice (question 15).
    if grant.expires_at().is_some_and(|e| ctx.now() >= e) {
        return Ok(unchanged);
    }
    let revoked_now = stores
        .insert_tombstone(&Tombstone {
            grant_id: grant_id.clone(),
            revoked_at: ctx.now(),
            revoked_by: by.admin().clone(),
        })
        .await?;
    if !revoked_now {
        return Ok(unchanged);
    }
    events::record_best_effort(
        ctx,
        &HcpEvent::new(HcpEventKind::GrantRevoked, EventOutcome::Success)
            .with_grant(&grant_id)
            .with_client(&grant.client),
    )
    .await;
    // The notice is best effort too: a failure to schedule it never undoes or
    // refuses the revocation, which has taken effect.
    let notice = match crate::notify::plan_notice(ctx, &grant).await {
        Ok(plan) => plan,
        Err(e) => {
            tracing::warn!(grant = %grant_id, error = %e, "hcp revocation notice not scheduled");
            None
        }
    };
    Ok(RevokeOutcome {
        revoked_now: true,
        notice,
    })
}
