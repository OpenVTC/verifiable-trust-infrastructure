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
    if payload.access_token.is_some() && !by.by_management_token() {
        return refuse(ctx, &grant_id, NotPermittedCause::ContextClientOnGovernance).await;
    }
    let Some(grant) = stores.grant(&grant_id).await? else {
        return refuse(ctx, &grant_id, NotPermittedCause::UnknownGrant).await;
    };
    end_grant(ctx, &grant, by.admin()).await
}

/// End `grant`, revoked by `revoked_by`: the one path every revocation takes
/// once its authority is settled. Tombstone first (HCP 6.2.2), the
/// `grant.revoked` event best effort after it (HCP 6.2.1, 6.2.3), then the
/// notice the client may be owed; an expired or already revoked grant is
/// unchanged, with no event and no notice (question 15).
async fn end_grant(
    ctx: &HcpCtx<'_>,
    grant: &GrantRecord,
    revoked_by: &crate::Vid,
) -> Result<RevokeOutcome, HcpError> {
    let grant_id = grant.grant_id();
    let stores = ctx.stores();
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
            revoked_by: revoked_by.clone(),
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
    let notice = match crate::notify::plan_notice(ctx, grant).await {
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

/// Who a provider's own revocation names as revoking where no provider DID is
/// configured ([`revoke_unused_push`]).
pub const PROVIDER_REVOKER: &str = "urn:openvtc:hcp:provider";

/// The provider revokes a grant its client's site refused as pushed
/// (`hcp/grants/issued:unknownRequest`: "The provider stops pushing and SHOULD
/// revoke the grant, since no client is using it"), through the one
/// revocation path ([`end_grant`]): tombstone, `grant.revoked` (its actor the
/// provider, so `hcp/audit/read` names the `hcp-provider` as initiator) and
/// any notice owed.
///
/// `ctx`'s origin must be the provider itself (its proven issuer the VTA's
/// DID). Only `client`'s own grant is revoked, so a VID cannot end another
/// client's grant by refusing a push it never received; and a grant its
/// client has already used under its own token (a successful `context.*`
/// event) is left alone, since the refusal then cannot mean it is unused.
/// `Ok(None)` where nothing was revoked for either reason, or the grant is
/// unknown.
pub async fn revoke_unused_push(
    ctx: &HcpCtx<'_>,
    grant_id: &GrantId,
    client: &crate::Vid,
) -> Result<Option<RevokeOutcome>, HcpError> {
    let Some(grant) = ctx.stores().grant(grant_id).await? else {
        return Ok(None);
    };
    if &grant.client != client {
        return Ok(None);
    }
    let used = events::index_rows(ctx.stores()).await?.iter().any(|r| {
        let e = &r.event;
        e.outcome == EventOutcome::Success
            && e.grant_id.as_ref() == Some(grant_id)
            && e.client.as_ref() == Some(client)
            && matches!(
                e.kind,
                HcpEventKind::ContextRead
                    | HcpEventKind::ContextCreated
                    | HcpEventKind::ContextRevised
                    | HcpEventKind::ContextWithdrawn
                    | HcpEventKind::ContextShared
            )
    });
    if used {
        return Ok(None);
    }
    let revoker = crate::Vid::new(
        ctx.policy()
            .provider_id
            .clone()
            .unwrap_or_else(|| PROVIDER_REVOKER.to_owned()),
    );
    end_grant(ctx, &grant, &revoker).await.map(Some)
}

/// Who a restore's tombstones name as revoking ([`end_restored_grants`]): no
/// person revoked them, so no admin DID.
pub const RESTORE_REVOKER: &str = "urn:openvtc:hcp:restore";

/// End every grant a restore brought back live (hcp.md §10): tombstone each
/// grant that is neither tombstoned nor past its `expiresAt` at `now`, naming
/// [`RESTORE_REVOKER`]. Returns how many it ended.
///
/// A backup is a snapshot: a grant the person revoked **after** it was taken
/// comes back with no tombstone. Token hashes and holds are never restored, so
/// no restored grant could be used anyway; ending them all makes that state
/// explicit (the summary and every read see the grant ended, not active), and
/// it is what makes a revocation survive the restore of any older backup. The
/// client asks again, and the person decides again.
///
/// Idempotent (a tombstone is written only where none is), so a restore that
/// dies part-way re-runs it. Sends no notice: this is not a person's
/// revocation. It records no event either, because it runs before the VTA has
/// an audit sink (the trail is part of what the restore replaced); the first
/// boot with one records a `grant.revoked` for each grant it ended
/// ([`record_restore_revocations`]).
pub async fn end_restored_grants(
    stores: &crate::HcpStores,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<usize, HcpError> {
    let mut ended = 0;
    for grant in stores.grants().await? {
        if grant.expires_at().is_some_and(|e| now >= e) {
            continue;
        }
        if stores
            .insert_tombstone(&Tombstone {
                grant_id: grant.grant_id(),
                revoked_at: now,
                revoked_by: crate::Vid::new(RESTORE_REVOKER),
            })
            .await?
        {
            ended += 1;
        }
    }
    Ok(ended)
}

/// Record one `grant.revoked` for every grant a restore ended
/// ([`end_restored_grants`]) that has none yet, so `hcp/audit/read` and
/// `hcp/disclosures/summary` show the client disconnected (hcp.md §10). Returns
/// how many it recorded.
///
/// Run on every boot that has an audit sink, after the restore's own data is in
/// place: a grant whose tombstone names [`RESTORE_REVOKER`] and whose
/// `grant.revoked` is not yet in the index gets one, and a grant never gets a
/// second.
///
/// Through [`events::record`], not the best-effort door a person's revocation
/// uses (HCP 6.2.1, 6.2.3): the revocation took effect when the restore wrote
/// the tombstone, before any sink existed, so there is no act left for a failed
/// row to refuse — and `record` indexes a row only once the chain has it. The
/// first failure stops the pass with [`HcpError::AuditUnavailable`], and the
/// next boot records what is still missing. Sends no notice.
pub async fn record_restore_revocations(ctx: &HcpCtx<'_>) -> Result<usize, HcpError> {
    let stores = ctx.stores();
    let recorded: std::collections::HashSet<GrantId> = events::index_rows(stores)
        .await?
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::GrantRevoked && r.event.outcome == EventOutcome::Success
        })
        .filter_map(|r| r.event.grant_id)
        .collect();
    let mut n = 0;
    for grant in stores.grants().await? {
        let id = grant.grant_id();
        if recorded.contains(&id) {
            continue;
        }
        let Some(tomb) = stores.tombstone(&id).await? else {
            continue;
        };
        if tomb.revoked_by.as_str() != RESTORE_REVOKER {
            continue;
        }
        events::record(
            ctx,
            &HcpEvent::new(HcpEventKind::GrantRevoked, EventOutcome::Success)
                .with_grant(&id)
                .with_client(&grant.client),
        )
        .await?;
        n += 1;
    }
    Ok(n)
}
