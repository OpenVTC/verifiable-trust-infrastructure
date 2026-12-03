//! `hcp/grants/read-own` and `hcp/grants/relinquish` (task H1; the suite's
//! tasks of the same names, 0.1): a client reads, or gives up, the grant it
//! acts under.
//!
//! Requirements:
//!
//! - HCP 5.2.6, 6.1.5: the authority is the grant itself, evidenced by the
//!   token (the spine's [`crate::check::Demand::grant_only`]); a client reads
//!   its own grant and no other. The VTA issues no Management Client token
//!   (hcp.md §4.4), so every token here is a Context Client's.
//! - HCP 5.2.6, question 18: the answer carries the directives that apply to
//!   the grant, a list, empty when none applies ([`crate::directives::for_client`]
//!   over the grant's categories).
//! - HCP 5.2.7: a relinquishment names the grant its token was issued under;
//!   any other `grantId` is `permissionDenied`. It is a revocation: the grant
//!   ends at once (the tombstone, as `hcp/grants/revoke` writes it), one
//!   `grant.revoked` is recorded naming the client as initiator (the row's
//!   actor), best effort, never refused for its audit row (HCP 6.2.1), and no
//!   `hcp/grants/revoked` notice is sent to the client that relinquished.
//! - Neither appends an HCP 8.1 event for a read: HCP lists none.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::check::VerifiedGrant;
use crate::ctx::HcpCtx;
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{GrantId, Tombstone};
use crate::wire::{grants_read_own, grants_relinquish};

/// [`HcpProvider::read_own_grant`](crate::HcpProvider::read_own_grant) (H1).
pub async fn read_own(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
) -> Result<grants_read_own::Response, HcpError> {
    let record = grant.record();
    let categories: BTreeSet<String> = record
        .grant
        .access
        .iter()
        .flat_map(|d| d.categories.iter().map(|c| c.as_str().to_owned()))
        .collect();
    let directives = crate::directives::for_client(ctx, grant.client(), &categories).await?;
    let mut grant_json = record
        .wire_grant()
        .map_err(|e| HcpError::Internal(format!("stored grant: {e}")))?;
    // HCP 6.3: `notTo` kept current with the standing rules.
    crate::rules::with_current_not_to(&mut grant_json, &ctx.stores().all_rules().await?);
    let response: Value = json!({ "grant": grant_json, "directives": directives });
    serde_json::from_value(response)
        .map_err(|e| HcpError::Internal(format!("read-own response: {e}")))
}

/// [`HcpProvider::relinquish_grant`](crate::HcpProvider::relinquish_grant) (H1).
pub async fn relinquish(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &grants_relinquish::Payload,
) -> Result<grants_relinquish::Response, HcpError> {
    let named = GrantId::new(payload.grant_id.to_string());
    let own = grant.grant_id();
    if named != own {
        let err = HcpError::NotPermitted(NotPermittedCause::OtherGrant);
        events::record_best_effort(
            ctx,
            &HcpEvent::denied(HcpEventKind::GrantRevoked, &err)
                .with_grant(&own)
                .with_client(grant.client()),
        )
        .await;
        return Err(err);
    }
    // The tombstone first: the grant has ended from here on (HCP 6.2.2). A
    // concurrent relinquishment or revoke that wrote it first leaves its own
    // time standing, and this one records nothing more.
    let revoked_now = ctx
        .stores()
        .insert_tombstone(&Tombstone {
            grant_id: own.clone(),
            revoked_at: ctx.now(),
            revoked_by: grant.client().clone(),
        })
        .await?;
    if revoked_now {
        events::record_best_effort(
            ctx,
            &HcpEvent::new(HcpEventKind::GrantRevoked, EventOutcome::Success)
                .with_grant(&own)
                .with_client(grant.client())
                .relinquished(),
        )
        .await;
    }
    serde_json::from_value(json!({}))
        .map_err(|e| HcpError::Internal(format!("relinquish response: {e}")))
}
