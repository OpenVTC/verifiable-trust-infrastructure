//! `hcp/grants/renew` (C9; the suite's `hcp/grants/renew` 0.1): a Context
//! Client asks for a new access token under a grant it holds, naming the
//! grant. The request's proof under the client's own key is the renewal
//! credential, in place of HCP's refresh token (HCP 13.4, 13.6).
//!
//! Requirements:
//!
//! - Authorization: the proven `issuer` must be the grant's client. An unknown
//!   `grantId` and another client's grant get the one `permissionDenied`, so a
//!   client learns nothing of another's grants; only then is the client told
//!   why its own grant cannot be renewed.
//! - "When a grant can be renewed", in order: revoked or relinquished
//!   (`grantRevoked`), a temporary grant past `expiresAt` (`grantExpired`), a
//!   persistent grant whose last token is older than the renewal horizon
//!   (`renewalLapsed`; the grant is not revoked by it).
//! - The token: a temporary grant's ends with the grant (decision 21); a
//!   persistent grant's 24 hours after minting (HCP 13.4), where
//!   `check::token_ends_at` ends it too. `renewableUntil` is the temporary
//!   grant's `expiresAt`, or this renewal plus the horizon.
//! - "Repeated requests": safe to repeat, and a re-delivered document is
//!   answered with a new token (the spine's `reissued_on_redelivery`); no
//!   answer depends on an earlier renewal.
//! - No HCP 8.1 event: HCP lists none for a token. The time of the last
//!   renewal is kept beside the grant (`HcpStores::record_renewal`) and backed
//!   up with it, so a restore does not lapse a grant in use.

use chrono::{DateTime, Duration, Utc};

use crate::ctx::HcpCtx;
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, HcpEvent, HcpEventKind};
use crate::model::{GrantId, GrantRecord};
use crate::wire::{grants_renew, grants_request};

fn chrono_of(d: std::time::Duration) -> Duration {
    Duration::from_std(d).unwrap_or(Duration::MAX)
}

fn at(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// When the last token under `record` was issued: its latest renewal, else
/// the grant's first response.
async fn last_issued(ctx: &HcpCtx<'_>, record: &GrantRecord) -> Result<DateTime<Utc>, HcpError> {
    let renewed = ctx.stores().last_renewed(&record.grant_id()).await?;
    Ok(renewed.map_or(record.first_response_at, |r| {
        r.max(record.first_response_at)
    }))
}

/// [`HcpProvider::renew_grant`](crate::HcpProvider::renew_grant) (C9).
pub async fn renew(
    ctx: &HcpCtx<'_>,
    payload: &grants_renew::Payload,
) -> Result<grants_renew::Response, HcpError> {
    let origin = ctx.origin();
    let Some(issuer) = origin.proven_issuer() else {
        return Err(HcpError::ProofRequired);
    };
    let stores = ctx.stores();
    let grant_id = GrantId::new(payload.grant_id.to_string());

    // Authorization: the grant is the proven issuer's own, else the one
    // `permissionDenied` whatever the reason.
    let record = match stores.grant(&grant_id).await? {
        Some(r) if r.client == *issuer => r,
        _ => {
            let err = HcpError::NotPermitted(NotPermittedCause::UnknownGrant);
            events::record_best_effort(
                ctx,
                &HcpEvent::denied(HcpEventKind::GrantIssued, &err).with_client(issuer),
            )
            .await;
            return Err(err);
        }
    };

    let now = ctx.now();
    // 1. Not revoked (HCP 6.2.2): a tombstone, or a grant stored as no longer
    //    active.
    if stores.tombstone(&grant_id).await?.is_some()
        || record.grant.status != grants_request::GrantStatus::Active
    {
        return Err(HcpError::GrantRevoked);
    }
    // 2. Not expired (HCP 6.1.4).
    let renewable_until = match record.expires_at() {
        Some(expires) if now >= expires => return Err(HcpError::GrantExpired),
        Some(expires) => expires,
        // 3. The renewal horizon has not passed (HCP 13.4).
        None => {
            let horizon = chrono_of(ctx.policy().renewal_horizon());
            if now >= last_issued(ctx, &record).await? + horizon {
                return Err(HcpError::RenewalLapsed);
            }
            crate::request::whole_seconds(now) + horizon
        }
    };

    // The renewal is recorded before the token exists (a failure after it
    // leaves only a later horizon, never a token the horizon does not count).
    if record.expires_at().is_none() {
        stores.record_renewal(&grant_id, now).await?;
    }
    let issued = crate::request::mint(ctx, &record).await?;
    serde_json::from_value(serde_json::json!({
        "accessToken": issued.token.expose(),
        "tokenExpiresAt": at(issued.token_expires_at),
        "renewableUntil": at(renewable_until),
    }))
    .map_err(|e| HcpError::Internal(format!("renew response: {e}")))
}
