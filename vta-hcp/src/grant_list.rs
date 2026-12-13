//! `hcp/grants/list` (HCP 9.4.6; the suite's `hcp/grants/list` 0.1), pulled
//! forward from V2: the Management Client lists the person's grants, and a
//! Context Client presenting its own token is listed its own grant.
//!
//! Requirements:
//!
//! - HCP 6.1.5, 6.1.9, 9.4.6: listing grants is a governance operation, the
//!   Management Client's for the Context Subject. It is listed every grant,
//!   with the `status` asked for, `active` when none is asked. Delegates
//!   (HCP 17.4) are not served, so every grant is the person's own.
//! - The suite's question 19: a Context Client presenting its own token is
//!   answered with a `grants` list holding only the grant that token was
//!   issued under, where it has the `status` asked for, and otherwise an empty
//!   list; never `nextCursor`. `authorizingPrincipal.delegation` is withheld
//!   from it (HCP 17.4). The token is checked first (the spine's
//!   [`crate::check::Demand::grant_only`]), so only an active grant reaches
//!   here, and a list for `revoked` or `expired` is empty.
//! - HCP 6.1.5: a grant issued to one client is never disclosed to another.
//! - Each grant's `status` is its status now — `revoked` once tombstoned,
//!   `expired` once past `expiresAt`, else `active` — not the `active` it was
//!   issued with.
//! - HCP 9.5, the suite's question 3: `cursor` and `limit` (1–1000, default
//!   [`crate::audit::DEFAULT_PAGE`]); a page also stops short of the
//!   response's size bound and continues with `nextCursor`, absent once the
//!   set is exhausted, opaque, kept 15 minutes ([`crate::cursor`]), and bound
//!   to the `status` it was issued for; a grant is never dropped to fit.
//! - HCP 6.1.5 ("No audit event"): reading a grant list appends no event.
//! - A grant's `onwardSharing.notTo` is kept current with the standing rules
//!   (HCP 6.3, [`crate::rules::with_current_not_to`]), never stored.

use serde_json::{Value, json};

use crate::audit::{PAGE_BYTES, page_size};
use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::cursor::{self, Pager};
use crate::error::HcpError;
use crate::model::GrantRecord;
use crate::wire::{grants_list, grants_request};

/// The `status` a list asks for: the payload's, or `active` (HCP 9.4.6).
fn asked_status(payload: &grants_list::Payload) -> Result<String, HcpError> {
    match &payload.status {
        None => Ok("active".to_owned()),
        Some(s) => match serde_json::to_value(s) {
            Ok(Value::String(s)) => Ok(s),
            _ => Err(HcpError::Internal("grant list status".to_owned())),
        },
    }
}

/// `record`'s status now: `revoked` once tombstoned (or stored as anything
/// but active), `expired` once past its `expiresAt`, else `active`.
async fn status_now(ctx: &HcpCtx<'_>, record: &GrantRecord) -> Result<&'static str, HcpError> {
    if ctx.stores().tombstone(&record.grant_id()).await?.is_some()
        || record.grant.status != grants_request::GrantStatus::Active
    {
        return Ok("revoked");
    }
    if record.expires_at().is_some_and(|e| ctx.now() >= e) {
        return Ok("expired");
    }
    Ok("active")
}

/// `record` as a list carries it: the grant as issued, naming the request it
/// was approved from ([`GrantRecord::wire_grant`]), its `status` now.
fn grant_json(
    record: &GrantRecord,
    status: &str,
    rules: &[crate::model::RuleRecord],
) -> Result<Value, HcpError> {
    let mut grant = record
        .wire_grant()
        .map_err(|e| HcpError::Internal(format!("stored grant: {e}")))?;
    grant["status"] = json!(status);
    crate::rules::with_current_not_to(&mut grant, rules);
    Ok(grant)
}

/// The position a page continues after: the grant's `issuedAt` and id, in the
/// list's order (newest first, then by id).
fn position(record: &GrantRecord) -> String {
    format!(
        "{}\u{0}{}",
        chrono::DateTime::<chrono::Utc>::from(record.grant.issued_at.0.system_time())
            .timestamp_nanos_opt()
            .unwrap_or(i64::MAX),
        record.grant_id().as_str()
    )
}

/// Whether `record` sorts after `after` (a [`position`]) in the list's order.
fn after_position(record: &GrantRecord, after: &str) -> bool {
    let Some((at, id)) = after.split_once('\u{0}') else {
        return false;
    };
    let Ok(at) = at.parse::<i64>() else {
        return false;
    };
    let mine = chrono::DateTime::<chrono::Utc>::from(record.grant.issued_at.0.system_time())
        .timestamp_nanos_opt()
        .unwrap_or(i64::MAX);
    // Newest first: a later grant sorts earlier.
    mine < at || (mine == at && record.grant_id().as_str() > id)
}

fn sorted(mut grants: Vec<GrantRecord>) -> Vec<GrantRecord> {
    // By instant, as `position` pages them: the received text may carry any
    // offset, and two spellings of one instant are one position.
    grants.sort_by(|a, b| {
        b.grant
            .issued_at
            .0
            .system_time()
            .cmp(&a.grant.issued_at.0.system_time())
            .then_with(|| a.grant_id().as_str().cmp(b.grant_id().as_str()))
    });
    grants
}

fn response(value: Value) -> Result<grants_list::Response, HcpError> {
    serde_json::from_value(value).map_err(|e| HcpError::Internal(format!("grant list: {e}")))
}

/// [`HcpProvider::list_grants`](crate::HcpProvider::list_grants): the
/// Management Client's list.
pub async fn list(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &grants_list::Payload,
) -> Result<grants_list::Response, HcpError> {
    let status = asked_status(payload)?;
    let after = match &payload.cursor {
        Some(c) => Some(cursor::resume(ctx, by, Pager::Grants, &status, c.as_str()).await?),
        None => None,
    };
    let size = page_size(payload.limit);
    let rules = ctx.stores().all_rules().await?;
    let mut grants = Vec::new();
    let mut bytes = 0usize;
    let mut last: Option<String> = None;
    let mut more = false;
    for record in sorted(ctx.stores().grants().await?) {
        if after
            .as_deref()
            .is_some_and(|a| !after_position(&record, a))
        {
            continue;
        }
        if status_now(ctx, &record).await? != status {
            continue;
        }
        if grants.len() >= size {
            more = true;
            break;
        }
        let g = grant_json(&record, &status, &rules)?;
        let n = g.to_string().len() + 1;
        if !grants.is_empty() && bytes + n > PAGE_BYTES {
            more = true;
            break;
        }
        bytes += n;
        grants.push(g);
        last = Some(position(&record));
    }
    let mut out = json!({ "grants": grants });
    if more && let Some(at) = last {
        let token = cursor::issue(ctx, by, Pager::Grants, &status, at).await?;
        out["nextCursor"] = json!(token);
    }
    response(out)
}

/// [`HcpProvider::list_own_grant`](crate::HcpProvider::list_own_grant): a
/// Context Client's list, its own grant alone (the suite's question 19).
pub async fn list_own(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &grants_list::Payload,
) -> Result<grants_list::Response, HcpError> {
    let status = asked_status(payload)?;
    let record = grant.record();
    let now = status_now(ctx, record).await?;
    if now != status {
        return response(json!({ "grants": [] }));
    }
    let rules = ctx.stores().all_rules().await?;
    let mut g = grant_json(record, now, &rules)?;
    // Withheld from a Context Client reading its own grant (HCP 17.4).
    if let Some(principal) = g
        .get_mut("authorizingPrincipal")
        .and_then(Value::as_object_mut)
    {
        principal.remove("delegation");
    }
    response(json!({ "grants": [g] }))
}
