//! `hcp/disclosures/summary` (task A6; hcp.md §7, §8; the suite's
//! `hcp/disclosures/summary` 0.1).
//!
//! Requirements:
//!
//! - HCP 8.6, 6.1.9: answered only to the Management Client acting for the
//!   person (a [`ManagementAuthority`]; the spine refuses everyone else, a
//!   Context Client included, before this module runs).
//! - HCP 8.6, "Computed from the log": one `ClientSummary` per client that
//!   received context within the filters, computed from the `context.read`
//!   events of `hcp_audit_index` (the projection of the chain) and nothing
//!   else: `grants` (each with its status from the stores: `revoked` for a
//!   tombstone, `expired` past `expiresAt`, else `active`), `categories` and
//!   `purposes` disclosed, `entries` (distinct entry ids), `retrievals`,
//!   `firstAt`/`lastAt`, and `usableUntil`, the latest `useUntil` disclosed
//!   or, where the client's last revocation notice was delivered, the time of
//!   delivery if earlier (HCP 6.2.4).
//! - HCP 6.2.4, question 59: `notification` is the state of the client's
//!   most recent notice ([`NoticeRecord::state`]): `delivered`, `abandoned`,
//!   and `none` for a notice still being retried as for no notice at all.
//! - HCP 9.4.12, question 30: `client`, `category` and `from`/`to` (both
//!   inclusive, on each retrieval's time) narrow the disclosures each summary
//!   is computed from.
//! - HCP 9.5, question 3: clients in identifier order, `limit` (default
//!   [`crate::audit::DEFAULT_PAGE`]) and the response's size bound, with an
//!   opaque `nextCursor` present only while summaries remain.
//! - HCP 8.6: a summary appends no HCP event.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::audit::{PAGE_BYTES, latest, page_size};
use crate::ctx::{HcpCtx, ManagementAuthority, Vid};
use crate::cursor::{self, Pager};
use crate::entries::at;
use crate::error::HcpError;
use crate::events::{self, EventOutcome, HcpEventKind};
use crate::model::{GrantId, NoticeRecord, NoticeState};
use crate::wire::disclosures_summary;

/// What one client received, as it accumulates.
#[derive(Default)]
struct Tally {
    grants: BTreeSet<GrantId>,
    categories: BTreeSet<String>,
    purposes: BTreeSet<String>,
    entries: BTreeSet<String>,
    retrievals: u64,
    first_at: Option<DateTime<Utc>>,
    last_at: Option<DateTime<Utc>>,
    usable_until: Option<DateTime<Utc>>,
}

fn filters(payload: &disclosures_summary::Payload) -> String {
    json!({
        "client": payload.client.as_ref().map(|c| c.as_str()),
        "category": payload.category.as_ref().map(|c| c.as_str()),
        "from": payload.from.as_ref().map(|t| t.0.timestamp_micros()),
        "to": payload.to.as_ref().map(|t| t.0.timestamp_micros()),
    })
    .to_string()
}

/// The `notification` of a client's most recent notice (question 59).
fn notification(notice: Option<&NoticeRecord>) -> (&'static str, Option<DateTime<Utc>>) {
    match notice.map(|n| &n.state) {
        Some(NoticeState::Delivered { at }) => ("delivered", Some(*at)),
        Some(NoticeState::Abandoned { .. }) => ("abandoned", None),
        _ => ("none", None),
    }
}

/// Every client's tally from the `context.read` events within the filters.
async fn tallies(
    ctx: &HcpCtx<'_>,
    payload: &disclosures_summary::Payload,
) -> Result<BTreeMap<Vid, Tally>, HcpError> {
    let category = payload.category.as_ref().map(|c| c.as_str().to_owned());
    let mut by_client: BTreeMap<Vid, Tally> = BTreeMap::new();
    for row in events::index_rows(ctx.stores()).await? {
        let e = &row.event;
        if e.kind != HcpEventKind::ContextRead || e.outcome != EventOutcome::Success {
            continue;
        }
        let (Some(client), Some(at)) = (&e.client, e.at) else {
            continue;
        };
        if payload
            .client
            .as_ref()
            .is_some_and(|c| c.as_str() != client.as_str())
            || payload.from.as_ref().is_some_and(|f| at < f.0)
            || payload.to.as_ref().is_some_and(|t| at > t.0)
        {
            continue;
        }
        let disclosed: Vec<_> = e
            .disclosed
            .iter()
            .filter(|d| {
                category
                    .as_ref()
                    .is_none_or(|c| d.categories.iter().any(|x| x == c))
            })
            .collect();
        if category.is_some() && disclosed.is_empty() {
            continue;
        }
        let t = by_client.entry(client.clone()).or_default();
        t.retrievals += 1;
        if let Some(g) = &e.grant_id {
            t.grants.insert(g.clone());
        }
        if let Some(p) = &e.purpose {
            t.purposes.insert(p.clone());
        }
        for d in disclosed {
            t.entries.insert(d.entry_id.to_string());
            t.usable_until = Some(latest(t.usable_until, d.use_until));
            for c in &d.categories {
                if category.as_ref().is_none_or(|f| f == c) {
                    t.categories.insert(c.clone());
                }
            }
        }
        t.first_at = Some(t.first_at.map_or(at, |f| f.min(at)));
        t.last_at = Some(latest(t.last_at, at));
    }
    // A client "has received context" when something was disclosed to it.
    by_client.retain(|_, t| !t.entries.is_empty());
    Ok(by_client)
}

/// One client's summary.
async fn summary_json(ctx: &HcpCtx<'_>, client: &Vid, t: &Tally) -> Result<Value, HcpError> {
    let stores = ctx.stores();
    let description = match stores.client(client).await? {
        Some(reg) => json!({ "id": client.as_str(), "name": reg.name, "operator": reg.operator }),
        None => json!({
            "id": client.as_str(),
            "name": client.as_str(),
            "operator": { "id": client.as_str(), "name": client.as_str() },
        }),
    };
    let mut grants = Vec::with_capacity(t.grants.len());
    for g in &t.grants {
        let status = if stores.tombstone(g).await?.is_some() {
            "revoked"
        } else if stores
            .grant(g)
            .await?
            .and_then(|r| r.expires_at())
            .is_some_and(|e| ctx.now() >= e)
        {
            "expired"
        } else {
            "active"
        };
        grants.push(json!({ "grantId": g.as_str(), "status": status }));
    }
    let last_notice = stores
        .notices()
        .await?
        .into_iter()
        .filter(|n| &n.client == client)
        .max_by_key(|n| n.first_attempt_at);
    let (notification, delivered_at) = notification(last_notice.as_ref());
    let usable_until = match (t.usable_until, delivered_at) {
        (Some(u), Some(d)) => Some(u.min(d)),
        (u, _) => u,
    };
    let first = t.first_at.unwrap_or_else(|| ctx.now());
    Ok(json!({
        "client": description,
        "grants": grants,
        "categories": t.categories,
        "purposes": t.purposes,
        "entries": t.entries.len(),
        "retrievals": t.retrievals,
        "firstAt": at(first),
        "lastAt": at(t.last_at.unwrap_or(first)),
        "usableUntil": usable_until.map(at),
        "notification": notification,
    }))
}

/// [`HcpProvider::disclosures_summary`](crate::HcpProvider::disclosures_summary)
/// (A6).
pub async fn summary(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &disclosures_summary::Payload,
) -> Result<disclosures_summary::Response, HcpError> {
    let filters = filters(payload);
    let after = match &payload.cursor {
        Some(c) => Some(cursor::resume(ctx, by, Pager::Summary, &filters, c.as_str()).await?),
        None => None,
    };
    let size = page_size(payload.limit);
    let mut clients = Vec::new();
    let mut bytes = 0usize;
    let mut last: Option<String> = None;
    let mut more = false;
    for (client, tally) in tallies(ctx, payload).await? {
        if after
            .as_ref()
            .is_some_and(|a| client.as_str() <= a.as_str())
        {
            continue;
        }
        if clients.len() >= size {
            more = true;
            break;
        }
        let s = summary_json(ctx, &client, &tally).await?;
        let n = s.to_string().len() + 1;
        if !clients.is_empty() && bytes + n > PAGE_BYTES {
            more = true;
            break;
        }
        bytes += n;
        clients.push(s);
        last = Some(client.to_string());
    }
    let mut response = json!({ "clients": clients });
    if more && let Some(position) = last {
        let token = cursor::issue(ctx, by, Pager::Summary, &filters, position).await?;
        response["nextCursor"] = json!(token);
    }
    serde_json::from_value(response)
        .map_err(|e| HcpError::Internal(format!("disclosure summary: {e}")))
}
