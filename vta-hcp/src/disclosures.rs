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
//!   `firstAt`/`lastAt`, and `usableUntil`.
//! - HCP 8.6, 6.2.4, 7.6: `usableUntil` is worked out per grant, since a
//!   delivered revocation notice ends the copies "disclosed under that grant"
//!   and no other: for each grant, the latest `useUntil` of the copies
//!   disclosed under it (each `context.read`'s entries, and the copy a
//!   client's own create or revise is answered with, as `lastUseUntil`
//!   counts them, [`crate::revoke::last_use_until`]), cut to the delivery of
//!   that grant's own latest notice where one was delivered. The client's
//!   `usableUntil` is the latest over its grants.
//! - A retrieval that disclosed nothing is not context received: it counts
//!   toward no member (#2897 item 7).
//! - HCP 6.2.4, question 59: `notification` is the state of the client's
//!   most recent notice ([`NoticeRecord::state`]): `delivered`, `abandoned`,
//!   and `none` for a notice still being retried as for no notice at all.
//! - HCP 9.4.12, question 30: `client`, `category` and `from`/`to` (both
//!   inclusive, on each retrieval's time) narrow the disclosures each summary
//!   is computed from.
//! - HCP 9.5, question 3: clients in identifier order, `limit` (default
//!   [`crate::audit::DEFAULT_PAGE`]) and the response's size bound, with an
//!   opaque `nextCursor` present only while summaries remain.
//! - 0.2, question 76: each `revoked` grant carries `notice`, its revocation
//!   notice's delivery ([`NoticeRecord::delivery`]): `pending`,
//!   `acknowledged`, `abandoned`, or `notOwed` where no notice was owed; the
//!   attempts signed, the latest one's time, and what the push engine learnt
//!   when it settled. The 0.1 handler drops it (the spine).
//! - HCP 8.6: a summary appends no HCP event.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
/// A document instant as this crate's chrono clock reads it.
fn to_chrono(t: &affinidi_time::Rfc3339Timestamp) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::<chrono::Utc>::from(t.system_time())
}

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
    /// The latest `useUntil` of the copies disclosed under each grant.
    usable_by_grant: BTreeMap<GrantId, DateTime<Utc>>,
}

/// Raise `grant`'s latest `useUntil` in `map` to `until`.
fn copy_until(map: &mut BTreeMap<GrantId, DateTime<Utc>>, grant: &GrantId, until: DateTime<Utc>) {
    let slot = map.entry(grant.clone()).or_insert(until);
    *slot = (*slot).max(until);
}

fn filters(payload: &disclosures_summary::Payload) -> String {
    json!({
        "client": payload.client.as_ref().map(|c| c.as_str()),
        "category": payload.category.as_ref().map(|c| c.as_str()),
        "from": payload.from.as_ref().map(|t| to_chrono(&t.0).timestamp_micros()),
        "to": payload.to.as_ref().map(|t| to_chrono(&t.0).timestamp_micros()),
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

/// A revoked grant's `notice` (0.2, "Notice delivery per grant"; question
/// 76), from the grant's notice record: `notOwed` where the revocation owed
/// none (the client held no entry disclosed under it, or registered no notice
/// VID), so no record was written.
fn notice_delivery(notice: Option<&NoticeRecord>) -> Value {
    let Some(n) = notice else {
        return json!({
            "status": "notOwed",
            "attempts": 0,
            "lastAttemptAt": null,
            "lastOutcome": "none",
        });
    };
    let (status, pending_attempts) = match &n.state {
        NoticeState::Pending { attempts } => ("pending", *attempts),
        NoticeState::Delivered { .. } => ("acknowledged", 0),
        NoticeState::Abandoned { .. } => ("abandoned", 0),
        // A state this build does not know is still owed as far as it can tell.
        #[allow(unreachable_patterns)]
        _ => ("pending", 0),
    };
    let attempts = n.delivery.attempts.max(pending_attempts).min(10_000);
    json!({
        "status": status,
        "attempts": attempts,
        "lastAttemptAt": n.delivery.last_attempt_at.map(at),
        "lastOutcome": n.delivery.last_outcome.map_or("none", |o| o.as_str()),
    })
}

/// Every client's tally from the `context.read` events within the filters.
async fn tallies(
    ctx: &HcpCtx<'_>,
    payload: &disclosures_summary::Payload,
) -> Result<BTreeMap<Vid, Tally>, HcpError> {
    let category = payload.category.as_ref().map(|c| c.as_str().to_owned());
    let mut by_client: BTreeMap<Vid, Tally> = BTreeMap::new();
    // The copies a client's own creates and revisions were answered with,
    // per client and grant, folded in once the reads are tallied.
    let mut written: BTreeMap<Vid, BTreeMap<GrantId, DateTime<Utc>>> = BTreeMap::new();
    for row in events::index_rows(ctx.stores()).await? {
        let e = &row.event;
        if e.outcome != EventOutcome::Success {
            continue;
        }
        let (Some(client), Some(at)) = (&e.client, e.at) else {
            continue;
        };
        if payload
            .client
            .as_ref()
            .is_some_and(|c| c.as_str() != client.as_str())
            || payload.from.as_ref().is_some_and(|f| at < to_chrono(&f.0))
            || payload.to.as_ref().is_some_and(|t| at > to_chrono(&t.0))
        {
            continue;
        }
        if matches!(
            e.kind,
            HcpEventKind::ContextCreated | HcpEventKind::ContextRevised
        ) {
            if let (Some(g), Some(until)) = (&e.grant_id, e.use_until)
                && category
                    .as_ref()
                    .is_none_or(|c| e.categories.iter().any(|x| x == c))
            {
                copy_until(written.entry(client.clone()).or_default(), g, until);
            }
            continue;
        }
        if e.kind != HcpEventKind::ContextRead {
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
        if disclosed.is_empty() {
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
            if let Some(g) = &e.grant_id {
                copy_until(&mut t.usable_by_grant, g, d.use_until);
            }
            for c in &d.categories {
                if category.as_ref().is_none_or(|f| f == c) {
                    t.categories.insert(c.clone());
                }
            }
        }
        t.first_at = Some(t.first_at.map_or(at, |f| f.min(at)));
        t.last_at = Some(latest(t.last_at, at));
    }
    // A client "has received context" when a retrieval disclosed something
    // to it; its own writes' copies count toward `usableUntil` only then.
    for (client, grants) in written {
        if let Some(t) = by_client.get_mut(&client) {
            for (g, until) in grants {
                copy_until(&mut t.usable_by_grant, &g, until);
            }
        }
    }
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
    let notices: Vec<NoticeRecord> = stores
        .notices()
        .await?
        .into_iter()
        .filter(|n| &n.client == client)
        .collect();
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
        let mut grant = json!({ "grantId": g.as_str(), "status": status });
        if status == "revoked" {
            let own = notices
                .iter()
                .filter(|n| &n.grant_id == g)
                .max_by_key(|n| n.first_attempt_at);
            grant["notice"] = notice_delivery(own);
        }
        grants.push(grant);
    }
    // `notification` is the client's most recent notice, whichever grant it
    // was for (question 59).
    let (notification, _) = notification(notices.iter().max_by_key(|n| n.first_attempt_at));
    // `usableUntil` per grant: a delivered notice ends that grant's copies
    // only (HCP 6.2.4, 7.6).
    let usable_until = t
        .usable_by_grant
        .iter()
        .map(|(g, until)| {
            let own = notices
                .iter()
                .filter(|n| &n.grant_id == g)
                .max_by_key(|n| n.first_attempt_at);
            match self::notification(own) {
                (_, Some(delivered)) => (*until).min(delivered),
                _ => *until,
            }
        })
        .max();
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
