//! `hcp/entries/query` (task A4; hcp.md §6; the suite's `hcp/entries/query`
//! 0.1; the demo contract, items 2 and 5).
//!
//! Requirements:
//!
//! - HCP 5.2.1, 5.2.5: only `active` entries, in the categories the per-request check allowed
//!   for this purpose ([`VerifiedGrant::categories`]); an entry whose
//!   `permittedPurposes` (HCP 4.2.6) excludes the purpose, or whose
//!   `validUntil` has passed, is not a candidate.
//! - HCP 6.3: an entry any category of which a standing rule denies the
//!   client's Client Operator is withheld ([`VerifiedGrant::withholds`]).
//! - HCP 7.2: at most the lesser of `maxEntries` (default 5,
//!   [`HcpPolicy::default_max_entries`](crate::HcpPolicy)) and 20
//!   ([`MAX_ENTRIES_CAP`]), never padded.
//! - HCP 7.3, 7.5, question 58: relevance order, by one method for every
//!   query, reported as `minimization.method` `lexical` ([`METHOD`]). The
//!   ordering is a lexical match on the query text ([`score`]), recency
//!   breaking ties; it orders and never filters, so the cap is the only thing
//!   that cuts the list (the demo contract, item 5).
//! - HCP 7.4: each entry is a `Disclosure` under a grant-scoped `ref`
//!   ([`crate::refs::disclosure_ref`]), never its `id`.
//! - HCP 7.6: `useUntil` is the lesser of the retrieval time plus an hour and
//!   the grant's `expiresAt`, and of the entry's own `validUntil`, which
//!   applies first ([`crate::entries::disclosure_use_until`]). Each entry
//!   carries its own.
//! - HCP 7.2's "relevance criteria": this provider's criteria are the
//!   grant's categories, the purpose and the entry's validity; every entry
//!   meeting them is relevant, and lexical overlap only orders them. A
//!   lexical score of zero says the query and the entry share no word, not
//!   that the entry is irrelevant ("seat" never matches "aisle"), so it does
//!   not drop the entry (#2897 item 11).
//! - HCP 6.4, question 42: `directives` is a list for a Context Client: every
//!   directive whose operators match the client's Client Operator and whose
//!   categories include a category of an entry disclosed, either absent
//!   meaning every ([`crate::directives::for_client`], A7). A token's holder
//!   is always a Context Client.
//! - HCP 8.1, VTI-AUD-003: `context.read` is recorded before anything is
//!   disclosed, failing closed, with each entry's id, version and `useUntil`,
//!   the `ref`s given, the `maxEntries` asked for and the `directiveId` of
//!   each directive carried; never the query text (HCP 8.2). The response is
//!   built before the event is recorded, so the log holds no disclosure that
//!   could not be sent.

#![allow(deprecated)] // an entry's write is create 0.1's shape, which 0.2 adds only request metadata to.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::check::VerifiedGrant;
use crate::ctx::HcpCtx;
use crate::entries::{at, disclosure_json, disclosure_use_until};
use crate::error::HcpError;
use crate::events::{self, DisclosedEntry, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::EntryRecord;
use crate::policy::MAX_ENTRIES_CAP;
use crate::refs::disclosure_ref;
use crate::wire::entries_query;

/// The relevance method every query is ordered by (HCP 7.3, question 58).
pub const METHOD: &str = "lexical";

/// The words of `text`: lowercased runs of letters and digits, two or more
/// characters long.
fn words(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 2)
        .map(str::to_lowercase)
        .collect()
}

/// Every string in `v`, as one text (an object-valued `content.value` is
/// searched by its string leaves).
fn strings(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push(' ');
            out.push_str(s);
        }
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}

/// The text a query is matched against: the entry's `content.value` and its
/// `classification.dimension`.
fn searchable(entry: &EntryRecord) -> BTreeSet<String> {
    let write = serde_json::to_value(&entry.write).unwrap_or(Value::Null);
    let mut text = String::new();
    if let Some(v) = write.pointer("/content/value") {
        strings(v, &mut text);
    }
    if let Some(v) = write.pointer("/classification/dimension") {
        strings(v, &mut text);
    }
    words(&text)
}

/// Whether query word `q` matches entry word `e`: equal, or, for words of four
/// or more characters, one a prefix of the other ("seat" and "seating").
fn matches(q: &str, e: &str) -> bool {
    q == e || (q.len() >= 4 && e.len() >= 4 && (e.starts_with(q) || q.starts_with(e)))
}

/// The lexical relevance of an entry to a query: how many of the query's
/// distinct words it matches.
#[must_use]
pub fn score(query: &BTreeSet<String>, entry: &BTreeSet<String>) -> usize {
    query
        .iter()
        .filter(|q| entry.iter().any(|e| matches(q, e)))
        .count()
}

/// The categories of `entry` within `searched`, if it is a candidate for a
/// query under `purpose` at `now`.
fn candidate(
    entry: &EntryRecord,
    searched: &[String],
    purpose: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<Vec<String>> {
    let within: Vec<String> = entry
        .write
        .classification
        .categories
        .iter()
        .map(|c| c.as_str().to_owned())
        .filter(|c| searched.contains(c))
        .collect();
    if within.is_empty() {
        return None;
    }
    // Both the asserter's list and the person's narrowing (HCP 4.2.6).
    if !entry.permits_purpose(purpose) {
        return None;
    }
    // Its `validUntil`, or its content credential's (HCP 14.6: expired).
    if crate::entries::effective_valid_until(entry).is_some_and(|v| v <= now) {
        return None;
    }
    Some(within)
}

/// [`HcpProvider::query_entries`](crate::HcpProvider::query_entries) (A4).
pub async fn query(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_query::Payload,
) -> Result<entries_query::Response, HcpError> {
    let now = ctx.now();
    let purpose = payload.purpose.0.clone();
    let searched: Vec<String> = grant.categories().to_vec();
    let asked = payload
        .max_entries
        .map_or(ctx.policy().default_max_entries, std::num::NonZeroU64::get);
    let cap = usize::try_from(asked.min(MAX_ENTRIES_CAP)).unwrap_or(0);
    let terms = words(payload.query.as_str());

    // A person's write made by a key marked compromised is withheld until
    // the person settles it (the suite's `hcp/management-client/set`,
    // "Provenance", question 82).
    let history = crate::management_client::key_history(ctx.stores()).await?;
    // Newest first, so a stable sort by score keeps recency as the tie-break.
    let mut ranked: Vec<(usize, EntryRecord, Vec<String>)> = ctx
        .stores()
        .entries()
        .await?
        .into_iter()
        .filter_map(|e| {
            // A withdrawn entry is never disclosed again (HCP 5.2.5), and
            // one a standing rule withholds from this client's operator,
            // through any of its categories, is never disclosed (HCP 6.3).
            if !e.is_active()
                || grant.withholds(e.write.classification.categories.iter().map(|c| c.as_str()))
                || crate::management_client::withheld_by_compromise(&history, &e)
                // Its content credential's status, from the cache (HCP 14.7).
                || !crate::vc_status::disclosable(ctx, &e, now)
            {
                return None;
            }
            let within = candidate(&e, &searched, &purpose, now)?;
            Some((score(&terms, &searchable(&e)), e, within))
        })
        .collect();
    ranked.sort_by_key(|r| std::cmp::Reverse(r.0));
    ranked.truncate(cap);

    let grant_id = grant.grant_id();
    let mut entries = Vec::with_capacity(ranked.len());
    let mut refs = Vec::with_capacity(ranked.len());
    let mut disclosed = Vec::with_capacity(ranked.len());
    let mut latest_use: Option<chrono::DateTime<chrono::Utc>> = None;
    for (_, entry, within) in &ranked {
        // Each entry's own `useUntil`: its `validUntil` applies first
        // (HCP 7.6 item 1).
        let use_until = disclosure_use_until(now, grant.expires_at(), entry);
        latest_use = Some(latest_use.map_or(use_until, |l| l.max(use_until)));
        let r#ref = disclosure_ref(ctx, &grant_id, &entry.id).await?;
        entries.push(disclosure_json(entry, &r#ref, Some(within), use_until)?);
        disclosed.push(DisclosedEntry::new(
            entry.id.clone(),
            entry.version.get(),
            use_until,
            within.clone(),
        ));
        refs.push(r#ref);
    }
    let retrieval_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let disclosed_categories: BTreeSet<String> = ranked
        .iter()
        .flat_map(|(_, _, within)| within.iter().cloned())
        .collect();
    let directives =
        crate::directives::for_client(ctx, grant.client(), &disclosed_categories).await?;

    // The answer is built first, so a response that cannot be built leaves
    // no disclosure in the log that was never sent.
    let response: entries_query::Response = serde_json::from_value(json!({
        "entries": entries,
        "retrievalId": retrieval_id,
        "minimization": { "method": METHOD },
        "categoriesSearched": searched,
        "directives": directives,
        "respondedAt": at(now),
    }))
    .map_err(|e| HcpError::Internal(format!("query response: {e}")))?;

    // Audit before disclosing, failing closed (VTI-AUD-003, HCP 8.1), with
    // HCP 8.2's `maxEntries` (as asked) and the directives the result carried.
    // A retrieval that disclosed nothing is recorded too, with no `useUntil`.
    let mut ev = HcpEvent::new(HcpEventKind::ContextRead, EventOutcome::Success)
        .with_grant(&grant_id)
        .with_client(grant.client())
        .with_purpose(purpose)
        .with_categories(searched)
        .with_refs(refs)
        .with_directives(&directives);
    if let Some(asked) = payload.max_entries {
        ev = ev.with_max_entries(asked.get());
    }
    if let Some(latest) = latest_use {
        ev = ev.with_use_until(latest);
    }
    events::record(ctx, &ev.with_disclosed(retrieval_id, disclosed)).await?;
    Ok(response)
}
