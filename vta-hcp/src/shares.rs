//! `hcp/shares/report` (task H1; the suite's `hcp/shares/report` 0.1): a client
//! reports that it shared disclosed entries onward.
//!
//! Requirements:
//!
//! - HCP 9.4.16: the report is made under the grant the client shared under,
//!   evidenced by its token (the spine's [`crate::check::Demand::grant_only`]).
//! - HCP 5.2.8, 6.1.5: the share was allowed only where, for every entry, an
//!   authorization detail covering it (one of its categories) carries
//!   `onwardSharing`, names `purpose` among its purposes, and admits the
//!   recipient's `domain`: within `domains` where present (the domain itself
//!   or a subdomain), and in none of `notTo`, which the standing rules keep
//!   current (HCP 6.3, [`crate::rules::not_to`]). Every entry must be one the
//!   grant disclosed to the client and still `active` (HCP 7.4). The provider
//!   decides from its own state; the report is not proof.
//! - HCP 5.2.8, 8.1: `context.shared` is recorded either way, before the
//!   answer and failing closed (VTI-AUD-003), with `permitted`; a share the
//!   grant did not allow is then answered `permissionDenied`. The event is an
//!   act the person is entitled to see, so it is recorded as a `success` row
//!   (the share happened), never as a `denied` one.
//! - Question 26: a re-delivered document is absorbed by the spine's
//!   duplicate-execution record and appends no second event.

use std::collections::BTreeSet;

use serde_json::json;

use crate::check::VerifiedGrant;
use crate::ctx::HcpCtx;
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind, ShareFacts};
use crate::model::EntryRecord;
use crate::refs::resolve_disclosed;
use crate::wire::{grants_request, shares_report};

/// Whether `domain` is `rule` or a subdomain of it (case-insensitive).
fn within(domain: &str, rule: &str) -> bool {
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    let r = rule.trim_end_matches('.').to_ascii_lowercase();
    d == r || d.ends_with(&format!(".{r}"))
}

/// Whether `detail` lets `entry` go to `domain` for `purpose`.
fn detail_allows(
    detail: &grants_request::AccessDetail,
    entry: &EntryRecord,
    purpose: &str,
    domain: &str,
    rules: &[crate::model::RuleRecord],
) -> bool {
    let entry_categories = entry.categories();
    let covers = detail
        .categories
        .iter()
        .any(|c| entry_categories.iter().any(|e| e == c.as_str()));
    let Some(onward) = &detail.onward_sharing else {
        return false;
    };
    let purpose_ok = detail.purposes.iter().any(|p| p.code.0 == purpose);
    let domain_in = onward
        .domains
        .as_ref()
        .is_none_or(|ds| ds.iter().any(|d| within(domain, &d.to_string())));
    let domain_barred = onward
        .not_to
        .as_ref()
        .is_some_and(|ds| ds.iter().any(|d| within(domain, &d.to_string())));
    // HCP 6.3: an operator a standing rule denies any of the detail's
    // categories is in its `notTo` from the moment the rule is set.
    let rule_barred = crate::rules::not_to(rules, detail.categories.iter().map(|c| c.as_str()))
        .iter()
        .any(|d| within(domain, d));
    covers && purpose_ok && domain_in && !domain_barred && !rule_barred
}

/// [`HcpProvider::report_share`](crate::HcpProvider::report_share) (H1).
pub async fn report(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &shares_report::Payload,
) -> Result<shares_report::Response, HcpError> {
    let purpose = payload.purpose.0.clone();
    let domain = payload.recipient.domain.to_string();
    let refs: Vec<String> = payload.refs.iter().map(|r| r.to_string()).collect();

    let mut entries: Vec<Option<EntryRecord>> = Vec::with_capacity(refs.len());
    // Every entry the report names that the grant disclosed, active or not,
    // by `id` for the person's log (HCP 8.2).
    let mut shared = Vec::with_capacity(refs.len());
    for r in &refs {
        let e = resolve_disclosed(ctx, &grant.grant_id(), grant.client(), r).await?;
        if let Some(found) = &e {
            shared.push(found.id.clone());
        }
        entries.push(e.filter(EntryRecord::is_active));
    }
    let access = &grant.record().grant.access;
    let rules = ctx.stores().all_rules().await?;
    let permitted = !entries.is_empty()
        && entries.iter().all(|e| {
            e.as_ref().is_some_and(|entry| {
                access
                    .iter()
                    .any(|d| detail_allows(d, entry, &purpose, &domain, &rules))
            })
        });
    let categories: BTreeSet<String> = entries
        .iter()
        .flatten()
        .flat_map(EntryRecord::categories)
        .collect();

    // Recorded either way, before the answer, failing closed (HCP 5.2.8, 8.1).
    let ev = HcpEvent::new(HcpEventKind::ContextShared, EventOutcome::Success)
        .with_grant(&grant.grant_id())
        .with_client(grant.client())
        .with_purpose(purpose)
        .with_categories(categories.into_iter().collect())
        .with_refs(refs)
        .with_share(
            ShareFacts::new(
                domain,
                payload.recipient.name.to_string(),
                chrono::DateTime::<chrono::Utc>::from(payload.shared_at.0.system_time()),
                permitted,
            )
            .with_entries(shared),
        );
    events::record(ctx, &ev).await?;
    if !permitted {
        return Err(HcpError::NotPermitted(NotPermittedCause::ShareNotAllowed));
    }
    serde_json::from_value(json!({}))
        .map_err(|e| HcpError::Internal(format!("share response: {e}")))
}

#[cfg(test)]
mod tests {
    use super::within;

    #[test]
    fn a_domain_is_within_itself_and_its_parents() {
        assert!(within("restaurants.example", "restaurants.example"));
        assert!(within("bistro.restaurants.example", "restaurants.example"));
        assert!(within("Bistro.Restaurants.Example.", "restaurants.example"));
        assert!(!within("notrestaurants.example", "restaurants.example"));
        assert!(!within("restaurants.example", "bistro.restaurants.example"));
    }
}
