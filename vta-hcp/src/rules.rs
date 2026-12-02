//! Standing rules: `hcp/rules/{set,list,remove}` and where a rule takes effect
//! (HCP 6.3; the suite's `hcp/rules/*` 0.1, "Rules carried from HCP").
//!
//! Requirements:
//!
//! - HCP 6.3, 6.1.9: setting, listing and removing a rule is a governance
//!   operation, the Management Client's for the Context Subject; a Context
//!   Client's token is never authority for it (`permissionDenied`). Delegates
//!   (HCP 17.4) are not served, so `setBy` is always `context-subject`.
//! - HCP 6.3, 9.4.14: `ruleId`, `effect` (always `deny`), `setBy` and
//!   `createdAt` are the provider's, never the request's; the rule is answered
//!   as held.
//! - HCP 8.1, 8.2, 8.4, VTI-AUD-003: `rule.set` and `rule.removed` record
//!   `ruleId`, `operators`, `requires`, `categories` and `setBy`, durable
//!   before the change and before the answer, failing closed. Reading the
//!   rules records nothing (HCP 8.1 lists no event for it).
//! - HCP 6.3 "Existing grants": a rule binds every live grant from the moment
//!   it is set, through the per-request check ([`crate::check::verify_grant`]
//!   applies [`denial_for_operator`]); a grant every category of which the
//!   rules now deny is revoked, with the notice HCP 6.2.2 – 6.2.4 owe
//!   ([`end_covered_grants`]).
//! - HCP 6.3 "New grants": no grant is issued whose `access` reaches a category
//!   a rule denies to its Client Operator, and the person is told which
//!   requested categories a rule excludes before approving
//!   ([`crate::request`]).
//! - HCP 6.3, 4.5, 7.1 "Entries": an entry any category of which a rule denies
//!   to the client's operator is withheld, whichever category the request
//!   names ([`Denial::withholds`]).
//! - HCP 6.3 `requires`: a rule with `requires` denies only clients of its
//!   operators that do not make every listed conformance claim (HCP 18.1). This
//!   provider records no conformance claim for any client (the consent
//!   checklist already says the agent does not say it follows directives), so a
//!   rule with `requires` applies to every client of its operators.
//! - HCP 6.3 `notTo`: an operator a rule denies any category of a detail
//!   carrying `onwardSharing` is in that detail's `notTo`, on every grant, kept
//!   current as rules change. It is never stored: [`with_current_not_to`] adds
//!   it wherever a grant is answered (`hcp/grants/{list,read-own}`) and
//!   [`not_to`] wherever a share is judged (`hcp/shares/report`). Only a rule
//!   naming operators by DNS domain can be listed (`notTo` names domains); one
//!   naming none, or an operator by a non-domain identifier, cannot. Today no
//!   grant carries `onwardSharing` (`request::check_payload` refuses it), so
//!   this adds nothing until one does.
//! - The suite's `hcp/rules/remove` "Repeated requests" (question 27): an
//!   unknown or already-removed `ruleId` is `permissionDenied`, with the one
//!   fixed message. Removing a rule restores nothing a rule already ended.

use std::collections::BTreeSet;

use serde_json::json;

use crate::check::Denial;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::directives::operator_matches;
use crate::entries::{at, person_subject_id};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind, RuleFacts};
use crate::model::{GrantRecord, RuleId, RuleRecord, Tombstone};
use crate::provider::NoticePlan;
use crate::wire::{grants_request, rules_list, rules_remove, rules_set};

/// `setBy` for a rule the person set through their Management Client (HCP
/// 6.3). A delegate's would be its `delegationId`; delegates are not served.
pub const SET_BY_CONTEXT_SUBJECT: &str = "context-subject";

/// What setting a rule produced: the answer, and the revocation notices owed to
/// clients whose grants the rules now end entirely (HCP 6.3, 6.2.3), for the
/// spine to push after answering.
#[derive(Debug)]
#[non_exhaustive]
pub struct RuleSetOutcome {
    /// The `#response` payload.
    pub response: rules_set::Response,
    /// One notice per grant ended that owes one ([`crate::notify::plan_notice`]).
    pub notices: Vec<NoticePlan>,
}

/// The conformance claims (HCP 18.1) this provider records for a client: none.
/// A rule with `requires` therefore applies to every client of its operators.
const CLIENT_CLAIMS: &[&str] = &[];

/// Whether `rule` applies to a client of `operator_id` making `claims` (HCP
/// 6.3): its `operators` match (absent: every operator), and, where it has
/// `requires`, the client does not make every claim listed.
fn applies(rule: &rules_set::StandingRule, operator_id: &str, claims: &[&str]) -> bool {
    let operators_match = match &rule.operators {
        None => true,
        Some(ops) => ops
            .iter()
            .any(|o| operator_matches(o.as_str(), operator_id)),
    };
    let claims_lacking = match &rule.requires {
        None => true,
        Some(required) => !required.iter().all(|r| claims.contains(&r.0.as_str())),
    };
    operators_match && claims_lacking
}

/// What `rules` deny a client of `operator_id` (HCP 6.3).
#[must_use]
pub fn denial_from(rules: &[RuleRecord], operator_id: &str) -> Denial {
    let mut denial = Denial::none();
    for r in rules
        .iter()
        .filter(|r| applies(&r.rule, operator_id, CLIENT_CLAIMS))
    {
        match &r.rule.categories {
            None => denial.deny_all(),
            Some(cats) => denial.deny(cats.iter().map(|c| c.as_str().to_owned())),
        }
    }
    denial
}

/// What the held standing rules deny a client of `operator_id` (HCP 6.3).
pub async fn denial_for_operator(ctx: &HcpCtx<'_>, operator_id: &str) -> Result<Denial, HcpError> {
    Ok(denial_from(&ctx.stores().all_rules().await?, operator_id))
}

/// The Client Operator a grant was issued to (its `client.operator.id`).
fn grant_operator(grant: &GrantRecord) -> String {
    grant.grant.client.operator.id.to_string()
}

/// Every category a grant's `access` reaches.
fn grant_categories(grant: &grants_request::Grant) -> BTreeSet<String> {
    grant
        .access
        .iter()
        .flat_map(|d| d.categories.iter().map(|c| c.as_str().to_owned()))
        .collect()
}

/// End every live grant every category of which the held rules deny to its
/// Client Operator (HCP 6.3 "Existing grants"): tombstoned as the Management
/// Client's act, `grant.revoked` recorded best effort (HCP 6.2.1, 6.2.3), and
/// the notice owed planned. A grant the rules cover only in part stays live;
/// the per-request check withholds the rest.
pub async fn end_covered_grants(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
) -> Result<Vec<NoticePlan>, HcpError> {
    let stores = ctx.stores();
    let rules = stores.all_rules().await?;
    let now = ctx.now();
    let mut notices = Vec::new();
    for grant in stores.grants().await? {
        if grant.expires_at().is_some_and(|e| now >= e)
            || grant.grant.status != grants_request::GrantStatus::Active
            || stores.tombstone(&grant.grant_id()).await?.is_some()
        {
            continue;
        }
        let denial = denial_from(&rules, &grant_operator(&grant));
        let reached = grant_categories(&grant.grant);
        if reached.is_empty() || !reached.iter().all(|c| denial.denies(c)) {
            continue;
        }
        let id = grant.grant_id();
        if !stores
            .insert_tombstone(&Tombstone {
                grant_id: id.clone(),
                revoked_at: now,
                revoked_by: by.admin().clone(),
            })
            .await?
        {
            continue;
        }
        events::record_best_effort(
            ctx,
            &HcpEvent::new(HcpEventKind::GrantRevoked, EventOutcome::Success)
                .with_grant(&id)
                .with_client(&grant.client),
        )
        .await;
        match crate::notify::plan_notice(ctx, &grant).await {
            Ok(Some(plan)) => notices.push(plan),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(grant = %id, error = %e, "hcp revocation notice not scheduled");
            }
        }
    }
    Ok(notices)
}

/// Refuse an act of `kind` with `cause`, recording the refusal best effort.
async fn refuse<T>(
    ctx: &HcpCtx<'_>,
    kind: HcpEventKind,
    cause: NotPermittedCause,
) -> Result<T, HcpError> {
    let err = HcpError::NotPermitted(cause);
    events::record_best_effort(ctx, &HcpEvent::denied(kind, &err)).await;
    Err(err)
}

/// The facts a `rule.*` event records of `rule`.
pub(crate) fn facts(rule: &rules_set::StandingRule) -> (RuleFacts, Vec<String>) {
    let operators = rule
        .operators
        .iter()
        .flatten()
        .map(|o| o.as_str().to_owned())
        .collect();
    let requires = rule
        .requires
        .iter()
        .flatten()
        .map(|r| r.0.clone())
        .collect();
    let categories = rule
        .categories
        .iter()
        .flatten()
        .map(|c| c.as_str().to_owned())
        .collect();
    (
        RuleFacts::new(
            RuleId::new(rule.rule_id.to_string()),
            operators,
            requires,
            rule.set_by.as_str(),
        ),
        categories,
    )
}

/// [`HcpProvider::set_rule`](crate::HcpProvider::set_rule).
pub async fn set(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &rules_set::Payload,
) -> Result<RuleSetOutcome, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        return refuse(
            ctx,
            HcpEventKind::RuleSet,
            NotPermittedCause::ContextClientOnGovernance,
        )
        .await;
    }
    // HCP 9.4.14: `operators`, `requires` or both. The schema checks it; a
    // payload that reaches here without either is refused all the same, so a
    // rule that denies everyone to everything is never held by accident.
    if payload.operators.is_none() && payload.requires.is_none() {
        return Err(HcpError::Malformed(
            "a rule needs operators, requires, or both",
        ));
    }
    let id = RuleId::mint();
    let now = ctx.now();
    // The rule as held, through the generated type: an absent member stays
    // absent (every operator, every category), never `[]`.
    let mut wire = json!({
        "ruleId": id.as_str(),
        "effect": "deny",
        "setBy": SET_BY_CONTEXT_SUBJECT,
        "createdAt": at(now),
    });
    if let Some(ops) = &payload.operators {
        wire["operators"] = serde_json::to_value(ops)
            .map_err(|e| HcpError::Internal(format!("rule operators: {e}")))?;
    }
    if let Some(req) = &payload.requires {
        wire["requires"] = serde_json::to_value(req)
            .map_err(|e| HcpError::Internal(format!("rule requires: {e}")))?;
    }
    if let Some(cats) = &payload.categories {
        wire["categories"] = serde_json::to_value(cats)
            .map_err(|e| HcpError::Internal(format!("rule categories: {e}")))?;
    }
    let rule: rules_set::StandingRule =
        serde_json::from_value(wire).map_err(|e| HcpError::Internal(format!("rule: {e}")))?;

    // Audit before the state change, failing closed (VTI-AUD-003, HCP 8.4).
    let person = person_subject_id(ctx, by).await?;
    let (rule_facts, categories) = facts(&rule);
    events::record(
        ctx,
        &HcpEvent::new(HcpEventKind::RuleSet, EventOutcome::Success)
            .with_subject(person)
            .with_categories(categories)
            .with_rule(rule_facts),
    )
    .await?;

    let record = RuleRecord {
        rule: rule.clone(),
        set_by_client: by.admin().clone(),
    };
    if !ctx.stores().insert_rule(&record).await? {
        return Err(HcpError::Internal(format!("rule id {id} taken")));
    }
    // The rule is in force; a grant it ends entirely is revoked now, and the
    // revocation is never undone by a later failure here (HCP 6.2.2).
    let notices = end_covered_grants(ctx, by).await?;
    let response = rules_set::Response::builder()
        .rule(rule)
        .try_into()
        .map_err(|e| HcpError::Internal(format!("rule response: {e}")))?;
    Ok(RuleSetOutcome { response, notices })
}

/// [`HcpProvider::list_rules`](crate::HcpProvider::list_rules): every rule
/// held, oldest first. Records nothing (HCP 8.1).
pub async fn list(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &rules_list::Payload,
) -> Result<rules_list::Response, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        // A governance read has no HCP 8.1 event; the spine records its own
        // refusals as `task.refused`, so nothing is recorded here.
        return Err(HcpError::NotPermitted(
            NotPermittedCause::ContextClientOnGovernance,
        ));
    }
    let rules = all_wire(ctx).await?;
    let rules: Vec<rules_list::StandingRule> = serde_json::from_value(json!(rules))
        .map_err(|e| HcpError::Internal(format!("rules: {e}")))?;
    rules_list::Response::builder()
        .rules(rules)
        .try_into()
        .map_err(|e| HcpError::Internal(format!("rules response: {e}")))
}

/// Every rule held, as wire JSON, oldest first: what `hcp/rules/list` answers
/// and what an export carries (HCP 6.3, 5.4.1).
pub async fn all_wire(ctx: &HcpCtx<'_>) -> Result<Vec<serde_json::Value>, HcpError> {
    ctx.stores()
        .all_rules()
        .await?
        .into_iter()
        .map(|r| {
            serde_json::to_value(&r.rule).map_err(|e| HcpError::Internal(format!("rule: {e}")))
        })
        .collect()
}

/// [`HcpProvider::remove_rule`](crate::HcpProvider::remove_rule).
pub async fn remove(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &rules_remove::Payload,
) -> Result<rules_remove::Response, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        return refuse(
            ctx,
            HcpEventKind::RuleRemoved,
            NotPermittedCause::ContextClientOnGovernance,
        )
        .await;
    }
    let id = RuleId::new(payload.rule_id.to_string());
    let Some(held) = ctx.stores().rule(&id).await? else {
        return refuse(
            ctx,
            HcpEventKind::RuleRemoved,
            NotPermittedCause::UnknownRule,
        )
        .await;
    };
    let person = person_subject_id(ctx, by).await?;
    let (rule_facts, categories) = facts(&held.rule);
    events::record(
        ctx,
        &HcpEvent::new(HcpEventKind::RuleRemoved, EventOutcome::Success)
            .with_subject(person)
            .with_categories(categories)
            .with_rule(rule_facts),
    )
    .await?;
    ctx.stores().remove_rule(&id).await?;
    rules_remove::Response::builder()
        .try_into()
        .map_err(|e| HcpError::Internal(format!("rule removal response: {e}")))
}

/// The DNS domains that rules deny any of `categories` (HCP 6.3 `notTo`): every
/// operator value a rule names by DNS domain, where its categories meet
/// `categories` (or it names none). Sorted, without repeats.
#[must_use]
pub fn not_to<'a>(
    rules: &[RuleRecord],
    categories: impl Iterator<Item = &'a str> + Clone,
) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for r in rules {
        let meets = match &r.rule.categories {
            None => true,
            Some(cats) => cats
                .iter()
                .any(|c| categories.clone().any(|d| d == c.as_str())),
        };
        if !meets {
            continue;
        }
        for o in r.rule.operators.iter().flatten() {
            if crate::directives::is_dns_domain(o.as_str()) {
                out.insert(o.as_str().to_ascii_lowercase());
            }
        }
    }
    out.into_iter().collect()
}

/// `grant` (a grant's wire JSON) with each `onwardSharing.notTo` kept current
/// with the held rules (HCP 6.3, 6.1.5): the rule-denied domains added to what
/// the grant was issued with. A detail without `onwardSharing` is unchanged.
pub fn with_current_not_to(grant: &mut serde_json::Value, rules: &[RuleRecord]) {
    if rules.is_empty() {
        return;
    }
    let Some(access) = grant
        .get_mut("access")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for detail in access {
        let categories: Vec<String> = detail
            .get("categories")
            .and_then(serde_json::Value::as_array)
            .map(|cs| {
                cs.iter()
                    .filter_map(|c| c.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let Some(onward) = detail
            .get_mut("onwardSharing")
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        let added = not_to(rules, categories.iter().map(String::as_str));
        if added.is_empty() {
            continue;
        }
        let mut all: BTreeSet<String> = onward
            .get("notTo")
            .and_then(serde_json::Value::as_array)
            .map(|v| {
                v.iter()
                    .filter_map(|d| d.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        all.extend(added);
        onward.insert("notTo".into(), json!(all.into_iter().collect::<Vec<_>>()));
    }
}
