//! `hcp/directives/{set,list,remove}` and the directives a query result
//! carries (task A7, and `list` and `remove` pulled forward from V2; hcp.md
//! §6; the suite's tasks of those names, 0.1, "Rules carried from HCP").
//!
//! Requirements:
//!
//! - HCP 6.4, 6.1.9: setting a directive is a governance operation, the
//!   Management Client's for the Context Subject; a Context Client's token is
//!   never authority for it (`permissionDenied`). Delegates (HCP 17.4) are not
//!   served, so `setBy` is always `context-subject`.
//! - HCP 6.4, 9.4.15: `directiveId`, `setBy` and `createdAt` are the
//!   provider's, never the request's; the directive is answered as held.
//! - HCP 8.1, 8.2, 8.4, VTI-AUD-003: `directive.set` records `directiveId`,
//!   `action`, `effect`, `categories`, `operators` and `setBy`, before the
//!   directive is stored, failing closed; never its `text` (VTI-AUD-005).
//! - HCP 6.4, 5.2.1 (the suite's "Delivery"): every query result carries each
//!   directive whose `operators` match the client's Client Operator (or are
//!   absent) and whose `categories` include a category of an entry disclosed
//!   (or are absent), whether or not anything else was disclosed. Operators
//!   match as for standing rules (HCP 6.3, the suite's `StandingRule`): a DNS
//!   domain matches every operator whose identifier's host is that domain or a
//!   subdomain of it; any other value matches one operator identifier exactly.
//! - The suite's "Repeated requests": a re-delivered document is absorbed by
//!   the spine's duplicate-execution record (SPEC §7.2 item 11); a new
//!   document sets a second, identical directive.
//! - `hcp/directives/list` (HCP 6.4, 9.4.15): a governance read, the
//!   Management Client's; every directive held, oldest first, as held; not
//!   paginated (question 3); no audit event (HCP 8.1 lists none). A removed
//!   directive is no longer held, so it is not listed.
//! - `hcp/directives/remove` (HCP 6.4, 9.4.15): a governance operation, the
//!   Management Client's. A `directiveId` the provider does not hold, removed
//!   already included, is `permissionDenied` (question 27). `directive.removed`
//!   records the directive's `directiveId`, `action`, `effect`, `categories`,
//!   `operators` and `setBy` (HCP 8.1, 8.2), before the directive is
//!   forgotten, failing closed (HCP 8.4); never its `text`. From then on no
//!   result carries it.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::ctx::{HcpCtx, ManagementAuthority, Vid};
use crate::entries::{at, person_subject_id};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, DirectiveFacts, HcpEvent, HcpEventKind};
use crate::model::{DirectiveId, DirectiveRecord};
use crate::wire::{directives_list, directives_remove, directives_set};

/// `setBy` for a directive the person set through their Management Client
/// (HCP 6.4). A delegate's would be its `delegationId`; delegates are not
/// served.
pub const SET_BY_CONTEXT_SUBJECT: &str = "context-subject";

/// [`HcpProvider::set_directive`](crate::HcpProvider::set_directive) (A7).
pub async fn set(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &directives_set::Payload,
) -> Result<directives_set::Response, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        let err = HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance);
        events::record_best_effort(ctx, &HcpEvent::denied(HcpEventKind::DirectiveSet, &err)).await;
        return Err(err);
    }
    let id = DirectiveId::mint();
    let now = ctx.now();
    let categories: Vec<String> = payload
        .categories
        .iter()
        .flatten()
        .map(|c| c.as_str().to_owned())
        .collect();
    let operators: Vec<String> = payload
        .operators
        .iter()
        .flatten()
        .map(|o| o.as_str().to_owned())
        .collect();

    // The directive as held, through the generated type: absent `categories`
    // and `operators` stay absent (every category, every operator), never `[]`.
    let mut wire = json!({
        "directiveId": id.as_str(),
        "action": payload.action.as_str(),
        "effect": payload.effect.to_string(),
        "text": payload.text.as_str(),
        "setBy": SET_BY_CONTEXT_SUBJECT,
        "createdAt": at(now),
    });
    if !categories.is_empty() {
        wire["categories"] = json!(categories);
    }
    if !operators.is_empty() {
        wire["operators"] = json!(operators);
    }
    let directive: directives_set::Directive =
        serde_json::from_value(wire).map_err(|e| HcpError::Internal(format!("directive: {e}")))?;

    // Audit before the state change, failing closed (VTI-AUD-003, HCP 8.4).
    let person = person_subject_id(ctx, by).await?;
    events::record(
        ctx,
        &HcpEvent::new(HcpEventKind::DirectiveSet, events::EventOutcome::Success)
            .with_subject(person)
            .with_categories(categories)
            .with_directive(DirectiveFacts::new(
                id.clone(),
                payload.action.as_str(),
                payload.effect.to_string(),
                operators,
                SET_BY_CONTEXT_SUBJECT,
            )),
    )
    .await?;

    let record = DirectiveRecord {
        directive: directive.clone(),
        set_by_client: by.admin().clone(),
    };
    if !ctx.stores().insert_directive(&record).await? {
        return Err(HcpError::Internal(format!("directive id {id} taken")));
    }
    directives_set::Response::builder()
        .directive(directive)
        .try_into()
        .map_err(|e| HcpError::Internal(format!("directive response: {e}")))
}

/// A governance task that carried a Context Client's token: refused, and the
/// refusal recorded (HCP 6.1.9).
async fn refuse_context_token(ctx: &HcpCtx<'_>, kind: HcpEventKind) -> HcpError {
    let err = HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance);
    events::record_best_effort(ctx, &HcpEvent::denied(kind, &err)).await;
    err
}

/// [`HcpProvider::list_directives`](crate::HcpProvider::list_directives):
/// every directive held, oldest first, as held.
pub async fn list(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &directives_list::Payload,
) -> Result<directives_list::Response, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        let err = HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance);
        return Err(err);
    }
    let directives: Vec<Value> = ctx
        .stores()
        .all_directives()
        .await?
        .into_iter()
        .map(|r| {
            serde_json::to_value(&r.directive)
                .map_err(|e| HcpError::Internal(format!("directive: {e}")))
        })
        .collect::<Result<_, _>>()?;
    serde_json::from_value(json!({ "directives": directives }))
        .map_err(|e| HcpError::Internal(format!("directive list: {e}")))
}

/// [`HcpProvider::remove_directive`](crate::HcpProvider::remove_directive):
/// forget one directive, recording `directive.removed` first.
pub async fn remove(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &directives_remove::Payload,
) -> Result<directives_remove::Response, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        return Err(refuse_context_token(ctx, HcpEventKind::DirectiveRemoved).await);
    }
    let id = DirectiveId::new(payload.directive_id.to_string());
    let Some(record) = ctx.stores().directive(&id).await? else {
        let err = HcpError::NotPermitted(NotPermittedCause::UnknownDirective);
        events::record_best_effort(ctx, &HcpEvent::denied(HcpEventKind::DirectiveRemoved, &err))
            .await;
        return Err(err);
    };
    let d = &record.directive;
    let categories: Vec<String> = d
        .categories
        .iter()
        .flatten()
        .map(|c| c.as_str().to_owned())
        .collect();
    let operators: Vec<String> = d
        .operators
        .iter()
        .flatten()
        .map(|o| o.as_str().to_owned())
        .collect();

    // Audit before the state change, failing closed (VTI-AUD-003, HCP 8.4).
    let person = person_subject_id(ctx, by).await?;
    events::record(
        ctx,
        &HcpEvent::new(
            HcpEventKind::DirectiveRemoved,
            events::EventOutcome::Success,
        )
        .with_subject(person)
        .with_categories(categories)
        .with_directive(DirectiveFacts::new(
            id.clone(),
            d.action.as_str(),
            d.effect.to_string(),
            operators,
            d.set_by.as_str(),
        )),
    )
    .await?;
    // A concurrent removal that took it first leaves nothing to forget; the
    // directive is gone either way.
    ctx.stores().remove_directive(&id).await?;
    serde_json::from_value(json!({}))
        .map_err(|e| HcpError::Internal(format!("directive removal: {e}")))
}

/// The host a Client Operator identifier names: a URL's host, or a `did:web`
/// or `did:webvh` DID's domain. `None` for any other identifier.
fn operator_host(id: &str) -> Option<String> {
    let host = if let Some(rest) = id.strip_prefix("did:web:") {
        rest.split(':').next()?.to_owned()
    } else if let Some(rest) = id.strip_prefix("did:webvh:") {
        // did:webvh:<scid>:<domain>[:path]
        rest.split(':').nth(1)?.to_owned()
    } else {
        // An `http(s)` URL's authority, without userinfo or port.
        let rest = id
            .strip_prefix("https://")
            .or_else(|| id.strip_prefix("http://"))?;
        let authority = rest.split(['/', '?', '#']).next()?;
        let authority = authority.rsplit('@').next()?;
        authority.split(':').next()?.to_owned()
    };
    // A did:web domain may carry a percent-encoded port.
    let host = host
        .split("%3A")
        .next()
        .unwrap_or(&host)
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Whether `value` is written as a DNS domain: dotted labels of letters,
/// digits and hyphens, with no scheme or colon.
pub(crate) fn is_dns_domain(value: &str) -> bool {
    value.contains('.')
        && !value.contains(':')
        && value.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// Whether one `operators` value matches the Client Operator `operator_id`
/// (HCP 6.3, the suite's `StandingRule.operators`).
#[must_use]
pub fn operator_matches(value: &str, operator_id: &str) -> bool {
    if is_dns_domain(value) {
        let domain = value.to_ascii_lowercase();
        return operator_host(operator_id)
            .is_some_and(|h| h == domain || h.ends_with(&format!(".{domain}")));
    }
    value == operator_id
}

/// Whether `directive` applies to a client of `operator_id` (`None`: a client
/// with no recorded operator, reached only by a directive naming none) given
/// the categories of the entries disclosed.
fn applies(
    directive: &directives_set::Directive,
    operator_id: Option<&str>,
    disclosed: &BTreeSet<String>,
) -> bool {
    let operators_match = match &directive.operators {
        None => true,
        Some(ops) => {
            operator_id.is_some_and(|id| ops.iter().any(|o| operator_matches(o.as_str(), id)))
        }
    };
    let categories_match = match &directive.categories {
        None => true,
        Some(cats) => cats.iter().any(|c| disclosed.contains(c.as_str())),
    };
    operators_match && categories_match
}

/// The directives a result to `client` carries, as wire JSON, oldest first
/// (HCP 6.4, 5.2.1): every one whose operators and categories apply, given the
/// categories of the entries `disclosed`.
pub async fn for_client(
    ctx: &HcpCtx<'_>,
    client: &Vid,
    disclosed: &BTreeSet<String>,
) -> Result<Vec<Value>, HcpError> {
    let operator = ctx
        .stores()
        .client(client)
        .await?
        .map(|reg| reg.operator.id.to_string());
    ctx.stores()
        .all_directives()
        .await?
        .into_iter()
        .filter(|r| applies(&r.directive, operator.as_deref(), disclosed))
        .map(|r| {
            serde_json::to_value(&r.directive)
                .map_err(|e| HcpError::Internal(format!("directive: {e}")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_matches_its_hosts_and_subdomains() {
        assert!(operator_matches("example.com", "did:web:example.com"));
        assert!(operator_matches(
            "example.com",
            "did:web:agents.example.com"
        ));
        assert!(operator_matches(
            "example.com",
            "https://agents.example.com/op"
        ));
        assert!(operator_matches(
            "example.com",
            "did:webvh:QmScid:example.com:agents"
        ));
        assert!(!operator_matches("example.com", "did:web:notexample.com"));
        assert!(!operator_matches("example.com", "did:key:z6Mkexample"));
    }

    #[test]
    fn any_other_value_matches_one_identifier_exactly() {
        assert!(operator_matches("did:web:op.example", "did:web:op.example"));
        assert!(!operator_matches(
            "did:web:op.example",
            "did:web:a.op.example"
        ));
        assert!(operator_matches("urn:operator:acme", "urn:operator:acme"));
    }
}
