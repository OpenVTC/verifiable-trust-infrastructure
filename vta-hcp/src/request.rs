//! `hcp/grants/request`: the hold, the person's decision, and the grant
//! (task A3; hcp.md §4.1, §5; the suite's `hcp/grants/request` 0.1, "Holding
//! while the person decides", "After approval").
//!
//! # The life of a hold
//!
//! A hold is keyed by (`threadId`, proven `issuer`) ([`HoldKey`], rule 3) and
//! stored in `hcp_holds` ([`HoldRecord`]). Every answer is decided here from
//! the hold and from [`ConsentStatus`], which the spine reads from its
//! task-consent record:
//!
//! | Hold | Consent | Answer |
//! |---|---|---|
//! | none | — | a new hold, and a [`ConsentAsk`] for the spine to put to the person |
//! | `Pending`, live | `Pending` | `Held`, no new ask (the person is never asked twice) |
//! | `Pending`, live | `NotRaised` | `Held`, asked again (the spine could not raise it before) |
//! | `Pending` | `Approved` | the grant and a token; `grant.issued` first |
//! | `Pending` | `Declined` | ended `Declined`: `permissionDenied` |
//! | `Pending`, past its 300 s, or `Expired` | — | ended `TimedOut`: `permissionDenied` |
//! | `Approved`, within the hour, grant live | — | the same grant, a newly minted token |
//! | `Approved`, after the hour or grant ended | — | ended `Closed`: `permissionDenied` |
//! | `Ended` | — | `permissionDenied`; never reopened |
//!
//! Before any of that: a document on the thread from another `issuer` is
//! `permissionDenied` and leaves the hold as it was; a resubmission whose
//! payload differs is `malformedRequest`. Decline, timeout and an ended thread
//! answer the one fixed `permissionDenied` message (decision 18), so a client
//! cannot tell them apart.
//!
//! # Registration at approval (question 52)
//!
//! The suite says a provider MUST refuse an unregistered `issuer`; V0 holds the
//! request instead and registers the client when the person approves
//! ([`record_decision`]), with the name the person was shown and the Client
//! Operator from configuration, never a name the request supplies, and with the
//! `issuer` VID as the VID it is told of a revocation at. That is the declared
//! divergence of hcp.md §5.2 and §12.
//!
//! # What the person is shown (hcp.md §5.1)
//!
//! [`effects`] writes the HCP 6.1.6 items as task-consent `Effect`s of the six
//! published kinds, each with a `summary` a surface that does not know the kind
//! still shows: `hcpClient`, `hcpCategory` (one per category), `hcpPurpose`
//! (one per purpose, or one with `choose: true` where a detail names none),
//! `hcpUseUntil`, `hcpGrantTerm` and `hcpDirectives`. The approval binds to the
//! payload digest, not to these.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use chrono::{DateTime, Duration, Timelike, Utc};
use serde_json::{Map, Value, json};

use crate::check::Denial;
use crate::ctx::{HcpCtx, ManagementAuthority, Vid};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{
    ClientRegistration, ConsentEvidence, ElectionOutcome, ElectionRecord, GrantId, GrantRecord,
    HoldEnd, HoldKey, HoldRecord, HoldState, TokenRecord, is_key_segment,
};
use crate::policy::{
    APPROVAL_COLLECT_WINDOW, HcpPolicy, MAX_TEMPORARY_GRANT, NO_ENDPOINT_USE_UNTIL,
};
use crate::provider::{
    ConsentAsk, ConsentDecision, ConsentStatus, ElectedGrant, GrantRequest, GrantRequestOutcome,
    IssuedGrant,
};
use crate::store::{HcpStores, Read};
use crate::token::AccessToken;
use crate::wire::{grants_elect, grants_request};

/// The refusal of a `threadId` holding NUL or another control character
/// (`malformedRequest`): it keys the hold (`hold:<threadId>\0<issuer>`), whose
/// segments are separated by NUL ([`crate::model::is_key_segment`]).
pub const THREAD_ID_NOT_KEY_SAFE: &str = "threadId must not contain control characters";

/// The consent modality V0 records on `grant.issued` (HCP 6.1.6): Keyring's
/// signed `task-consent/decision`.
pub const TASK_CONSENT_MODALITY: &str = "task-consent";

/// The purpose a detail naming none is granted when the policy configures no
/// purpose: the DTG registry's draft `task-execution/1` (decision 9).
pub const FALLBACK_PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";

/// The effect kinds hcp.md §5.1 publishes, in the order they are emitted. The
/// contract with Keyring: never emit another.
pub const EFFECT_KINDS: [&str; 6] = [
    "hcpClient",
    "hcpCategory",
    "hcpPurpose",
    "hcpUseUntil",
    "hcpGrantTerm",
    "hcpDirectives",
];

/// The schema's bound on an effect's `summary`.
const SUMMARY_MAX: usize = 500;

fn std_to_chrono(d: std::time::Duration) -> Duration {
    Duration::from_std(d).unwrap_or(Duration::MAX)
}

pub(crate) fn whole_seconds(t: DateTime<Utc>) -> DateTime<Utc> {
    t.with_nanosecond(0).unwrap_or(t)
}

fn at(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn summary(text: String) -> String {
    text.chars().take(SUMMARY_MAX).collect()
}

/// The name an unregistered client is shown, and registered, under: the tail
/// of its VID, the identifier the person checks against the one the client
/// showed them, never anything the request supplies (the suite's
/// `hcp/grants/request`, "Authorization"). The full VID is shown beside it.
#[must_use]
pub fn shown_client_name(hold: &HoldKey) -> String {
    let vid = hold.issuer.as_str();
    let tail: String = vid
        .chars()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("Agent \u{2026}{tail}")
}

/// The name an unconfigured Client Operator is recorded under, beside the
/// client's own VID as its identifier ([`operator`]).
pub const UNCONFIGURED_OPERATOR_NAME: &str = "Client Operator not configured";

/// The Client Operator recorded at registration: the configured one, else the
/// client's own VID named as unconfigured (hcp.md §5.2: from configuration,
/// never from the request).
pub fn operator(policy: &HcpPolicy, client: &Vid) -> Result<grants_request::Named, HcpError> {
    match &policy.client_operator {
        Some(n) => Ok(n.clone()),
        None => serde_json::from_value(json!({
            "id": client.as_str(),
            "name": UNCONFIGURED_OPERATOR_NAME,
        }))
        .map_err(|e| HcpError::Internal(format!("operator: {e}"))),
    }
}

/// A purpose as the person is shown it and the grant carries it: the
/// configured description where the VTA has one for the code (HCP 6.1.5.2).
fn described(policy: &HcpPolicy, code: &str, requested: &str) -> (String, String) {
    let description = policy
        .purposes
        .iter()
        .find(|p| p.code == code)
        .map_or(requested, |p| p.description.as_str());
    (code.to_owned(), description.to_owned())
}

/// The purpose a detail naming none is granted: the first configured.
fn default_purpose(policy: &HcpPolicy) -> (String, String) {
    policy.purposes.first().map_or_else(
        || {
            (
                FALLBACK_PURPOSE.to_owned(),
                "Carry out a task you asked the agent to do".to_owned(),
            )
        },
        |p| (p.code.clone(), p.description.clone()),
    )
}

/// A category as the person reads it: a registry slug with its underscores as
/// spaces, a custom category as its URI.
fn category_text(category: &str) -> String {
    if category.contains(':') {
        category.to_owned()
    } else {
        category.replace('_', " ")
    }
}

/// The grant's lifetime: `expiresIn` where the request names one, else the
/// policy's default, never past 24 hours (HCP 6.1.3).
fn lifetime(policy: &HcpPolicy, payload: &grants_request::Payload) -> std::time::Duration {
    payload
        .expires_in
        .and_then(|s| u64::try_from(s).ok())
        .map(std::time::Duration::from_secs)
        .unwrap_or(policy.default_grant_lifetime)
        .min(MAX_TEMPORARY_GRANT)
}

/// The latest a hold's grant can be issued: its expiry, or for a request that
/// asked for persistence, its `electBy` (a grant waits on the election until
/// then).
fn latest_issue(hold: &HoldRecord) -> DateTime<Utc> {
    hold.elect_by
        .map_or(hold.expires_at, |e| e.max(hold.expires_at))
}

/// The latest the grant a hold produces can expire, if issued temporary: a
/// grant issued at the last moment, plus its lifetime. The person is shown it,
/// and an issued temporary grant never outlasts it.
fn latest_expiry(policy: &HcpPolicy, hold: &HoldRecord) -> DateTime<Utc> {
    whole_seconds(latest_issue(hold) + std_to_chrono(lifetime(policy, &hold.payload)))
}

/// The checks the suite makes before the person is asked (HCP 6.1.5,
/// 6.1.5.1 rule 2): a `narrowedTo` key, which V0 supports none of; an
/// `onwardSharing` request, which needs every category of Low default
/// sensitivity, and V0 classes none so; and `provenance` without `read`.
fn check_payload(payload: &grants_request::Payload) -> Result<(), HcpError> {
    for detail in &payload.access {
        if detail.narrowed_to.as_ref().is_some_and(|n| !n.is_empty()) {
            return Err(HcpError::Malformed("an unsupported narrowedTo key"));
        }
        if detail.onward_sharing.is_some() {
            return Err(HcpError::Malformed(
                "an onwardSharing request HCP 6.1.5 does not allow",
            ));
        }
        let has = |a: grants_request::GrantAction| detail.actions.contains(&a);
        if has(grants_request::GrantAction::Provenance) && !has(grants_request::GrantAction::Read) {
            return Err(HcpError::Malformed(
                "provenance is an action only alongside read",
            ));
        }
    }
    Ok(())
}

/// The HCP 6.1.6 items for `hold`, as task-consent `Effect`s of the six kinds
/// hcp.md §5.1 publishes (as JSON, the `task-consent/_shared` `Effect` shape).
pub fn effects(
    policy: &HcpPolicy,
    hold: &HoldRecord,
    registration: Option<&ClientRegistration>,
) -> Result<Vec<Value>, HcpError> {
    let client = &hold.key.issuer;
    let name = registration.map_or_else(|| shown_client_name(&hold.key), |r| r.name.clone());
    let operator = match registration {
        Some(r) => r.operator.clone(),
        None => operator(policy, client)?,
    };
    let operator_value = serde_json::to_value(&operator)
        .map_err(|e| HcpError::Internal(format!("operator: {e}")))?;
    let operator_name = operator_value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    let effect = |kind: &str, text: String, detail: Map<String, Value>| json!({ "kind": kind, "summary": summary(text), "detail": detail });
    let detail = |v: Value| match v {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let payload = &hold.payload;
    let mut out = Vec::new();

    // The operator recorded is the VTA's configuration, never the request's
    // (hcp.md §5.2). Unconfigured, it names nothing the person can recognise,
    // so the request's own `requestingParty` is shown in its place, marked as
    // the agent's unverified statement; it is never recorded as the operator.
    let unconfigured = operator_value.get("id").and_then(Value::as_str) == Some(client.as_str())
        && operator_name == UNCONFIGURED_OPERATOR_NAME;
    let party = payload
        .requesting_party
        .as_ref()
        .map(|p| serde_json::to_value(p).unwrap_or(Value::Null));
    let who = party.as_ref().and_then(|p| {
        p.get("name")
            .or_else(|| p.get("id"))
            .and_then(Value::as_str)
            .filter(|w| !w.trim().is_empty())
            .map(str::to_owned)
    });
    let client_text = match (&who, unconfigured) {
        (Some(who), true) => format!(
            "{name} ({client}) asks to use your context. The agent says it acts for {who} \
             (stated by the agent, not verified: no Client Operator is configured)."
        ),
        (Some(who), false) => format!(
            "{name} ({client}), operated by {operator_name}, asks to use your context. \
             The agent says it asks on behalf of {who} (stated by the agent, not verified)."
        ),
        (None, _) => {
            format!("{name} ({client}), operated by {operator_name}, asks to use your context.")
        }
    };
    let mut client_detail =
        json!({ "clientId": client.as_str(), "name": name, "operator": operator_value });
    if let (Some(party), Some(_)) = (party, &who) {
        client_detail["requestingParty"] = party;
        client_detail["requestingPartyVerified"] = json!(false);
    }
    out.push(effect("hcpClient", client_text, detail(client_detail)));

    // One per category, with every action asked for it.
    let mut categories: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for d in &payload.access {
        for c in &d.categories {
            let actions = categories.entry(c.to_string()).or_default();
            for a in &d.actions {
                let a = a.to_string();
                if !actions.contains(&a) {
                    actions.push(a);
                }
            }
        }
    }
    for (category, actions) in &categories {
        let text = category_text(category);
        let mut s = format!("{}: {text}.", actions.join(", "));
        if actions.iter().any(|a| a == "provenance") {
            s.push_str(" Provenance lets the agent see where each entry came from.");
        }
        out.push(effect(
            "hcpCategory",
            s,
            detail(json!({ "category": category, "description": text, "actions": actions })),
        ));
    }

    // One per distinct purpose named; one choice where a detail names none.
    let mut named: Vec<(String, String)> = Vec::new();
    let mut unnamed = false;
    for d in &payload.access {
        match d.purposes.as_deref() {
            Some(ps) if !ps.is_empty() => {
                for p in ps {
                    let (code, description) =
                        described(policy, p.code.as_str(), p.description.as_str());
                    if !named.iter().any(|(c, _)| *c == code) {
                        named.push((code, description));
                    }
                }
            }
            _ => unnamed = true,
        }
    }
    for (code, description) in &named {
        out.push(effect(
            "hcpPurpose",
            format!("For: {description}."),
            detail(json!({ "purpose": code, "description": description })),
        ));
    }
    if unnamed {
        let (code, description) = default_purpose(policy);
        out.push(effect(
            "hcpPurpose",
            format!(
                "The agent named no purpose for some of what it asks. Approving allows: \
                 {description}."
            ),
            detail(json!({ "purpose": code, "description": description, "choose": true })),
        ));
    }

    let max_use = NO_ENDPOINT_USE_UNTIL.as_secs();
    out.push(effect(
        "hcpUseUntil",
        format!(
            "The agent may use a copy of what it reads for at most {} minutes.",
            max_use / 60
        ),
        detail(json!({ "maxUseSeconds": max_use })),
    ));

    let expires = latest_expiry(policy, hold);
    let hours = lifetime(policy, payload).as_secs() / 3600;
    let mins = (lifetime(policy, payload).as_secs() % 3600) / 60;
    let span = match (hours, mins) {
        (0, m) => format!("{m} minutes"),
        (h, 0) => format!("{h} hours"),
        (h, m) => format!("{h} hours {m} minutes"),
    };
    let mut term = format!(
        "Temporary: lasts {span} from your approval, ending by {} at the latest.",
        at(expires)
    );
    let mut term_detail = json!({ "persistence": "temporary", "expiresAt": at(expires) });
    // HCP 6.1.4: persistence is a separate act after this approval, never
    // part of it; the person is told it will be offered, not that it is.
    if let Some(elect_by) = hold.elect_by.filter(|_| hold.asks_persistence()) {
        term.push_str(
            " The agent asked for persistent access. Approving gives temporary access; \
             you will be asked separately whether to make it persistent, and if you \
             do not choose by then, it stays temporary.",
        );
        term_detail["persistenceOffered"] = json!(true);
        term_detail["electBy"] = json!(at(elect_by));
    }
    out.push(effect("hcpGrantTerm", term, detail(term_detail)));

    out.push(effect(
        "hcpDirectives",
        "The agent does not say it follows your directives.".to_owned(),
        detail(json!({ "followsDirectives": false })),
    ));
    Ok(out)
}

/// The grant `hold` produces, as the person approved it (approve as asked,
/// decision 22): each detail's purposes with the configured descriptions, or
/// the default purpose where it named none.
fn build_grant(
    policy: &HcpPolicy,
    denial: &Denial,
    grant_id: &GrantId,
    registration: &ClientRegistration,
    subject_id: &str,
    hold: &HoldRecord,
    issued_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
) -> Result<grants_request::Grant, HcpError> {
    let mut details = Vec::with_capacity(hold.payload.access.len());
    for a in &hold.payload.access {
        // HCP 6.3: never a category a standing rule denies this operator; a
        // detail left with none is not issued.
        let categories: Vec<&grants_request::Category> = a
            .categories
            .iter()
            .filter(|c| !denial.denies(c.as_str()))
            .collect();
        if categories.is_empty() {
            continue;
        }
        let purposes: Vec<Value> = match a.purposes.as_deref() {
            Some(ps) if !ps.is_empty() => ps
                .iter()
                .map(|p| {
                    let (code, description) =
                        described(policy, p.code.as_str(), p.description.as_str());
                    json!({ "code": code, "description": description })
                })
                .collect(),
            _ => {
                let (code, description) = default_purpose(policy);
                vec![json!({ "code": code, "description": description })]
            }
        };
        details.push(json!({
            "type": a.type_,
            "actions": a.actions,
            "categories": categories,
            "purposes": purposes,
        }));
    }
    let mut grant = json!({
        "grantId": grant_id.as_str(),
        "subject": { "id": subject_id },
        "authorizingPrincipal": { "id": subject_id },
        "client": {
            "id": registration.client.as_str(),
            "name": registration.name,
            "operator": registration.operator,
        },
        "access": details,
        // HCP 6.1.4: persistent only by the person's election, with no expiry.
        "grantType": if expires_at.is_some() { "temporary" } else { "persistent" },
        "issuedAt": at(issued_at),
        "expiresAt": expires_at.map(at),
        "status": "active",
    });
    if let Some(party) = &hold.payload.requesting_party {
        grant["requestingParty"] = serde_json::to_value(party)
            .map_err(|e| HcpError::Internal(format!("requesting party: {e}")))?;
    }
    serde_json::from_value(grant).map_err(|e| HcpError::Internal(format!("grant: {e}")))
}

/// Mint a token under `record`, store only its hash, and wrap the response.
///
/// The token ends with a temporary grant, or for a persistent grant 24 hours
/// after minting (HCP 13.4), where the check ends it too
/// (`check::token_ends_at`).
pub(crate) async fn mint(ctx: &HcpCtx<'_>, record: &GrantRecord) -> Result<IssuedGrant, HcpError> {
    let token = AccessToken::mint();
    let row = TokenRecord {
        grant_id: record.grant_id(),
        minted_at: whole_seconds(ctx.now()),
    };
    let token_expires_at = crate::check::token_ends_at(record, &row);
    ctx.stores().insert_token(&token.hash(), &row).await?;
    let grant = record
        .wire_grant()
        .and_then(serde_json::from_value)
        .map_err(|e| HcpError::Internal(format!("issued grant: {e}")))?;
    Ok(IssuedGrant {
        grant,
        token,
        token_expires_at,
        election: record.election.as_ref().map(|e| e.outcome),
    })
}

/// Refuse with `err`, recording the refusal first (best effort: a refusal is
/// never turned into another answer by a failed audit write).
async fn refuse<T>(ctx: &HcpCtx<'_>, client: &Vid, err: HcpError) -> Result<T, HcpError> {
    events::record_best_effort(
        ctx,
        &HcpEvent::denied(HcpEventKind::GrantIssued, &err).with_client(client),
    )
    .await;
    Err(err)
}

/// How many times a request re-reads its hold after another request on the
/// same thread changed it under a compare-and-set, before giving up.
const CAS_ATTEMPTS: usize = 8;

/// What one decision over a read hold came to: an answer, or a conflict (the
/// hold changed since it was read; read it again and decide again).
enum Step {
    Answer(Result<GrantRequestOutcome, HcpError>),
    Conflict,
}

/// Build a future in this function's frame, not the caller's, and put it on
/// the heap: vta-service's `boxed_task` (Keyring VTI-08). In a debug build
/// every inline await of a large future takes a stack slot of that size in its
/// caller's frame, and a grant request runs under the whole dispatch spine;
/// [`request_grant`] and [`resubmission`] await the largest futures here.
#[inline(never)]
fn boxed<'a, T, F>(
    make: impl FnOnce() -> F,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>
where
    F: std::future::Future<Output = T> + Send + 'a,
{
    Box::pin(make())
}

/// End the hold `read` with `end` and refuse with `cause`, if it is unchanged
/// since it was read. The hold stays, so every later resubmission on the
/// thread gets the same answer.
async fn end(
    ctx: &HcpCtx<'_>,
    read: &Read<HoldRecord>,
    end: HoldEnd,
    cause: NotPermittedCause,
) -> Result<Step, HcpError> {
    let mut hold = read.record.clone();
    hold.state = HoldState::Ended { end };
    if !ctx.stores().replace_hold(read, &hold).await? {
        return Ok(Step::Conflict);
    }
    Ok(Step::Answer(
        refuse(ctx, &hold.key.issuer, HcpError::NotPermitted(cause)).await,
    ))
}

fn held(policy: &HcpPolicy, ask: Option<ConsentAsk>) -> GrantRequestOutcome {
    held_until(policy, ask, None)
}

/// [`held`] for a hold awaiting the person's election until `elect_by`.
fn held_until(
    policy: &HcpPolicy,
    ask: Option<ConsentAsk>,
    elect_by: Option<DateTime<Utc>>,
) -> GrantRequestOutcome {
    let retry_after =
        NonZeroU32::new(policy.hold_retry_after_secs.clamp(1, 3600)).unwrap_or(NonZeroU32::MIN);
    GrantRequestOutcome::Held {
        retry_after,
        elect_by,
        ask,
    }
}

async fn ask_for(
    ctx: &HcpCtx<'_>,
    hold: &HoldRecord,
    registration: Option<&ClientRegistration>,
) -> Result<ConsentAsk, HcpError> {
    let policy = ctx.policy();
    let operator_id = match registration {
        Some(r) => r.operator.id.to_string(),
        None => operator(policy, &hold.key.issuer)?.id.to_string(),
    };
    let denial = crate::rules::denial_for_operator(ctx, &operator_id).await?;
    let mut effects = effects(policy, hold, registration)?;
    mark_excluded(&mut effects, &denial);
    Ok(ConsentAsk {
        hold: hold.key.clone(),
        parent_thread_id: hold.key.thread_id.clone(),
        effects,
        expires_at: hold.expires_at,
        elect_by: hold.elect_by,
    })
}

/// Tell the person, on each requested category a standing rule denies this
/// client's operator, that it is excluded and will not be granted (HCP 6.3,
/// 6.1.6: "before the approving act, the Authorizing Principal is told which
/// requested categories a rule excludes"). The rule is overridden only by
/// removing it, a separate act.
fn mark_excluded(effects: &mut [Value], denial: &Denial) {
    if denial.is_empty() {
        return;
    }
    for e in effects.iter_mut() {
        if e.get("kind").and_then(Value::as_str) != Some("hcpCategory") {
            continue;
        }
        let Some(category) = e
            .pointer("/detail/category")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            continue;
        };
        if !denial.denies(&category) {
            continue;
        }
        e["detail"]["excludedByStandingRule"] = json!(true);
        let note = " A standing rule you set excludes this category: it will not be \
                    granted unless you remove the rule.";
        if let Some(Value::String(text)) = e.get_mut("summary") {
            *text = summary(format!("{text}{note}"));
        }
    }
}

/// [`HcpProvider::request_grant`](crate::HcpProvider::request_grant) (A3).
pub async fn request_grant(
    ctx: &HcpCtx<'_>,
    request: GrantRequest<'_>,
) -> Result<GrantRequestOutcome, HcpError> {
    let origin = ctx.origin();
    let Some(issuer) = origin.proven_issuer() else {
        return refuse(ctx, origin.sender(), HcpError::ProofRequired).await;
    };
    let Some(thread_id) = origin.thread_id() else {
        return refuse(
            ctx,
            issuer,
            HcpError::Malformed("a grant request carries a threadId"),
        )
        .await;
    };
    if !is_key_segment(thread_id) {
        return refuse(ctx, issuer, HcpError::Malformed(THREAD_ID_NOT_KEY_SAFE)).await;
    }
    let key = HoldKey {
        thread_id: thread_id.to_owned(),
        issuer: issuer.clone(),
    };
    let stores = ctx.stores();

    // Rule 3: a document on this thread from another issuer is refused, and
    // the hold is left as it was.
    if stores
        .holds_on_thread(thread_id)
        .await?
        .iter()
        .any(|h| h.key.issuer != *issuer)
    {
        return refuse(
            ctx,
            issuer,
            HcpError::NotPermitted(NotPermittedCause::ForeignIssuerOnThread),
        )
        .await;
    }

    for _ in 0..CAS_ATTEMPTS {
        let step = match stores.hold_for_update(&key).await? {
            None => boxed(|| first_submission(ctx, &key, &request)).await?,
            Some(read) => boxed(|| resubmission(ctx, &read, &request)).await?,
        };
        if let Step::Answer(answer) = step {
            return answer;
        }
    }
    Err(HcpError::Internal(
        "the hold kept changing under concurrent requests on its thread".into(),
    ))
}

/// A first submission: checked, held, and put to the person. The hold is
/// stored only if none exists (two first submissions racing on one thread:
/// the second reads the first's hold and is answered as a resubmission), and
/// is withdrawn again if another issuer took the thread meanwhile (rule 3), so
/// the person is never asked twice for one thread.
async fn first_submission(
    ctx: &HcpCtx<'_>,
    key: &HoldKey,
    request: &GrantRequest<'_>,
) -> Result<Step, HcpError> {
    let stores = ctx.stores();
    let policy = ctx.policy();
    let issuer = &key.issuer;
    if let Err(e) = check_payload(request.payload) {
        return Ok(Step::Answer(refuse(ctx, issuer, e).await));
    }
    let now = ctx.now();
    let expires_at = whole_seconds(now + std_to_chrono(policy.hold_lifetime));
    let mut hold = HoldRecord {
        key: key.clone(),
        payload_digest: request.payload_digest.to_owned(),
        payload: request.payload.clone(),
        received_at: now,
        expires_at,
        state: HoldState::Pending,
        elect_by: None,
    };
    // The suite's `hcp/grants/elect`, "The election", rule 2: fixed now, after
    // the latest approval, with a few minutes to decide.
    if hold.asks_persistence() {
        hold.elect_by = Some(whole_seconds(
            expires_at + std_to_chrono(policy.election_window),
        ));
    }
    let registration = stores.client(issuer).await?;
    let ask = ask_for(ctx, &hold, registration.as_ref()).await?;
    if !stores.insert_hold(&hold).await? {
        return Ok(Step::Conflict);
    }
    if stores
        .holds_on_thread(&key.thread_id)
        .await?
        .iter()
        .any(|h| h.key.issuer != *issuer)
    {
        stores.remove_hold(key).await?;
        return Ok(Step::Answer(
            refuse(
                ctx,
                issuer,
                HcpError::NotPermitted(NotPermittedCause::ForeignIssuerOnThread),
            )
            .await,
        ));
    }
    Ok(Step::Answer(Ok(held(policy, Some(ask)))))
}

/// A resubmission on a held thread, decided from the hold `read` and the
/// person's decision; every change to the hold is a compare-and-set.
async fn resubmission(
    ctx: &HcpCtx<'_>,
    read: &Read<HoldRecord>,
    request: &GrantRequest<'_>,
) -> Result<Step, HcpError> {
    let stores = ctx.stores();
    let policy = ctx.policy();
    let hold = &read.record;
    let issuer = &hold.key.issuer;

    // Rule 4: a resubmission carries the held payload unchanged.
    if hold.payload_digest != request.payload_digest {
        return Ok(Step::Answer(
            refuse(
                ctx,
                issuer,
                HcpError::Malformed("a resubmission carries the held request's payload unchanged"),
            )
            .await,
        ));
    }

    match hold.state.clone() {
        HoldState::Pending => match &request.consent {
            ConsentStatus::Approved(evidence) if hold.asks_persistence() => {
                boxed(|| await_election(ctx, read, evidence.clone())).await
            }
            ConsentStatus::Approved(evidence) => {
                boxed(|| issue(ctx, read, evidence.clone(), None)).await
            }
            ConsentStatus::Declined => {
                boxed(|| end(ctx, read, HoldEnd::Declined, NotPermittedCause::Declined)).await
            }
            // A consent record no longer pending while the hold is still live
            // is not a lapse: another resubmission took the approval and is
            // issuing the grant now. Hold, and the next resubmission reads
            // the grant (the review's L1).
            ConsentStatus::Expired if ctx.now() < hold.expires_at => {
                Ok(Step::Answer(Ok(held(policy, None))))
            }
            ConsentStatus::Expired => {
                boxed(|| end(ctx, read, HoldEnd::TimedOut, NotPermittedCause::HoldExpired)).await
            }
            _ if ctx.now() >= hold.expires_at => {
                boxed(|| end(ctx, read, HoldEnd::TimedOut, NotPermittedCause::HoldExpired)).await
            }
            ConsentStatus::NotRaised => {
                let registration = stores.client(issuer).await?;
                let ask = ask_for(ctx, hold, registration.as_ref()).await?;
                Ok(Step::Answer(Ok(held(policy, Some(ask)))))
            }
            _ => Ok(Step::Answer(Ok(held(policy, None)))),
        },
        // The suite's `hcp/grants/request` 0.2, rule 7: held until the
        // person elects or `electBy` passes, when it is issued temporary.
        HoldState::AwaitingElection { evidence } => {
            if hold.elect_by.is_none_or(|e| ctx.now() >= e) {
                boxed(|| issue(ctx, read, evidence, Some(no_election()))).await
            } else {
                Ok(Step::Answer(Ok(held_until(policy, None, hold.elect_by))))
            }
        }
        HoldState::Approved { grant_id } => {
            let Some(record) = stores.grant(&grant_id).await? else {
                return boxed(|| end(ctx, read, HoldEnd::Closed, NotPermittedCause::ThreadEnded))
                    .await;
            };
            let window_end = record.first_response_at + std_to_chrono(policy.resubmit_window);
            // A persistent grant has no `expiresAt`, and is not ended by it.
            let ended = stores.tombstone(&grant_id).await?.is_some()
                || ctx.now() >= window_end
                || record.expires_at().is_some_and(|e| ctx.now() >= e);
            if ended {
                return boxed(|| end(ctx, read, HoldEnd::Closed, NotPermittedCause::ThreadEnded))
                    .await;
            }
            // The same grant, a newly minted token, no second `grant.issued`.
            Ok(Step::Answer(Ok(GrantRequestOutcome::Issued(Box::new(
                mint(ctx, &record).await?,
            )))))
        }
        HoldState::Ended { end } => {
            let cause = match end {
                HoldEnd::Declined => NotPermittedCause::Declined,
                HoldEnd::TimedOut => NotPermittedCause::HoldExpired,
                _ => NotPermittedCause::ThreadEnded,
            };
            Ok(Step::Answer(
                refuse(ctx, issuer, HcpError::NotPermitted(cause)).await,
            ))
        }
        #[allow(unreachable_patterns)]
        _ => Err(HcpError::Internal("unknown hold state".into())),
    }
}

/// Until when the VTA remembers `hold`'s thread (hcp.md §5.2, §10; the suite's
/// rule 6 and "After approval"): the last instant a resubmission on it could be
/// answered with anything but a refusal, and the resubmission window after it.
///
/// A resubmission is answered with a grant or a token only while the hold is
/// pending (until `expires_at`, or awaiting election until `elect_by`), while an approval written before then is
/// collected (at most [`APPROVAL_COLLECT_WINDOW`] later, so the grant's first
/// response is no later than that), and for `resubmit_window` after the first
/// response. Past this instant every resubmission on the thread is refused,
/// whatever the hold's state, so its record may go: a request on the thread
/// after that is a new request, and is put to the person again.
#[must_use]
pub fn remembered_until(policy: &HcpPolicy, hold: &HoldRecord) -> DateTime<Utc> {
    latest_issue(hold)
        + std_to_chrono(APPROVAL_COLLECT_WINDOW)
        + std_to_chrono(policy.resubmit_window)
}

/// What one [`sweep_ended_holds`] pass removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SweptHolds {
    /// Holds forgotten.
    pub holds: usize,
    /// `consent:` rows forgotten with their hold.
    pub consents: usize,
}

/// Forget every hold the VTA no longer needs to remember
/// ([`remembered_until`] has passed), and every `consent:` row whose hold is
/// gone. Run on the VTA's own sweep; never a refusal or an audit event, since
/// nothing about a grant changes (a grant, its tokens and its tombstone have
/// their own lives).
pub async fn sweep_ended_holds(
    stores: &HcpStores,
    policy: &HcpPolicy,
    now: DateTime<Utc>,
) -> Result<SweptHolds, HcpError> {
    let mut swept = SweptHolds::default();
    for hold in stores.holds().await? {
        if now >= remembered_until(policy, &hold) {
            stores.remove_hold(&hold.key).await?;
            swept.holds += 1;
        }
    }
    // Read each hold again rather than trusting the pass above: a hold put
    // since then has its `consent:` row written after it (the spine raises the
    // consent once the provider has stored the hold), and must keep it.
    for (digest, key) in stores.consent_holds().await? {
        if stores.hold(&key).await?.is_none() {
            stores.remove_consent_hold(&digest).await?;
            swept.consents += 1;
        }
    }
    // A fetched request's record (`hcp/grants/fetch-request`) goes with its
    // hold, read again for the same reason.
    for fetched in stores.fetched_requests().await? {
        if stores.hold(&fetched.key).await?.is_none() {
            stores.remove_fetched(&fetched.key).await?;
        }
    }
    Ok(swept)
}

/// The person approved: register the client if it is not yet, then — with
/// everything fallible that changes nothing done first — claim the hold for
/// the grant (a compare-and-set, so two resubmissions racing on one approval
/// issue one grant), audit `grant.issued` before the grant is stored
/// (VTI-AUD-003), store the grant and mint the first token, all expiring
/// together.
///
/// A failure after the claim puts the hold back to pending, so the spine's
/// restored approval (`trust_tasks::hcp::handle_grants_request`) is collected
/// by the next resubmission rather than lost (the review's M1). A failure
/// after the grant is stored leaves it approved: the next resubmission is
/// answered from the grant, within the hour.
async fn issue(
    ctx: &HcpCtx<'_>,
    read: &Read<HoldRecord>,
    evidence: ConsentEvidence,
    election: Option<ElectionRecord>,
) -> Result<Step, HcpError> {
    match issue_grant(ctx, read, evidence, election).await? {
        Issue::Issued(record) => Ok(Step::Answer(Ok(GrantRequestOutcome::Issued(Box::new(
            mint(ctx, &record).await?,
        ))))),
        Issue::Not(step) => Ok(step),
    }
}

/// What [`issue_grant`] came to: the grant stored, or another step (the hold
/// ended, or changed since it was read).
enum Issue {
    Issued(Box<GrantRecord>),
    Not(Step),
}

/// The election recorded where none arrived by `electBy` (HCP 6.1.4: the
/// grant is temporary).
fn no_election() -> ElectionRecord {
    ElectionRecord {
        outcome: ElectionOutcome::None,
        modality: None,
    }
}

/// [`issue`] without the token: the grant, issued persistent only where
/// `election` says the person elected it.
async fn issue_grant(
    ctx: &HcpCtx<'_>,
    read: &Read<HoldRecord>,
    evidence: ConsentEvidence,
    election: Option<ElectionRecord>,
) -> Result<Issue, HcpError> {
    let stores = ctx.stores();
    let policy = ctx.policy();
    let hold = &read.record;
    let issuer = hold.key.issuer.clone();
    let now = ctx.now();
    let registration = match stores.client(&issuer).await? {
        Some(r) => r,
        // `record_decision` registers at approval; this covers a decision
        // whose delivery to it failed.
        None => {
            register(
                ctx,
                &hold.key,
                &shown_client_name(&hold.key),
                evidence.decided_at,
            )
            .await?
        }
    };
    let persistent = election
        .as_ref()
        .is_some_and(|e| e.outcome == ElectionOutcome::Persistent);
    let expires_at = (!persistent).then(|| {
        whole_seconds(now + std_to_chrono(lifetime(policy, &hold.payload)))
            .min(latest_expiry(policy, hold))
    });
    let subject_id = ctx.keys().pairwise_subject_id(&issuer).await?;
    let grant_id = GrantId::mint();
    // HCP 6.3 "New grants": no category a standing rule denies this
    // operator; when every requested category is denied, nothing is issued.
    let denial =
        crate::rules::denial_for_operator(ctx, &registration.operator.id.to_string()).await?;
    let requested: Vec<&str> = hold
        .payload
        .access
        .iter()
        .flat_map(|a| a.categories.iter().map(|c| c.as_str()))
        .collect();
    if !requested.is_empty() && requested.iter().all(|c| denial.denies(c)) {
        return Ok(Issue::Not(
            end(ctx, read, HoldEnd::Closed, NotPermittedCause::StandingRule).await?,
        ));
    }
    let grant = build_grant(
        policy,
        &denial,
        &grant_id,
        &registration,
        &subject_id,
        hold,
        whole_seconds(now),
        expires_at,
    )?;
    let record = GrantRecord {
        grant,
        client: issuer.clone(),
        hold: hold.key.clone(),
        consent: evidence.clone(),
        first_response_at: now,
        election: election.clone(),
    };
    let mut approved = hold.clone();
    approved.state = HoldState::Approved {
        grant_id: grant_id.clone(),
    };
    if !stores.replace_hold(read, &approved).await? {
        return Ok(Issue::Not(Step::Conflict));
    }
    let stored = async {
        let mut event = HcpEvent::new(HcpEventKind::GrantIssued, EventOutcome::Success)
            .with_grant(&grant_id)
            .with_client(&issuer)
            .with_consent(evidence.modality.clone(), evidence.acr.clone())
            .with_request_thread(hold.key.thread_id.clone());
        if let Some(e) = election {
            event = event.with_election(e);
        }
        events::record(ctx, &event).await?;
        if !stores.insert_grant(&record).await? {
            return Err(HcpError::Internal("grant id collision".into()));
        }
        Ok(())
    }
    .await;
    if let Err(e) = stored {
        // Nothing was issued: give the thread back to the approval.
        if let Some(now_read) = stores.hold_for_update(&hold.key).await?
            && now_read.record.state == approved.state
            && !stores.replace_hold(&now_read, hold).await?
        {
            tracing::warn!("an hcp hold changed while a failed issue was undone");
        }
        return Err(e);
    }
    Ok(Issue::Issued(Box::new(record)))
}

/// The person approved a request that asked for persistence: nothing is
/// issued yet (the suite's `hcp/grants/elect`, "The election", rule 2). The
/// approval is kept in the hold, so it is spent only by the grant; past
/// `electBy` the grant is issued temporary at once.
async fn await_election(
    ctx: &HcpCtx<'_>,
    read: &Read<HoldRecord>,
    evidence: ConsentEvidence,
) -> Result<Step, HcpError> {
    if read.record.elect_by.is_none_or(|e| ctx.now() >= e) {
        return issue(ctx, read, evidence, Some(no_election())).await;
    }
    let mut awaiting = read.record.clone();
    awaiting.state = HoldState::AwaitingElection { evidence };
    if !ctx.stores().replace_hold(read, &awaiting).await? {
        return Ok(Step::Conflict);
    }
    Ok(Step::Answer(Ok(held_until(
        ctx.policy(),
        None,
        read.record.elect_by,
    ))))
}

/// Register the client of `hold` (the first registration stands).
async fn register(
    ctx: &HcpCtx<'_>,
    hold: &HoldKey,
    name: &str,
    at: DateTime<Utc>,
) -> Result<ClientRegistration, HcpError> {
    let reg = ClientRegistration {
        client: hold.issuer.clone(),
        name: name.to_owned(),
        operator: operator(ctx.policy(), &hold.issuer)?,
        notice_vid: hold.issuer.clone(),
        registered_at: at,
    };
    if ctx.stores().register_client(&reg).await? {
        Ok(reg)
    } else {
        ctx.stores()
            .client(&hold.issuer)
            .await?
            .ok_or_else(|| HcpError::Internal("registration vanished".into()))
    }
}

/// [`HcpProvider::record_decision`](crate::HcpProvider::record_decision) (A3):
/// an approval registers the client (hcp.md §5.2, decision 10); a decline ends
/// the hold, so the next resubmission is `permissionDenied`.
pub async fn record_decision(
    ctx: &HcpCtx<'_>,
    hold: &HoldKey,
    decision: ConsentDecision,
) -> Result<(), HcpError> {
    let stores = ctx.stores();
    if stores.hold(hold).await?.is_none() {
        return Err(HcpError::Internal(
            "a decision on a hold that is not stored".into(),
        ));
    }
    match decision {
        ConsentDecision::Approved {
            evidence,
            confirmed_name,
        } => {
            register(ctx, hold, &confirmed_name, evidence.decided_at).await?;
            // A request that asked for persistence now awaits the person's
            // election, so `hcp/grants/elect` can arrive before the client
            // resubmits.
            for _ in 0..CAS_ATTEMPTS {
                let Some(read) = stores.hold_for_update(hold).await? else {
                    break;
                };
                if read.record.state != HoldState::Pending || !read.record.asks_persistence() {
                    break;
                }
                let mut awaiting = read.record.clone();
                awaiting.state = HoldState::AwaitingElection {
                    evidence: evidence.clone(),
                };
                if stores.replace_hold(&read, &awaiting).await? {
                    break;
                }
            }
        }
        ConsentDecision::Declined => {
            for _ in 0..CAS_ATTEMPTS {
                let Some(read) = stores.hold_for_update(hold).await? else {
                    break;
                };
                if read.record.state != HoldState::Pending {
                    break;
                }
                let mut ended = read.record.clone();
                ended.state = HoldState::Ended {
                    end: HoldEnd::Declined,
                };
                if stores.replace_hold(&read, &ended).await? {
                    break;
                }
            }
        }
        #[allow(unreachable_patterns)]
        _ => return Err(HcpError::Internal("unknown consent decision".into())),
    }
    Ok(())
}

/// [`HcpProvider::elect_grant`](crate::HcpProvider::elect_grant) (C9; the
/// suite's `hcp/grants/elect`): the person's election of persistence for a
/// request they approved, from their Management Client. Issues the grant with
/// the type elected, once; past `electBy`, issues it temporary and refuses
/// with `electionClosed`; a second election is `alreadyElected`. The grant's
/// token is collected by the client's next resubmission.
pub async fn elect(
    ctx: &HcpCtx<'_>,
    authority: &ManagementAuthority,
    payload: &grants_elect::Payload,
) -> Result<ElectedGrant, HcpError> {
    // The spine resolved the Management Client; an election is the person's
    // own act over their own requests (HCP 6.1).
    let _ = authority;
    if !is_key_segment(payload.request_thread_id.as_str()) {
        return Err(HcpError::Malformed(THREAD_ID_NOT_KEY_SAFE));
    }
    let stores = ctx.stores();
    // Rule 3 of `hcp/grants/request` keeps one issuer per thread.
    let holds = stores
        .holds_on_thread(payload.request_thread_id.as_str())
        .await?;
    let [hold] = holds.as_slice() else {
        return Err(HcpError::ElectNotAwaiting);
    };
    let key = hold.key.clone();
    let elected = match payload.grant_type {
        grants_elect::PayloadGrantType::Persistent => ElectionOutcome::Persistent,
        _ => ElectionOutcome::Declined,
    };
    for _ in 0..CAS_ATTEMPTS {
        let Some(read) = stores.hold_for_update(&key).await? else {
            return Err(HcpError::ElectNotAwaiting);
        };
        if !read.record.asks_persistence() {
            return Err(HcpError::ElectNotAwaiting);
        }
        match read.record.state.clone() {
            HoldState::AwaitingElection { evidence } => {
                let closed = read.record.elect_by.is_none_or(|e| ctx.now() >= e);
                let election = if closed {
                    no_election()
                } else {
                    ElectionRecord {
                        outcome: elected,
                        // Absent, the approval's modality (the suite's
                        // `modality`).
                        modality: Some(
                            payload
                                .modality
                                .as_ref()
                                .map_or_else(|| evidence.modality.clone(), |m| m.to_string()),
                        ),
                    }
                };
                match issue_grant(ctx, &read, evidence, Some(election)).await? {
                    Issue::Issued(record) if closed => {
                        return Err(HcpError::ElectionClosed {
                            grant_id: record.grant_id(),
                        });
                    }
                    Issue::Issued(record) => {
                        return Ok(ElectedGrant {
                            grant_id: record.grant_id(),
                            persistent: record.expires_at().is_none(),
                            expires_at: record.expires_at(),
                        });
                    }
                    Issue::Not(Step::Conflict) => {}
                    Issue::Not(Step::Answer(Err(e))) => return Err(e),
                    Issue::Not(Step::Answer(Ok(_))) => {
                        return Err(HcpError::Internal(
                            "an election answered a grant request".into(),
                        ));
                    }
                }
            }
            HoldState::Approved { grant_id } => {
                let record = stores
                    .grant(&grant_id)
                    .await?
                    .ok_or(HcpError::ElectNotAwaiting)?;
                return Err(match record.election.map(|e| e.outcome) {
                    Some(ElectionOutcome::Persistent) => HcpError::AlreadyElected {
                        grant_id,
                        persistent: true,
                    },
                    Some(ElectionOutcome::Declined) => HcpError::AlreadyElected {
                        grant_id,
                        persistent: false,
                    },
                    _ => HcpError::ElectionClosed { grant_id },
                });
            }
            _ => return Err(HcpError::ElectNotAwaiting),
        }
    }
    Err(HcpError::Internal(
        "the hold kept changing under concurrent elections".into(),
    ))
}
