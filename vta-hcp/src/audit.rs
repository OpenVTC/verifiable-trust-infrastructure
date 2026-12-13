//! `hcp/audit/read` (task A6; hcp.md §7; the suite's `hcp/audit/read` 0.1).
//!
//! Requirements:
//!
//! - HCP 8.3, 6.1.9: the log is read only by the Management Client acting for
//!   the person; a Context Client never reads it. The method takes a
//!   [`ManagementAuthority`], which the spine builds only for the enrolled
//!   admin DID with no `accessToken`; everything else is refused before this
//!   module runs (`vta-service`'s `trust_tasks::hcp::governance`).
//! - HCP 8.2, VTI-AUD-005: one `AuditEvent` per HCP event the provider
//!   recorded, read from `hcp_audit_index` (the projection of the hash
//!   chain, [`crate::events`]). Every event carries `entryId`,
//!   `relatedEntryId`, `purpose`, `purposeDescription` and `grantId`, a value
//!   or null (question 42). Entries are named by their stable `id`, never a
//!   client's `ref`. References only: no content, no query text, and
//!   `purposeDescription` null, since the provider never records a client's
//!   free text about the person.
//! - HCP 8.1: the log holds what happened. A refusal is in the chain (and
//!   logged with `security_alert` where it is one), but an act that did not
//!   happen is not an HCP event, so a `denied` row is not answered here.
//! - HCP 8.3, question 29 and 30: `client` (initiator or the grant's client),
//!   `category`, `eventType`, and `from`/`to` (both inclusive) filter; filters
//!   narrow what the caller may read and never widen it.
//! - HCP 9.5, question 3: oldest first, `limit` (default
//!   [`DEFAULT_PAGE`], at most 1000) and the response's size bound, with an
//!   opaque `nextCursor` ([`crate::cursor`]) present only while events remain.
//! - HCP 8.1: reading the log appends no HCP event. (The spine records the
//!   read as an ordinary VTA operation, VTI-AUD-006.)

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
/// A document instant as this crate's chrono clock reads it.
fn to_chrono(t: &affinidi_time::Rfc3339Timestamp) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::<chrono::Utc>::from(t.system_time())
}

use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::cursor::{self, Pager};
use crate::entries::{at, provider_id};
use crate::error::HcpError;
use crate::events::{self, EventOutcome, HcpEventKind, IndexRow};
use crate::wire::audit_read;

/// The page size when the request names no `limit`.
pub const DEFAULT_PAGE: usize = 100;

/// The serialized events a page may carry: the task's 2 MiB response bound,
/// less room for the envelope and its proof.
pub(crate) const PAGE_BYTES: usize = 2 * 1024 * 1024 - 64 * 1024;

/// The filters a request names, canonically: what a cursor is bound to.
fn filters(payload: &audit_read::Payload) -> String {
    json!({
        "client": payload.client.as_ref().map(|c| c.as_str()),
        "category": payload.category.as_ref().map(|c| c.as_str()),
        "eventType": payload.event_type.as_ref().map(|e| e.as_str()),
        "from": payload.from.as_ref().map(|t| to_chrono(&t.0).timestamp_micros()),
        "to": payload.to.as_ref().map(|t| to_chrono(&t.0).timestamp_micros()),
    })
    .to_string()
}

/// Whether `row` is answered for `payload`'s filters.
fn matches(row: &IndexRow, payload: &audit_read::Payload) -> bool {
    let e = &row.event;
    if e.outcome == EventOutcome::Denied {
        return false;
    }
    let Some(at) = e.at else { return false };
    if let Some(c) = &payload.client {
        let client = c.as_str();
        if row.actor != client && e.client.as_ref().map(|v| v.as_str()) != Some(client) {
            return false;
        }
    }
    if let Some(cat) = &payload.category
        && !e.categories.iter().any(|c| c == cat.as_str())
    {
        return false;
    }
    if let Some(t) = &payload.event_type
        && e.kind.hcp_name() != t.as_str()
    {
        return false;
    }
    !(payload.from.as_ref().is_some_and(|f| at < to_chrono(&f.0))
        || payload.to.as_ref().is_some_and(|t| at > to_chrono(&t.0)))
}

/// The `initiator.id` of an event whose actor a redaction erased.
pub const REDACTED_INITIATOR: &str = "redacted";

/// The HCP 8.2 role of a row's actor: the Management Client, the provider, or
/// (anyone else who acted here) a Context Client.
///
/// A row whose actor a redaction erased (an RTBF redaction of the chain,
/// `vti_common::audit::envelope`, re-projected by
/// [`events::rebuild_index`]) keeps its role, read from the event, and names
/// its initiator [`REDACTED_INITIATOR`]: HCP 3.9 and 8.2 name the provider as
/// initiator only where no client initiated the event, so an erased client
/// or person is never shown as the provider's own act (#2897 item 3).
fn initiator(row: &IndexRow, by: &ManagementAuthority, provider: &str) -> Value {
    if row.actor.is_empty() {
        let e = &row.event;
        let role = match e.kind {
            HcpEventKind::RevocationNotified | HcpEventKind::ContextCredentialStatus => {
                "hcp-provider"
            }
            HcpEventKind::ContextRead | HcpEventKind::ContextShared => "context-client",
            HcpEventKind::ContextCreated
            | HcpEventKind::ContextRevised
            | HcpEventKind::ContextWithdrawn
                if e.grant_id.is_some() =>
            {
                "context-client"
            }
            HcpEventKind::GrantRevoked if e.relinquished => "context-client",
            _ => "management-client",
        };
        let id = if role == "hcp-provider" {
            provider
        } else {
            REDACTED_INITIATOR
        };
        json!({ "role": role, "id": id })
    } else if row.actor == provider {
        json!({ "role": "hcp-provider", "id": provider })
    } else if row.actor == by.admin().as_str() {
        json!({ "role": "management-client", "id": row.actor })
    } else {
        json!({ "role": "context-client", "id": row.actor })
    }
}

/// A grant's `access`, each purpose reduced to its `code`.
fn access_by_reference(access: &Value) -> Value {
    let mut access = access.clone();
    if let Some(details) = access.as_array_mut() {
        for d in details {
            if let Some(purposes) = d.get_mut("purposes").and_then(Value::as_array_mut) {
                for p in purposes {
                    if let Some(obj) = p.as_object_mut() {
                        obj.retain(|k, _| k == "code");
                    }
                }
            }
        }
    }
    access
}

/// The grant an event concerns, as issued, where the provider still holds it.
async fn grant_doc(ctx: &HcpCtx<'_>, e: &events::HcpEvent) -> Result<Option<Value>, HcpError> {
    let Some(g) = &e.grant_id else {
        return Ok(None);
    };
    match ctx.stores().grant(g).await? {
        Some(record) => serde_json::to_value(&record.grant)
            .map(Some)
            .map_err(|e| HcpError::Internal(format!("grant: {e}"))),
        None => Ok(None),
    }
}

/// One index row as the HCP 8.2 `AuditEvent` the person reads.
pub(crate) async fn event_json(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    row: &IndexRow,
) -> Result<Value, HcpError> {
    let e = &row.event;
    let provider = provider_id(ctx);
    let grant = grant_doc(ctx, e).await?;
    let mut participants = Map::new();
    participants.insert("initiator".into(), initiator(row, by, &provider));
    participants.insert("provider".into(), json!({ "id": provider }));
    // The person's own act names the person, the Authorizing Principal, by
    // their own `subject.id`, never the admin DID (HCP 3.4, 8.2).
    if let Some(person) = &e.subject {
        participants.insert("authorizingPrincipal".into(), json!({ "id": person }));
    }
    // HCP 3.9: `authorizingPrincipal` and `requestingParty` are present
    // wherever the event concerns a grant or a disclosure, as the grant
    // binds them (HCP 3.4); an omitted requesting party is the Context
    // Subject. Where the grant is no longer held, the person's own id as
    // this Management Client sees it stands for both.
    if e.grant_id.is_some() {
        let principal = match grant
            .as_ref()
            .and_then(|g| g.pointer("/authorizingPrincipal/id"))
        {
            Some(id) => id.clone(),
            None => json!(crate::entries::person_subject_id(ctx, by).await?),
        };
        let party = grant
            .as_ref()
            .and_then(|g| {
                g.pointer("/requestingParty/id")
                    .or_else(|| g.pointer("/subject/id"))
            })
            .cloned()
            .unwrap_or_else(|| principal.clone());
        participants
            .entry("authorizingPrincipal")
            .or_insert_with(|| json!({ "id": principal }));
        participants.insert("requestingParty".into(), json!({ "id": party }));
    }
    if let Some(client) = &e.client
        && let Some(reg) = ctx.stores().client(client).await?
    {
        participants.insert(
            "clientOperator".into(),
            json!({ "id": reg.operator.id.to_string() }),
        );
    }
    if let Some(r) = &e.retrieval_id {
        participants.insert("retrievalId".into(), json!(r));
    }
    let mut ev = json!({
        "eventId": format!("urn:uuid:{}", e.event_id),
        "eventType": e.kind.hcp_name(),
        "timestamp": at(e.at.unwrap_or_default()),
        "participants": participants,
        "entryId": e.entry_id.as_ref().map(|i| i.as_str()),
        "relatedEntryId": null,
        "purpose": e.purpose,
        "purposeDescription": null,
        "grantId": e.grant_id.as_ref().map(|g| g.as_str()),
    });
    let obj = ev
        .as_object_mut()
        .ok_or_else(|| HcpError::Internal("audit event".into()))?;
    if !e.categories.is_empty() {
        obj.insert("categories".into(), json!(e.categories));
    }
    let data = match e.kind {
        HcpEventKind::ContextRead => {
            obj.insert(
                "disclosed".into(),
                json!(
                    e.disclosed
                        .iter()
                        .map(|d| json!({
                            "entryId": d.entry_id.as_str(),
                            "version": d.version,
                            "useUntil": at(d.use_until),
                        }))
                        .collect::<Vec<_>>()
                ),
            );
            // HCP 8.2: `maxEntries` (a query, as asked), `categoriesSearched`,
            // and `directives`, the `directiveId` of each directive the
            // result carried.
            let mut data = json!({
                "categoriesSearched": e.categories,
                "directives": e.directive_ids,
            });
            if let Some(m) = e.max_entries {
                data["maxEntries"] = json!(m);
            }
            Some(data)
        }
        // HCP 8.2: `version`; a create writes version 1 (HCP 5.2.4), which a
        // row recorded before the version was kept also means.
        HcpEventKind::ContextCreated => Some(json!({ "version": e.version.unwrap_or(1) })),
        // HCP 6.1.6, 8.2: the consent modality and `acr`; `requestThreadId`
        // is ours (HCP 8.2 lets a provider add members): the held request's
        // `threadId`, the consent request's `parentThreadId`, so the
        // Management Client matches its approval to this grant.
        HcpEventKind::GrantIssued => {
            let mut data = Map::new();
            // HCP 8.2: `access`, `grantType` and `expiresAt`, from the grant
            // as issued. Each purpose is named by its code alone: its
            // `description` can be a client's free text, which the log never
            // records (VTI-AUD-005); the grant itself carries it.
            if let Some(g) = &grant {
                if let Some(access) = g.get("access") {
                    data.insert("access".into(), access_by_reference(access));
                }
                for member in ["grantType", "expiresAt"] {
                    if let Some(v) = g.get(member) {
                        data.insert(member.into(), v.clone());
                    }
                }
            }
            if let Some(m) = &e.modality {
                data.insert("modality".into(), json!(m));
                data.insert("acr".into(), json!(e.acr));
            }
            if let Some(t) = &e.request_thread_id {
                data.insert("requestThreadId".into(), json!(t));
            }
            // HCP 6.1.4: the elected type is `grantType`; how the election
            // ended (`none`: no election arrived, so the grant is temporary)
            // and the modality it was made through are ours.
            if let Some(el) = &e.election {
                data.insert("election".into(), json!(el.outcome.as_str()));
                if let Some(m) = &el.modality {
                    data.insert("electionModality".into(), json!(m));
                }
            }
            (!data.is_empty()).then_some(Value::Object(data))
        }
        // HCP 8.2, 6.2.4: `outcome`, `attempts` and `lastUseUntil` (question 59
        // reads this grant's notice outcome from here); `noticeId` is ours.
        HcpEventKind::RevocationNotified => Some(json!({
            "outcome": e.outcome.as_str(),
            "attempts": e.attempts,
            "lastUseUntil": e.use_until.map(at),
            "noticeId": e.notice_id.as_ref().map(|n| n.as_str()),
        })),
        // HCP 5.2.4, 5.2.5, 8.1: the revision's new version and the reason
        // the client gave; a withdrawal's reason.
        HcpEventKind::ContextRevised => Some(json!({
            "version": e.version,
            "reason": e.reason,
        })),
        HcpEventKind::ContextWithdrawn => Some(json!({ "reason": e.reason })),
        // HCP 5.2.8, 8.2: the organization told, when, and whether the grant
        // allowed it.
        // HCP 5.2.8, 8.2: `recipient`, `entries` (each `id`), `purpose`,
        // `sharedAt` and `permitted`.
        HcpEventKind::ContextShared => e.share.as_ref().map(|sh| {
            json!({
                "recipient": { "domain": sh.domain, "name": sh.name },
                "entries": sh
                    .entries
                    .iter()
                    .map(|id| json!({ "id": id.as_str() }))
                    .collect::<Vec<_>>(),
                "purpose": e.purpose,
                "sharedAt": at(sh.shared_at),
                "permitted": sh.permitted,
            })
        }),
        // HCP 5.4.1, 8.2: `context.exported` records the options used.
        HcpEventKind::ContextExported => e.export.as_ref().map(|x| {
            json!({
                "options": {
                    "excludeDeleted": x.exclude_deleted,
                    "includeVersions": x.include_versions,
                    "includeAudit": x.include_audit,
                }
            })
        }),
        // HCP 5.4.3, 8.2: `context.imported` records `outcomes`, each entry's
        // `id` and outcome. `entries` carries the same list, as this
        // provider answered it before 0.7 (HCP 8.2 lets a provider add
        // members); read `outcomes`.
        HcpEventKind::ContextImported => {
            let outcomes: Vec<Value> = e
                .imported
                .iter()
                .map(|i| json!({ "id": i.id, "outcome": i.outcome }))
                .collect();
            Some(json!({ "outcomes": outcomes, "entries": outcomes }))
        }
        // HCP 3.8, 8.2: the person's decision and the version it was made on.
        HcpEventKind::ContextConfirmed => Some(json!({
            "disposition": e.disposition,
            "version": e.version,
        })),
        // HCP 4.2.1, 4.2.6, 8.2: `from` and `to`, each a list of categories,
        // or of purpose codes, null where there was or is no narrowing.
        HcpEventKind::ContextRecategorized | HcpEventKind::ContextRestricted => e
            .change
            .as_ref()
            .map(|c| json!({ "from": c.from, "to": c.to })),
        // HCP 14.7, 8.2: `context.credentialStatus` records the evidence
        // item, its role, the status and the entry's status after; never
        // the status list or the index.
        HcpEventKind::ContextCredentialStatus => e.credential_status.as_ref().map(|c| {
            json!({
                "evidence": c.evidence,
                "role": c.role,
                "status": c.status,
                "entryStatus": c.entry_status,
            })
        }),
        // HCP 8.1, 8.2: `rule.set` and `rule.removed` record `ruleId`,
        // `operators`, `requires`, `categories` and `setBy`.
        HcpEventKind::RuleSet | HcpEventKind::RuleRemoved => e.rule.as_ref().map(|r| {
            let mut data = json!({ "ruleId": r.rule_id.as_str(), "setBy": r.set_by });
            if !r.operators.is_empty() {
                data["operators"] = json!(r.operators);
            }
            if !r.requires.is_empty() {
                data["requires"] = json!(r.requires);
            }
            if !e.categories.is_empty() {
                data["categories"] = json!(e.categories);
            }
            data
        }),
        // HCP 8.2: `directive.set` records `directiveId`, `action`, `effect`,
        // `categories`, `operators` and `setBy`; never the `text`.
        HcpEventKind::DirectiveSet | HcpEventKind::DirectiveRemoved => {
            e.directive.as_ref().map(|d| {
                let mut data = json!({
                    "directiveId": d.directive_id.as_str(),
                    "action": d.action,
                    "effect": d.effect,
                    "setBy": d.set_by,
                });
                if !e.categories.is_empty() {
                    data["categories"] = json!(e.categories);
                }
                if !d.operators.is_empty() {
                    data["operators"] = json!(d.operators);
                }
                data
            })
        }
        _ => None,
    };
    if let Some(d) = data {
        obj.insert("data".into(), d);
    }
    Ok(ev)
}

/// The page size `limit` asks for.
pub(crate) fn page_size(limit: Option<std::num::NonZeroU64>) -> usize {
    limit.map_or(DEFAULT_PAGE, |l| {
        usize::try_from(l.get().min(1000)).unwrap_or(DEFAULT_PAGE)
    })
}

/// [`HcpProvider::read_audit`](crate::HcpProvider::read_audit) (A6).
pub async fn read(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &audit_read::Payload,
) -> Result<audit_read::Response, HcpError> {
    let filters = filters(payload);
    let after = match &payload.cursor {
        Some(c) => Some(cursor::resume(ctx, by, Pager::Audit, &filters, c.as_str()).await?),
        None => None,
    };
    let size = page_size(payload.limit);
    let mut events = Vec::new();
    let mut bytes = 0usize;
    let mut last: Option<String> = None;
    let mut more = false;
    for (key, row) in events::index_rows_keyed(ctx.stores()).await? {
        if after.as_ref().is_some_and(|a| key.as_str() <= a.as_str()) || !matches(&row, payload) {
            continue;
        }
        if events.len() >= size {
            more = true;
            break;
        }
        let ev = event_json(ctx, by, &row).await?;
        let n = ev.to_string().len() + 1;
        if !events.is_empty() && bytes + n > PAGE_BYTES {
            more = true;
            break;
        }
        bytes += n;
        events.push(ev);
        last = Some(key);
    }
    let mut response = json!({ "events": events });
    if more && let Some(position) = last {
        let token = cursor::issue(ctx, by, Pager::Audit, &filters, position).await?;
        response["nextCursor"] = json!(token);
    }
    serde_json::from_value(response).map_err(|e| HcpError::Internal(format!("audit page: {e}")))
}

/// The latest of two optional instants.
pub(crate) fn latest(a: Option<DateTime<Utc>>, b: DateTime<Utc>) -> DateTime<Utc> {
    a.map_or(b, |a| a.max(b))
}
