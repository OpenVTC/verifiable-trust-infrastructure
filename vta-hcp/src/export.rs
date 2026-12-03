//! `hcp/export` (HCP 5.4.1; the suite's `hcp/export` 0.1): the Management
//! Client asks for the person's own export.
//!
//! Pulled forward from V2 so a Management Client can find the `id` of every
//! entry it reads, revises or withdraws by `entryId` (hcp-plan.md §3.4).
//!
//! Requirements:
//!
//! - HCP 5.1, 6.1.9: a governance operation. The method takes a
//!   [`ManagementAuthority`], which the spine builds only for the enrolled
//!   Management Client (DID-proven with no token, or with a management
//!   token); a Context Client's token is refused before this module runs, and
//!   again here.
//! - HCP 5.4.1: the current version of every entry the provider holds,
//!   whatever its `record.status`, each carrying its status, unless
//!   `excludeDeleted` leaves out the `deleted` ones; the standing rules
//!   (HCP 6.3: part of the export), directives and delegations (none: the
//!   Delegated Authorization Profile is V3); superseded versions and the audit
//!   log only where asked. Hard-deleted entries are never held, so never
//!   exported.
//! - `options` always carries `includeVersions` and `includeAudit` (question
//!   42), so the export says whether `versions` and `audit` were asked for;
//!   each is present exactly when asked.
//! - "Export size": one document, bounded by the task's 14 MiB response
//!   `maxDocumentBytes`. An export that would exceed it is refused with
//!   `hcp/export:tooLarge`, never truncated, and records no event.
//! - HCP 5.4.1, 8.1, 8.4: a `context.exported` event recording the options
//!   used, durable before the response (fail closed: no event, no export).
//!   The export's own event is not in the `audit` it carries.
//! - No token and no token hash is ever in an export: entries are rendered
//!   from their stored writes, which hold none, and events are references.

use serde_json::{Value, json};

use crate::audit::event_json;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::entries::{at, entry_json, person_subject_id, provider_id};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{self, EventOutcome, ExportFacts, HcpEvent, HcpEventKind};
use crate::model::EntryStatus;
use crate::wire::export;

/// HCP 5.4.1's JSON-LD context for an export.
pub const EXPORT_CONTEXT: &str = "https://hcp.example/contexts/v2";
/// HCP 5.4.1's `type`.
pub const EXPORT_TYPE: &str = "ContextExport";
/// HCP 5.4.1's `schema`, compared as an exact string.
pub const EXPORT_SCHEMA: &str = "https://hcp.example/spec/export/2.0";

/// The serialized export one response may carry: the task's 14 MiB response
/// `maxDocumentBytes`, less room for the envelope and its proof.
pub const EXPORT_BYTES: usize = 14 * 1024 * 1024 - 64 * 1024;

/// [`HcpProvider::export`](crate::HcpProvider::export).
pub async fn export(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &export::Payload,
) -> Result<export::Response, HcpError> {
    export_within(ctx, by, payload, EXPORT_BYTES).await
}

/// The export document alone — the value [`export`] answers as `export` —
/// for a chunked transfer (`hcp/export/initiate`), whose bytes are the
/// document, bounded at `max_bytes` of it rather than at one response.
///
/// Everything else is [`export`]'s: the same authority check, the same
/// document, and `context.exported` recorded before it is returned, failing
/// closed. An export over `max_bytes` is [`HcpError::ExportTooLarge`] and
/// records nothing, so the caller stages nothing either.
pub async fn export_document(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &export::Payload,
    max_bytes: usize,
) -> Result<Value, HcpError> {
    // `export_within` bounds `{"export": …}`; the document is that less its
    // eleven-byte wrapper and closing brace.
    let response = export_within(ctx, by, payload, max_bytes.saturating_add(12)).await?;
    serde_json::to_value(response.export)
        .map_err(|e| HcpError::Internal(format!("export document: {e}")))
}

/// [`export`], bounded at `limit` serialized bytes.
pub(crate) async fn export_within(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &export::Payload,
    limit: usize,
) -> Result<export::Response, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        let err = HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance);
        events::record_best_effort(ctx, &HcpEvent::denied(HcpEventKind::ContextExported, &err))
            .await;
        return Err(err);
    }
    let exclude_deleted = payload.exclude_deleted.unwrap_or(false);
    let include_versions = payload.include_versions.unwrap_or(false);
    let include_audit = payload.include_audit.unwrap_or(false);

    let person = person_subject_id(ctx, by).await?;
    let stores = ctx.stores();

    // Oldest first, as the person created them; the id breaks a tie.
    let mut held = stores.entries().await?;
    held.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });
    let mut entries = Vec::new();
    let mut versions = Vec::new();
    for entry in held {
        if exclude_deleted && entry.status == EntryStatus::Deleted {
            continue;
        }
        if include_versions {
            for v in stores.entry_versions(&entry.id).await? {
                versions.push(entry_json(ctx, &v).await?);
            }
        }
        entries.push(entry_json(ctx, &entry).await?);
    }

    let mut directives: Vec<_> = stores.all_directives().await?;
    directives.sort_by_key(crate::model::DirectiveRecord::created_at);
    let directives = directives
        .iter()
        .map(|r| {
            serde_json::to_value(&r.directive)
                .map_err(|e| HcpError::Internal(format!("directive: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut options = json!({
        "includeVersions": include_versions,
        "includeAudit": include_audit,
    });
    if payload.exclude_deleted.is_some() {
        options["excludeDeleted"] = json!(exclude_deleted);
    }
    let mut doc = json!({
        "@context": [EXPORT_CONTEXT],
        "type": EXPORT_TYPE,
        "schema": EXPORT_SCHEMA,
        "subject": { "id": person },
        "exportedBy": provider_id(ctx),
        "exportedAt": at(ctx.now()),
        "options": options,
        "entries": entries,
        "rules": crate::rules::all_wire(ctx).await?,
        "directives": directives,
        "delegations": Value::Array(Vec::new()),
    });
    if include_versions {
        doc["versions"] = json!(versions);
    }
    if include_audit {
        // HCP 8.1: the log holds what happened; a `denied` row is not answered,
        // as `hcp/audit/read` does not answer it.
        let mut audit = Vec::new();
        for (_, row) in events::index_rows_keyed(stores).await? {
            if row.event.outcome == EventOutcome::Denied || row.event.at.is_none() {
                continue;
            }
            audit.push(event_json(ctx, by, &row).await?);
        }
        doc["audit"] = json!(audit);
    }

    let response = json!({ "export": doc });
    // "Export size": refused whole, never cut short, and no event recorded.
    let bytes = serde_json::to_vec(&response)
        .map_err(|e| HcpError::Internal(format!("export: {e}")))?
        .len();
    if bytes > limit {
        return Err(HcpError::ExportTooLarge);
    }
    let response: export::Response = serde_json::from_value(response)
        .map_err(|e| HcpError::Internal(format!("export response: {e}")))?;

    // Durable before the response (HCP 8.4), failing closed.
    events::record(
        ctx,
        &HcpEvent::new(HcpEventKind::ContextExported, EventOutcome::Success)
            .with_subject(person)
            .with_export(ExportFacts::new(
                exclude_deleted,
                include_versions,
                include_audit,
            )),
    )
    .await?;
    Ok(response)
}
