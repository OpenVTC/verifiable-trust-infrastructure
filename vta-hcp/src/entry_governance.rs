//! The Management Client's governance over one entry (HCP V2, pulled forward;
//! hcp-plan.md §3.4): `hcp/entries/hard-delete`, `hcp/entries/confirm`,
//! `hcp/entries/set-categories` and `hcp/entries/restrict-purposes`, all 0.1.
//!
//! Requirements:
//!
//! - HCP 5.4, 6.1.9, the suite's questions 37 and 56: governance operations.
//!   Each method takes a [`ManagementAuthority`], which the spine builds only
//!   for the enrolled Management Client (DID-proven with no token, or with a
//!   Management Client token); a Context Client's token is refused before this
//!   module runs, and again here ([`not_a_context_client`]). The entry is
//!   named by `entryId`, in any status.
//! - HCP 5.5, SPEC §8.2.1: an entry that does not exist, a hard-deleted one
//!   included, answers the one `permissionDenied`, so a caller cannot tell an
//!   erased entry from one it may not reach (`hcp/entries/hard-delete`,
//!   "Repeated requests").
//! - HCP 5.4: confirm, set-categories and restrict-purposes take
//!   `expectedVersion`; a version that is not current is
//!   `hcp:versionConflict`, after the authorization checks, and nothing
//!   changes. None of the three makes a new version (HCP 3.8, 4.2.1): each is
//!   a compare-and-set of the current row.
//! - HCP 5.4.2: a hard delete removes the entry and every version
//!   ([`crate::HcpStores::hard_delete_entry`]); nothing returns it again, by
//!   any operation or export. Its `context.hardDeleted` event names the entry
//!   by id and carries none of its content.
//! - HCP 3.8, 4.7.3: a confirmation appends a record (`disposition`,
//!   `confirmedBy` — the person's own `subject.id`, never the admin DID —
//!   `confirmedAt`) to the current version; `rejected` sets the entry
//!   `deleted`, `confirmed` sets it `active`. The VTA holds no conflicts (it
//!   accepts `person-declared` entries only and no relationships), so the
//!   other-entry transitions of HCP 4.7.3 and `conflict.resolved` never arise.
//! - HCP 4.2.1, 4.5: set-categories replaces `classification.categories`
//!   whole; the grants that reach the entry follow from the moment of the
//!   change. Like create, any well-formed category is accepted: the VTA
//!   declares no `supported_categories` (HCP 19, V2).
//! - HCP 4.2.6, 9.4.10: restrict-purposes replaces the person's narrowing
//!   whole; `null` removes it, an empty list permits no purpose. The narrowing
//!   only ever narrows ([`crate::model::EntryRecord::permits_purpose`]).
//! - HCP 8.1, 8.4, VTI-AUD-003: `context.hardDeleted`, `context.confirmed`,
//!   `context.recategorized` and `context.restricted` are recorded before the
//!   change, failing closed; a refusal leaves a `denied` row, best effort.
//! - A re-delivered document is absorbed by the spine's duplicate-execution
//!   record and answered with the original response, for as long as the
//!   acceptance window it applies (the suite's "Repeated requests", question
//!   61); a new document is a new act.

#![allow(deprecated)] // an entry's write is create 0.1's shape, which 0.2 adds only request metadata to.

use serde_json::{Value, json};

use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::entries::{at, entry_json, person_subject_id};
use crate::entry_ops::ENTRY_ID_NOT_KEY_SAFE;
use crate::error::{HcpError, NotPermittedCause, OutsideGrantCause};
use crate::events::{self, ChangeFacts, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{
    ConfirmationRecord, Disposition, EntryId, EntryRecord, EntryStatus, is_key_segment,
};
use crate::store::Read;
use crate::wire::{
    entries_confirm, entries_hard_delete, entries_restrict_purposes, entries_set_categories,
};

/// How many times a governance change re-reads an entry a concurrent writer
/// changed before giving up. Each retry re-checks `expectedVersion`, so a
/// concurrent revision still answers `hcp:versionConflict`.
const ATTEMPTS: usize = 4;

fn read<T: serde::de::DeserializeOwned>(what: &str, v: Value) -> Result<T, HcpError> {
    serde_json::from_value(v).map_err(|e| HcpError::Internal(format!("{what}: {e}")))
}

/// A refusal of the Management Client's act of `kind`, recorded best effort (a
/// refusal is never turned into another answer by the audit trail).
async fn refused<T>(
    ctx: &HcpCtx<'_>,
    kind: HcpEventKind,
    entry: Option<&EntryId>,
    err: HcpError,
) -> Result<T, HcpError> {
    let mut ev = HcpEvent::denied(kind, &err);
    if let Some(id) = entry {
        ev = ev.with_entry(id);
    }
    events::record_best_effort(ctx, &ev).await;
    Err(err)
}

/// A request carrying `accessToken` is honoured only as a Management Client
/// token (HCP 6.1.9): a Context Client's grant token never authorizes
/// governance, whatever its scopes.
fn not_a_context_client(presented: bool, by: &ManagementAuthority) -> Result<(), HcpError> {
    if presented && !by.by_management_token() {
        return Err(HcpError::NotPermitted(
            NotPermittedCause::ContextClientOnGovernance,
        ));
    }
    Ok(())
}

/// The entry `id` names, read for a compare-and-set; one `permissionDenied`
/// for an entry that does not exist, hard-deleted included (HCP 5.5).
async fn held(ctx: &HcpCtx<'_>, id: &EntryId) -> Result<Read<EntryRecord>, HcpError> {
    ctx.stores()
        .entry_for_update(id)
        .await?
        .ok_or(HcpError::OutsideGrant(OutsideGrantCause::UnknownEntry))
}

/// The first part of every governance change: who may act, then which entry,
/// then (only once the caller may see it) the version.
async fn current(
    ctx: &HcpCtx<'_>,
    kind: HcpEventKind,
    by: &ManagementAuthority,
    presented: bool,
    id: &EntryId,
    expected: Option<std::num::NonZeroU64>,
) -> Result<Read<EntryRecord>, HcpError> {
    if let Err(e) = not_a_context_client(presented, by) {
        return refused(ctx, kind, None, e).await;
    }
    // The id becomes a store key segment: refused before any read, and the
    // refusal's row does not carry it.
    if !is_key_segment(id.as_str()) {
        return refused(ctx, kind, None, HcpError::Malformed(ENTRY_ID_NOT_KEY_SAFE)).await;
    }
    let read = match held(ctx, id).await {
        Ok(r) => r,
        Err(e) => return refused(ctx, kind, Some(id), e).await,
    };
    if let Some(v) = expected
        && v != read.record.version
    {
        return refused(ctx, kind, Some(id), HcpError::VersionConflict).await;
    }
    Ok(read)
}

/// Write `change` of the current row of `id` as a compare-and-set, re-reading
/// while a concurrent writer changes it. The audit row is written once,
/// before the first attempt; a lost race re-checks `expected` and answers
/// `hcp:versionConflict` when the version moved.
async fn apply(
    ctx: &HcpCtx<'_>,
    kind: HcpEventKind,
    id: &EntryId,
    expected: std::num::NonZeroU64,
    mut first: Read<EntryRecord>,
    change: impl Fn(&EntryRecord) -> EntryRecord,
) -> Result<EntryRecord, HcpError> {
    for _ in 0..ATTEMPTS {
        let next = change(&first.record);
        if ctx.stores().replace_entry(&first, &next).await? {
            return Ok(next);
        }
        first = match held(ctx, id).await {
            Ok(r) => r,
            Err(e) => return refused(ctx, kind, Some(id), e).await,
        };
        if first.record.version != expected {
            return refused(ctx, kind, Some(id), HcpError::VersionConflict).await;
        }
    }
    Err(HcpError::Internal(
        "the entry kept changing during a governance change".into(),
    ))
}

/// [`HcpProvider::hard_delete_entry`](crate::HcpProvider::hard_delete_entry):
/// the Management Client erases an entry, in any status, with every version
/// (HCP 5.4.2).
pub async fn hard_delete(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_hard_delete::Payload,
) -> Result<entries_hard_delete::Response, HcpError> {
    let kind = HcpEventKind::ContextHardDeleted;
    let id = EntryId::new(payload.entry_id.as_str());
    let mut row = current(ctx, kind, by, payload.access_token.is_some(), &id, None).await?;
    let person = person_subject_id(ctx, by).await?;

    // Durable before the erasure and the answer (HCP 8.4), failing closed.
    // The row names the entry by id and its categories; never its content.
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_subject(person)
        .with_entry(&id)
        .with_categories(row.record.categories());
    events::record(ctx, &ev).await?;
    let mut erased = false;
    for _ in 0..ATTEMPTS {
        if ctx.stores().hard_delete_entry(&row).await? {
            erased = true;
            break;
        }
        // A concurrent writer changed it (any status may be erased): erase
        // what is there now.
        row = match held(ctx, &id).await {
            Ok(r) => r,
            Err(_) => {
                // Erased meanwhile by another request: the outcome stands.
                erased = true;
                break;
            }
        };
    }
    if !erased {
        return Err(HcpError::Internal(
            "the entry kept changing during a hard delete".into(),
        ));
    }

    read(
        "hard-delete response",
        json!({
            "entryId": id.as_str(),
            "hardDeleted": true,
            "respondedAt": at(ctx.now()),
        }),
    )
}

/// [`HcpProvider::confirm_entry`](crate::HcpProvider::confirm_entry): the
/// person's decision on the current version (HCP 3.8, 4.7.3).
pub async fn confirm(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_confirm::Payload,
) -> Result<entries_confirm::Response, HcpError> {
    let kind = HcpEventKind::ContextConfirmed;
    let now = ctx.now();
    let id = EntryId::new(payload.entry_id.as_str());
    let expected = payload.expected_version;
    let first = current(
        ctx,
        kind,
        by,
        payload.access_token.is_some(),
        &id,
        Some(expected),
    )
    .await?;
    let disposition = match payload.disposition {
        entries_confirm::PayloadDisposition::Confirmed => Disposition::Confirmed,
        entries_confirm::PayloadDisposition::Rejected => Disposition::Rejected,
        #[allow(unreachable_patterns)]
        _ => {
            let e = HcpError::Malformed("disposition is confirmed or rejected");
            return refused(ctx, kind, Some(&id), e).await;
        }
    };
    let person = person_subject_id(ctx, by).await?;
    let record = ConfirmationRecord {
        disposition,
        confirmed_by: person.clone(),
        confirmed_at: now,
        confirmed_with: Some(by.admin().clone()),
    };

    // Durable before the change (HCP 8.4), failing closed.
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_subject(person)
        .with_entry(&id)
        .with_categories(first.record.categories())
        .with_version(expected.get())
        .with_disposition(disposition.as_str());
    events::record(ctx, &ev).await?;
    let confirmed = apply(ctx, kind, &id, expected, first, |e| {
        let mut next = e.clone();
        next.confirmations.push(record.clone());
        next.status = match disposition {
            Disposition::Rejected => EntryStatus::Deleted,
            _ => EntryStatus::Active,
        };
        next
    })
    .await?;

    read(
        "confirm response",
        json!({ "entry": entry_json(ctx, &confirmed).await? }),
    )
}

/// [`HcpProvider::set_entry_categories`](crate::HcpProvider::set_entry_categories):
/// the person replaces an entry's categories whole (HCP 4.2.1, 4.5).
pub async fn set_categories(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_set_categories::Payload,
) -> Result<entries_set_categories::Response, HcpError> {
    let kind = HcpEventKind::ContextRecategorized;
    let id = EntryId::new(payload.entry_id.as_str());
    let expected = payload.expected_version;
    let first = current(
        ctx,
        kind,
        by,
        payload.access_token.is_some(),
        &id,
        Some(expected),
    )
    .await?;
    let to: Vec<String> = payload
        .categories
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect();
    // The write's own category type, so a stored row always reads back.
    let categories: Vec<crate::wire::entries_create::Category> =
        match serde_json::to_value(&payload.categories).and_then(serde_json::from_value) {
            Ok(c) => c,
            Err(_) => {
                let e = HcpError::Malformed("categories are not valid entry categories");
                return refused(ctx, kind, Some(&id), e).await;
            }
        };
    let person = person_subject_id(ctx, by).await?;

    // Durable before the change (HCP 8.4), failing closed.
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_subject(person)
        .with_entry(&id)
        .with_categories(to.clone())
        .with_change(ChangeFacts::new(Some(first.record.categories()), Some(to)));
    events::record(ctx, &ev).await?;
    let changed = apply(ctx, kind, &id, expected, first, |e| {
        let mut next = e.clone();
        next.write.classification.categories = categories.clone();
        next
    })
    .await?;

    read(
        "set-categories response",
        json!({ "entry": entry_json(ctx, &changed).await? }),
    )
}

/// [`HcpProvider::restrict_entry_purposes`](crate::HcpProvider::restrict_entry_purposes):
/// the person replaces their narrowing of an entry's purposes whole, or
/// removes it (HCP 4.2.6, 9.4.10).
pub async fn restrict_purposes(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_restrict_purposes::Payload,
) -> Result<entries_restrict_purposes::Response, HcpError> {
    let kind = HcpEventKind::ContextRestricted;
    let id = EntryId::new(payload.entry_id.as_str());
    let expected = payload.expected_version;
    let first = current(
        ctx,
        kind,
        by,
        payload.access_token.is_some(),
        &id,
        Some(expected),
    )
    .await?;
    let to: Option<Vec<String>> = payload
        .permitted_purposes
        .as_ref()
        .map(|p| p.iter().map(|q| q.to_string()).collect());
    let person = person_subject_id(ctx, by).await?;

    // Durable before the change (HCP 8.4), failing closed.
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_subject(person)
        .with_entry(&id)
        .with_categories(first.record.categories())
        .with_change(ChangeFacts::new(
            first.record.restricted_purposes.clone(),
            to.clone(),
        ));
    events::record(ctx, &ev).await?;
    let changed = apply(ctx, kind, &id, expected, first, |e| {
        let mut next = e.clone();
        next.restricted_purposes = to.clone();
        next
    })
    .await?;

    read(
        "restrict-purposes response",
        json!({ "entry": entry_json(ctx, &changed).await? }),
    )
}
