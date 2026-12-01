//! `hcp/entries/get`, `hcp/entries/revise` and `hcp/entries/withdraw` (task H1;
//! hcp-plan.md §3.4; the suite's tasks of the same names, 0.1), and an entry's
//! version history.
//!
//! Requirements:
//!
//! - HCP 5.2.2, 5.2.4, 5.2.5, the suite's question 6: exactly one of `ref` and
//!   `entryId`, both or neither `malformedRequest`. Every caller here holds a
//!   grant token, so is a Context Client (the VTA issues no Management Client
//!   token yet, hcp.md §4.4): `entryId` is `permissionDenied`, and a `ref` must
//!   be one disclosed to the client under the same grant
//!   ([`crate::refs::resolve_disclosed`]).
//! - HCP 5.5, SPEC §8.2.1: an entry that does not exist, is outside the grant,
//!   whose `ref` belongs to another grant, that is not `active`, or (get) for
//!   which `purpose` is not approved, all answer the one `permissionDenied`, so
//!   neither existence nor history is disclosed. A `version` the entry does not
//!   have reads the same (`hcp/entries/get`, "Errors").
//! - HCP 5.2.2: get needs at least one of the entry's categories within the
//!   grant for `purpose` ([`crate::check::Demand::read`]), and the entry's
//!   `permittedPurposes`, where present, to include it; the answer is a
//!   `Disclosure` with `minimization.method` `none` and the directives that
//!   apply, a list (question 42).
//! - HCP 5.2.4, 5.2.5: revise and withdraw need `write` on every category of
//!   the entry ([`crate::check::Demand::write_any`]).
//! - HCP 5.1, 5.2.4: a revision writes version `expectedVersion + 1` only if
//!   `expectedVersion` is current (else `hcp:versionConflict`, after the
//!   authorization checks, nothing changed), keeps the replaced version whole
//!   ([`crate::HcpStores::revise_entry`]), and never changes `schema`,
//!   `subject` or `classification`. The VTA's write rules for create hold for
//!   the revised version too: `person-declared` only, no `evidence`, no
//!   relationships ([`crate::entries::check_write`]).
//! - HCP 5.2.5, question 10: a withdrawal sets the entry `deleted`, never
//!   hard-deletes, answers `hardDeleted: false`; withdrawing a withdrawn entry
//!   succeeds again and is audited again.
//! - HCP 8.1, VTI-AUD-003: `context.read`, `context.revised` and
//!   `context.withdrawn` are recorded before the disclosure or the change,
//!   failing closed; a refusal leaves a `denied` row. A revision and a
//!   withdrawal record the client's `reason` (HCP 5.2.4, 5.2.5).
//! - A re-delivered document (same `id` and content) is absorbed by the
//!   spine's duplicate-execution record and answered with the original
//!   response (SPEC §7.2 item 11; the suite's "Repeated requests").

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use serde_json::{Map, Value, json};

use crate::check::VerifiedGrant;
use crate::ctx::HcpCtx;
use crate::entries::{at, check_write, disclosure_json, use_until};
use crate::error::{HcpError, NotPermittedCause, OutsideGrantCause};
use crate::events::{self, DisclosedEntry, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{EntryAuthorRecord, EntryRecord, EntryStatus};
use crate::refs::resolve_disclosed;
use crate::wire::{entries_get, entries_revise, entries_withdraw};

/// The `minimization.method` of a get: none, since the caller names one entry
/// (HCP 5.2.2, 7.5).
pub const GET_METHOD: &str = "none";

/// The `message` refusing a request that names its entry by both `ref` and
/// `entryId`, or by neither (the suite's question 6).
pub const NAME_ONE: &str = "name the entry by exactly one of ref and entryId";

/// How many times a withdrawal re-reads an entry a concurrent revision
/// changed before giving up.
const WITHDRAW_ATTEMPTS: usize = 4;

/// The `ref` a request names, from its `ref` and `entryId` members.
fn named_ref(r#ref: Option<&str>, entry_id: bool) -> Result<&str, HcpError> {
    match (r#ref, entry_id) {
        (Some(r), false) => Ok(r),
        // Every caller here is a Context Client: it knows `ref`s only.
        (None, true) => Err(HcpError::NotPermitted(
            NotPermittedCause::EntryIdFromContextClient,
        )),
        _ => Err(HcpError::Malformed(NAME_ONE)),
    }
}

/// The entry `r#ref` names under `grant`, if it is still `active`.
async fn active_entry(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    r#ref: &str,
) -> Result<EntryRecord, HcpError> {
    match resolve_disclosed(ctx, &grant.grant_id(), grant.client(), r#ref).await? {
        Some(e) if e.is_active() => Ok(e),
        _ => Err(HcpError::OutsideGrant(OutsideGrantCause::UndisclosedRef)),
    }
}

/// Whether `grant` gives `write` on every category of `entry` (the grant was
/// checked with [`crate::check::Demand::write_any`], so its categories are
/// every one it gives `write` on).
fn writable(grant: &VerifiedGrant, entry: &EntryRecord) -> Result<(), HcpError> {
    let granted = grant.categories();
    if entry.categories().iter().all(|c| granted.contains(c)) {
        Ok(())
    } else {
        Err(HcpError::OutsideGrant(OutsideGrantCause::EntryCategory))
    }
}

fn read<T: serde::de::DeserializeOwned>(what: &str, v: Value) -> Result<T, HcpError> {
    serde_json::from_value(v).map_err(|e| HcpError::Internal(format!("{what}: {e}")))
}

/// A refusal of an act of `kind` under `grant`, recorded best effort (a
/// refusal is never turned into another answer by the audit trail).
async fn refused<T>(
    ctx: &HcpCtx<'_>,
    kind: HcpEventKind,
    grant: &VerifiedGrant,
    err: HcpError,
) -> Result<T, HcpError> {
    let ev = HcpEvent::denied(kind, &err)
        .with_grant(&grant.grant_id())
        .with_client(grant.client());
    events::record_best_effort(ctx, &ev).await;
    Err(err)
}

/// [`HcpProvider::get_entry`](crate::HcpProvider::get_entry) (H1).
///
/// `grant` was checked with [`crate::check::Demand::read`] for every granted
/// category under `purpose`.
pub async fn get(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_get::Payload,
) -> Result<entries_get::Response, HcpError> {
    let kind = HcpEventKind::ContextRead;
    let now = ctx.now();
    let purpose = payload.purpose.0.clone();
    let r#ref = match named_ref(
        payload.ref_.as_ref().map(|r| r.as_str()),
        payload.entry_id.is_some(),
    ) {
        Ok(r) => r.to_owned(),
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    let current = match active_entry(ctx, grant, &r#ref).await {
        Ok(e) => e,
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    let entry = match payload.version.map(NonZeroU64::get) {
        Some(v) if v != current.version.get() => {
            match ctx.stores().entry_version(&current.id, v).await? {
                Some(e) => e,
                None => {
                    let e = HcpError::OutsideGrant(OutsideGrantCause::UnknownVersion);
                    return refused(ctx, kind, grant, e).await;
                }
            }
        }
        _ => current,
    };
    let within: Vec<String> = entry
        .categories()
        .into_iter()
        .filter(|c| grant.categories().contains(c))
        .collect();
    if within.is_empty() {
        let e = HcpError::OutsideGrant(OutsideGrantCause::Category);
        return refused(ctx, kind, grant, e).await;
    }
    if let Some(permitted) = &entry.write.assertion.permitted_purposes
        && !permitted.iter().any(|p| p.0 == purpose)
    {
        let e = HcpError::OutsideGrant(OutsideGrantCause::EntryPurpose);
        return refused(ctx, kind, grant, e).await;
    }

    let until = use_until(now, grant.expires_at());
    let disclosed = disclosure_json(&entry, &r#ref, Some(&within), until)?;
    let retrieval_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let categories: BTreeSet<String> = within.iter().cloned().collect();
    let directives = crate::directives::for_client(ctx, grant.client(), &categories).await?;

    // Audit before disclosing, failing closed (VTI-AUD-003, HCP 5.2.2, 8.1).
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_grant(&grant.grant_id())
        .with_client(grant.client())
        .with_purpose(purpose)
        .with_categories(within.clone())
        .with_refs(vec![r#ref])
        .with_use_until(until)
        .with_disclosed(
            retrieval_id.clone(),
            vec![DisclosedEntry::new(
                entry.id.clone(),
                entry.version.get(),
                until,
                within,
            )],
        );
    events::record(ctx, &ev).await?;

    read(
        "get response",
        json!({
            "entry": disclosed,
            "retrievalId": retrieval_id,
            "minimization": { "method": GET_METHOD },
            "directives": directives,
            "respondedAt": at(now),
        }),
    )
}

/// `base` with every member of `over` set over it (one level).
fn overlay(base: &Value, over: &Value) -> Value {
    let mut out = base.as_object().cloned().unwrap_or_default();
    if let Some(o) = over.as_object() {
        for (k, v) in o {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

/// The write of the revised version: `prior`'s `schema`, `subject` and
/// `classification` (a revision never changes them, HCP 4.2.1, 5.2.4), with
/// the revision's `content`; its `assertion` whole, `declarationType`
/// defaulting to the prior one, or the prior assertion when the revision names
/// none; and its `record.provenance` over the prior one (whose `source` a
/// revision need not repeat).
fn revised_write(
    prior: &EntryRecord,
    payload: &entries_revise::Payload,
) -> Result<Value, HcpError> {
    let enc = |what: &str, v: Result<Value, serde_json::Error>| {
        v.map_err(|e| HcpError::Internal(format!("{what}: {e}")))
    };
    let mut write = enc("stored entry", serde_json::to_value(&prior.write))?;
    let obj = write
        .as_object_mut()
        .ok_or_else(|| HcpError::Internal("stored entry".into()))?;
    obj.insert(
        "content".into(),
        enc("revised content", serde_json::to_value(&payload.content))?,
    );
    if let Some(evidence) = &payload.evidence {
        obj.insert(
            "evidence".into(),
            enc("revised evidence", serde_json::to_value(evidence))?,
        );
    }
    if let Some(assertion) = &payload.assertion {
        let mut revised = enc("revised assertion", serde_json::to_value(assertion))?;
        if let Some(r) = revised.as_object_mut()
            && !r.contains_key("declarationType")
            && let Some(dt) = obj
                .get("assertion")
                .and_then(|a| a.get("declarationType"))
                .cloned()
        {
            r.insert("declarationType".into(), dt);
        }
        obj.insert("assertion".into(), revised);
    }
    if let Some(record) = &payload.record {
        let revised = enc("revised record", serde_json::to_value(record))?;
        let prior_record = obj.get("record").cloned().unwrap_or(Value::Null);
        let mut merged: Map<String, Value> = prior_record.as_object().cloned().unwrap_or_default();
        if let Some(p) = revised.get("provenance") {
            let base = merged.get("provenance").cloned().unwrap_or(Value::Null);
            merged.insert("provenance".into(), overlay(&base, p));
        }
        if let Some(r) = revised.get("relationships") {
            merged.insert("relationships".into(), r.clone());
        }
        obj.insert("record".into(), Value::Object(merged));
    }
    Ok(write)
}

/// [`HcpProvider::revise_entry`](crate::HcpProvider::revise_entry) (H1).
///
/// `grant` was checked with [`crate::check::Demand::write_any`].
pub async fn revise(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_revise::Payload,
) -> Result<entries_revise::Response, HcpError> {
    let kind = HcpEventKind::ContextRevised;
    let now = ctx.now();
    let r#ref = match named_ref(
        payload.ref_.as_ref().map(|r| r.as_str()),
        payload.entry_id.is_some(),
    ) {
        Ok(r) => r.to_owned(),
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    let current = match active_entry(ctx, grant, &r#ref).await {
        Ok(e) => e,
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    if let Err(e) = writable(grant, &current) {
        return refused(ctx, kind, grant, e).await;
    }
    // After the authorization checks, so a caller that may not see the entry
    // never learns its version (`hcp/entries/revise`, "Errors").
    if payload.expected_version != current.version {
        return refused(ctx, kind, grant, HcpError::VersionConflict).await;
    }
    let write_json = revised_write(&current, payload)?;
    if let Err(e) = check_write(&write_json) {
        return refused(ctx, kind, grant, e).await;
    }
    let write = match serde_json::from_value(write_json) {
        Ok(w) => w,
        Err(_) => {
            let e = HcpError::Malformed("the revision does not make a valid entry");
            return refused(ctx, kind, grant, e).await;
        }
    };
    let Some(read_current) = ctx.stores().entry_for_update(&current.id).await? else {
        let e = HcpError::OutsideGrant(OutsideGrantCause::UndisclosedRef);
        return refused(ctx, kind, grant, e).await;
    };
    if read_current.record.version != current.version || !read_current.record.is_active() {
        return refused(ctx, kind, grant, HcpError::VersionConflict).await;
    }
    let version = current.version.saturating_add(1);
    let revised = EntryRecord {
        id: current.id.clone(),
        version,
        write,
        author: EntryAuthorRecord::Client {
            client: grant.client().clone(),
            grant_id: grant.grant_id(),
        },
        created_at: current.created_at,
        version_recorded_at: Some(now),
        status: EntryStatus::Active,
    };
    let until = use_until(now, grant.expires_at());

    // Audit before the change, failing closed (VTI-AUD-003, HCP 8.1).
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_grant(&grant.grant_id())
        .with_client(grant.client())
        .with_entry(&current.id)
        .with_categories(current.categories())
        .with_refs(vec![r#ref.clone()])
        .with_use_until(until)
        .with_version(version.get())
        .with_reason(payload.reason.as_str());
    events::record(ctx, &ev).await?;
    if !ctx.stores().revise_entry(&read_current, &revised).await? {
        // Another revision or a withdrawal landed between the read and the
        // write: nothing was written, and the row above is followed by this
        // refusal's, so the person's log shows the attempt did not take.
        return refused(ctx, kind, grant, HcpError::VersionConflict).await;
    }

    let disclosed = disclosure_json(&revised, &r#ref, None, until)?;
    read("revise response", json!({ "entry": disclosed }))
}

/// [`HcpProvider::withdraw_entry`](crate::HcpProvider::withdraw_entry) (H1).
///
/// `grant` was checked with [`crate::check::Demand::write_any`].
pub async fn withdraw(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_withdraw::Payload,
) -> Result<entries_withdraw::Response, HcpError> {
    let kind = HcpEventKind::ContextWithdrawn;
    let r#ref = match named_ref(
        payload.ref_.as_ref().map(|r| r.as_str()),
        payload.entry_id.is_some(),
    ) {
        Ok(r) => r.to_owned(),
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    // A withdrawn entry may be withdrawn again (question 10), so its status is
    // not a refusal here.
    let entry = match resolve_disclosed(ctx, &grant.grant_id(), grant.client(), &r#ref).await? {
        Some(e) => e,
        None => {
            let e = HcpError::OutsideGrant(OutsideGrantCause::UndisclosedRef);
            return refused(ctx, kind, grant, e).await;
        }
    };
    if let Err(e) = writable(grant, &entry) {
        return refused(ctx, kind, grant, e).await;
    }

    // Audit before the change, failing closed (VTI-AUD-003, HCP 8.1); a repeat
    // is audited again (question 10).
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_grant(&grant.grant_id())
        .with_client(grant.client())
        .with_entry(&entry.id)
        .with_categories(entry.categories())
        .with_refs(vec![r#ref.clone()])
        .with_reason(payload.reason.as_str());
    events::record(ctx, &ev).await?;
    let mut withdrawn = false;
    for _ in 0..WITHDRAW_ATTEMPTS {
        let Some(read_current) = ctx.stores().entry_for_update(&entry.id).await? else {
            return Err(HcpError::Internal(
                "entry vanished during a withdrawal".into(),
            ));
        };
        if !read_current.record.is_active() {
            withdrawn = true;
            break;
        }
        let mut next = read_current.record.clone();
        next.status = EntryStatus::Deleted;
        if ctx.stores().replace_entry(&read_current, &next).await? {
            withdrawn = true;
            break;
        }
    }
    if !withdrawn {
        return Err(HcpError::Internal(
            "the entry kept changing during a withdrawal".into(),
        ));
    }

    read(
        "withdraw response",
        json!({
            "ref": r#ref,
            "status": EntryStatus::Deleted.as_str(),
            "hardDeleted": false,
            "respondedAt": at(ctx.now()),
        }),
    )
}
