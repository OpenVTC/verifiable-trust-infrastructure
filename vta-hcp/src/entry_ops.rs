//! `hcp/entries/get`, `hcp/entries/revise` and `hcp/entries/withdraw` (task H1;
//! hcp-plan.md §3.4; the suite's tasks of the same names, 0.1), and an entry's
//! version history.
//!
//! Requirements:
//!
//! - HCP 5.2.2, 5.2.4, 5.2.5, the suite's question 6: exactly one of `ref` and
//!   `entryId`, both or neither `malformedRequest`. Every caller here holds a
//!   grant token is a Context Client: `entryId` is `permissionDenied`, and a
//!   `ref` must be one disclosed to the client under the same grant
//!   ([`crate::refs::resolve_disclosed`]). A caller holding a Management
//!   Client token ([`crate::management`]) is the Management Client: it names
//!   the entry by `entryId` (a `ref` is `permissionDenied`), sees it in every
//!   state, receives the whole `Entry` and no directives (`null`), and writes
//!   under no grant (HCP 3.2.3, 4.2.4, 5.2.2, 9.4.2; [`get_managed`],
//!   [`revise_managed`], [`withdraw_managed`]).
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
//!   authorization checks, nothing changed) and the entry is as it was when
//!   the revision began, its categories and the person's narrowing included
//!   (else the same conflict), keeps the replaced version whole
//!   ([`crate::HcpStores::revise_entry`]), and never changes `schema`,
//!   `subject` or `classification`. The VTA's write rules for create hold for
//!   the revised version too, the VC Evidence rules included: a revision
//!   replaces `evidence` whole, omitted meaning none (HCP 5.2.4), and a
//!   content credential is re-verified and accepted only from its issuer
//!   ([`crate::vc_evidence`]); no relationships.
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

#![allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use serde_json::{Map, Value, json};
use std::time::SystemTime;

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::entries::{
    at, check_write_with_evidence, completion, disclosure_json, disclosure_use_until,
    effective_valid_until, entry_json, person_subject_id, reread, withheld, without_purpose,
};
use crate::error::{HcpError, NotPermittedCause, OutsideGrantCause};
use crate::events::{self, DisclosedEntry, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{EntryAuthorRecord, EntryId, EntryRecord, EntryStatus, is_key_segment};
use crate::refs::resolve_disclosed;
use crate::wire::{
    entries_get, entries_get_0_3, entries_revise, entries_revise_0_2, entries_revise_0_3,
    entries_withdraw, entries_withdraw_0_2, entries_withdraw_0_3,
};
use crate::{vc_evidence, vc_status};

/// The `minimization.method` of a get: none, since the caller names one entry
/// (HCP 5.2.2, 7.5).
pub const GET_METHOD: &str = "none";

/// The `message` refusing an `entryId` (or an imported entry's `id`) holding
/// NUL or another control character: the id is a segment of the entry's store
/// keys ([`crate::model::is_key_segment`]).
pub const ENTRY_ID_NOT_KEY_SAFE: &str = "entryId must not contain control characters";

/// The `message` refusing a request that names its entry by both `ref` and
/// `entryId`, or by neither (the suite's question 6).
pub const NAME_ONE: &str = "name the entry by exactly one of ref and entryId";

/// The `message` refusing an `hcp/entries/get/0.3` request that carries
/// `accessToken` and no `purpose` (the suite's question 60): only the
/// Management Client's tokenless read may omit it.
pub const PURPOSE_WITH_TOKEN: &str = "a request that carries accessToken states purpose";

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

/// The entry `r#ref` names under `grant`, if it is still `active` (or, for a
/// revision, `revoked`: HCP 14.7) and no standing rule withholds it from the
/// grant's client.
async fn active_entry(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    r#ref: &str,
    revisable: bool,
) -> Result<EntryRecord, HcpError> {
    match resolve_disclosed(ctx, &grant.grant_id(), grant.client(), r#ref).await? {
        Some(e) if e.is_active() || (revisable && e.is_revisable()) => {
            // Withheld as an entry no grant covers while a compromise mark
            // stands on its write (question 82).
            let history = crate::management_client::key_history(ctx.stores()).await?;
            if crate::management_client::withheld_by_compromise(&history, &e) {
                return Err(HcpError::OutsideGrant(OutsideGrantCause::UndisclosedRef));
            }
            not_withheld(grant, e)
        }
        _ => Err(HcpError::OutsideGrant(OutsideGrantCause::UndisclosedRef)),
    }
}

/// `entry`, unless a standing rule denies the grant's Client Operator any of
/// its categories (HCP 6.3, 4.5, 7.1): then the one `permissionDenied`, as for
/// an entry the client may not reach.
fn not_withheld(grant: &VerifiedGrant, entry: EntryRecord) -> Result<EntryRecord, HcpError> {
    let categories = entry.categories();
    if grant.withholds(categories.iter().map(String::as_str)) {
        return Err(HcpError::OutsideGrant(OutsideGrantCause::StandingRule));
    }
    Ok(entry)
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
    let purpose = payload.purpose.to_string();
    let r#ref = match named_ref(
        payload.ref_.as_ref().map(|r| r.as_str()),
        payload.entry_id.is_some(),
    ) {
        Ok(r) => r.to_owned(),
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    let current = match active_entry(ctx, grant, &r#ref, false).await {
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
    // Both the asserter's list and the person's narrowing (HCP 4.2.6).
    if !entry.permits_purpose(&purpose) {
        let e = HcpError::OutsideGrant(OutsideGrantCause::EntryPurpose);
        return refused(ctx, kind, grant, e).await;
    }
    // Past its `validUntil`, or its content credential's (HCP 14.6).
    if effective_valid_until(&entry).is_some_and(|v| v <= now) {
        let e = HcpError::OutsideGrant(OutsideGrantCause::Expired);
        return refused(ctx, kind, grant, e).await;
    }
    // Its content credential's status, from the cache only (HCP 14.7).
    if !vc_status::disclosable(ctx, &entry, now) {
        let e = HcpError::OutsideGrant(OutsideGrantCause::CredentialStatus);
        return refused(ctx, kind, grant, e).await;
    }

    // The entry's `validUntil` applies first (HCP 7.6 item 1).
    let until = disclosure_use_until(now, grant.expires_at(), &entry);
    let disclosed = disclosure_json(&entry, &r#ref, Some(&within), until)?;
    let retrieval_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let categories: BTreeSet<String> = within.iter().cloned().collect();
    let directives = crate::directives::for_client(ctx, grant.client(), &categories).await?;
    // Built first, so the log holds no disclosure that could not be sent.
    let response = read(
        "get response",
        json!({
            "entry": disclosed,
            "retrievalId": retrieval_id,
            "minimization": { "method": GET_METHOD },
            "directives": directives,
            "respondedAt": at(now),
        }),
    )?;

    // Audit before disclosing, failing closed (VTI-AUD-003, HCP 5.2.2, 8.1),
    // with the `directiveId` of each directive the result carried (HCP 8.2).
    let ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_grant(&grant.grant_id())
        .with_client(grant.client())
        .with_purpose(purpose)
        .with_categories(within.clone())
        .with_refs(vec![r#ref])
        .with_use_until(until)
        .with_directives(&directives)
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
    Ok(response)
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
/// The members of a revision both `hcp/entries/revise` versions carry, read as
/// JSON: 0.2 differs from 0.1 only in `accessToken` being optional (the
/// suite's question 56), so the next version is built the same way from
/// either.
trait Revision {
    fn content(&self) -> Result<Value, serde_json::Error>;
    fn evidence(&self) -> Option<Result<Value, serde_json::Error>>;
    fn assertion(&self) -> Option<Result<Value, serde_json::Error>>;
    fn record(&self) -> Option<Result<Value, serde_json::Error>>;
}

macro_rules! revision {
    ($payload:ty) => {
        impl Revision for $payload {
            fn content(&self) -> Result<Value, serde_json::Error> {
                serde_json::to_value(&self.content)
            }
            fn evidence(&self) -> Option<Result<Value, serde_json::Error>> {
                self.evidence.as_ref().map(serde_json::to_value)
            }
            fn assertion(&self) -> Option<Result<Value, serde_json::Error>> {
                self.assertion.as_ref().map(serde_json::to_value)
            }
            fn record(&self) -> Option<Result<Value, serde_json::Error>> {
                self.record.as_ref().map(serde_json::to_value)
            }
        }
    };
}
revision!(entries_revise::Payload);
revision!(entries_revise_0_2::Payload);

fn revised_write(prior: &EntryRecord, payload: &impl Revision) -> Result<Value, HcpError> {
    let enc = |what: &str, v: Result<Value, serde_json::Error>| {
        v.map_err(|e| HcpError::Internal(format!("{what}: {e}")))
    };
    let mut write = enc("stored entry", serde_json::to_value(&prior.write))?;
    let obj = write
        .as_object_mut()
        .ok_or_else(|| HcpError::Internal("stored entry".into()))?;
    obj.insert("content".into(), enc("revised content", payload.content())?);
    // A revision's evidence replaces the prior version's whole; omitted
    // means none (HCP 5.2.4).
    obj.remove("evidence");
    if let Some(evidence) = payload.evidence() {
        obj.insert("evidence".into(), enc("revised evidence", evidence)?);
    }
    if let Some(assertion) = payload.assertion() {
        let mut revised = enc("revised assertion", assertion)?;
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
    if let Some(record) = payload.record() {
        let revised = enc("revised record", record)?;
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

/// The VC Evidence rules on a revised version (HCP 14.6, 14.8): its shape,
/// then each credential verified and its outcome recorded. Answers whether
/// another party was asked for it.
async fn vet_evidence(
    ctx: &HcpCtx<'_>,
    write: &mut Value,
    writer: vc_evidence::Writer<'_>,
) -> Result<bool, HcpError> {
    let shape = vc_evidence::shape(write)?;
    vc_evidence::verify_evidence(ctx, write, &shape, writer).await
}

/// [`HcpProvider::revise_entry`](crate::HcpProvider::revise_entry) (H1).
///
/// `grant` was checked with [`crate::check::Demand::write_any`].
pub async fn revise(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_revise::Payload,
) -> Result<entries_revise::Response, HcpError> {
    revise_at(ctx, grant, payload, None)
        .await
        .map(|r| r.response)
}

/// [`HcpProvider::revise_entry_0_3`](crate::HcpProvider::revise_entry_0_3):
/// `hcp/entries/revise/0.3` under a token. As 0.1, with `purpose` recorded
/// on `context.revised` (the spine checked it against the grant,
/// `Demand::write_any_for`, HCP 6.1.5.2) and the completion-only answer where
/// the revision committed but its ordinary result can no longer be released
/// ([`crate::entries::withheld`], HCP 5.6).
pub async fn revise_0_3(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_revise_0_3::Payload,
) -> Result<entries_revise_0_3::Response, HcpError> {
    let earlier: entries_revise::Payload = without_purpose(payload)?;
    let done = revise_at(ctx, grant, &earlier, Some(payload.purpose.as_str())).await?;
    if withheld(ctx, grant, &done.categories, false, done.until).await? {
        return completion();
    }
    reread(&done.response, "revise 0.3 response")
}

/// A committed write under a token, before it is answered in either
/// version's shape: the entry's categories and the disclosure's `useUntil`
/// decide whether it is released ([`crate::entries::withheld`]).
struct Written<R> {
    response: R,
    categories: Vec<String>,
    until: SystemTime,
}

/// Whether `now` is the entry a revision was built from, as it was first read.
/// The next version takes the categories and the person's narrowing from that
/// first read, and the person changes either without making a new version
/// ([`crate::entry_governance`]), so the version alone does not tell.
fn unchanged(first: &EntryRecord, now: &EntryRecord) -> Result<bool, HcpError> {
    first
        .is_unchanged(now)
        .map_err(|e| HcpError::Internal(format!("stored entry: {e}")))
}

/// Whether `grant` may still revise `now`, an entry read again once another party
/// has answered, and it is the one first read. The last is said only to a client
/// that may still see the entry (`hcp/entries/revise`, "Errors").
fn still_revisable(
    grant: &VerifiedGrant,
    first: &EntryRecord,
    now: &EntryRecord,
) -> Result<(), HcpError> {
    writable(grant, now)?;
    if unchanged(first, now)? {
        Ok(())
    } else {
        Err(HcpError::VersionConflict)
    }
}

async fn revise_at(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_revise::Payload,
    purpose: Option<&str>,
) -> Result<Written<entries_revise::Response>, HcpError> {
    let kind = HcpEventKind::ContextRevised;
    let now = ctx.now();
    let r#ref = match named_ref(
        payload.ref_.as_ref().map(|r| r.as_str()),
        payload.entry_id.is_some(),
    ) {
        Ok(r) => r.to_owned(),
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    let current = match active_entry(ctx, grant, &r#ref, true).await {
        Ok(e) => e,
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    if let Err(e) = writable(grant, &current) {
        return refused(ctx, kind, grant, e).await;
    }
    // Only its issuer revises an issuer-attested entry (HCP 3.7, 4.2.6).
    if let Err(e) =
        vc_evidence::check_reviser(&current, vc_evidence::Writer::Client(grant.client()))
    {
        return refused(ctx, kind, grant, e).await;
    }
    // After the authorization checks, so a caller that may not see the entry
    // never learns its version (`hcp/entries/revise`, "Errors").
    if payload.expected_version != current.version {
        return refused(ctx, kind, grant, HcpError::VersionConflict).await;
    }
    let mut write_json = revised_write(&current, payload)?;
    if let Err(e) = check_write_with_evidence(&write_json) {
        return refused(ctx, kind, grant, e).await;
    }
    let asked = match vet_evidence(
        ctx,
        &mut write_json,
        vc_evidence::Writer::Client(grant.client()),
    )
    .await
    {
        Ok(asked) => asked,
        Err(e) => return refused(ctx, kind, grant, e).await,
    };
    if asked {
        // As it is classified now, or a rule on its new category is missed.
        let entry = active_entry(ctx, grant, &r#ref, true).await;
        let categories = entry.as_ref().unwrap_or(&current).categories();
        let stands = crate::check::recheck(ctx, Some(grant), None, &categories).await;
        if let Err(e) = stands
            .and(entry)
            .and_then(|e| still_revisable(grant, &current, &e))
        {
            return refused(ctx, kind, grant, e).await;
        }
    }
    // A revoked or suspended entry is left by a revision only with a
    // credential that verified now (HCP 4.2.4, 14.7).
    if matches!(
        current.status,
        EntryStatus::Revoked | EntryStatus::Suspended
    ) && !vc_evidence::content_verified(&write_json)
    {
        let e = HcpError::CredentialInvalid(vc_evidence::REVOKED_NEEDS_CREDENTIAL);
        return refused(ctx, kind, grant, e).await;
    }
    // The one store holds what fits a memory item only; refused before
    // anything is audited (hcp-memory-one-store.md §7).
    if let Err(e) = ctx.stores().check_entry_write(&write_json).await {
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
    if !unchanged(&current, &read_current.record)? {
        return refused(ctx, kind, grant, HcpError::VersionConflict).await;
    }
    let revised = current.next_version(
        write,
        EntryAuthorRecord::Client {
            client: grant.client().clone(),
            grant_id: grant.grant_id(),
        },
        now,
    );
    let version = revised.version;
    // The revised version's `validUntil` applies first (HCP 7.6 item 1).
    let until = disclosure_use_until(now, grant.expires_at(), &revised);

    // Audit before the change, failing closed (VTI-AUD-003, HCP 8.1).
    let mut ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_grant(&grant.grant_id())
        .with_client(grant.client())
        .with_entry(&current.id)
        .with_categories(current.categories())
        .with_refs(vec![r#ref.clone()])
        .with_use_until(until)
        .with_version(version.get())
        .with_reason(payload.reason.as_str());
    if let Some(p) = purpose {
        ev = ev.with_purpose(p);
    }
    events::record(ctx, &ev).await?;
    if !ctx.stores().revise_entry(&read_current, &revised).await? {
        // Another revision or a withdrawal landed between the read and the
        // write: nothing was written, and the row above is followed by this
        // refusal's, so the person's log shows the attempt did not take.
        return refused(ctx, kind, grant, HcpError::VersionConflict).await;
    }

    let disclosed = disclosure_json(&revised, &r#ref, None, until)?;
    Ok(Written {
        response: read("revise response", json!({ "entry": disclosed }))?,
        categories: current.categories(),
        until,
    })
}

/// [`HcpProvider::withdraw_entry`](crate::HcpProvider::withdraw_entry) (H1).
///
/// `grant` was checked with [`crate::check::Demand::write_any`].
pub async fn withdraw(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_withdraw::Payload,
) -> Result<entries_withdraw::Response, HcpError> {
    withdraw_at(ctx, grant, payload, None).await
}

/// [`HcpProvider::withdraw_entry_0_3`](crate::HcpProvider::withdraw_entry_0_3):
/// `hcp/entries/withdraw/0.3` under a token. As 0.1, with `purpose` recorded
/// on `context.withdrawn` (checked by the spine, HCP 6.1.5.2) and the
/// completion-only answer where the grant was revoked or expired after the
/// withdrawal committed (HCP 5.6). The acknowledgement discloses no content,
/// so read authority and `useUntil` do not withhold it.
pub async fn withdraw_0_3(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_withdraw_0_3::Payload,
) -> Result<entries_withdraw_0_3::Response, HcpError> {
    let earlier: entries_withdraw::Payload = without_purpose(payload)?;
    let response = withdraw_at(ctx, grant, &earlier, Some(payload.purpose.as_str())).await?;
    let now = ctx.now();
    if ctx.stores().tombstone(&grant.grant_id()).await?.is_some()
        || grant.expires_at().is_some_and(|e| now >= e)
    {
        return completion();
    }
    reread(&response, "withdraw 0.3 response")
}

async fn withdraw_at(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    payload: &entries_withdraw::Payload,
    purpose: Option<&str>,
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
        Some(e) => match not_withheld(grant, e) {
            Ok(e) => e,
            Err(e) => return refused(ctx, kind, grant, e).await,
        },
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
    let mut ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_grant(&grant.grant_id())
        .with_client(grant.client())
        .with_entry(&entry.id)
        .with_categories(entry.categories())
        .with_refs(vec![r#ref.clone()])
        .with_reason(payload.reason.as_str());
    if let Some(p) = purpose {
        ev = ev.with_purpose(p);
    }
    events::record(ctx, &ev).await?;
    mark_deleted(ctx, &entry.id).await?;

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

/// Set `id` `deleted` whatever its status, re-reading it while a concurrent
/// change lands; a withdrawn entry stays withdrawn (question 10).
async fn mark_deleted(ctx: &HcpCtx<'_>, id: &EntryId) -> Result<(), HcpError> {
    for _ in 0..WITHDRAW_ATTEMPTS {
        let Some(read_current) = ctx.stores().entry_for_update(id).await? else {
            return Err(HcpError::Internal(
                "entry vanished during a withdrawal".into(),
            ));
        };
        if read_current.record.status == EntryStatus::Deleted {
            return Ok(());
        }
        let mut next = read_current.record.clone();
        next.status = EntryStatus::Deleted;
        if ctx.stores().replace_entry(&read_current, &next).await? {
            return Ok(());
        }
    }
    Err(HcpError::Internal(
        "the entry kept changing during a withdrawal".into(),
    ))
}

// ---- the Management Client (hcp.md §4.4, "Management tokens") --------------

/// The `entryId` a Management Client's request names, from its `ref` and
/// `entryId` members: a `ref` is grant-scoped, and the Management Client holds
/// no grant (the suite's question 6).
fn named_id(r#ref: bool, entry_id: Option<&str>) -> Result<EntryId, HcpError> {
    match (r#ref, entry_id) {
        (false, Some(id)) if !is_key_segment(id) => Err(HcpError::Malformed(ENTRY_ID_NOT_KEY_SAFE)),
        (false, Some(id)) => Ok(EntryId::new(id)),
        (true, None) => Err(HcpError::NotPermitted(
            NotPermittedCause::RefFromManagementClient,
        )),
        _ => Err(HcpError::Malformed(NAME_ONE)),
    }
}

/// A refusal of the Management Client's act of `kind`, recorded best effort.
async fn refused_managed<T>(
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

/// [`HcpProvider::get_entry_managed`](crate::HcpProvider::get_entry_managed):
/// the Management Client reads an entry by its `id`, in any state, whole
/// (HCP 4.2.4, 5.2.2, 9.4.2). Recorded as a `context.read` under no grant and
/// for no client, so the disclosure summary, which counts disclosures to
/// clients, never counts it. `purpose` is never checked: it is recorded on the
/// event where the request states one, and where it does not the event carries
/// no purpose (`hcp/entries/get/0.3`, question 60).
pub async fn get_managed(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_get_0_3::Payload,
) -> Result<entries_get_0_3::Response, HcpError> {
    let kind = HcpEventKind::ContextRead;
    let now = ctx.now();
    let id = match named_id(
        payload.ref_.is_some(),
        payload.entry_id.as_ref().map(|i| i.as_str()),
    ) {
        Ok(id) => id,
        Err(e) => return refused_managed(ctx, kind, None, e).await,
    };
    let Some(current) = ctx.stores().entry_managed(&id).await? else {
        let e = HcpError::OutsideGrant(OutsideGrantCause::UnknownEntry);
        return refused_managed(ctx, kind, Some(&id), e).await;
    };
    let entry = match payload.version.map(NonZeroU64::get) {
        Some(v) if v != current.version.get() => match ctx.stores().entry_version(&id, v).await? {
            Some(e) => e,
            None => {
                let e = HcpError::OutsideGrant(OutsideGrantCause::UnknownVersion);
                return refused_managed(ctx, kind, Some(&id), e).await;
            }
        },
        _ => current,
    };
    let whole = crate::entries::managed_entry_json(ctx, &entry).await?;
    let retrieval_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let person = person_subject_id(ctx, by).await?;

    // Audit before answering, failing closed (VTI-AUD-003, HCP 8.1).
    let mut ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_subject(person)
        .with_entry(&entry.id);
    if let Some(purpose) = &payload.purpose {
        ev = ev.with_purpose(purpose.to_string());
    }
    let ev = ev
        .with_categories(entry.categories())
        .with_version(entry.version.get())
        .with_disclosed(
            retrieval_id.clone(),
            vec![DisclosedEntry::new(
                entry.id.clone(),
                entry.version.get(),
                now,
                entry.categories(),
            )],
        );
    events::record(ctx, &ev).await?;

    // The `anyOf` member reads as its `Entry` branch: trust-tasks-build 0.3.1
    // reads each branch from its own copy of the value (trust-tasks-tf #1421)
    // and refuses a value no branch reads, so the whole response is read once.
    read(
        "managed get response",
        json!({
            "entry": whole,
            "retrievalId": retrieval_id,
            "minimization": { "method": GET_METHOD },
            "directives": Value::Null,
            "respondedAt": at(now),
        }),
    )
}

/// [`HcpProvider::revise_entry_managed`](crate::HcpProvider::revise_entry_managed):
/// the Management Client writes the next version of an `active` entry, named
/// by `id`, under no grant (HCP 5.2.4). The same compare-and-set, write rules
/// and audit as a client's revision; the version's author is the person.
pub async fn revise_managed(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_revise_0_2::Payload,
) -> Result<entries_revise_0_2::Response, HcpError> {
    revise_managed_at(ctx, by, payload, None).await
}

/// [`HcpProvider::revise_entry_managed_0_3`](crate::HcpProvider::revise_entry_managed_0_3):
/// the Management Client's revision at 0.3. As at 0.2; its `purpose` is
/// recorded on `context.revised` and, as no grant covers it, not checked
/// (the suite's question 70). The Management Client reads every entry, so
/// its ordinary result is always released.
pub async fn revise_managed_0_3(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_revise_0_3::Payload,
) -> Result<entries_revise_0_3::Response, HcpError> {
    let earlier: entries_revise_0_2::Payload = without_purpose(payload)?;
    let response = revise_managed_at(ctx, by, &earlier, Some(payload.purpose.as_str())).await?;
    reread(&response, "managed revise 0.3 response")
}

async fn revise_managed_at(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_revise_0_2::Payload,
    purpose: Option<&str>,
) -> Result<entries_revise_0_2::Response, HcpError> {
    let kind = HcpEventKind::ContextRevised;
    let now = ctx.now();
    let id = match named_id(
        payload.ref_.is_some(),
        payload.entry_id.as_ref().map(|i| i.as_str()),
    ) {
        Ok(id) => id,
        Err(e) => return refused_managed(ctx, kind, None, e).await,
    };
    let current = match ctx.stores().entry_managed(&id).await? {
        Some(e) if e.is_active() => e,
        _ => {
            let e = HcpError::OutsideGrant(OutsideGrantCause::UnknownEntry);
            return refused_managed(ctx, kind, Some(&id), e).await;
        }
    };
    // Only its issuer revises an issuer-attested entry (HCP 3.7, 4.2.6): the
    // person withdraws it instead.
    if let Err(e) = vc_evidence::check_reviser(&current, vc_evidence::Writer::Person) {
        return refused_managed(ctx, kind, Some(&id), e).await;
    }
    if payload.expected_version != current.version {
        return refused_managed(ctx, kind, Some(&id), HcpError::VersionConflict).await;
    }
    let mut write_json = revised_write(&current, payload)?;
    if let Err(e) = check_write_with_evidence(&write_json) {
        return refused_managed(ctx, kind, Some(&id), e).await;
    }
    let asked = match vet_evidence(ctx, &mut write_json, vc_evidence::Writer::Person).await {
        Ok(asked) => asked,
        Err(e) => return refused_managed(ctx, kind, Some(&id), e).await,
    };
    if asked && let Err(e) = crate::check::recheck(ctx, None, Some(by), &[]).await {
        return refused_managed(ctx, kind, Some(&id), e).await;
    }
    // The one store holds what fits a memory item only; refused before
    // anything is audited (hcp-memory-one-store.md §7).
    if let Err(e) = ctx.stores().check_entry_write(&write_json).await {
        return refused_managed(ctx, kind, Some(&id), e).await;
    }
    let write = match serde_json::from_value(write_json) {
        Ok(w) => w,
        Err(_) => {
            let e = HcpError::Malformed("the revision does not make a valid entry");
            return refused_managed(ctx, kind, Some(&id), e).await;
        }
    };
    let Some(read_current) = ctx.stores().entry_for_update(&id).await? else {
        let e = HcpError::OutsideGrant(OutsideGrantCause::UnknownEntry);
        return refused_managed(ctx, kind, Some(&id), e).await;
    };
    if !unchanged(&current, &read_current.record)? {
        return refused_managed(ctx, kind, Some(&id), HcpError::VersionConflict).await;
    }
    let revised = current.next_version(
        write,
        EntryAuthorRecord::Person {
            admin: by.admin().clone(),
        },
        now,
    );
    let version = revised.version;
    let person = person_subject_id(ctx, by).await?;

    // Audit before the change, failing closed (VTI-AUD-003, HCP 8.1).
    let mut ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_subject(person)
        .with_entry(&current.id)
        .with_categories(current.categories())
        .with_version(version.get())
        .with_reason(payload.reason.as_str());
    if let Some(p) = purpose {
        ev = ev.with_purpose(p);
    }
    events::record(ctx, &ev).await?;
    if !ctx.stores().revise_entry(&read_current, &revised).await? {
        return refused_managed(ctx, kind, Some(&id), HcpError::VersionConflict).await;
    }

    read(
        "managed revise response",
        json!({ "entry": entry_json(ctx, &revised).await? }),
    )
}

/// [`HcpProvider::withdraw_entry_managed`](crate::HcpProvider::withdraw_entry_managed):
/// the Management Client sets an entry, named by `id`, `deleted` (HCP 5.2.5,
/// 9.4.5); never a hard delete, and a repeat succeeds and is audited again
/// (question 10).
pub async fn withdraw_managed(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_withdraw_0_2::Payload,
) -> Result<entries_withdraw_0_2::Response, HcpError> {
    withdraw_managed_at(ctx, by, payload, None).await
}

/// [`HcpProvider::withdraw_entry_managed_0_3`](crate::HcpProvider::withdraw_entry_managed_0_3):
/// the Management Client's withdrawal at 0.3; its `purpose` is recorded on
/// `context.withdrawn`, not checked (the suite's question 70).
pub async fn withdraw_managed_0_3(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_withdraw_0_3::Payload,
) -> Result<entries_withdraw_0_3::Response, HcpError> {
    let earlier: entries_withdraw_0_2::Payload = without_purpose(payload)?;
    let response = withdraw_managed_at(ctx, by, &earlier, Some(payload.purpose.as_str())).await?;
    reread(&response, "managed withdraw 0.3 response")
}

async fn withdraw_managed_at(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &entries_withdraw_0_2::Payload,
    purpose: Option<&str>,
) -> Result<entries_withdraw_0_2::Response, HcpError> {
    let kind = HcpEventKind::ContextWithdrawn;
    let id = match named_id(
        payload.ref_.is_some(),
        payload.entry_id.as_ref().map(|i| i.as_str()),
    ) {
        Ok(id) => id,
        Err(e) => return refused_managed(ctx, kind, None, e).await,
    };
    let Some(entry) = ctx.stores().entry_managed(&id).await? else {
        let e = HcpError::OutsideGrant(OutsideGrantCause::UnknownEntry);
        return refused_managed(ctx, kind, Some(&id), e).await;
    };
    let person = person_subject_id(ctx, by).await?;

    // Audit before the change, failing closed (VTI-AUD-003, HCP 8.1).
    let mut ev = HcpEvent::new(kind, EventOutcome::Success)
        .with_subject(person)
        .with_entry(&entry.id)
        .with_categories(entry.categories())
        .with_reason(payload.reason.as_str());
    if let Some(p) = purpose {
        ev = ev.with_purpose(p);
    }
    events::record(ctx, &ev).await?;
    mark_deleted(ctx, &entry.id).await?;

    read(
        "managed withdraw response",
        json!({
            "entryId": entry.id.as_str(),
            "status": EntryStatus::Deleted.as_str(),
            "hardDeleted": false,
            "respondedAt": at(ctx.now()),
        }),
    )
}

#[cfg(test)]
mod named_id_tests {
    use super::*;

    /// The pinned schema holds `entryId` to `urn:uuid:`; this refusal is the
    /// provider's own, should a payload ever reach it with NUL or another
    /// control character (the id is a store key segment).
    #[test]
    fn a_control_character_in_an_entry_id_is_malformed() {
        for bad in ["urn:uuid:x\0y", "urn:uuid:x\u{1f}y", "urn:uuid:x\u{7f}"] {
            assert!(matches!(
                named_id(false, Some(bad)),
                Err(HcpError::Malformed(m)) if m == ENTRY_ID_NOT_KEY_SAFE
            ));
        }
        assert_eq!(
            named_id(false, Some("urn:uuid:ok")).unwrap(),
            EntryId::new("urn:uuid:ok")
        );
    }
}
