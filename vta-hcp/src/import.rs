//! `hcp/import` (HCP 5.4.3; the suite's `hcp/import` 0.1): the Management
//! Client, at the person's direction, loads an HCP export into the person's
//! instance here, and is told one outcome for each entry.
//!
//! Pulled forward from V2 beside [`crate::export`], its counterpart.
//!
//! Requirements:
//!
//! - HCP 5.4, 6.1.9: a governance operation. The method takes a
//!   [`ManagementAuthority`], which the spine builds only for the enrolled
//!   Management Client (DID-proven with no token, or with a management
//!   token); a Context Client's token is refused before this module runs, and
//!   again here. This provider holds no delegations (the Delegated
//!   Authorization Profile is V3), so every import is the Context Subject's
//!   own and the response never carries `rulesNotApplied`.
//! - **The whole export is read before anything is written.** A malformed
//!   export, or a standing rule with neither `operators` nor `requires`
//!   (HCP 6.3), refuses the import with `malformedRequest` and changes
//!   nothing. An entry that cannot be loaded is not such a failure: it is a
//!   `rejected` outcome, and the rest proceeds (HCP 5.4.3).
//! - One outcome per entry (HCP 5.4.3), in the export's order, decided in
//!   this order (the first that applies wins):
//!   - `skipped`: an entry whose `record.status` is `deleted` (deleted stays
//!     deleted; this provider omits it rather than hold it deleted, so it is
//!     never checked: one it would not accept either is still `skipped`), and
//!     an exact duplicate of an entry held.
//!   - `rejected`: an `id` held with different content (never overwritten),
//!     and an entry this provider does not accept (the entry 2.0 schema only,
//!     so no v1 conversion; no relationships; an `issuer-attested` entry only
//!     when its credential verifies again here, so a content credential is
//!     never loaded unverified).
//!     A `reason` never shows what is held under the `id` (HCP 5.5).
//!   - `imported`: everything else, loaded as exported.
//!   - `converted` never arises: this provider accepts no v1 entry schema.
//! - **Provenance is preserved** (HCP 5.4.3, 3.11 invariant 15): an imported
//!   entry keeps its `record.version`, `assertion` and exported
//!   `record.provenance`, confirmation records included
//!   ([`EntryAuthorRecord::Imported`]); its `subject` is the person as this
//!   Management Client sees them. The person's purpose narrowing
//!   (`classification.permittedPurposes` in an export) is the entry's
//!   `restricted_purposes` here, as `hcp/entries/restrict-purposes` sets it.
//! - **No silent re-categorization** (HCP 4.2.1, 5.4.3): `categoryMap`
//!   replaces the categories it names, and each entry it changes records a
//!   `context.recategorized` event. This provider declares no category list,
//!   so it holds every well-formed category and rejects none for its
//!   category.
//! - **Standing rules** are applied as the person's own (HCP 5.4.3, 6.3),
//!   each keeping its `ruleId`, `categories`, `operators`, `requires` and
//!   `createdAt`, set by `context-subject`, and recording `rule.set`; a grant
//!   they end entirely is revoked and its notice planned, as
//!   `hcp/rules/set` does. Directives are kept the same way, recording
//!   `directive.set`. Neither overwrites one already held under its id, and
//!   one this provider cannot hold (beyond the shared bounds it writes to) is
//!   not applied. Delegations are not established (HCP 5.4.3, 17.2); the
//!   audit log and superseded versions an export carries are not loaded: the
//!   log here is this provider's own, and an entry's history begins at its
//!   imported version.
//! - **Audit** (HCP 5.4.3, 8.1, 8.4): one `context.imported` event listing
//!   each entry's `id` and outcome, then the `context.recategorized`,
//!   `rule.set` and `directive.set` events, all durable before anything is
//!   written, failing closed. A dry run records nothing and changes nothing.

#![allow(deprecated)] // import 0.1 is superseded by 0.2 and still served; 0.2 and a chunked finalize run through it, and an export's writes are create 0.1's shape.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU64;

use serde_json::{Value, json};
use std::time::SystemTime;

use crate::ctx::{HcpCtx, ManagementAuthority};
use crate::directives::SET_BY_CONTEXT_SUBJECT;
use crate::entries::{check_write_with_evidence, person_subject_id};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{
    self, ChangeFacts, DirectiveFacts, EventOutcome, HcpEvent, HcpEventKind, ImportedEntryFacts,
};
use crate::model::{
    DirectiveId, DirectiveRecord, EntryAuthorRecord, EntryId, EntryRecord, EntryStatus, RuleId,
    RuleRecord, is_key_segment,
};
use crate::provider::NoticePlan;
use crate::wire::{directives_set, entries_create, entries_get_0_3, import, rules_set};

/// What [`HcpProvider::import`](crate::HcpProvider::import) answers: the
/// `#response` payload, and the notice owed for each grant a newly applied
/// standing rule ended, which the spine sends.
#[derive(Debug)]
#[non_exhaustive]
pub struct ImportOutcome {
    /// The `#response` payload.
    pub response: import::Response,
    /// One notice per grant ended that owes one.
    pub notices: Vec<NoticePlan>,
}

/// One entry's outcome (HCP 5.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Imported,
    Skipped,
    Rejected(&'static str),
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Imported => "imported",
            Self::Skipped => "skipped",
            Self::Rejected(_) => "rejected",
        }
    }
}

/// The one `reason` an entry whose `id` is held with other content gets: it
/// says only that (HCP 5.5).
/// The `reason` for an entry a hard delete erased here (HCP 5.4.2). The
/// importer is the person's own Management Client, which made the hard delete.
const ERASED_BY_HARD_DELETE: &str = "entry not accepted: a hard delete erased it here";
/// The `reason` for an entry the person's HCP context cannot hold: no source
/// is set, or its content is not text within the memory value cap
/// (`docs/05-design-notes/hcp-memory-one-store.md` §4.1, §7).
const NOT_STORABLE: &str = "entry not accepted: the person's HCP context cannot hold it";

const HELD_WITH_OTHER_CONTENT: &str = "id held with different content";

/// The `reason` for an entry whose credential fails re-verification
/// (HCP 5.4.3): it names no check, list or index.
const CREDENTIAL_INVALID: &str = "entry not accepted: credential invalid";

/// One entry of the export, as this provider would hold it.
struct Planned {
    id: String,
    outcome: Outcome,
    /// The record to insert, for an `imported` entry.
    record: Option<EntryRecord>,
    /// The categories `categoryMap` moved it from and to, where it moved any.
    recategorized: Option<(Vec<String>, Vec<String>)>,
}

/// [`HcpProvider::import`](crate::HcpProvider::import). `received` is the
/// request payload exactly as received: the export is read from it, never
/// from a generated type, which would normalise what it parses.
pub async fn import(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    payload: &import::Payload,
    received: &Value,
) -> Result<ImportOutcome, HcpError> {
    if payload.access_token.is_some() && !by.by_management_token() {
        let err = HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance);
        events::record_best_effort(ctx, &HcpEvent::denied(HcpEventKind::ContextImported, &err))
            .await;
        return Err(err);
    }
    let dry_run = payload.dry_run.unwrap_or(false);
    let export = received
        .get("export")
        .filter(|e| e.is_object())
        .ok_or(HcpError::Malformed("export is not an HCP export"))?;
    let category_map: BTreeMap<String, String> = received
        .get("categoryMap")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
                .collect()
        })
        .unwrap_or_default();

    // ---- read the whole export first: refuse before anything is written ----
    let entries = array(export, "entries")?;
    let rules = array(export, "rules")?;
    let directives = match export.get("directives") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => array(export, "directives")?,
    };
    // An entry's id becomes a segment of its store keys: one holding NUL or
    // another control character refuses the whole import.
    if entries
        .iter()
        .filter_map(|e| e.get("id").and_then(Value::as_str))
        .any(|id| !is_key_segment(id))
    {
        return Err(HcpError::Malformed(crate::entry_ops::ENTRY_ID_NOT_KEY_SAFE));
    }
    for rule in &rules {
        // HCP 6.3: a standing rule carries `operators`, `requires`, or both.
        if rule.get("operators").is_none() && rule.get("requires").is_none() {
            return Err(HcpError::Malformed(
                "a standing rule needs operators, requires, or both",
            ));
        }
    }

    let person = person_subject_id(ctx, by).await?;
    let stores = ctx.stores();
    let now = ctx.now();

    // ---- one outcome per entry, in the export's order ----
    let mut planned: Vec<Planned> = Vec::with_capacity(entries.len());
    let mut seen: HashMap<String, usize> = HashMap::new();
    for entry in &entries {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or(HcpError::Malformed("an entry has no id"))?
            .to_owned();
        let plan = plan_entry(ctx, by, entry, &id, &category_map, now).await?;
        // A second copy of an id within the one export is held to the first.
        let plan = match (seen.get(&id), plan) {
            (Some(&i), p) => {
                let first = &planned[i];
                let same = matches!(
                    (&first.record, &p.record),
                    (Some(a), Some(b)) if same_content(a, b)
                ) || (first.outcome == Outcome::Skipped
                    && p.outcome == Outcome::Skipped);
                Planned {
                    outcome: if same {
                        Outcome::Skipped
                    } else {
                        Outcome::Rejected(HELD_WITH_OTHER_CONTENT)
                    },
                    record: None,
                    recategorized: None,
                    ..p
                }
            }
            (None, p) => {
                seen.insert(id.clone(), planned.len());
                p
            }
        };
        planned.push(plan);
    }

    let outcomes: Vec<Value> = planned
        .iter()
        .map(|p| {
            let mut o = json!({ "id": p.id, "outcome": p.outcome.as_str() });
            if let Outcome::Rejected(reason) = p.outcome {
                o["reason"] = json!(reason);
            }
            o
        })
        .collect();
    let response: import::Response = serde_json::from_value(json!({
        "outcomes": outcomes,
        "dryRun": dry_run,
    }))
    .map_err(|e| HcpError::Internal(format!("import response: {e}")))?;

    // ---- the standing rules and directives this provider would apply ----
    let mut new_rules = Vec::new();
    for rule in &rules {
        if let Some(r) = held_rule(rule)
            && stores
                .rule(&RuleId::new(r.rule_id.to_string()))
                .await?
                .is_none()
        {
            new_rules.push(r);
        }
    }
    let mut new_directives = Vec::new();
    for directive in &directives {
        if let Some(d) = held_directive(directive)
            && stores
                .directive(&DirectiveId::new(d.directive_id.to_string()))
                .await?
                .is_none()
        {
            new_directives.push(d);
        }
    }

    // The credentials' issuers were asked, one entry after another.
    if let Err(err) = crate::check::recheck(ctx, None, Some(by), &[]).await {
        events::record_best_effort(ctx, &HcpEvent::denied(HcpEventKind::ContextImported, &err))
            .await;
        return Err(err);
    }

    // A dry run reports the outcomes and changes nothing (HCP 5.4.3).
    if dry_run {
        return Ok(ImportOutcome {
            response,
            notices: Vec::new(),
        });
    }

    // ---- audit, durable before anything is written, failing closed ----
    events::record(
        ctx,
        &HcpEvent::new(HcpEventKind::ContextImported, EventOutcome::Success)
            .with_subject(person.clone())
            .with_imported(
                planned
                    .iter()
                    .map(|p| ImportedEntryFacts::new(&p.id, p.outcome.as_str()))
                    .collect(),
            ),
    )
    .await?;
    for p in &planned {
        if let (Some(rec), Some((from, to))) = (&p.record, &p.recategorized) {
            events::record(
                ctx,
                &HcpEvent::new(HcpEventKind::ContextRecategorized, EventOutcome::Success)
                    .with_subject(person.clone())
                    .with_entry(&rec.id)
                    .with_categories(to.clone())
                    .with_change(ChangeFacts::new(Some(from.clone()), Some(to.clone()))),
            )
            .await?;
        }
    }
    for rule in &new_rules {
        let (facts, categories) = crate::rules::facts(rule);
        events::record(
            ctx,
            &HcpEvent::new(HcpEventKind::RuleSet, EventOutcome::Success)
                .with_subject(person.clone())
                .with_categories(categories)
                .with_rule(facts),
        )
        .await?;
    }
    for d in &new_directives {
        events::record(
            ctx,
            &HcpEvent::new(HcpEventKind::DirectiveSet, EventOutcome::Success)
                .with_subject(person.clone())
                .with_categories(
                    d.categories
                        .iter()
                        .flatten()
                        .map(|c| c.to_string())
                        .collect(),
                )
                .with_directive(DirectiveFacts::new(
                    DirectiveId::new(d.directive_id.to_string()),
                    d.action.to_string(),
                    d.effect.to_string(),
                    d.operators
                        .iter()
                        .flatten()
                        .map(|o| o.to_string())
                        .collect(),
                    SET_BY_CONTEXT_SUBJECT,
                )),
        )
        .await?;
    }

    // ---- write ----
    for p in planned {
        if let Some(rec) = p.record
            && !stores.insert_entry(&rec).await?
        {
            // Another write took the id between the read and now; the
            // outcome already answered says imported, so this is a fault.
            return Err(HcpError::Internal(format!(
                "entry id {} taken during the import",
                rec.id
            )));
        }
    }
    for rule in new_rules {
        stores
            .insert_rule(&RuleRecord {
                rule,
                set_by_client: by.admin().clone(),
            })
            .await?;
    }
    for directive in new_directives {
        stores
            .insert_directive(&DirectiveRecord {
                directive,
                set_by_client: by.admin().clone(),
            })
            .await?;
    }
    // A newly applied rule that ends a grant entirely revokes it now, as
    // `hcp/rules/set` does (HCP 6.3 "Existing grants").
    let notices = if rules.is_empty() {
        Vec::new()
    } else {
        crate::rules::end_covered_grants(ctx, by).await?
    };
    Ok(ImportOutcome { response, notices })
}

/// The array member `name` of the export.
fn array(export: &Value, name: &str) -> Result<Vec<Value>, HcpError> {
    export
        .get(name)
        .and_then(Value::as_array)
        .cloned()
        .ok_or(HcpError::Malformed("export is not an HCP export"))
}

/// One entry's plan: its outcome and, when imported, the record to hold.
async fn plan_entry(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
    entry: &Value,
    id: &str,
    category_map: &BTreeMap<String, String>,
    now: SystemTime,
) -> Result<Planned, HcpError> {
    let skip = |outcome| Planned {
        id: id.to_owned(),
        outcome,
        record: None,
        recategorized: None,
    };
    // Deleted stays deleted: never reinstated, here omitted (HCP 5.4.3).
    if entry.pointer("/record/status").and_then(Value::as_str) == Some("deleted") {
        return Ok(skip(Outcome::Skipped));
    }
    let Some((record, recategorized)) = record_for(by, entry, id, category_map, now) else {
        return Ok(skip(Outcome::Rejected(
            "entry not accepted: this provider loads entry 2.0, person-declared or \
             issuer-attested with a content credential, without relationships",
        )));
    };
    // Held only if it can be answered: the entry as this provider renders it
    // (its exported provenance included) must be a valid `Entry`, else every
    // later read of it would fail.
    if !answerable(ctx, &record).await? {
        return Ok(skip(Outcome::Rejected(
            "entry not accepted: its record is not a complete HCP entry",
        )));
    }
    // Erased stays erased (HCP 5.4.2: "never returned again, by any
    // operation"): an import of an export taken before a hard delete must not
    // bring the entry back, though nothing is held under its id to collide with.
    if ctx.stores().is_erased(&record.id).await? {
        return Ok(skip(Outcome::Rejected(ERASED_BY_HARD_DELETE)));
    }
    // The one store holds an entry only as a memory item of the person's HCP
    // context (hcp-memory-one-store.md §4.1, §7): with no source set, or
    // content that has no memory form, it is not imported.
    if ctx.stores().check_entry_write(&record.write).await.is_err() {
        return Ok(skip(Outcome::Rejected(NOT_STORABLE)));
    }
    // Nothing is overwritten (HCP 5.4.3): an exact duplicate is skipped, any
    // other entry under the id rejected.
    if let Some(held) = ctx.stores().entry_managed(&record.id).await? {
        return Ok(skip(if same_content(&held, &record) {
            Outcome::Skipped
        } else {
            Outcome::Rejected(HELD_WITH_OTHER_CONTENT)
        }));
    }
    // Every credential it carries is verified again here, as at a write
    // (HCP 5.4.3, 14.6, 14.8); a content credential that fails is rejected.
    let mut record = record;
    if crate::vc_evidence::reverify_imported(ctx, &mut record)
        .await
        .is_err()
    {
        return Ok(skip(Outcome::Rejected(CREDENTIAL_INVALID)));
    }
    Ok(Planned {
        id: id.to_owned(),
        outcome: Outcome::Imported,
        record: Some(record),
        recategorized,
    })
}

/// Whether `record`, rendered as every task here renders an entry, fits the
/// `Entry` the Management Client's `hcp/entries/get` answers.
async fn answerable(ctx: &HcpCtx<'_>, record: &EntryRecord) -> Result<bool, HcpError> {
    let whole = crate::entries::entry_json(ctx, record).await?;
    Ok(serde_json::from_value::<entries_get_0_3::Response>(json!({
        "entry": whole,
        "retrievalId": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "minimization": { "method": crate::entry_ops::GET_METHOD },
        "directives": Value::Null,
        "respondedAt": crate::entries::at(ctx.now()),
    }))
    .is_ok())
}

/// The record an exported entry is held as, with the categories `categoryMap`
/// moved it from and to; `None` for an entry this provider does not accept.
fn record_for(
    by: &ManagementAuthority,
    entry: &Value,
    id: &str,
    category_map: &BTreeMap<String, String>,
    now: SystemTime,
) -> Option<(EntryRecord, Option<(Vec<String>, Vec<String>)>)> {
    let mut classification = entry.get("classification")?.clone();
    // The person's purpose narrowing travels in `classification` (HCP 4.2.6);
    // held here apart from the asserter's classification.
    let restricted_purposes = classification
        .as_object_mut()
        .and_then(|c| c.remove("permittedPurposes"))
        .and_then(|p| serde_json::from_value::<Vec<String>>(p).ok());

    let from: Vec<String> = classification
        .get("categories")?
        .as_array()?
        .iter()
        .map(|c| c.as_str().map(str::to_owned))
        .collect::<Option<_>>()?;
    let to: Vec<String> = from
        .iter()
        .map(|c| category_map.get(c).cloned().unwrap_or_else(|| c.clone()))
        .collect();
    let recategorized = (to != from).then(|| (from.clone(), to.clone()));
    classification["categories"] = json!(to);

    let provenance = entry.pointer("/record/provenance")?.clone();
    let mut write_record = json!({ "provenance": {} });
    for member in ["assertedAt", "source"] {
        if let Some(v) = provenance.get(member) {
            write_record["provenance"][member] = v.clone();
        }
    }
    if let Some(r) = entry.pointer("/record/relationships") {
        write_record["relationships"] = r.clone();
    }
    let mut write = json!({
        "schema": entry.get("schema")?,
        "subject": entry.get("subject")?,
        "content": entry.get("content")?,
        "assertion": entry.get("assertion")?,
        "classification": classification,
        "record": write_record,
    });
    if let Some(evidence) = entry.get("evidence") {
        write["evidence"] = evidence.clone();
    }
    check_write_with_evidence(&write).ok()?;
    let write: entries_create::Payload = serde_json::from_value(write).ok()?;

    let version = entry
        .pointer("/record/version")
        .and_then(Value::as_u64)
        .and_then(NonZeroU64::new)
        .unwrap_or(NonZeroU64::MIN);
    let created_at = provenance
        .get("recordedAt")
        .and_then(Value::as_str)
        .and_then(crate::clock::parse)
        .unwrap_or(now);
    let author = EntryAuthorRecord::Imported {
        admin: by.admin().clone(),
        provenance,
    };
    let mut record = EntryRecord::new(EntryId::new(id), write, author, created_at);
    record.version = version;
    record.status = EntryStatus::Active;
    record.restricted_purposes = restricted_purposes;
    Some((record, recategorized))
}

/// Whether `incoming` is an exact duplicate of `held` (HCP 5.4.3): the same
/// version, content, assertion and classification, and the same purpose
/// narrowing.
fn same_content(held: &EntryRecord, incoming: &EntryRecord) -> bool {
    let w = |r: &EntryRecord| {
        serde_json::to_value(&r.write).map(|v| {
            json!([
                v.get("content"),
                v.get("assertion"),
                v.get("classification"),
            ])
        })
    };
    held.version == incoming.version
        && held.restricted_purposes == incoming.restricted_purposes
        && matches!((w(held), w(incoming)), (Ok(a), Ok(b)) if a == b)
}

/// An exported standing rule as this provider holds it, set by the person
/// (HCP 5.4.3: applied "as the Context Subject's own"); `None` where it does
/// not fit what this provider holds.
fn held_rule(rule: &Value) -> Option<rules_set::StandingRule> {
    let mut wire = json!({
        "ruleId": rule.get("ruleId")?,
        "effect": "deny",
        "setBy": crate::rules::SET_BY_CONTEXT_SUBJECT,
        "createdAt": rule.get("createdAt")?,
    });
    for member in ["operators", "requires", "categories"] {
        if let Some(v) = rule.get(member) {
            wire[member] = v.clone();
        }
    }
    serde_json::from_value(wire).ok()
}

/// An exported directive as this provider holds it, set by the person;
/// `None` where it does not fit what this provider holds (a `text` beyond the
/// shared bound included).
fn held_directive(directive: &Value) -> Option<directives_set::Directive> {
    let mut wire = json!({
        "directiveId": directive.get("directiveId")?,
        "action": directive.get("action")?,
        "effect": directive.get("effect")?,
        "text": directive.get("text")?,
        "setBy": SET_BY_CONTEXT_SUBJECT,
        "createdAt": directive.get("createdAt")?,
    });
    for member in ["categories", "operators"] {
        if let Some(v) = directive.get(member) {
            wire[member] = v.clone();
        }
    }
    serde_json::from_value(wire).ok()
}
