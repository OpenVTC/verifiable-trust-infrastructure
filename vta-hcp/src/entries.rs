//! `hcp/entries/create` (task A4; hcp.md §6; the suite's `hcp/entries/create`
//! 0.1), and the shapes an entry is answered in.
//!
//! Requirements:
//!
//! - HCP 5.2.3, 15.1, hcp.md §6 and §11 decision 11: `person-declared`
//!   and, under the VC Evidence Profile (H3, [`crate::vc_evidence`]),
//!   `issuer-attested` entries whose content is a verified credential. A
//!   `model-inferred` write is refused `malformedRequest`
//!   ([`MODEL_INFERRED_REFUSED`]): accepting one obliges the provider to claim
//!   the Memory Manager Profile, which the VTA does not (V3).
//! - HCP 4.2.2, 14: `evidence` is accepted on create and revise
//!   ([`crate::vc_evidence::shape`], [`crate::vc_evidence::verify_evidence`]):
//!   a content credential is accepted only from a Context Client
//!   authenticated as its issuer and only once verified (else
//!   `credentialInvalid`); a supporting credential is verified and kept
//!   whatever the outcome; each outcome is the item's `verification`. An import
//!   re-verifies every credential (`vc_evidence::reverify_imported`).
//! - HCP 5.2.3: `confidence` is null or absent on a `person-declared` write;
//!   `classification.permittedPurposes` is not a create member (question 7):
//!   the generated `WriteClassification` keeps only declared members, so the
//!   spine refuses it on the document as received
//!   ([`PERMITTED_PURPOSES_REFUSED`]). Each is `malformedRequest`. So is
//!   `record.relationships`, which the VTA does not interpret: a write
//!   carrying them is refused rather than stored half-understood.
//! - HCP 5.2.3, the suite's question 56: a write with no `accessToken` is the
//!   person's, through the Management Client (the spine builds the
//!   [`ManagementAuthority`](crate::ManagementAuthority) only for the enrolled
//!   admin DID); a write under a token needs `write` on every category it
//!   names (the spine's per-request check, [`crate::check::Demand::write`])
//!   and must be about the grant's subject.
//! - HCP 3.4, the suite's `hcp/entries/create` ("`subject.id` is the
//!   per-client pseudonym from its grant"): each party sees the Context
//!   Subject only through its own pseudonym. The person's own id, as the
//!   Management Client sees it, is the same pairwise construction every
//!   client gets, keyed by the resolved Management Client's DID
//!   ([`person_subject_id`]). A tokenless create is stored under that id
//!   whatever `subject.id` it carried, `assertedBy` is that id, and the
//!   `context.created` row names the person by it, never by the admin DID.
//!   The request's own `subject.id` is ignored, not checked: Keyring cannot
//!   compute an HMAC under the VTA's secret, so it learns its id from the
//!   first create's answer. This is the VTA's reading, pending HCP
//!   confirmation (the demo contract, §2 item 10 and "Questions to raise").
//! - HCP 5.2.4: an entry's versions are linear, from 1. A create writes
//!   version 1; `hcp/entries/revise` ([`crate::entry_ops`]) writes the next.
//! - VTI-AUD-003: `context.created` is recorded before the entry is stored,
//!   failing closed ([`events::record`]); a refusal leaves a denied row.
//! - HCP 4.2, hcp.md §4.2: the stored record keeps no `accessToken`
//!   ([`EntryRecord::new`]).
//! - HCP 9.6 and the suite's "Repeated requests": a re-delivered document
//!   (same `id`, same content) is answered with the original response, the
//!   original `ref` (or `id`) and `version`, and records no second event; the
//!   same `id` with other content is `idConflict`. The spine's
//!   duplicate-execution record absorbs a re-delivery first; the entry id
//!   derived from the document ([`crate::refs::entry_id_for_write`]) holds the
//!   rule even where that record no longer does.
//!
//! The answer is a `Disclosure` carrying the entry's grant-scoped `ref` for a
//! Context Client (HCP 7.4), and the whole `Entry`, with the provider-assigned
//! members, for the Management Client (HCP 5.2.3).

#![allow(deprecated)] // create 0.1 is superseded by 0.2 and still served; 0.2 runs through it.

use serde_json::{Value, json};
use std::time::SystemTime;

use crate::check::VerifiedGrant;
use crate::ctx::{HcpCtx, ManagementAuthority, Vid};
use crate::error::{HcpError, OutsideGrantCause};
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{EntryAuthorRecord, EntryRecord, EntryStatus, GrantId};
use crate::policy::NO_ENDPOINT_USE_UNTIL;
use crate::provider::EntryAuthor;
use crate::refs::{disclosure_ref, entry_id_for_write};
use crate::vc_evidence;
use crate::wire::{entries_create, entries_create_0_2};

/// The one `schema` an HCP 2.0-draft-3 create takes (HCP 4.2, 4.3).
pub const ENTRY_SCHEMA: &str = "https://hcp.example/spec/entry/2.0";

/// The `type` every stored entry carries (HCP 4.2).
pub const ENTRY_TYPE: &str = "ContextEntry";

/// The `message` refusing a `model-inferred` create (HCP 15.1; hcp.md §6).
pub const MODEL_INFERRED_REFUSED: &str =
    "this provider does not accept model-inferred entries (HCP 15.1)";

/// The `message` refusing any other declaration type but `person-declared`.
pub const PERSON_DECLARED_ONLY: &str = "this provider accepts person-declared entries only";

/// The `message` refusing a create that sets `classification.permittedPurposes`,
/// which only the Authorizing Principal sets, by a governance operation
/// (HCP 4.2.1, 4.2.6; the suite's question 7).
pub const PERMITTED_PURPOSES_REFUSED: &str =
    "classification.permittedPurposes is not a create member";

/// The name the person's Management Client is recorded under in an entry's
/// provenance (`submittedByClient`): it registers no name of its own.
pub const MANAGEMENT_CLIENT_NAME: &str = "Management Client";

/// The operator name recorded for the person's Management Client: the person
/// runs it, as the Authorizing Principal.
pub const MANAGEMENT_CLIENT_OPERATOR: &str = "Authorizing Principal";

/// The provider id when the policy names none (the VTA's DID is configured in
/// every real deployment).
const UNCONFIGURED_PROVIDER: &str = crate::stub::fixtures::PROVIDER_ID;

/// A disclosure's `useUntil` (HCP 7.6; the demo contract, item 2): the lesser
/// of an hour after `now` (the cap for a client with no notification
/// endpoint, HCP 6.2.3) and the grant's `expiresAt`, in whole seconds.
#[must_use]
pub fn use_until(now: SystemTime, grant_expires: Option<SystemTime>) -> SystemTime {
    let cap = crate::clock::add(now, NO_ENDPOINT_USE_UNTIL);
    let cap = crate::clock::whole_seconds(cap);
    grant_expires.map_or(cap, |e| e.min(cap))
}

/// The `useUntil` of `entry` disclosed at `now` under a grant ending at
/// `grant_expires` (HCP 7.6): [`use_until`], lowered to the entry's own
/// `assertion.validUntil` where that is earlier. HCP 7.6 item 1: an explicit
/// time applies first, even below the hour's floor, since content that no
/// longer holds is not usable for an hour. Whole seconds, rounded down.
#[must_use]
pub fn disclosure_use_until(
    now: SystemTime,
    grant_expires: Option<SystemTime>,
    entry: &EntryRecord,
) -> SystemTime {
    let until = use_until(now, grant_expires);
    match effective_valid_until(entry) {
        Some(valid) => until.min(crate::clock::whole_seconds(valid)),
        None => until,
    }
}

/// The last instant `entry` holds: the earlier of its `assertion.validUntil`
/// and its content credential's `validUntil` (HCP 14.2, 14.6: an entry whose
/// credential has expired is not disclosed to a Context Client).
#[must_use]
pub fn effective_valid_until(entry: &EntryRecord) -> Option<SystemTime> {
    let asserted = match &entry.write.assertion.valid_until {
        Some(Some(valid)) => Some(valid.system_time()),
        _ => None,
    };
    let credential = serde_json::to_value(&entry.write).ok().and_then(|w| {
        crate::vc_evidence::content_credential(&w)
            .and_then(crate::vc_evidence::credential_valid_until)
    });
    match (asserted, credential) {
        (Some(a), Some(c)) => Some(a.min(c)),
        (a, c) => a.or(c),
    }
}

/// The assurance an entry's current version is recorded with (HCP 3.6, 3.7):
/// `authenticated` for the person's own write, through the Management
/// Client; `unverified` for a Context Client's `person-declared` write, since
/// no Authorization Service here obtains the person's confirmation of a
/// statement when it is written (HCP 3.7); and, for an imported entry, the
/// exporting provider's record, unchanged (HCP 5.4.3, 3.11 invariant 15),
/// `unverified` where that record names none. An entry whose content
/// credential this provider verified is `cryptographically-verified`
/// (HCP 14.6): `verification` is only ever set by the provider.
#[must_use]
pub fn assurance(entry: &EntryRecord) -> String {
    if !matches!(entry.author, EntryAuthorRecord::Imported { .. })
        && serde_json::to_value(&entry.write)
            .ok()
            .is_some_and(|w| crate::vc_evidence::content_verified(&w))
    {
        return ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED.to_owned();
    }
    match &entry.author {
        EntryAuthorRecord::Person { .. } => ASSURANCE_AUTHENTICATED.to_owned(),
        EntryAuthorRecord::Imported { provenance, .. } => provenance
            .pointer("/assertedBy/assurance")
            .and_then(Value::as_str)
            .unwrap_or(ASSURANCE_UNVERIFIED)
            .to_owned(),
        _ => ASSURANCE_UNVERIFIED.to_owned(),
    }
}

/// The assurance of the person's own statement (HCP 3.6, 3.7).
pub const ASSURANCE_AUTHENTICATED: &str = "authenticated";

/// The assurance of an assertion whose credential proof the provider
/// verified (HCP 3.6, 14.6).
pub const ASSURANCE_CRYPTOGRAPHICALLY_VERIFIED: &str = "cryptographically-verified";

/// The assurance of a statement attributed to the person that they have not
/// been shown to have made (HCP 3.7).
pub const ASSURANCE_UNVERIFIED: &str = "unverified";

/// `t` in RFC 3339, whole seconds.
pub(crate) fn at(t: SystemTime) -> String {
    crate::clock::secs(t)
}

/// The provider's identifier (HCP 8.2): the VTA's DID.
pub(crate) fn provider_id(ctx: &HcpCtx<'_>) -> String {
    ctx.policy()
        .provider_id
        .clone()
        .unwrap_or_else(|| UNCONFIGURED_PROVIDER.to_owned())
}

/// The person's own `subject.id` as the Management Client `by` sees it
/// (HCP 3.4): the pairwise id of the Management Client list's anchor
/// ([`ManagementAuthority::person`], the first key set, or the one key in
/// effect from config or as the sole admin), the same keyed hash every
/// client's pseudonym is. One id whichever listed key acts; stable across
/// restores (custody rule 8), and equal to no client's.
pub async fn person_subject_id(
    ctx: &HcpCtx<'_>,
    by: &ManagementAuthority,
) -> Result<String, HcpError> {
    ctx.keys().pairwise_subject_id(by.person()).await
}

/// The person's own id for a write `key` made: the person's anchor when `key`
/// is or was one of the person's Management Client keys, so every key's
/// writes show one `subject.id`; otherwise `key`'s own (a sole admin with no
/// stored list).
async fn author_subject_id(ctx: &HcpCtx<'_>, key: &Vid) -> Result<String, HcpError> {
    let anchor = match ctx.stores().management_client_for_update().await? {
        Some(read) if read.record.history.iter().any(|p| &p.did == key) => read.record.person,
        _ => key.clone(),
    };
    ctx.keys().pairwise_subject_id(&anchor).await
}

fn read<T: serde::de::DeserializeOwned>(what: &str, v: Value) -> Result<T, HcpError> {
    serde_json::from_value(v).map_err(|e| HcpError::Internal(format!("{what}: {e}")))
}

/// What a write (a create, a revision or an imported entry) may not carry,
/// checked on its JSON (the schema leaves each open). It may carry
/// `evidence` and be `issuer-attested`: [`crate::vc_evidence::shape`] holds
/// the evidence rules, and every credential is verified before anything is
/// stored (`vc_evidence::{verify_evidence, reverify_imported}`). The first
/// rule broken is the refusal.
pub(crate) fn check_write_with_evidence(write: &Value) -> Result<(), HcpError> {
    if write.get("schema").and_then(Value::as_str) != Some(ENTRY_SCHEMA) {
        return Err(HcpError::Malformed(
            "schema is https://hcp.example/spec/entry/2.0",
        ));
    }
    let assertion = write.get("assertion").cloned().unwrap_or(Value::Null);
    match assertion.get("declarationType").and_then(Value::as_str) {
        Some("person-declared") => {}
        Some(crate::vc_evidence::ISSUER_ATTESTED) => {}
        Some("model-inferred") => return Err(HcpError::Malformed(MODEL_INFERRED_REFUSED)),
        _ => return Err(HcpError::Malformed(PERSON_DECLARED_ONLY)),
    }
    if assertion.get("confidence").is_some_and(|c| !c.is_null()) {
        return Err(HcpError::Malformed(
            "confidence is null or absent unless declarationType is model-inferred",
        ));
    }
    if write
        .pointer("/record/relationships")
        .and_then(Value::as_array)
        .is_some_and(|r| !r.is_empty())
    {
        return Err(HcpError::Malformed(
            "this provider accepts no relationships",
        ));
    }
    Ok(())
}

/// A stored entry as the `Disclosure` a grant's client sees (HCP 7.4): its
/// `ref`, version, content, assertion, the classification within `categories`
/// (every category the client may read it under; `None` for all of its own),
/// standing and `useUntil`. Never its `id`, `subject`, `record` or `schema`.
pub(crate) fn disclosure_json(
    entry: &EntryRecord,
    r#ref: &str,
    categories: Option<&[String]>,
    use_until: SystemTime,
) -> Result<Value, HcpError> {
    let write = serde_json::to_value(&entry.write)
        .map_err(|e| HcpError::Internal(format!("stored entry: {e}")))?;
    let mut classification = classification_json(entry, &write);
    if let (Some(within), Some(obj)) = (categories, classification.as_object_mut()) {
        obj.insert("categories".into(), json!(within));
    }
    let mut out = json!({
        "ref": r#ref,
        "version": entry.version.get(),
        "content": write.get("content").cloned().unwrap_or(Value::Null),
        "assertion": write.get("assertion").cloned().unwrap_or(Value::Null),
        "classification": classification,
        // The assurance this version was recorded with ([`assurance`],
        // HCP 3.7); `confirmed` is its most recent confirmation record
        // (HCP 3.8).
        "standing": { "assurance": assurance(entry), "confirmed": entry.is_confirmed() },
        "useUntil": at(use_until),
    });
    // The evidence as stored, each item's `verification` included (HCP 7.4,
    // 14.8). An `eddsa-rdfc-2022` credential cannot be derived from and is
    // disclosed whole (HCP 14.9); the grant alone decides who sees it
    // (HCP 14.5).
    if let (Some(evidence), Some(obj)) = (evidence_of(&write), out.as_object_mut()) {
        obj.insert("evidence".into(), evidence);
    }
    Ok(out)
}

/// A write's `evidence`, where it carries any.
fn evidence_of(write: &Value) -> Option<Value> {
    write
        .get("evidence")
        .filter(|e| e.as_array().is_some_and(|a| !a.is_empty()))
        .cloned()
}

/// A stored entry whole, with the provider-assigned members (HCP 4.2,
/// 5.2.3): what the Management Client receives. For the person's own entry,
/// `subject.id`, `assertedBy` and the Management Client's operator are the
/// person's own id ([`person_subject_id`]), never the admin DID.
///
/// An entry withheld from every Context Client is marked so in
/// `record.metadata.hiddenFromContextClients` (HCP 4.2: the implementation's
/// own data), so the person's Management Client can show it: `model-inferred`
/// for a write through `vta/memory` by anyone but the person
/// (`docs/05-design-notes/hcp-memory-one-store.md` §5), `compromised-key` for
/// a write by a key marked compromised that the person has not settled
/// (question 82).
pub(crate) async fn managed_entry_json(
    ctx: &HcpCtx<'_>,
    entry: &EntryRecord,
) -> Result<Value, HcpError> {
    let mut doc = entry_json(ctx, entry).await?;
    let hidden = if matches!(entry.author, EntryAuthorRecord::Memory { .. }) {
        Some(HIDDEN_MODEL_INFERRED)
    } else {
        let history = crate::management_client::key_history(ctx.stores()).await?;
        crate::management_client::withheld_by_compromise(&history, entry)
            .then_some(HIDDEN_COMPROMISED_KEY)
    };
    if let (Some(reason), Some(record)) = (hidden, doc.get_mut("record")) {
        record["metadata"] = json!({ "hiddenFromContextClients": reason });
    }
    Ok(doc)
}

/// `record.metadata.hiddenFromContextClients` for a `model-inferred` write.
pub const HIDDEN_MODEL_INFERRED: &str = "model-inferred";
/// `record.metadata.hiddenFromContextClients` for a write by a compromised key.
pub const HIDDEN_COMPROMISED_KEY: &str = "compromised-key";
/// The `submittedByClient` name of a write through `vta/memory`.
pub const MEMORY_WRITER_NAME: &str = "Agent memory (vta/memory)";
/// The `authorizedUnder` of a write through `vta/memory`: no grant, the
/// writer's ACL entry.
pub const MEMORY_AUTHORIZED_UNDER: &str = "vta/memory";
/// The id shown for a write whose writer was not recorded.
pub const UNKNOWN_WRITER: &str = "urn:vti:memory:unknown-writer";

/// [`managed_entry_json`] without the mark: what create, revise and export
/// answer.
pub(crate) async fn entry_json(ctx: &HcpCtx<'_>, entry: &EntryRecord) -> Result<Value, HcpError> {
    let write = serde_json::to_value(&entry.write)
        .map_err(|e| HcpError::Internal(format!("stored entry: {e}")))?;
    let mut subject = write.get("subject").cloned().unwrap_or(Value::Null);
    let (submitted_by, authorized_under) = match &entry.author {
        EntryAuthorRecord::Person { admin } => {
            let person = author_subject_id(ctx, admin).await?;
            subject = json!({ "id": person });
            (
                json!({
                    "id": admin.as_str(),
                    "name": MANAGEMENT_CLIENT_NAME,
                    "operator": { "id": person, "name": MANAGEMENT_CLIENT_OPERATOR },
                }),
                admin.to_string(),
            )
        }
        EntryAuthorRecord::Client { client, grant_id } => {
            let reg = ctx.stores().client(client).await?;
            let (name, operator) = match reg {
                Some(r) => (
                    r.name,
                    serde_json::to_value(&r.operator)
                        .map_err(|e| HcpError::Internal(format!("operator: {e}")))?,
                ),
                None => (
                    client.to_string(),
                    json!({ "id": client.as_str(), "name": client.as_str() }),
                ),
            };
            (
                json!({ "id": client.as_str(), "name": name, "operator": operator }),
                grant_id.to_string(),
            )
        }
        EntryAuthorRecord::Imported { admin, provenance } => {
            // The person's own entry at this provider: its subject is the
            // person as this Management Client sees them, and its provenance
            // is the exporting provider's record, shown as exported.
            let person = author_subject_id(ctx, admin).await?;
            return Ok(entry_doc(
                ctx.now(),
                entry,
                &write,
                json!({ "id": person }),
                imported_provenance(provenance, entry),
            ));
        }
        EntryAuthorRecord::Memory { writer } => {
            let id = writer.as_ref().map_or(UNKNOWN_WRITER, |w| w.as_str());
            (
                json!({
                    "id": id,
                    "name": MEMORY_WRITER_NAME,
                    "operator": { "id": id, "name": MEMORY_WRITER_NAME },
                }),
                MEMORY_AUTHORIZED_UNDER.to_owned(),
            )
        }
        #[allow(unreachable_patterns)]
        _ => return Err(HcpError::Internal("unknown entry author".into())),
    };
    let subject_id = subject.get("id").cloned().unwrap_or(Value::Null);
    let asserted_at = write
        .pointer("/record/provenance/assertedAt")
        .and_then(Value::as_str)
        .map_or_else(|| at(entry.recorded_at()), str::to_owned);
    let source = write
        .pointer("/record/provenance/source")
        .cloned()
        .unwrap_or(Value::Null);
    // A person-declared entry is asserted by the Context Subject (HCP 5.2.3),
    // with the assurance its writer earns it (HCP 3.7); one whose content is a
    // credential by the credential's issuer (HCP 3.5, 14.3, 14.6).
    let asserter = if crate::vc_evidence::content_credential(&write).is_some() {
        write
            .pointer("/record/provenance/assertedBy/id")
            .cloned()
            .unwrap_or(subject_id)
    } else {
        subject_id
    };
    let mut provenance = json!({
        "assertedBy": { "id": asserter, "assurance": assurance(entry) },
        "assertedAt": asserted_at,
        "source": source,
        "submittedByClient": submitted_by,
        "authorizedUnder": authorized_under,
        "recordedByProvider": provider_id(ctx),
        "recordedAt": at(entry.recorded_at()),
    });
    // This version's confirmation records (HCP 3.8, 9.4.9), oldest first.
    if !entry.confirmations.is_empty() {
        provenance["confirmations"] = json!(
            entry
                .confirmations
                .iter()
                .map(|c| json!({
                    "disposition": c.disposition.as_str(),
                    "confirmedBy": { "id": c.confirmed_by },
                    "confirmedAt": at(c.confirmed_at),
                }))
                .collect::<Vec<_>>()
        );
    }
    Ok(entry_doc(ctx.now(), entry, &write, subject, provenance))
}

/// The status shown for `entry` at `now`: its own, except that an `active`
/// entry whose content credential is past its `validUntil` is `expired`
/// (HCP 14.6, 4.2.4); kept, as the person may still read it.
fn shown_status(now: SystemTime, entry: &EntryRecord, write: &Value) -> &'static str {
    let lapsed = crate::vc_evidence::content_credential(write)
        .and_then(crate::vc_evidence::credential_valid_until)
        .is_some_and(|v| v <= now);
    if entry.is_active() && lapsed {
        EntryStatus::Expired.as_str()
    } else {
        entry.status.as_str()
    }
}

/// The HCP `Entry` for `entry`, its write, subject and provenance.
fn entry_doc(
    now: SystemTime,
    entry: &EntryRecord,
    write: &Value,
    subject: Value,
    provenance: Value,
) -> Value {
    let mut doc = json!({
        "schema": ENTRY_SCHEMA,
        "id": entry.id.as_str(),
        "type": [ENTRY_TYPE],
        "subject": subject,
        "content": write.get("content").cloned().unwrap_or(Value::Null),
        "assertion": write.get("assertion").cloned().unwrap_or(Value::Null),
        "classification": classification_json(entry, write),
        "record": {
            "status": shown_status(now, entry, write),
            "version": entry.version.get(),
            "provenance": provenance,
        },
    });
    if let (Some(evidence), Some(obj)) = (evidence_of(write), doc.as_object_mut()) {
        obj.insert("evidence".into(), evidence);
    }
    doc
}

/// An imported entry's provenance: as exported, with any confirmation record
/// the person has made here since appended to those it arrived with (HCP 3.8).
fn imported_provenance(exported: &Value, entry: &EntryRecord) -> Value {
    let mut provenance = exported.clone();
    if entry.confirmations.is_empty() {
        return provenance;
    }
    let mut all = provenance
        .get("confirmations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    all.extend(entry.confirmations.iter().map(|c| {
        json!({
            "disposition": c.disposition.as_str(),
            "confirmedBy": { "id": c.confirmed_by },
            "confirmedAt": at(c.confirmed_at),
        })
    }));
    if let Some(obj) = provenance.as_object_mut() {
        obj.insert("confirmations".into(), json!(all));
    }
    provenance
}

/// The entry's `classification` as stored, with the person's purpose
/// narrowing (HCP 4.2.6) where one is set; absent where none is, since an
/// absent list sets no limit (`hcp/entries/restrict-purposes`, question 14).
fn classification_json(entry: &EntryRecord, write: &Value) -> Value {
    let mut classification = write.get("classification").cloned().unwrap_or(Value::Null);
    if let (Some(narrowed), Some(obj)) = (
        entry.restricted_purposes.as_ref(),
        classification.as_object_mut(),
    ) {
        obj.insert("permittedPurposes".into(), json!(narrowed));
    }
    classification
}

/// The create response for `entry`, written by `grant`'s client (a
/// `Disclosure`) or the person (the whole `Entry`). Computed from the stored
/// record alone, so a re-delivery is answered exactly as the first delivery
/// was.
async fn respond(
    ctx: &HcpCtx<'_>,
    entry: &EntryRecord,
    grant: Option<&VerifiedGrant>,
) -> Result<entries_create::Response, HcpError> {
    let mut entry_out = entries_create::ResponseEntry::default();
    match grant {
        Some(g) => {
            let r#ref = disclosure_ref(ctx, &g.grant_id(), &entry.id).await?;
            let value = disclosure_json(
                entry,
                &r#ref,
                None,
                disclosure_use_until(entry.created_at, g.expires_at(), entry),
            )?;
            entry_out.subtype_0 = Some(read("create disclosure", value)?);
        }
        None => entry_out.subtype_1 = Some(read("created entry", entry_json(ctx, entry).await?)?),
    }
    entries_create::Response::builder()
        .entry(entry_out)
        .try_into()
        .map_err(|e| HcpError::Internal(format!("create response: {e}")))
}

/// [`HcpProvider::create_entry`](crate::HcpProvider::create_entry) (A4).
pub async fn create(
    ctx: &HcpCtx<'_>,
    author: EntryAuthor,
    payload: entries_create::Payload,
) -> Result<entries_create::Response, HcpError> {
    let created = create_at(ctx, author, payload, None).await?;
    respond(ctx, &created.record, created.grant.as_ref()).await
}

/// [`HcpProvider::create_entry_0_2`](crate::HcpProvider::create_entry_0_2):
/// `hcp/entries/create/0.2` (HCP 2.0-draft-3 at 324c4ee). As 0.1, and:
/// `purpose` is request metadata, never stored, recorded on
/// `context.created` (HCP 8.1, 8.2), checked against the grant by the spine
/// (`Demand::write_for`, HCP 6.1.5.2) and, from the Management Client,
/// recorded but not checked (the suite's question 70); and the answer is
/// HCP's completion-only result where the create committed but its ordinary
/// result can no longer be released ([`withheld`], HCP 5.6; question 71).
pub async fn create_0_2(
    ctx: &HcpCtx<'_>,
    author: EntryAuthor,
    payload: entries_create_0_2::Payload,
) -> Result<entries_create_0_2::Response, HcpError> {
    let purpose = payload.purpose.to_string();
    let earlier: entries_create::Payload = without_purpose(&payload)?;
    let created = create_at(ctx, author, earlier, Some(purpose)).await?;
    if let Some(g) = &created.grant {
        let until =
            disclosure_use_until(created.record.created_at, g.expires_at(), &created.record);
        if withheld(
            ctx,
            g,
            &created.record.categories(),
            created.redelivered,
            until,
        )
        .await?
        {
            return completion();
        }
    }
    let response = respond(ctx, &created.record, created.grant.as_ref()).await?;
    reread(&response, "create 0.2 response")
}

/// The completion-only result (HCP 5.6): `{ "completion": { "outcome":
/// "committed", "representation": "not-included" } }`, alone. It says only
/// that the operation committed: no identifier, version, timestamp or content.
pub(crate) fn completion<T: serde::de::DeserializeOwned>() -> Result<T, HcpError> {
    reread(
        &json!({ "completion": { "outcome": "committed", "representation": "not-included" } }),
        "completion-only result",
    )
}

/// `value` read as `T` (a later version of a task whose members it fits).
pub(crate) fn reread<T: serde::de::DeserializeOwned>(
    value: &impl serde::Serialize,
    what: &str,
) -> Result<T, HcpError> {
    serde_json::to_value(value)
        .and_then(serde_json::from_value)
        .map_err(|e| HcpError::Internal(format!("{what}: {e}")))
}

/// A later version's payload, less its request-only `purpose`, read as the
/// earlier version's: the two differ only in it (HCP at 324c4ee), and
/// `purpose` is never stored as an entry member.
pub(crate) fn without_purpose<T: serde::de::DeserializeOwned>(
    payload: &impl serde::Serialize,
) -> Result<T, HcpError> {
    let mut v =
        serde_json::to_value(payload).map_err(|e| HcpError::Internal(format!("payload: {e}")))?;
    if let Some(obj) = v.as_object_mut() {
        obj.remove("purpose");
    }
    serde_json::from_value(v).map_err(|e| HcpError::Internal(format!("earlier payload: {e}")))
}

/// Whether a committed write's ordinary result can no longer be released to
/// `grant`'s client under current authority (HCP 5.6), so it is answered with
/// the completion-only result instead:
///
/// - a re-delivered document at or after the original disclosure's
///   `useUntil` (`until`; HCP 7.6, 9.6, the suite's question 71);
/// - the grant revoked or expired since the per-request check;
/// - the client never had read authority over the entry: no detail of the
///   grant gives `read` on any of its `categories` (HCP 5.6, "or the client
///   never had read authority").
///
/// The Management Client is never withheld its own write: it reads every
/// entry in every state (HCP 4.2.4).
pub(crate) async fn withheld(
    ctx: &HcpCtx<'_>,
    grant: &VerifiedGrant,
    categories: &[String],
    redelivered: bool,
    until: SystemTime,
) -> Result<bool, HcpError> {
    let now = ctx.now();
    if redelivered && now >= until {
        return Ok(true);
    }
    if ctx.stores().tombstone(&grant.grant_id()).await?.is_some()
        || grant.expires_at().is_some_and(|e| now >= e)
    {
        return Ok(true);
    }
    let reads = grant.record().grant.access.iter().any(|d| {
        d.actions.iter().any(|a| a.to_string() == "read")
            && d.categories
                .iter()
                .any(|c| categories.iter().any(|x| x == c.as_str()))
    });
    Ok(!reads)
}

/// A create, committed (or found already committed by a re-delivery),
/// before it is answered in either version's shape.
struct Created {
    record: EntryRecord,
    grant: Option<VerifiedGrant>,
    /// The document was already executed: this is a re-delivery.
    redelivered: bool,
}

/// The create both versions share; `purpose` (0.2) is recorded on
/// `context.created`, never stored.
async fn create_at(
    ctx: &HcpCtx<'_>,
    author: EntryAuthor,
    payload: entries_create::Payload,
    purpose: Option<String>,
) -> Result<Created, HcpError> {
    let (author_rec, grant, person, by) = match author {
        EntryAuthor::Grant(g) => (
            EntryAuthorRecord::Client {
                client: g.client().clone(),
                grant_id: g.grant_id(),
            },
            Some(*g),
            None,
            None,
        ),
        EntryAuthor::Person(m) => (
            EntryAuthorRecord::Person {
                admin: m.admin().clone(),
            },
            None,
            Some(person_subject_id(ctx, &m).await?),
            Some(m),
        ),
        #[allow(unreachable_patterns)]
        _ => return Err(HcpError::Internal("unknown entry author".into())),
    };
    let grant_id: Option<GrantId> = grant.as_ref().map(VerifiedGrant::grant_id);
    let categories: Vec<String> = payload
        .classification
        .categories
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect();

    // A refusal leaves a denied `context.created` row (VTI-AUD-003), best
    // effort: the refusal stands whatever the trail does.
    let refuse = |err: HcpError| {
        let mut ev = HcpEvent::denied(HcpEventKind::ContextCreated, &err)
            .with_client(ctx.origin().sender())
            .with_categories(categories.clone());
        if let Some(p) = &purpose {
            ev = ev.with_purpose(p.clone());
        }
        if let Some(g) = &grant_id {
            ev = ev.with_grant(g);
        }
        if let Some(p) = &person {
            ev = ev.with_subject(p);
        }
        async move {
            events::record_best_effort(ctx, &ev).await;
            Err(err)
        }
    };

    let mut write = payload;
    write.access_token = None;
    // The person's own write is stored under the person's own id, whatever
    // `subject.id` it carried (HCP 3.4; the module's requirements). Done
    // before the re-delivery comparison, so a re-delivered document compares
    // equal however it named the subject.
    if let Some(p) = &person {
        write.subject.id = p
            .parse()
            .map_err(|e| HcpError::Internal(format!("person subject id: {e}")))?;
    }
    let mut write_json = serde_json::to_value(&write)
        .map_err(|e| HcpError::Internal(format!("create payload: {e}")))?;
    if let Err(e) = check_write_with_evidence(&write_json) {
        return refuse(e).await;
    }
    // The evidence rules, no I/O yet: every request `verification` dropped,
    // `assertedBy.id` taken from a content credential's issuer (HCP 4.2.2,
    // 14.6). Before the re-delivery comparison, which compares this form.
    let shape = match vc_evidence::shape(&mut write_json) {
        Ok(s) => s,
        Err(e) => return refuse(e).await,
    };
    // No source set, or content with no memory form: refused before anything
    // is audited (hcp-memory-one-store.md §4.1, §7).
    if let Err(e) = ctx.stores().check_entry_write(&write_json).await {
        return refuse(e).await;
    }
    if let Some(g) = &grant {
        let grant_subject = g.record().grant.subject.id.as_str();
        if write_json.pointer("/subject/id").and_then(Value::as_str) != Some(grant_subject) {
            return refuse(HcpError::OutsideGrant(OutsideGrantCause::Subject)).await;
        }
    }

    // A re-delivered document names the entry it already created (HCP 9.6).
    let id = entry_id_for_write(&author_rec, ctx.origin().document_id());
    if let Some(existing) = ctx.stores().entry(&id).await? {
        let same = existing.author == author_rec
            && serde_json::to_value(&existing.write)
                .ok()
                .map(vc_evidence::without_verification)
                .as_ref()
                == Some(&write_json);
        if !same {
            return refuse(HcpError::IdConflict).await;
        }
        return Ok(Created {
            record: existing,
            grant,
            redelivered: true,
        });
    }

    // Verify the credentials and record each outcome (HCP 14.6, 14.8): a
    // content credential that fails refuses the write, before anything is
    // recorded as created.
    let writer = match &grant {
        Some(g) => vc_evidence::Writer::Client(g.client()),
        None => vc_evidence::Writer::Person,
    };
    let asked = match vc_evidence::verify_evidence(ctx, &mut write_json, &shape, writer).await {
        Ok(asked) => asked,
        Err(e) => return refuse(e).await,
    };
    if asked
        && let Err(e) = crate::check::recheck(ctx, grant.as_ref(), by.as_ref(), &categories).await
    {
        return refuse(e).await;
    }
    let write: entries_create::Payload = match serde_json::from_value(write_json) {
        Ok(w) => w,
        Err(_) => {
            return refuse(HcpError::Malformed("the write does not make a valid entry")).await;
        }
    };

    // Audit before the state change, failing closed (VTI-AUD-003).
    let record = EntryRecord::new(id.clone(), write, author_rec, ctx.now());
    let mut ev = HcpEvent::new(HcpEventKind::ContextCreated, EventOutcome::Success)
        .with_entry(&id)
        .with_categories(categories.clone())
        .with_version(record.version.get());
    if let Some(g) = &grant {
        let r#ref = disclosure_ref(ctx, &g.grant_id(), &id).await?;
        // The client's answer is a copy of what it wrote, with a `useUntil`
        // (HCP 7.6): recorded, so `lastUseUntil` (HCP 6.2.4) and the
        // disclosure summary (HCP 8.6) count it.
        ev = ev
            .with_grant(&g.grant_id())
            .with_client(g.client())
            .with_refs(vec![r#ref])
            .with_use_until(disclosure_use_until(
                record.created_at,
                g.expires_at(),
                &record,
            ));
    }
    if let Some(p) = &person {
        ev = ev.with_subject(p);
    }
    if let Some(p) = &purpose {
        ev = ev.with_purpose(p.clone());
    }
    // A Context Client's create is counted against the per-client cap in the
    // same lock as the audit row and the store, so concurrent creates cannot
    // pass it and a refused one leaves no success row; the Management
    // Client's is not counted.
    let stored = if grant.is_some() {
        let max_entries = ctx.policy().max_entries_per_client();
        match ctx
            .stores()
            .insert_client_entry(&record, max_entries, Box::pin(events::record(ctx, &ev)))
            .await
        {
            Err(e @ HcpError::EntryLimitReached { .. }) => return refuse(e).await,
            other => other?,
        }
    } else {
        events::record(ctx, &ev).await?;
        ctx.stores().insert_entry(&record).await?
    };
    if !stored {
        // A concurrent delivery of the same document stored it first.
        let existing = ctx
            .stores()
            .entry(&id)
            .await?
            .ok_or_else(|| HcpError::Internal("entry vanished after a collision".into()))?;
        return Ok(Created {
            record: existing,
            grant,
            redelivered: true,
        });
    }
    Ok(Created {
        record,
        grant,
        redelivered: false,
    })
}
