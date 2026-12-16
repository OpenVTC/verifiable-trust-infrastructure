//! The HCP one store (feature `hcp`;
//! `docs/05-design-notes/hcp-memory-one-store.md` §3, §4, §9 phase 2): the
//! person's HCP entries kept as memory items of the source context, with HCP's
//! metadata in a sidecar beside each item.
//!
//! [`OneStore`] is `vta_hcp::store::EntryBackend` over the `memory` keyspace.
//! Installed on `HcpState::stores`, it answers every entry read and write of
//! the provider; `trust_tasks::memory` sends `vta/memory` writes into a source
//! context through [`OneStore::memory_put`] and [`OneStore::memory_delete`], so
//! there is one write path whichever surface a write came from (design §3.4).
//!
//! ## Layout (the `memory` keyspace, beside the items)
//!
//! | Key | Value |
//! |---|---|
//! | `hcpmeta:<contextId>\0<entryId>` | [`Head`]: the current version, its item, the item version holding its content, and whether that is text or a content credential (design §10 item 12) |
//! | `hcpver:<contextId>\0<entryId>\0<version, 20 digits>` | `EntryRecord`, a version a revision replaced, whole |
//! | `hcpkey:<contextId>\0<key>` | the `entryId` the item at `key` currently is |
//! | `hcpid:<entryId>` | the `contextId` the entry lives in |
//! | `hcperased:<entryId>` | [`ErasedMarker`]: the entry id, when a hard delete erased it (HCP 5.4.2) and where its content lived; no content |
//! | `hcpmig:<entryId>` | `{id, at}`: when the phase 3 migration moved it out of `hcp_entries`; no content |
//! | `hcpdone:migration` | set once a migration run leaves nothing to move |
//! | `hcpcnt:<contextId>\0<clientDid>` | [`ClientCount`]: how many live entries (neither withdrawn nor erased) that Context Client created in that context, for the per-client cap (`[hcp] max_entries_per_client`) |
//!
//! Every value names the entry it is about (a head's `entry.id`, a version's
//! `id`, an item index's value, a marker's `id`): nothing decodes an id from
//! a key, so the store may re-key or hide them. Every prefix scan ends on a
//! segment boundary (`hcpmeta:<ctx>\0`, `hcpver:<ctx>\0<id>\0`,
//! `hcpkey:<ctx>\0`, the whole `hcperased:` family).
//!
//! The sidecar is keyed by entry, with an item index (`hcpkey:`), rather than
//! by key alone as the design first sketched: a key written again after its
//! entry was withdrawn starts a new entry, while the withdrawn one keeps its
//! versions until a hard delete (HCP 5.2.5). No `vta/memory` task reads these
//! rows: memory's application-state layout scans only `app*:` prefixes.
//!
//! Requirements held here:
//! - The item is the only copy of an active entry's current content; the head
//!   holds it only once the item is a tombstone (withdrawn). Item and sidecar
//!   are written in one store batch under the context's namespace lock, so
//!   they never disagree after a crash; a head whose item version does not
//!   match is served to nobody (fail closed) and logged.
//! - An item becomes an entry with its category frozen in the head: when it
//!   is written into a source, or, for one already there, when
//!   [`OneStore::materialize`] first sees it (boot, and every
//!   `hcp/context-sources/set`). A later map change never reclassifies it
//!   (`hcp/context-sources/set`, "Classifying items" rule 3).
//! - Only a source's entries whose key the setting does not exclude are
//!   served at all; of those, a version written through `vta/memory` by
//!   anyone but a Management Client key in effect at the time is
//!   `EntryAuthorRecord::Memory` (`model-inferred`), served only to the
//!   Management Client's reads (design §5).
//! - A Context Client's create is refused once it holds
//!   `HcpPolicy::max_entries_per_client` live entries it created in the
//!   source context ([`EntryBackend::insert_client_entry`]): counted from its
//!   `hcpcnt:` row, under the namespace lock that also covers the audit row
//!   and the store, so concurrent creates cannot pass the cap. Every write
//!   that makes such an entry live or not live (create, withdrawal through
//!   either surface, a drifted item's withdrawal, a governance change of
//!   status, hard delete and erasure, migration) changes the row in the same
//!   batch, and [`OneStore::recount`] rebuilds every row from the heads at
//!   boot, so a row can never stay wrong past a restart. The Management
//!   Client's creates and imports are not counted.
//! - Entries recorded in `hcp_entries` before the one store move into the
//!   source at boot ([`OneStore::migrate_legacy`], design §9 phase 3,
//!   idempotent, `hcp_entries` never written); until then, and for one that
//!   cannot move, they are served from there, unless the one store holds,
//!   moved or erased the same id.

#![allow(deprecated)] // an entry's write is create 0.1's shape, as `vta-hcp` stores it.

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use vta_hcp::context_sources::{self, ContextSourcesRecord, Provenance};
use vta_hcp::model::{EntryAuthorRecord, EntryId, EntryRecord, EntryStatus};
use vta_hcp::store::{EntryBackend, Read};
use vta_hcp::vc_evidence;
use vta_hcp::{HcpError, HcpStores, Vid};
use vti_common::store::{Batch, KeyspaceHandle};

use crate::operations::app_state::{
    self, AppStateError, DeleteOutcome, MAX_VALUE_BYTES, NamespaceLocks, PutOutcome, ValueMeasure,
};
use crate::operations::memory::NAMESPACE;

const HEAD: &str = "hcpmeta:";
const VERSION: &str = "hcpver:";
const ITEM: &str = "hcpkey:";
const ID: &str = "hcpid:";
const COUNT: &str = "hcpcnt:";
/// The prefix of the marker a hard delete leaves in the one store.
pub const ERASED: &str = "hcperased:";
/// The prefix of the marker the phase 3 migration leaves for each entry it
/// moved out of `hcp_entries` (design §9 phase 3); ids only, no content.
pub const MIGRATED: &str = "hcpmig:";
/// Set once a migration run leaves nothing in `hcp_entries` to move: later
/// runs read it and stop (no new entry is ever written there; a restore
/// brings this row back only with the state it describes).
const MIGRATION_DONE: &str = "hcpdone:migration";
/// The pseudo-context of the lock serialising writes to `hcp_entries`' copies
/// with their migration (always taken before a source's namespace lock).
const LEGACY_LOCK: &str = "\0hcp_entries";

/// The content profile of an entry made from a plain memory item: HCP's
/// General Context profile, whose `value` is the statement (HCP 11.2).
pub const GENERAL_CONTEXT_PROFILE: &str = "https://hcp.example/spec/profiles/general-context/2.0";

/// The refusal of content that has no memory form (design §7, §10 item 12).
pub const NOT_TEXT: &str = "the person's HCP context holds text or a content credential: content.value must be a string, with only profile and language beside it, or the content a credential under the VC Evidence Profile";
/// The refusal of content over the memory value cap (design §7, §10 item 12).
pub const TOO_LARGE: &str =
    "the person's HCP context holds at most 64 KiB of text, or of serialised credential, per entry";
/// The refusal of a `vta/memory` put to an item holding an entry's content
/// credential (design §10 item 12): only its issuer replaces it, over HCP,
/// with a credential verified then; the item is withdrawn with a delete.
pub const CREDENTIAL_ITEM: &str = "this item holds an issuer-attested HCP entry's content credential: only its issuer revises it, over HCP; withdraw it with vta/memory/delete";
/// The refusal of a `vta/memory` delete that would withdraw an HCP entry,
/// from anyone but the person's Management Client (a key of the list in
/// effect) or the entry's writer, its creator (design §10 item 22). One
/// fixed message, whoever is refused.
pub const WITHDRAW_REFUSED: &str = "this item is an HCP entry: only the person's Management Client or the entry's writer withdraws it";

// A credential that verifies always fits its item: the credential bound
// (`vc_evidence::MAX_CREDENTIAL_BYTES`, its compact serialisation) is within
// the memory value cap, which measures the stored string the same way.
const _: () = assert!(vc_evidence::MAX_CREDENTIAL_BYTES as u64 <= MAX_VALUE_BYTES);
/// The refusal of a created entry whose key would exceed the memory key cap.
pub const KEY_TOO_LONG: &str = "the prefix mapped to this category makes a key over 512 bytes";

/// A `urn:uuid:` entry id's length, for checking a created key before the id
/// is known.
const ENTRY_ID_LEN: usize = "urn:uuid:00000000-0000-0000-0000-000000000000".len();
/// The memory key cap (`vta/memory/put`).
const MAX_KEY_BYTES: usize = 512;

/// `s`, asserted fit to be one `\0`-separated key segment. A context id is
/// validated where it enters the VTA (`vti_common::identifier`, and the
/// setting names only a context the VTA holds); an entry id is minted here,
/// or refused at the boundary by `vta_hcp::model::is_key_segment` (the
/// Management Client's `entryId`, an import's `id`). So a NUL here is a bug,
/// not input.
fn seg(s: &str) -> &str {
    debug_assert!(
        vta_hcp::model::is_key_segment(s),
        "hcp one store: a key segment holds a control character"
    );
    s
}

fn head_prefix(ctx: &str) -> String {
    format!("{HEAD}{}\0", seg(ctx))
}
fn head_key(ctx: &str, id: &EntryId) -> String {
    format!("{}{}", head_prefix(ctx), seg(id.as_str()))
}
fn version_prefix(ctx: &str, id: &EntryId) -> String {
    format!("{VERSION}{}\0{}\0", seg(ctx), seg(id.as_str()))
}
pub(crate) fn version_key(ctx: &str, id: &EntryId, version: u64) -> String {
    format!("{}{version:020}", version_prefix(ctx, id))
}
/// The memory key is the last segment (hidden to the end of the key), so only
/// NUL would matter, and `vta/memory`'s key grammar already refuses it
/// (`app_state`'s `key_is_valid`); other control characters are left to that
/// grammar.
fn item_key(ctx: &str, key: &str) -> String {
    debug_assert!(!key.contains('\0'), "hcp one store: a memory key holds NUL");
    format!("{ITEM}{}\0{key}", seg(ctx))
}
fn id_key(id: &EntryId) -> String {
    format!("{ID}{}", seg(id.as_str()))
}
fn erased_key(id: &EntryId) -> String {
    format!("{ERASED}{}", seg(id.as_str()))
}
fn migrated_key(id: &EntryId) -> String {
    format!("{MIGRATED}{}", seg(id.as_str()))
}
fn count_prefix(ctx: &str) -> String {
    format!("{COUNT}{}\0", seg(ctx))
}
/// The client's DID is the last segment; a DID holds no NUL.
fn count_key(ctx: &str, client: &str) -> String {
    format!("{}{}", count_prefix(ctx), seg(client))
}

/// How many live entries one Context Client created in one context
/// (`hcpcnt:<contextId>\0<clientDid>`), for the per-client cap. Names the
/// context and the client in the value: nothing decodes either from the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCount {
    /// The context the entries are in.
    pub context_id: String,
    /// The Context Client's DID.
    pub client: String,
    /// Its live entries (neither withdrawn nor erased) in the context.
    pub live: u64,
}

/// What an entry's item holds (design §10 item 12).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum ItemForm {
    /// The content's text (`content.value`).
    #[default]
    Text,
    /// The content credential (VC Evidence Profile, HCP 14), serialised as
    /// verified: `evidence[content.evidence].credential`.
    Credential,
}

impl ItemForm {
    fn is_text(&self) -> bool {
        *self == Self::Text
    }
}

/// The sidecar head of one entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Head {
    /// The source context the item lives in.
    context_id: String,
    /// The item's key.
    key: String,
    /// The current version. While [`memory_version`](Self::memory_version)
    /// is set what the item holds ([`form`](Self::form)) is left out of it.
    entry: EntryRecord,
    /// What the item holds: the text, or the content credential, which marks
    /// the entry issuer-attested (VC Evidence) for every read and write.
    #[serde(default, skip_serializing_if = "ItemForm::is_text")]
    form: ItemForm,
    /// The item version holding the current content; `None` once the item
    /// is a tombstone (withdrawn), when `entry` holds the content itself.
    memory_version: Option<u64>,
    /// Once withdrawn, the last item version that held the content: where a
    /// hard delete's marker says the content lived, so a restore of a backup
    /// taken before the withdrawal finds it (design §10 item 19).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    held_up_to: Option<u64>,
}

/// The hard-delete marker (`hcperased:<entryId>`): when, and where the erased
/// entry's content last lived — the item `key` of `context_id` up to item
/// version `up_to`. A restore of a backup taken before the delete makes every
/// version of that item up to `up_to` a tombstone without a value before
/// anything reads the store ([`OneStore::erase_addresses`]), so a value the
/// backup still holds is never served or turned into an entry again. A marker
/// written before the address was recorded (a bare timestamp) reads as one
/// with no address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasedMarker {
    /// The erased entry's id: read from here, never decoded from the row's
    /// key (a store may re-key or hide its keys). A marker written before it
    /// was recorded falls back to the key, and the boot pass rewrites it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// When the entry was erased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<DateTime<Utc>>,
    /// The source context its item was in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// Its item's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The highest item version that held its content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_to: Option<u64>,
}

impl ErasedMarker {
    fn now(id: &EntryId) -> Self {
        Self {
            id: Some(id.as_str().to_owned()),
            at: Some(Utc::now()),
            ..Self::default()
        }
    }

    /// `self`, naming `id` where it named none.
    fn naming(mut self, id: &EntryId) -> Self {
        if self.id.is_none() {
            self.id = Some(id.as_str().to_owned());
        }
        self
    }

    /// Whether it records where the content lived.
    #[must_use]
    pub fn address_known(&self) -> bool {
        self.address().is_some()
    }

    fn address(&self) -> Option<(&str, &str, u64)> {
        Some((
            self.context_id.as_deref()?,
            self.key.as_deref()?,
            self.up_to?,
        ))
    }

    fn read(raw: &[u8]) -> Self {
        serde_json::from_slice(raw).unwrap_or_default()
    }
}

/// Which entries a sidecar read may return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum View {
    /// What a Context Client may be disclosed: in the setting, by the person
    /// or a client, the item holding the version the head names.
    Client,
    /// As [`View::Client`], `model-inferred` versions included (the version
    /// reads, which filter per version).
    AllAuthors,
    /// The Management Client's reads for a change (`entry_for_update`, and so
    /// governance and hard delete): also an entry the setting no longer
    /// covers, and one whose item no longer holds its version (shown without
    /// its value), so the person can always withdraw or erase it (design §10
    /// item 20). Never reaches a Context Client: every client path resolves
    /// the entry through a [`View::Client`] read first.
    Managed,
}

fn internal(what: &str) -> impl Fn(AppStateError) -> HcpError + '_ {
    move |e| HcpError::Internal(format!("one store {what}: {e}"))
}

fn decode<V: serde::de::DeserializeOwned>(key: &str, raw: &[u8]) -> Result<V, HcpError> {
    serde_json::from_slice(raw).map_err(|e| HcpError::Internal(format!("corrupt {key} row: {e}")))
}

/// The text an entry's content holds, if it has a memory form: a string
/// `value` with nothing but `profile` and `language` beside it.
fn text_of(write: &Value) -> Option<&str> {
    let content = write.get("content")?.as_object()?;
    if content.get("profile").and_then(Value::as_str) == Some(vc_evidence::VC_EVIDENCE_PROFILE) {
        return None;
    }
    if content
        .keys()
        .any(|k| !matches!(k.as_str(), "profile" | "value" | "language"))
    {
        return None;
    }
    content.get("value")?.as_str()
}

/// What an entry's content puts in its item, if it has a memory form (design
/// §10 item 12): its text, or its content credential (VC Evidence Profile)
/// serialised exactly as held, the compact JSON the credential bound measures.
fn item_of(write: &Value) -> Option<(ItemForm, String)> {
    if let Some(text) = text_of(write) {
        return Some((ItemForm::Text, text.to_owned()));
    }
    if write.pointer("/content/value").is_some() {
        return None;
    }
    let credential = vc_evidence::content_credential(write).filter(|c| c.is_object())?;
    serde_json::to_string(credential)
        .ok()
        .map(|s| (ItemForm::Credential, s))
}

/// The content evidence item of `write`, where its content is a credential.
fn credential_slot(write: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    let i = usize::try_from(write.pointer("/content/evidence")?.as_u64()?).ok()?;
    let item = write.get_mut("evidence")?.get_mut(i)?.as_object_mut()?;
    (item.get("role").and_then(Value::as_str) == Some("content")).then_some(item)
}

/// `entry` with what its item holds (`form`) set to `item`, or left out
/// (`None`): the text as `content.value`, or the credential, parsed, as its
/// content evidence item's `credential`.
fn with_item(
    entry: &EntryRecord,
    form: ItemForm,
    item: Option<&str>,
) -> Result<EntryRecord, HcpError> {
    let mut write = serde_json::to_value(&entry.write)
        .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
    match form {
        ItemForm::Text => {
            let content = write
                .get_mut("content")
                .and_then(Value::as_object_mut)
                .ok_or_else(|| HcpError::Internal("entry without content".into()))?;
            match item {
                Some(t) => content.insert("value".into(), Value::String(t.to_owned())),
                None => content.remove("value"),
            };
        }
        ItemForm::Credential => {
            let slot = credential_slot(&mut write)
                .ok_or_else(|| HcpError::Internal("credential entry without its item".into()))?;
            match item {
                Some(s) => {
                    let credential = serde_json::from_str(s)
                        .map_err(|e| HcpError::Internal(format!("credential item: {e}")))?;
                    slot.insert("credential".into(), credential)
                }
                None => slot.remove("credential"),
            };
        }
    }
    let mut out = entry.clone();
    out.write = serde_json::from_value(write)
        .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
    Ok(out)
}

/// `entry`'s item content, checked for storing: its form and value, a
/// credential only once verified here (`vc_evidence` stamps it; the store
/// never holds an issuer-attested entry whose credential it did not verify).
fn storable(entry: &EntryRecord) -> Result<(ItemForm, String), HcpError> {
    let write = serde_json::to_value(&entry.write)
        .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
    let (form, item) = item_of(&write).ok_or(HcpError::Malformed(NOT_TEXT))?;
    if form == ItemForm::Credential && !vc_evidence::content_verified(&write) {
        return Err(HcpError::Internal(
            "one store: a content credential not verified here".into(),
        ));
    }
    Ok((form, item))
}

/// Whether `entry`, read back with its item, holds content of `form`: a
/// credential only stamped verified. A head and item that disagree are served
/// to nobody (fail closed).
fn holds_form(entry: &EntryRecord, form: ItemForm) -> bool {
    serde_json::to_value(&entry.write).is_ok_and(|w| {
        item_of(&w).is_some_and(|(f, _)| f == form)
            && (form == ItemForm::Text || vc_evidence::content_verified(&w))
    })
}

/// Whether `head`'s item holds its current content: written, and not
/// withdrawn (an entry its credential's issuer revoked or suspended still
/// holds it, HCP 4.2.4).
fn holds_item(head: &Head) -> bool {
    head.memory_version.is_some() && head.entry.status != EntryStatus::Deleted
}

/// The DID recorded as the writer of an item version for `author`.
fn writer_of(author: &EntryAuthorRecord) -> Option<String> {
    match author {
        EntryAuthorRecord::Person { admin } | EntryAuthorRecord::Imported { admin, .. } => {
            Some(admin.to_string())
        }
        EntryAuthorRecord::Client { client, .. } => Some(client.to_string()),
        EntryAuthorRecord::Memory { writer } => writer.as_ref().map(ToString::to_string),
        _ => None,
    }
}

/// Whether an entry in `status` counts toward its creator's cap: live, that
/// is not withdrawn (an erased entry has no head at all).
fn is_live(status: &EntryStatus) -> bool {
    *status != EntryStatus::Deleted
}

/// The Context Client named by `author`, where it is one.
fn client_of(author: &EntryAuthorRecord) -> Option<String> {
    match author {
        EntryAuthorRecord::Client { client, .. } => Some(client.to_string()),
        _ => None,
    }
}

fn hidden(entry: &EntryRecord) -> bool {
    matches!(entry.author, EntryAuthorRecord::Memory { .. })
}

fn parse_at(s: &str) -> Option<std::time::SystemTime> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(std::time::SystemTime::from)
}

/// Who wrote a `vta/memory` write into a source, as the caller judged it from
/// the authenticated DID and the Management Client in effect.
#[derive(Debug, Clone)]
pub struct MemoryWriter {
    /// The authenticated caller's DID.
    pub did: String,
    /// Whether it is one of the person's Management Client keys in effect now
    /// (design §5, §10 questions 9 and 10).
    pub person: bool,
    /// The person's own `subject.id` (HCP 3.4), or a placeholder where no
    /// person is enrolled.
    pub subject_id: String,
}

impl MemoryWriter {
    fn author(&self) -> EntryAuthorRecord {
        if self.person {
            EntryAuthorRecord::Person {
                admin: Vid::new(&self.did),
            }
        } else {
            EntryAuthorRecord::Memory {
                writer: Some(Vid::new(&self.did)),
            }
        }
    }
}

/// The write of an entry made from a memory item: General Context text,
/// `person-declared` for the person's write, else `model-inferred` at the
/// lowest confidence (no model stated one; design §10).
fn memory_write(
    categories: &[String],
    text: &str,
    person: bool,
    subject_id: &str,
) -> Result<vta_hcp::wire::entries_create::Payload, HcpError> {
    let assertion = if person {
        json!({ "declarationType": "person-declared" })
    } else {
        json!({ "declarationType": "model-inferred", "confidence": "low" })
    };
    serde_json::from_value(json!({
        "schema": vta_hcp::entries::ENTRY_SCHEMA,
        "subject": { "id": subject_id },
        "content": { "profile": GENERAL_CONTEXT_PROFILE, "value": text },
        "assertion": assertion,
        "classification": { "categories": categories },
        "record": { "provenance": { "source": if person { "person-input" } else { "integration" } } },
    }))
    .map_err(|e| HcpError::Internal(format!("memory entry write: {e}")))
}

/// The one store: `EntryBackend` over the `memory` keyspace, with the
/// entries recorded in `hcp_entries` before it still served.
#[derive(Clone)]
pub struct OneStore {
    memory: KeyspaceHandle,
    locks: NamespaceLocks,
    /// The HCP stores without a backend: the setting, the key history and the
    /// entries recorded before the one store.
    legacy: HcpStores,
}

impl OneStore {
    /// Over the `memory` keyspace and its namespace locks (the ones
    /// `vta/memory` takes), with `stores` for everything else.
    #[must_use]
    pub fn new(memory: KeyspaceHandle, locks: NamespaceLocks, stores: &HcpStores) -> Self {
        Self {
            memory,
            locks,
            legacy: stores.without_entry_backend(),
        }
    }

    async fn setting(&self) -> Result<Option<ContextSourcesRecord>, HcpError> {
        self.legacy.context_sources().await
    }

    /// Whether `context_id` is a source of the setting in effect.
    pub async fn is_source(&self, context_id: &str) -> Result<bool, HcpError> {
        Ok(self
            .setting()
            .await?
            .is_some_and(|s| s.sources.iter().any(|c| c.context_id == context_id)))
    }

    /// Whether `context_id` holds the person's HCP entries, so deleting it
    /// would erase them: a source of the setting in effect, or a context with
    /// any sidecar head (`hcpmeta:`), whatever the setting now says (an entry
    /// keeps its sidecar when its context leaves the setting, §10 item 20).
    pub async fn holds_entries(&self, context_id: &str) -> Result<bool, HcpError> {
        if self.is_source(context_id).await? {
            return Ok(true);
        }
        Ok(!self
            .memory
            .scan_raw(vti_common::store::ScanOpts::new(head_prefix(context_id), 1))
            .await?
            .is_empty())
    }

    async fn locate(&self, id: &EntryId) -> Result<Option<String>, HcpError> {
        Ok(self
            .memory
            .get_raw(id_key(id))
            .await?
            .and_then(|raw| String::from_utf8(raw).ok()))
    }

    /// Whether `hcp_entries`' copy of `id` is no longer served: erased, or
    /// moved into the one store (phase 3), whatever became of it since.
    async fn superseded(&self, id: &EntryId) -> Result<bool, HcpError> {
        Ok(self.memory.get_raw(erased_key(id)).await?.is_some()
            || self.memory.get_raw(migrated_key(id)).await?.is_some())
    }

    /// The hard-delete marker of `id`, if any.
    async fn marker(&self, id: &EntryId) -> Result<Option<ErasedMarker>, HcpError> {
        Ok(self
            .memory
            .get_raw(erased_key(id))
            .await?
            .map(|raw| ErasedMarker::read(&raw)))
    }

    async fn head(&self, ctx: &str, id: &EntryId) -> Result<Option<(Vec<u8>, Head)>, HcpError> {
        let key = head_key(ctx, id);
        match self.memory.get_raw(key.clone()).await? {
            Some(raw) => {
                let head = decode(&key, &raw)?;
                Ok(Some((raw, head)))
            }
            None => Ok(None),
        }
    }

    async fn item_entry(&self, ctx: &str, key: &str) -> Result<Option<EntryId>, HcpError> {
        Ok(self
            .memory
            .get_raw(item_key(ctx, key))
            .await?
            .and_then(|raw| String::from_utf8(raw).ok())
            .map(EntryId::new))
    }

    /// The entry `head` describes, its content read from the item; `None`
    /// when the item no longer holds the version the head names (served to
    /// nobody: fail closed).
    async fn render(&self, head: &Head) -> Result<Option<EntryRecord>, HcpError> {
        let Some(v) = head.memory_version else {
            return Ok(Some(head.entry.clone()));
        };
        let item =
            app_state::read_with_writer(&self.memory, &head.context_id, NAMESPACE, &head.key)
                .await
                .map_err(internal("item read"))?;
        match item {
            Some((r, _)) if !r.deleted && r.version == v => match r.value {
                Some(Value::String(t)) => match with_item(&head.entry, head.form, Some(&t)) {
                    Ok(e) if holds_form(&e, head.form) => Ok(Some(e)),
                    _ => {
                        tracing::warn!(
                            entry = %head.entry.id,
                            "hcp one store: the item does not hold the entry's content; not served"
                        );
                        Ok(None)
                    }
                },
                _ => Ok(None),
            },
            _ => {
                tracing::warn!(
                    entry = %head.entry.id,
                    "hcp one store: the item no longer holds the entry's version; not served"
                );
                Ok(None)
            }
        }
    }

    /// Whether the setting in effect makes `head`'s item an entry: its
    /// context a source, its key under no exclusion.
    fn in_setting(setting: Option<&ContextSourcesRecord>, head: &Head) -> bool {
        setting.is_some_and(|s| {
            context_sources::classify(&s.sources, &head.context_id, &head.key).is_some()
        })
    }

    async fn rendered(
        &self,
        ctx: &str,
        id: &EntryId,
        view: View,
    ) -> Result<Option<(Vec<u8>, EntryRecord)>, HcpError> {
        // Erased in either store: never served, whatever a crash or a race
        // left behind (finished by the boot's erase pass).
        if self.is_erased(id).await? {
            return Ok(None);
        }
        let Some((raw, head)) = self.head(ctx, id).await? else {
            return Ok(None);
        };
        if view != View::Managed {
            let setting = self.setting().await?;
            if !Self::in_setting(setting.as_ref(), &head)
                || (view == View::Client && hidden(&head.entry))
            {
                return Ok(None);
            }
        }
        match self.render(&head).await? {
            Some(e) => Ok(Some((raw, e))),
            None if view == View::Managed => Ok(Some((raw, head.entry))),
            None => Ok(None),
        }
    }

    /// Where the content of the entry `head` describes last lived, for its
    /// hard-delete marker; read under the lock.
    async fn address_of(
        &self,
        ctx: &str,
        id: &EntryId,
        head: &Head,
    ) -> Result<ErasedMarker, HcpError> {
        let mut up_to = head.memory_version.or(head.held_up_to);
        if self.item_entry(ctx, &head.key).await?.as_ref() == Some(id)
            && let Some((r, _)) =
                app_state::read_with_writer(&self.memory, ctx, NAMESPACE, &head.key)
                    .await
                    .map_err(internal("item read"))?
        {
            up_to = Some(up_to.map_or(r.version, |v| v.max(r.version)));
        }
        Ok(ErasedMarker {
            id: Some(id.as_str().to_owned()),
            at: Some(Utc::now()),
            context_id: Some(ctx.to_owned()),
            key: Some(head.key.clone()),
            up_to,
        })
    }

    /// Stage `marker` as `id`'s hard-delete marker, unless one already
    /// records an address and `marker` does not.
    async fn stage_marker(
        &self,
        batch: &mut Batch,
        id: &EntryId,
        marker: &ErasedMarker,
    ) -> Result<(), HcpError> {
        let marker = marker.clone().naming(id);
        match self.marker(id).await? {
            Some(held)
                if held.id.is_some() && held.address().is_some() && marker.address().is_none() => {}
            Some(held) if held.address().is_some() && marker.address().is_none() => {
                // Keep the address, and name the id the old marker left out.
                batch.insert(erased_key(id), &held.naming(id))?;
            }
            Some(held) if held == marker => {}
            _ => {
                batch.insert(erased_key(id), &marker)?;
            }
        }
        Ok(())
    }

    /// Stage the removal of everything the one store holds for the entry in
    /// `ctx` and its marker (HCP 5.4.2), the item made a tombstone with no
    /// value where it is still this entry. The caller holds the lock.
    async fn stage_erase(
        &self,
        batch: &mut Batch,
        ctx: &str,
        id: &EntryId,
        head: Option<&Head>,
    ) -> Result<(), HcpError> {
        for key in self.memory.prefix_keys(version_prefix(ctx, id)).await? {
            batch.remove(key);
        }
        batch.remove(head_key(ctx, id)).remove(id_key(id));
        if let Some(h) = head {
            self.stage_liveness(batch, ctx, &h.entry, is_live(&h.entry.status), false)
                .await?;
        }
        let marker = match head {
            Some(h) => self.address_of(ctx, id, h).await?,
            None => ErasedMarker::now(id),
        };
        if let Some(h) = head
            && self.item_entry(ctx, &h.key).await?.as_ref() == Some(id)
        {
            batch.remove(item_key(ctx, &h.key));
            app_state::stage_delete(&self.memory, batch, ctx, NAMESPACE, &h.key, None, None)
                .await
                .map_err(internal("tombstone"))?;
        }
        self.stage_marker(batch, id, &marker).await?;
        Ok(())
    }

    /// Stage the withdrawal of the entry `head` describes whose item no
    /// longer holds its version (written past the one store before this
    /// release, or by a path that bypassed it): status `deleted`, every
    /// version kept, the content it no longer has left out, and the key freed
    /// so the item's next write is judged afresh. The caller holds the lock.
    fn stage_drift_withdrawal(
        batch: &mut Batch,
        head: &Head,
        free_key: bool,
    ) -> Result<(), HcpError> {
        tracing::warn!(
            entry = %head.entry.id,
            "hcp one store: the item no longer holds the entry's version; the entry is withdrawn"
        );
        let mut entry = head.entry.clone();
        entry.status = EntryStatus::Deleted;
        let withdrawn = Head {
            entry,
            memory_version: None,
            held_up_to: head.memory_version.or(head.held_up_to),
            ..head.clone()
        };
        batch.insert(head_key(&head.context_id, &head.entry.id), &withdrawn)?;
        if free_key {
            batch.remove(item_key(&head.context_id, &head.key));
        }
        Ok(())
    }

    // ---- the vta/memory surface (design §3.4) ----------------------------

    /// `vta/memory/put` into `context_id`, through the one write path: the
    /// item written with `writer` recorded and, where the item is or becomes
    /// an entry, its sidecar in the same batch: a new entry (category frozen
    /// from the map), or a new HCP version of the current one with the
    /// replaced content kept and confirmations reset (HCP 3.8, 5.2.4). The
    /// memory precondition `expected_version` is checked as `vta/memory`
    /// checks it.
    pub async fn memory_put(
        &self,
        context_id: &str,
        key: &str,
        value: &str,
        expected_version: Option<u64>,
        writer: &MemoryWriter,
    ) -> Result<PutOutcome, AppStateError> {
        let w = writer.clone();
        self.memory_put_with(
            context_id,
            key,
            value,
            expected_version,
            &writer.did,
            || async { w },
        )
        .await
    }

    /// [`memory_put`](Self::memory_put) for every `vta/memory` put, in any
    /// context: whether the item is or becomes an entry is decided under the
    /// namespace lock, from the setting then in effect and the item's own
    /// index, so a write racing `hcp/context-sources/set` is never left past
    /// the sidecar. `writer` resolves who wrote it ([`MemoryWriter`]), asked
    /// only when the item is or becomes an entry.
    pub async fn memory_put_with<W, F>(
        &self,
        context_id: &str,
        key: &str,
        value: &str,
        expected_version: Option<u64>,
        writer_did: &str,
        writer: W,
    ) -> Result<PutOutcome, AppStateError>
    where
        W: FnOnce() -> F,
        F: std::future::Future<Output = MemoryWriter>,
    {
        let to_app = |e: HcpError| AppStateError::Internal(format!("hcp one store: {e}"));
        let _guard = self.locks.acquire(context_id, NAMESPACE).await;
        let setting = self.setting().await.map_err(to_app)?;
        let category = setting
            .as_ref()
            .and_then(|s| context_sources::classify(&s.sources, context_id, key))
            .map(str::to_owned);
        // The entry the item is, whatever the setting now says: its sidecar
        // is kept for every write (design §10 item 20).
        let active = match self.item_entry(context_id, key).await.map_err(to_app)? {
            Some(id) => self
                .head(context_id, &id)
                .await
                .map_err(to_app)?
                .filter(|(_, h)| holds_item(h)),
            None => None,
        };
        // Its current content, read from the item; `None` where the item no
        // longer holds the entry's version.
        let active = match active {
            Some((_, head)) => {
                let current = self.render(&head).await.map_err(to_app)?;
                Some((head, current))
            }
            None => None,
        };
        // An item holding a verified credential is never rewritten through
        // `vta/memory`, by anyone: the write could not be verified as the
        // issuer's, and the entry would keep its issuer-attested mark over
        // unverified content (design §10 item 12).
        if let Some((head, Some(_))) = &active
            && head.form == ItemForm::Credential
        {
            return Err(AppStateError::PermissionDenied(CREDENTIAL_ITEM.into()));
        }
        let now = std::time::SystemTime::now();
        let mut batch = Batch::new();
        let text = Value::String(value.to_owned());
        let out = app_state::stage_put_one(
            &self.memory,
            &mut batch,
            context_id,
            NAMESPACE,
            key,
            &text,
            expected_version,
            ValueMeasure::Utf8Text,
            Some(writer_did),
        )
        .await?;
        // The item no longer holds the entry's version: withdraw it cleanly
        // and judge this write afresh.
        let active = match active {
            Some((head, Some(current))) => Some((head, current)),
            Some((head, None)) => {
                // The key is freed, or (a new entry) taken over below.
                Self::stage_drift_withdrawal(&mut batch, &head, category.is_none())
                    .map_err(to_app)?;
                self.stage_liveness(&mut batch, context_id, &head.entry, true, false)
                    .await
                    .map_err(to_app)?;
                None
            }
            None => None,
        };
        if active.is_none() && category.is_none() {
            self.memory.apply_batch(batch).await?;
            return Ok(out);
        }
        let writer = writer().await;
        match (active, category) {
            (Some((head, current)), _) => {
                // A new HCP version: the replaced one kept whole (HCP 5.2.4).
                batch
                    .insert(
                        version_key(context_id, &current.id, current.version.get()),
                        &current,
                    )
                    .map_err(|e| AppStateError::Internal(e.to_string()))?;
                let write = memory_write(
                    &current.categories(),
                    value,
                    writer.person,
                    &writer.subject_id,
                )
                .map_err(to_app)?;
                let next = current.next_version(write, writer.author(), now);
                let head = Head {
                    entry: with_item(&next, ItemForm::Text, None).map_err(to_app)?,
                    form: ItemForm::Text,
                    memory_version: Some(out.version),
                    ..head
                };
                batch
                    .insert(head_key(context_id, &current.id), &head)
                    .map_err(|e| AppStateError::Internal(e.to_string()))?;
                self.memory.apply_batch(batch).await?;
                Ok(out)
            }
            (None, Some(category)) => {
                let id = EntryId::mint();
                let write = memory_write(&[category], value, writer.person, &writer.subject_id)
                    .map_err(to_app)?;
                let entry = EntryRecord::new(id.clone(), write, writer.author(), now);
                stage_new(
                    &mut batch,
                    context_id,
                    key,
                    &entry,
                    ItemForm::Text,
                    out.version,
                )
                .map_err(to_app)?;
                self.memory.apply_batch(batch).await?;
                Ok(out)
            }
            (None, None) => {
                self.memory.apply_batch(batch).await?;
                Ok(out)
            }
        }
    }

    /// `vta/memory/delete` in `context_id` by `writer`, where `writer` is not
    /// taken for the person's Management Client: as
    /// [`memory_delete_with`](Self::memory_delete_with), so an item that is
    /// an HCP entry is withdrawn only by the entry's writer, its creator.
    pub async fn memory_delete(
        &self,
        context_id: &str,
        key: &str,
        expected_version: Option<u64>,
        writer: &str,
    ) -> Result<DeleteOutcome, AppStateError> {
        self.memory_delete_with(context_id, key, expected_version, writer, || async {
            Ok(false)
        })
        .await
    }

    /// `vta/memory/delete` in `context_id`, through the one write path: where
    /// the item is an entry holding its content, a **withdrawal** (design
    /// §3.4): the item becomes a tombstone and the entry's content (its text,
    /// or its credential, as verified) moves into its sidecar, status
    /// `deleted`, every version kept until a hard delete (HCP 5.2.5). A
    /// withdrawal discloses nothing and writes no content, so it is allowed on
    /// an issuer-attested entry too, as the person withdraws one over HCP.
    ///
    /// Only the entry's writer (its creator: the author of version 1, so an
    /// overwrite does not make its writer the entry's; never as creator a
    /// Management Client author, which withdraws only while listed) or the
    /// person's Management Client withdraws it (design §10 item 22): `is_management` says whether `writer` is a key of the
    /// list in effect, asked only when the item is an entry and `writer` did
    /// not write it. Anyone else is refused `PermissionDenied`
    /// ([`WITHDRAW_REFUSED`]) under the namespace lock, before anything is
    /// staged; an error answering it fails the delete. A delete of an item
    /// that is not an entry is unchanged.
    pub async fn memory_delete_with<M, F>(
        &self,
        context_id: &str,
        key: &str,
        expected_version: Option<u64>,
        writer: &str,
        is_management: M,
    ) -> Result<DeleteOutcome, AppStateError>
    where
        M: FnOnce() -> F,
        F: std::future::Future<Output = Result<bool, HcpError>>,
    {
        let to_app = |e: HcpError| AppStateError::Internal(format!("hcp one store: {e}"));
        let _guard = self.locks.acquire(context_id, NAMESPACE).await;
        let active = match self.item_entry(context_id, key).await.map_err(to_app)? {
            Some(id) => self
                .head(context_id, &id)
                .await
                .map_err(to_app)?
                .filter(|(_, h)| holds_item(h)),
            None => None,
        };
        if let Some((_, head)) = &active {
            let by_writer = self
                .creator(context_id, &head.entry)
                .await
                .map_err(to_app)?
                .is_some_and(|w| w == writer);
            if !by_writer && !is_management().await.map_err(to_app)? {
                return Err(AppStateError::PermissionDenied(WITHDRAW_REFUSED.into()));
            }
        }
        let current = match &active {
            Some((_, head)) => self.render(head).await.map_err(to_app)?,
            None => None,
        };
        let mut batch = Batch::new();
        let out = app_state::stage_delete(
            &self.memory,
            &mut batch,
            context_id,
            NAMESPACE,
            key,
            expected_version,
            Some(writer),
        )
        .await?;
        if !out.existed {
            return Ok(out);
        }
        match (active, current) {
            (Some((_, head)), Some(mut entry)) => {
                self.stage_liveness(
                    &mut batch,
                    context_id,
                    &entry,
                    is_live(&entry.status),
                    false,
                )
                .await
                .map_err(to_app)?;
                entry.status = EntryStatus::Deleted;
                let head = Head {
                    entry,
                    held_up_to: head.memory_version,
                    memory_version: None,
                    ..head
                };
                batch
                    .insert(head_key(context_id, &head.entry.id), &head)
                    .map_err(|e| AppStateError::Internal(e.to_string()))?;
            }
            (Some((_, head)), None) => {
                Self::stage_drift_withdrawal(&mut batch, &head, true).map_err(to_app)?;
                self.stage_liveness(&mut batch, context_id, &head.entry, true, false)
                    .await
                    .map_err(to_app)?;
            }
            _ => {}
        }
        self.memory.apply_batch(batch).await?;
        Ok(out)
    }

    /// The DID holding the creator's right to withdraw `entry` in `ctx`
    /// (design §10 item 22): the writer its version 1's author record names,
    /// read from the kept version where the entry has been revised since,
    /// where that author is a Context Client or a `vta/memory` writer. A
    /// Management Client author (the person's key, or the admin that
    /// imported it) holds none as creator: it withdraws only while its key is
    /// on the list in effect, so a key since removed or marked compromised
    /// cannot withdraw what it wrote while listed. `None` too where no writer
    /// was recorded or version 1 is not kept, so only the Management Client
    /// withdraws it.
    async fn creator(&self, ctx: &str, entry: &EntryRecord) -> Result<Option<String>, HcpError> {
        let first = if entry.version.get() == 1 {
            Some(entry.clone())
        } else {
            let kept: Option<EntryRecord> = self.memory.get(version_key(ctx, &entry.id, 1)).await?;
            kept.filter(|v| v.id == entry.id && v.version.get() == 1)
        };
        Ok(first.and_then(|v| match &v.author {
            EntryAuthorRecord::Client { .. } | EntryAuthorRecord::Memory { .. } => {
                writer_of(&v.author)
            }
            _ => None,
        }))
    }

    // ---- the per-client cap (`[hcp] max_entries_per_client`) -------------

    /// The Context Client that created `entry` (its version 1's author,
    /// read from the kept version where the entry has been revised since),
    /// where a Context Client did: whose cap the entry counts toward. `None`
    /// for the person's, an import's and a `vta/memory` writer's entries, and
    /// where version 1 is not kept.
    async fn client_creator(
        &self,
        ctx: &str,
        entry: &EntryRecord,
    ) -> Result<Option<String>, HcpError> {
        if entry.version.get() == 1 {
            return Ok(client_of(&entry.author));
        }
        let kept: Option<EntryRecord> = self.memory.get(version_key(ctx, &entry.id, 1)).await?;
        Ok(kept
            .filter(|v| v.id == entry.id && v.version.get() == 1)
            .and_then(|v| client_of(&v.author)))
    }

    /// How many live entries `client` created in `ctx`, from its count row.
    async fn live_count(&self, ctx: &str, client: &str) -> Result<u64, HcpError> {
        let row: Option<ClientCount> = self.memory.get(count_key(ctx, client)).await?;
        Ok(row
            .filter(|r| r.client == client && r.context_id == ctx)
            .map_or(0, |r| r.live))
    }

    /// Stage `client`'s count row in `ctx` moved by `delta` (never below
    /// zero; a zero count leaves no row). The caller holds the lock, and
    /// stages at most one change of one row per batch.
    async fn stage_count(
        &self,
        batch: &mut Batch,
        ctx: &str,
        client: &str,
        delta: i64,
    ) -> Result<(), HcpError> {
        if delta == 0 {
            return Ok(());
        }
        if !vta_hcp::model::is_key_segment(client) {
            return Err(HcpError::Internal(
                "one store: a client DID is not a key segment".into(),
            ));
        }
        let live = self
            .live_count(ctx, client)
            .await?
            .saturating_add_signed(delta);
        if live == 0 {
            batch.remove(count_key(ctx, client));
        } else {
            batch.insert(
                count_key(ctx, client),
                &ClientCount {
                    context_id: ctx.to_owned(),
                    client: client.to_owned(),
                    live,
                },
            )?;
        }
        Ok(())
    }

    /// Stage the change to the count of the client that created `entry`
    /// when it goes from `was_live` to `now_live`. The caller holds the lock.
    async fn stage_liveness(
        &self,
        batch: &mut Batch,
        ctx: &str,
        entry: &EntryRecord,
        was_live: bool,
        now_live: bool,
    ) -> Result<(), HcpError> {
        if was_live == now_live {
            return Ok(());
        }
        if let Some(client) = self.client_creator(ctx, entry).await? {
            self.stage_count(batch, ctx, &client, if now_live { 1 } else { -1 })
                .await?;
        }
        Ok(())
    }

    /// Rebuild every `hcpcnt:` row from the heads, each context under its
    /// namespace lock: rows that disagree are rewritten, rows no head
    /// supports removed. Run at boot, after the migration and the
    /// materialization, so a count left wrong by a crash or an older release
    /// is corrected before anything is served. Idempotent; returns how many
    /// rows it changed.
    pub async fn recount(&self) -> Result<usize, HcpError> {
        let mut contexts: BTreeSet<String> = BTreeSet::new();
        for (key, raw) in self.memory.prefix_iter_raw(HEAD).await? {
            let head: Head = decode(&String::from_utf8_lossy(&key), &raw)?;
            contexts.insert(head.context_id);
        }
        // Every context a count row names, so a row no head supports is
        // found and removed too.
        for (_, raw) in self.memory.prefix_iter_raw(COUNT).await? {
            if let Ok(row) = serde_json::from_slice::<ClientCount>(&raw) {
                contexts.insert(row.context_id);
            }
        }
        let mut changed = 0;
        for ctx in &contexts {
            let _guard = self.locks.acquire(ctx, NAMESPACE).await;
            let mut want: std::collections::BTreeMap<String, u64> = Default::default();
            let prefix = head_prefix(ctx);
            for (_, raw) in self.memory.prefix_iter_raw(prefix.clone()).await? {
                let head: Head = decode(&prefix, &raw)?;
                if head.context_id != *ctx || !is_live(&head.entry.status) {
                    continue;
                }
                if let Some(client) = self.client_creator(ctx, &head.entry).await? {
                    *want.entry(client).or_default() += 1;
                }
            }
            let mut batch = Batch::new();
            let mut held: BTreeSet<String> = BTreeSet::new();
            for (key, raw) in self.memory.prefix_iter_raw(count_prefix(ctx)).await? {
                let row = serde_json::from_slice::<ClientCount>(&raw)
                    .ok()
                    .filter(|r| r.context_id == *ctx);
                match row.and_then(|r| want.get(&r.client).map(|w| (r, *w))) {
                    Some((r, live)) => {
                        if r.live != live {
                            batch.insert(
                                count_key(ctx, &r.client),
                                &ClientCount {
                                    context_id: ctx.clone(),
                                    client: r.client.clone(),
                                    live,
                                },
                            )?;
                            changed += 1;
                        }
                        held.insert(r.client);
                    }
                    None => {
                        batch.remove(key);
                        changed += 1;
                    }
                }
            }
            for (client, live) in want {
                if held.contains(&client) || !vta_hcp::model::is_key_segment(&client) {
                    continue;
                }
                batch.insert(
                    count_key(ctx, &client),
                    &ClientCount {
                        context_id: ctx.clone(),
                        client: client.clone(),
                        live,
                    },
                )?;
                changed += 1;
            }
            if !batch.is_empty() {
                self.memory.apply_batch(batch).await?;
            }
        }
        Ok(changed)
    }

    /// Store `rec`, a new entry, in the first source. With `capped` (a
    /// Context Client's create: its cap and the audit write), the creator's
    /// live entries in that context are counted under the namespace lock,
    /// the create refused at the cap before the audit runs, and the audit,
    /// the store and the count's increment all happen under that one lock.
    async fn insert_new(
        &self,
        rec: &EntryRecord,
        capped: Option<(u64, vta_hcp::store::AuditStep<'_>)>,
    ) -> Result<bool, HcpError> {
        let id = &rec.id;
        if self.locate(id).await?.is_some()
            || self.is_erased(id).await?
            || self.legacy.entry(id).await?.is_some()
        {
            return Ok(false);
        }
        let setting = self.setting().await?;
        let Some(source) = setting.as_ref().and_then(|s| s.sources.first()) else {
            return Err(HcpError::NotPermitted(
                vta_hcp::error::NotPermittedCause::NoContextSource,
            ));
        };
        let (form, item) = storable(rec)?;
        let categories = rec.categories();
        let first = categories.first().map(String::as_str).unwrap_or_default();
        let ctx = source.context_id.as_str();
        let key = context_sources::created_key(source, first, id.as_str());
        let counted = match &capped {
            Some(_) => Some(client_of(&rec.author).ok_or_else(|| {
                HcpError::Internal("one store: a client create without a client author".into())
            })?),
            None => None,
        };
        let _guard = self.locks.acquire(ctx, NAMESPACE).await;
        if self.locate(id).await?.is_some() {
            return Ok(false);
        }
        if let (Some((max_entries, record)), Some(client)) = (capped, counted.as_deref()) {
            if self.live_count(ctx, client).await? >= max_entries {
                return Err(HcpError::EntryLimitReached { max_entries });
            }
            // Audit before the state change, failing closed (VTI-AUD-003),
            // under the lock the count was read in.
            record.await?;
        }
        let mut batch = Batch::new();
        let out = app_state::stage_put_one(
            &self.memory,
            &mut batch,
            ctx,
            NAMESPACE,
            &key,
            &Value::String(item),
            Some(0),
            ValueMeasure::Utf8Text,
            writer_of(&rec.author).as_deref(),
        )
        .await
        .map_err(|e| match e {
            AppStateError::ValueTooLarge { .. } => HcpError::Malformed(TOO_LARGE),
            other => HcpError::Internal(format!("one store put: {other}")),
        })?;
        stage_new(&mut batch, ctx, &key, rec, form, out.version)?;
        if let Some(client) = &counted {
            self.stage_count(&mut batch, ctx, client, 1).await?;
        }
        self.memory.apply_batch(batch).await?;
        Ok(true)
    }

    // ---- erasure across a restore, and at boot (HCP 5.4.2) ---------------

    /// Every hard-delete marker the one store holds, with its address.
    pub async fn erased_markers(&self) -> Result<Vec<(EntryId, ErasedMarker)>, HcpError> {
        let mut out = Vec::new();
        for (key, raw) in self.memory.prefix_iter_raw(ERASED).await? {
            let marker = ErasedMarker::read(&raw);
            // The id the marker names; a marker from before it named one
            // falls back to its key.
            let id = marker.id.clone().or_else(|| {
                std::str::from_utf8(&key)
                    .ok()
                    .and_then(|k| k.strip_prefix(ERASED))
                    .map(str::to_owned)
            });
            if let Some(id) = id {
                let id = EntryId::new(id);
                let marker = marker.naming(&id);
                out.push((id, marker));
            }
        }
        Ok(out)
    }

    /// Make a tombstone without a value of every item a marker's address
    /// names that is still at or below the version it records (a restore of
    /// a backup taken before the delete, or before the item became an entry,
    /// brings the value back), and keep each marker with its address. Run by
    /// the restore before anything reads the store, and at boot before
    /// materializing; idempotent. Returns how many items it emptied.
    pub async fn erase_addresses(
        &self,
        markers: &[(EntryId, ErasedMarker)],
    ) -> Result<usize, HcpError> {
        let mut emptied = 0;
        for (id, marker) in markers {
            let Some((ctx, key, up_to)) = marker.address() else {
                continue;
            };
            let _guard = self.locks.acquire(ctx, NAMESPACE).await;
            let mut batch = Batch::new();
            let item = app_state::read_with_writer(&self.memory, ctx, NAMESPACE, key)
                .await
                .map_err(internal("item read"))?;
            if let Some((r, _)) = item
                && !r.deleted
                && r.version <= up_to
            {
                app_state::stage_delete(&self.memory, &mut batch, ctx, NAMESPACE, key, None, None)
                    .await
                    .map_err(internal("tombstone"))?;
                emptied += 1;
            }
            if self.item_entry(ctx, key).await?.as_ref() == Some(id) {
                batch.remove(item_key(ctx, key));
            }
            self.stage_marker(&mut batch, id, marker).await?;
            if !batch.is_empty() {
                self.memory.apply_batch(batch).await?;
            }
        }
        Ok(emptied)
    }

    /// Finish every hard delete a crash left half done, before anything is
    /// served: the one store's copy, the `hcp_entries` copy and the item at
    /// each marker's address (HCP 5.4.2). Idempotent; run at boot.
    pub async fn finish_erasures(&self) -> Result<usize, HcpError> {
        let mut done = 0;
        for id in EntryBackend::erased_ids(self).await? {
            // Only what is still there is written: a settled boot writes
            // nothing.
            if self.legacy.entry(&id).await?.is_some()
                || !self.legacy.entry_versions(&id).await?.is_empty()
            {
                done += self
                    .legacy
                    .erase_restored(std::slice::from_ref(&id))
                    .await?;
            }
            if let Some(ctx) = self.locate(&id).await? {
                let _guard = self.locks.acquire(&ctx, NAMESPACE).await;
                let head = self.head(&ctx, &id).await?.map(|(_, h)| h);
                let mut batch = Batch::new();
                self.stage_erase(&mut batch, &ctx, &id, head.as_ref())
                    .await?;
                self.memory.apply_batch(batch).await?;
                done += 1;
            }
        }
        // A marker from before markers named their entry: rewritten naming it.
        for (key, raw) in self.memory.prefix_iter_raw(ERASED).await? {
            let marker = ErasedMarker::read(&raw);
            if marker.id.is_none()
                && let Some(id) = std::str::from_utf8(&key)
                    .ok()
                    .and_then(|k| k.strip_prefix(ERASED))
            {
                let id = EntryId::new(id);
                self.memory
                    .insert(erased_key(&id), &marker.naming(&id))
                    .await?;
            }
        }
        done += self.erase_addresses(&self.erased_markers().await?).await?;
        Ok(done)
    }

    // ---- the person's narrowing on vta/memory reads (design §6) ----------

    /// The keys among `keys` of `ctx` whose value (and writer) a
    /// `vta/memory` read may not carry: items that are HCP entries the person
    /// or the asserter narrowed (`restrict-purposes`, HCP 4.2.6), read for a
    /// purpose they do not permit. `purpose` is the VTI purpose the read was
    /// served for (`None`: unstated), mapped to a DTG purpose IRI through the
    /// configured `[[hcp.purposes]]` ([`dtg_purpose`]); an unstated or
    /// unmapped purpose is withheld (fail closed). Applies whatever the
    /// setting now says: the narrowing is the person's, on the content.
    pub async fn withheld(
        &self,
        ctx: &str,
        keys: &[&str],
        purpose: Option<&str>,
        configured: &[String],
    ) -> Result<BTreeSet<String>, HcpError> {
        let iri = purpose.and_then(|p| dtg_purpose(p, configured));
        let mut out = BTreeSet::new();
        for key in keys {
            let Some(id) = self.item_entry(ctx, key).await? else {
                continue;
            };
            let Some((_, head)) = self.head(ctx, &id).await? else {
                continue;
            };
            let narrowed = head.entry.restricted_purposes.is_some()
                || head.entry.write.assertion.permitted_purposes.is_some();
            if narrowed
                && !iri
                    .as_deref()
                    .is_some_and(|i| head.entry.permits_purpose(i))
            {
                out.insert((*key).to_owned());
            }
        }
        Ok(out)
    }

    /// Move the entries recorded in `hcp_entries` into the source (design §9
    /// phase 3), at boot and after each changed setting: each becomes an item
    /// under its `created_key`, with a sidecar carrying its versions, author,
    /// confirmations, narrowing and status, and a `hcpmig:` marker, all in one
    /// batch, so a crash re-runs harmlessly. A withdrawn entry gets a sidecar
    /// holding its content and no item. `erased:` markers are copied to
    /// `hcperased:`. `hcp_entries` is never written: until phase 4 it still
    /// holds every entry as it was, so the previous release reads them.
    /// Skipped, and still served from `hcp_entries`: everything while no
    /// source is set; an entry whose content has no memory form; one whose
    /// key is taken by a live item. Returns how many moved.
    ///
    /// Each entry is read and moved under the `hcp_entries` lock, then the
    /// source's namespace lock (always in that order), so a revision,
    /// withdrawal or hard delete of the `hcp_entries` copy (which takes the
    /// first) is either wholly before the move, and moved with it, or sees the
    /// entry moved and is refused as a stale read (review finding 2). Once a
    /// run leaves nothing to move, `hcpdone:migration` makes later runs one read.
    pub async fn migrate_legacy(&self) -> Result<usize, HcpError> {
        if self.memory.get_raw(MIGRATION_DONE).await?.is_some() {
            return Ok(0);
        }
        // The markers first: an erased entry is never brought in.
        for id in self.legacy.erased_ids().await? {
            if self.memory.get_raw(erased_key(&id)).await?.is_none() {
                self.memory
                    .insert(erased_key(&id), &ErasedMarker::now(&id))
                    .await?;
            }
        }
        let setting = self.setting().await?;
        let Some(source) = setting.as_ref().and_then(|s| s.sources.first()) else {
            return Ok(0);
        };
        let ctx = source.context_id.as_str();
        let mut moved = 0;
        let mut stayed = 0;
        let ids: Vec<EntryId> = self
            .legacy
            .entries()
            .await?
            .into_iter()
            .map(|e| e.id)
            .collect();
        for id in &ids {
            if self.superseded(id).await? || self.locate(id).await?.is_some() {
                continue;
            }
            let _legacy = self.locks.acquire(LEGACY_LOCK, NAMESPACE).await;
            let _guard = self.locks.acquire(ctx, NAMESPACE).await;
            // Re-read under both locks: what is moved is the copy as it now
            // stands, and an entry erased or moved meanwhile is left alone.
            if self.superseded(id).await?
                || self.locate(id).await?.is_some()
                || self.legacy.is_erased(id).await?
            {
                continue;
            }
            let Some(read) = self.legacy.entry_for_update(id).await? else {
                continue;
            };
            let entry = read.record;
            let write = serde_json::to_value(&entry.write)
                .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
            // Text, or a content credential this provider verified when it was
            // written (design §10 item 12); every state but withdrawn keeps its
            // content in the item (a revoked or suspended entry is revised).
            let held = entry.status != EntryStatus::Deleted;
            let item = item_of(&write).filter(|(form, _)| {
                *form == ItemForm::Text || vc_evidence::content_verified(&write)
            });
            if held
                && item
                    .as_ref()
                    .is_none_or(|(_, v)| v.len() as u64 > MAX_VALUE_BYTES)
            {
                tracing::warn!(entry = %id, "hcp: an entry with no memory form stays in hcp_entries");
                stayed += 1;
                continue;
            }
            let categories = entry.categories();
            let first = categories.first().map(String::as_str).unwrap_or_default();
            let key = context_sources::created_key(source, first, id.as_str());
            let versions = self.legacy.entry_versions(id).await?;
            let mut batch = Batch::new();
            let head = match item.filter(|_| held) {
                Some((form, value)) => {
                    let out = match app_state::stage_put_one(
                        &self.memory,
                        &mut batch,
                        ctx,
                        NAMESPACE,
                        &key,
                        &Value::String(value),
                        Some(0),
                        ValueMeasure::Utf8Text,
                        writer_of(&entry.author).as_deref(),
                    )
                    .await
                    {
                        Ok(out) => out,
                        Err(AppStateError::VersionConflict { .. }) => {
                            tracing::warn!(entry = %id, "hcp: the migrated key is taken; the entry stays in hcp_entries");
                            stayed += 1;
                            continue;
                        }
                        Err(e) => return Err(internal("migrate")(e)),
                    };
                    batch.insert_raw(item_key(ctx, &key), id.as_str().as_bytes().to_vec());
                    Head {
                        context_id: ctx.to_owned(),
                        key: key.clone(),
                        entry: with_item(&entry, form, None)?,
                        form,
                        memory_version: Some(out.version),
                        held_up_to: None,
                    }
                }
                None => Head {
                    context_id: ctx.to_owned(),
                    key: key.clone(),
                    entry: entry.clone(),
                    form: ItemForm::Text,
                    memory_version: None,
                    held_up_to: None,
                },
            };
            for v in &versions {
                batch.insert(version_key(ctx, id, v.version.get()), v)?;
            }
            // A live entry a Context Client created counts toward its cap
            // here as it would had it been created here.
            let creator = if entry.version.get() == 1 {
                client_of(&entry.author)
            } else {
                versions
                    .iter()
                    .find(|v| v.version.get() == 1)
                    .and_then(|v| client_of(&v.author))
            };
            if let Some(client) = creator.filter(|_| is_live(&entry.status)) {
                self.stage_count(&mut batch, ctx, &client, 1).await?;
            }
            batch.insert(head_key(ctx, id), &head)?;
            batch.insert_raw(id_key(id), ctx.as_bytes().to_vec());
            // The id in the value too: nothing decodes it from the key.
            batch.insert(
                migrated_key(id),
                &json!({ "id": id.as_str(), "at": Utc::now() }),
            )?;
            self.memory.apply_batch(batch).await?;
            moved += 1;
        }
        if stayed == 0 {
            self.memory.insert(MIGRATION_DONE, &Utc::now()).await?;
        }
        Ok(moved)
    }

    /// Make every live item of the sources that is an entry under the setting
    /// and has no sidecar an entry now, its category frozen from the map
    /// (`hcp/context-sources/set`, "Classifying items"): run at boot and after
    /// every set. Its provenance is judged from its recorded writer by the key
    /// history at the version's write time
    /// (`vta_hcp::context_sources::provenance`; `unstored` the key in effect
    /// when no list is stored). Idempotent; returns how many it made.
    pub async fn materialize(
        &self,
        unstored: Option<&str>,
        subject_id: &str,
    ) -> Result<usize, HcpError> {
        let Some(setting) = self.setting().await? else {
            return Ok(0);
        };
        let history = vta_hcp::management_client::key_history(&self.legacy).await?;
        let mut made = 0;
        for source in &setting.sources {
            let ctx = source.context_id.as_str();
            let mut cursor: Option<String> = None;
            loop {
                let page = crate::operations::memory::list(
                    &self.memory,
                    ctx,
                    None,
                    None,
                    false,
                    Some(false),
                    Some(500),
                    cursor.as_deref(),
                    None,
                )
                .await
                .map_err(internal("list"))?;
                for r in &page.records {
                    let Some(category) = context_sources::classify(&setting.sources, ctx, &r.key)
                    else {
                        continue;
                    };
                    if self.item_entry(ctx, &r.key).await?.is_some() {
                        continue;
                    }
                    let _guard = self.locks.acquire(ctx, NAMESPACE).await;
                    // Re-read under the lock: a write may have made it one.
                    if self.item_entry(ctx, &r.key).await?.is_some() {
                        continue;
                    }
                    let Some((item, writer)) =
                        app_state::read_with_writer(&self.memory, ctx, NAMESPACE, &r.key)
                            .await
                            .map_err(internal("item read"))?
                    else {
                        continue;
                    };
                    let Some(Value::String(text)) = item.value.as_ref().filter(|_| !item.deleted)
                    else {
                        continue;
                    };
                    let written = parse_at(&item.updated_at);
                    let person =
                        context_sources::provenance(writer.as_deref(), written, &history, unstored)
                            == Provenance::PersonDeclared;
                    let author = match (&writer, person) {
                        (Some(w), true) => EntryAuthorRecord::Person { admin: Vid::new(w) },
                        _ => EntryAuthorRecord::Memory {
                            writer: writer.as_deref().map(Vid::new),
                        },
                    };
                    let created = item
                        .created_at
                        .as_deref()
                        .and_then(parse_at)
                        .or(written)
                        .unwrap_or_else(std::time::SystemTime::now);
                    let write = memory_write(&[category.to_owned()], text, person, subject_id)?;
                    let mut entry = EntryRecord::new(EntryId::mint(), write, author, created);
                    // Provenance is judged at this version's write time.
                    entry.version_recorded_at = written.filter(|w| *w != created);
                    let mut batch = Batch::new();
                    stage_new(
                        &mut batch,
                        ctx,
                        &r.key,
                        &entry,
                        ItemForm::Text,
                        item.version,
                    )?;
                    self.memory.apply_batch(batch).await?;
                    made += 1;
                }
                match page.cursor {
                    Some(next) if page.truncated => cursor = Some(next),
                    _ => break,
                }
            }
        }
        Ok(made)
    }
}

/// The DTG purpose IRI a VTI purpose of use maps to (design §6), among the
/// `configured` `[[hcp.purposes]]` codes: the IRI itself where the purpose is
/// one, else the code whose name segment is the registered name in kebab case
/// (`taskExecution` → `…/purpose/task-execution/1`). `None`: unmapped.
#[must_use]
pub fn dtg_purpose(vti: &str, configured: &[String]) -> Option<String> {
    if configured.iter().any(|c| c == vti) {
        return Some(vti.to_owned());
    }
    if vti.contains(':') || vti.is_empty() {
        return None;
    }
    let mut kebab = String::with_capacity(vti.len() + 4);
    for c in vti.chars() {
        if c.is_ascii_uppercase() {
            kebab.push('-');
            kebab.push(c.to_ascii_lowercase());
        } else {
            kebab.push(c);
        }
    }
    configured
        .iter()
        .find(|code| {
            let mut segs = code.trim_end_matches('/').rsplit('/');
            let last = segs.next();
            let name = segs.next();
            let versioned =
                last.is_some_and(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()));
            (versioned && name == Some(kebab.as_str())) || last == Some(kebab.as_str())
        })
        .cloned()
}

/// Stage a new entry's head and indexes beside its item at `item_version`,
/// which holds its content as `form`.
fn stage_new(
    batch: &mut Batch,
    ctx: &str,
    key: &str,
    entry: &EntryRecord,
    form: ItemForm,
    item_version: u64,
) -> Result<(), HcpError> {
    let head = Head {
        context_id: ctx.to_owned(),
        key: key.to_owned(),
        entry: with_item(entry, form, None)?,
        form,
        memory_version: Some(item_version),
        held_up_to: None,
    };
    batch.insert(head_key(ctx, &entry.id), &head)?;
    batch.insert_raw(item_key(ctx, key), entry.id.as_str().as_bytes().to_vec());
    batch.insert_raw(id_key(&entry.id), ctx.as_bytes().to_vec());
    Ok(())
}

#[async_trait]
impl EntryBackend for OneStore {
    async fn check_write(&self, write: &Value) -> Result<(), HcpError> {
        let Some(setting) = self.setting().await? else {
            return Err(HcpError::NotPermitted(
                vta_hcp::error::NotPermittedCause::NoContextSource,
            ));
        };
        let Some(source) = setting.sources.first() else {
            return Err(HcpError::NotPermitted(
                vta_hcp::error::NotPermittedCause::NoContextSource,
            ));
        };
        // Text, or a content credential (design §10 item 12). The write is
        // checked before its credential is verified (create, import), so only
        // its form and size are checked here; storing it requires the
        // provider's verification (`storable`).
        let Some((_, item)) = item_of(write) else {
            return Err(HcpError::Malformed(NOT_TEXT));
        };
        if item.len() as u64 > MAX_VALUE_BYTES {
            return Err(HcpError::Malformed(TOO_LARGE));
        }
        let first = write
            .pointer("/classification/categories/0")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let probe = context_sources::created_key(source, first, "");
        if probe.len() + ENTRY_ID_LEN > MAX_KEY_BYTES {
            return Err(HcpError::Malformed(KEY_TOO_LONG));
        }
        Ok(())
    }

    async fn entry(&self, id: &EntryId, managed: bool) -> Result<Option<EntryRecord>, HcpError> {
        if let Some(ctx) = self.locate(id).await? {
            // `managed` widens to model-inferred versions only, never to an
            // entry out of the setting (that is `entry_for_update`'s alone).
            let view = if managed {
                View::AllAuthors
            } else {
                View::Client
            };
            return Ok(self.rendered(&ctx, id, view).await?.map(|(_, e)| e));
        }
        if self.superseded(id).await? {
            return Ok(None);
        }
        self.legacy.entry(id).await
    }

    async fn insert_entry(&self, rec: &EntryRecord) -> Result<bool, HcpError> {
        self.insert_new(rec, None).await
    }

    async fn insert_client_entry(
        &self,
        rec: &EntryRecord,
        max_entries: u64,
        record: vta_hcp::store::AuditStep<'_>,
    ) -> Result<bool, HcpError> {
        self.insert_new(rec, Some((max_entries, record))).await
    }

    async fn entry_for_update(&self, id: &EntryId) -> Result<Option<Read<EntryRecord>>, HcpError> {
        if let Some(ctx) = self.locate(id).await? {
            return Ok(self
                .rendered(&ctx, id, View::Managed)
                .await?
                .map(|(raw, e)| Read::from_parts(raw, e)));
        }
        if self.superseded(id).await? {
            return Ok(None);
        }
        self.legacy.entry_for_update(id).await
    }

    async fn replace_entry(
        &self,
        read: &Read<EntryRecord>,
        new: &EntryRecord,
    ) -> Result<bool, HcpError> {
        let id = &read.record.id;
        let Some(ctx) = self.locate(id).await? else {
            let _legacy = self.locks.acquire(LEGACY_LOCK, NAMESPACE).await;
            if self.locate(id).await?.is_some() || self.superseded(id).await? {
                return Ok(false);
            }
            return self.legacy.replace_entry(read, new).await;
        };
        let _guard = self.locks.acquire(&ctx, NAMESPACE).await;
        let Some((raw, head)) = self.head(&ctx, id).await? else {
            return Ok(false);
        };
        if raw != read.raw() {
            return Ok(false);
        }
        let mut batch = Batch::new();
        // A withdrawal, or a confirmation's `rejected`/`confirmed`, changes
        // whether the entry counts toward its creator's cap.
        self.stage_liveness(
            &mut batch,
            &ctx,
            &head.entry,
            is_live(&head.entry.status),
            is_live(&new.status),
        )
        .await?;
        let head = if new.status == EntryStatus::Deleted && head.memory_version.is_some() {
            // A withdrawal (design §3.4): the item becomes a tombstone and the
            // content, as read, moves into the sidecar.
            let item_version =
                app_state::read_with_writer(&self.memory, &ctx, NAMESPACE, &head.key)
                    .await
                    .map_err(internal("item read"))?
                    .filter(|(r, _)| !r.deleted)
                    .map(|(r, _)| r.version);
            if self.item_entry(&ctx, &head.key).await?.as_ref() == Some(id)
                && item_version == head.memory_version
            {
                app_state::stage_delete(
                    &self.memory,
                    &mut batch,
                    &ctx,
                    NAMESPACE,
                    &head.key,
                    None,
                    None,
                )
                .await
                .map_err(internal("tombstone"))?;
            }
            Head {
                entry: new.clone(),
                held_up_to: head.memory_version,
                memory_version: None,
                ..head
            }
        } else if head.memory_version.is_some() {
            Head {
                entry: with_item(new, head.form, None)?,
                ..head
            }
        } else {
            Head {
                entry: new.clone(),
                ..head
            }
        };
        batch.insert(head_key(&ctx, id), &head)?;
        self.memory.apply_batch(batch).await?;
        Ok(true)
    }

    async fn revise_entry(
        &self,
        read: &Read<EntryRecord>,
        new: &EntryRecord,
    ) -> Result<bool, HcpError> {
        let id = &read.record.id;
        let Some(ctx) = self.locate(id).await? else {
            let _legacy = self.locks.acquire(LEGACY_LOCK, NAMESPACE).await;
            if self.locate(id).await?.is_some() || self.superseded(id).await? {
                return Ok(false);
            }
            return self.legacy.revise_entry(read, new).await;
        };
        let (form, item) = storable(new)?;
        let _guard = self.locks.acquire(&ctx, NAMESPACE).await;
        let Some((raw, head)) = self.head(&ctx, id).await? else {
            return Ok(false);
        };
        let Some(item_version) = head.memory_version.filter(|_| raw == read.raw()) else {
            return Ok(false);
        };
        let mut batch = Batch::new();
        let out = match app_state::stage_put_one(
            &self.memory,
            &mut batch,
            &ctx,
            NAMESPACE,
            &head.key,
            &Value::String(item),
            Some(item_version),
            ValueMeasure::Utf8Text,
            writer_of(&new.author).as_deref(),
        )
        .await
        {
            Ok(out) => out,
            Err(AppStateError::VersionConflict { .. }) => return Ok(false),
            Err(AppStateError::ValueTooLarge { .. }) => return Err(HcpError::Malformed(TOO_LARGE)),
            Err(e) => return Err(internal("revise")(e)),
        };
        let prior = &read.record;
        self.stage_liveness(
            &mut batch,
            &ctx,
            &head.entry,
            is_live(&head.entry.status),
            is_live(&new.status),
        )
        .await?;
        batch.insert(version_key(&ctx, id, prior.version.get()), prior)?;
        let head = Head {
            entry: with_item(new, form, None)?,
            form,
            memory_version: Some(out.version),
            ..head
        };
        batch.insert(head_key(&ctx, id), &head)?;
        self.memory.apply_batch(batch).await?;
        Ok(true)
    }

    async fn entry_version(
        &self,
        id: &EntryId,
        version: u64,
    ) -> Result<Option<EntryRecord>, HcpError> {
        let Some(ctx) = self.locate(id).await? else {
            if self.superseded(id).await? {
                return Ok(None);
            }
            return self.legacy.entry_version(id, version).await;
        };
        let Some((_, current)) = self.rendered(&ctx, id, View::AllAuthors).await? else {
            return Ok(None);
        };
        let found = if current.version.get() == version {
            Some(current)
        } else if version < current.version.get() {
            self.memory.get(version_key(&ctx, id, version)).await?
        } else {
            None
        };
        Ok(found.filter(|e| !hidden(e)))
    }

    async fn entry_versions(&self, id: &EntryId) -> Result<Vec<EntryRecord>, HcpError> {
        let Some(ctx) = self.locate(id).await? else {
            if self.superseded(id).await? {
                return Ok(Vec::new());
            }
            return self.legacy.entry_versions(id).await;
        };
        // Only for an entry a client read could reach: erased or out of the
        // setting, none.
        if self.rendered(&ctx, id, View::AllAuthors).await?.is_none() {
            return Ok(Vec::new());
        }
        let prefix = version_prefix(&ctx, id);
        let mut all: Vec<EntryRecord> = Vec::new();
        for (_, raw) in self.memory.prefix_iter_raw(prefix.clone()).await? {
            let v: EntryRecord = decode(&prefix, &raw)?;
            if &v.id == id && !hidden(&v) {
                all.push(v);
            }
        }
        all.sort_by_key(|v| v.version);
        Ok(all)
    }

    async fn hard_delete_entry(&self, read: &Read<EntryRecord>) -> Result<bool, HcpError> {
        let id = &read.record.id;
        let Some(ctx) = self.locate(id).await? else {
            let _legacy = self.locks.acquire(LEGACY_LOCK, NAMESPACE).await;
            if self.locate(id).await?.is_some()
                || self.memory.get_raw(migrated_key(id)).await?.is_some()
            {
                return Ok(false);
            }
            return self.legacy.hard_delete_entry(read).await;
        };
        {
            let _guard = self.locks.acquire(&ctx, NAMESPACE).await;
            let Some((raw, head)) = self.head(&ctx, id).await? else {
                return Ok(false);
            };
            if raw != read.raw() {
                return Ok(false);
            }
            let mut batch = Batch::new();
            self.stage_erase(&mut batch, &ctx, id, Some(&head)).await?;
            self.memory.apply_batch(batch).await?;
        }
        // A copy recorded in `hcp_entries` before the one store is erased too
        // (HCP 5.4.2: every copy); idempotent, so a crash between the two is
        // finished by the next restore's or boot's erase pass.
        self.legacy.erase_restored(std::slice::from_ref(id)).await?;
        Ok(true)
    }

    async fn is_erased(&self, id: &EntryId) -> Result<bool, HcpError> {
        Ok(self.memory.get_raw(erased_key(id)).await?.is_some()
            || self.legacy.is_erased(id).await?)
    }

    async fn erased_ids(&self) -> Result<Vec<EntryId>, HcpError> {
        let mut ids: BTreeSet<String> = self
            .legacy
            .erased_ids()
            .await?
            .into_iter()
            .map(|i| i.as_str().to_owned())
            .collect();
        // From the markers' values; where they cannot be read (a store sealed
        // under another storage key, before a restore), from their keys.
        match self.erased_markers().await {
            Ok(markers) => ids.extend(markers.into_iter().map(|(id, _)| id.as_str().to_owned())),
            Err(_) => {
                for key in self.memory.prefix_keys(ERASED).await? {
                    if let Some(id) = std::str::from_utf8(&key)
                        .ok()
                        .and_then(|k| k.strip_prefix(ERASED))
                    {
                        ids.insert(id.to_owned());
                    }
                }
            }
        }
        Ok(ids.into_iter().map(EntryId::new).collect())
    }

    async fn erase_restored(&self, ids: &[EntryId]) -> Result<usize, HcpError> {
        let mut dropped = self.legacy.erase_restored(ids).await?;
        for id in ids {
            let Some(ctx) = self.locate(id).await? else {
                if self.memory.get_raw(erased_key(id)).await?.is_none() {
                    self.memory
                        .insert(erased_key(id), &ErasedMarker::now(id))
                        .await?;
                }
                continue;
            };
            let _guard = self.locks.acquire(&ctx, NAMESPACE).await;
            let head = self.head(&ctx, id).await?.map(|(_, h)| h);
            let mut batch = Batch::new();
            self.stage_erase(&mut batch, &ctx, id, head.as_ref())
                .await?;
            self.memory.apply_batch(batch).await?;
            dropped += 1;
        }
        Ok(dropped)
    }

    async fn entries(&self, managed: bool) -> Result<Vec<EntryRecord>, HcpError> {
        let setting = self.setting().await?;
        let mut out = Vec::new();
        if let Some(s) = &setting {
            for source in &s.sources {
                let prefix = head_prefix(&source.context_id);
                for (_, raw) in self.memory.prefix_iter_raw(prefix.clone()).await? {
                    let head: Head = decode(&prefix, &raw)?;
                    if !Self::in_setting(setting.as_ref(), &head)
                        || (!managed && hidden(&head.entry))
                        || self.is_erased(&head.entry.id).await?
                    {
                        continue;
                    }
                    if let Some(e) = self.render(&head).await? {
                        out.push(e);
                    }
                }
            }
        }
        for e in self.legacy.entries().await? {
            if self.memory.get_raw(id_key(&e.id)).await?.is_none()
                && !self.superseded(&e.id).await?
            {
                out.push(e);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_hcp::context_sources::{ContextSource, PrefixMapping};

    const PERSON: &str = "did:key:z6MkPerson";
    const AGENT: &str = "did:key:z6MkAgent";

    fn fixture() -> (tempfile::TempDir, HcpStores, OneStore) {
        let dir = tempfile::tempdir().unwrap();
        // The key-layout census on, so every one-store key and scan is held
        // to `vta_keyspaces::layouts`.
        let store =
            vti_common::store::test_fixture::open_with_keyspaces(dir.path(), vta_keyspaces::ALL)
                .unwrap()
                .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let raw = HcpStores::open(&store).unwrap();
        let one = OneStore::new(
            store.keyspace(vta_keyspaces::MEMORY).unwrap(),
            NamespaceLocks::default(),
            &raw,
        );
        let stores = raw.with_entry_backend(std::sync::Arc::new(one.clone()));
        (dir, stores, one)
    }

    async fn set(stores: &HcpStores, prefixes: &[(&str, &str)], excluded: &[&str]) {
        stores
            .put_context_sources(&ContextSourcesRecord {
                sources: vec![ContextSource {
                    context_id: "general".into(),
                    prefixes: prefixes
                        .iter()
                        .map(|(p, c)| PrefixMapping {
                            prefix: (*p).into(),
                            category: (*c).into(),
                        })
                        .collect(),
                    excluded_prefixes: Some(excluded.iter().map(|s| (*s).into()).collect()),
                    default_category: "general_preferences".into(),
                }],
                set_by: PERSON.into(),
                set_at: std::time::SystemTime::now(),
                request: None,
            })
            .await
            .unwrap();
    }

    fn writer(did: &str, person: bool) -> MemoryWriter {
        MemoryWriter {
            did: did.into(),
            person,
            subject_id: "urn:vti:hcp:subject:test".into(),
        }
    }

    fn person_entry(category: &str, text: &str) -> EntryRecord {
        let write = memory_write(&[category.into()], text, true, "urn:x:s").unwrap();
        EntryRecord::new(
            EntryId::mint(),
            write,
            EntryAuthorRecord::Person {
                admin: Vid::new(PERSON),
            },
            std::time::SystemTime::now(),
        )
    }

    // ---- the per-client cap (`[hcp] max_entries_per_client`) -------------

    const OTHER_AGENT: &str = "did:key:z6MkOtherAgent";

    /// An entry a Context Client `client` creates under a grant.
    fn client_entry(client: &str, text: &str) -> EntryRecord {
        let write = memory_write(&["general_preferences".into()], text, true, "urn:x:s").unwrap();
        EntryRecord::new(
            EntryId::mint(),
            write,
            EntryAuthorRecord::Client {
                client: Vid::new(client),
                grant_id: vta_hcp::model::GrantId::mint(),
            },
            std::time::SystemTime::now(),
        )
    }

    /// The audit step of a create, noting in `ran` that it ran.
    fn audit_step(
        ran: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> vta_hcp::store::AuditStep<'static> {
        let ran = ran.clone();
        Box::pin(async move {
            ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
    }

    async fn create_as(
        stores: &HcpStores,
        client: &str,
        text: &str,
        max: u64,
    ) -> Result<EntryRecord, HcpError> {
        let rec = client_entry(client, text);
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stored = stores
            .insert_client_entry(&rec, max, audit_step(&ran))
            .await?;
        assert!(stored, "a fresh id is stored");
        assert_eq!(
            ran.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "audited once"
        );
        Ok(rec)
    }

    /// The one source is `ctx`.
    async fn source_is(stores: &HcpStores, ctx: &str) {
        stores
            .put_context_sources(&ContextSourcesRecord {
                sources: vec![ContextSource {
                    context_id: ctx.into(),
                    prefixes: Vec::new(),
                    excluded_prefixes: None,
                    default_category: "general_preferences".into(),
                }],
                set_by: PERSON.into(),
                set_at: std::time::SystemTime::now(),
                request: None,
            })
            .await
            .unwrap();
    }

    /// At the cap a Context Client's create is refused
    /// `EntryLimitReached`, before its audit step runs and with nothing
    /// stored: no item, no head, no index, the count unchanged.
    #[tokio::test]
    async fn at_the_cap_a_client_create_is_refused_and_nothing_is_stored() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        for t in ["a", "b"] {
            create_as(&stores, AGENT, t, 2).await.unwrap();
        }
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 2);

        let rec = client_entry(AGENT, "c");
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let err = stores
            .insert_client_entry(&rec, 2, audit_step(&ran))
            .await
            .unwrap_err();
        assert!(
            matches!(err, HcpError::EntryLimitReached { max_entries: 2 }),
            "{err:?}"
        );
        assert_eq!(
            ran.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "not audited"
        );
        assert!(one.locate(&rec.id).await.unwrap().is_none());
        assert!(one.head("general", &rec.id).await.unwrap().is_none());
        assert_eq!(stores.entries_managed().await.unwrap().len(), 2);
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 2);
        let refusal = err.refusal(vta_sdk::trust_tasks::TASK_HCP_ENTRIES_CREATE_0_1);
        assert_eq!(
            refusal.code(),
            vta_hcp::RefusalCode::Standard(trust_tasks_rs::StandardCode::Unavailable)
        );
        assert_eq!(
            refusal.retry_after(),
            Some(vta_hcp::error::ENTRY_LIMIT_RETRY_AFTER)
        );
    }

    /// A withdrawal (over HCP or through `vta/memory`), a governance
    /// rejection and a hard delete each free a slot; a revision by someone
    /// else keeps the entry the creator's; a confirmation back to active
    /// counts it again.
    #[tokio::test]
    async fn withdrawing_or_erasing_frees_a_slot_and_a_revision_keeps_the_creator() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        let a = create_as(&stores, AGENT, "a", 3).await.unwrap();
        let b = create_as(&stores, AGENT, "b", 3).await.unwrap();
        let c = create_as(&stores, AGENT, "c", 3).await.unwrap();
        assert!(create_as(&stores, AGENT, "d", 3).await.is_err());

        // The person revises `a`: still the agent's entry, still counted.
        let read = stores.entry_for_update(&a.id).await.unwrap().unwrap();
        let write = memory_write(&["general_preferences".into()], "a2", true, "urn:x:s").unwrap();
        let next = read.record.next_version(
            write,
            EntryAuthorRecord::Person {
                admin: Vid::new(PERSON),
            },
            std::time::SystemTime::now(),
        );
        assert!(stores.revise_entry(&read, &next).await.unwrap());
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 3);

        // Withdrawn over HCP: one slot.
        let read = stores.entry_for_update(&a.id).await.unwrap().unwrap();
        let mut withdrawn = read.record.clone();
        withdrawn.status = EntryStatus::Deleted;
        assert!(stores.replace_entry(&read, &withdrawn).await.unwrap());
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 2);
        let d = create_as(&stores, AGENT, "d", 3).await.unwrap();
        assert!(create_as(&stores, AGENT, "e", 3).await.is_err());

        // Confirmed back to active by the person: counted again (the cap
        // binds a client's creates, never the person's governance).
        let read = stores.entry_for_update(&a.id).await.unwrap().unwrap();
        let mut active = read.record.clone();
        active.status = EntryStatus::Active;
        assert!(stores.replace_entry(&read, &active).await.unwrap());
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 4);

        // Hard deleted: one slot, and an already withdrawn entry's erasure
        // frees nothing more.
        for id in [&a.id, &b.id] {
            let read = stores.entry_for_update(id).await.unwrap().unwrap();
            assert!(stores.hard_delete_entry(&read).await.unwrap());
        }
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 2);

        // Withdrawn through `vta/memory` by its creator.
        let key = one.head("general", &c.id).await.unwrap().unwrap().1.key;
        one.memory_delete("general", &key, None, AGENT)
            .await
            .unwrap();
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 1);
        let read = stores.entry_for_update(&d.id).await.unwrap().unwrap();
        let mut withdrawn = read.record.clone();
        withdrawn.status = EntryStatus::Deleted;
        assert!(stores.replace_entry(&read, &withdrawn).await.unwrap());
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 0);
        assert!(
            one.memory
                .get_raw(count_key("general", AGENT))
                .await
                .unwrap()
                .is_none(),
            "a zero count leaves no row"
        );
    }

    /// The count is per client and per context: another client has its own,
    /// and a client at its cap in one source creates in another.
    #[tokio::test]
    async fn the_cap_is_per_client_and_per_context() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        create_as(&stores, AGENT, "a", 1).await.unwrap();
        assert!(matches!(
            create_as(&stores, AGENT, "b", 1).await,
            Err(HcpError::EntryLimitReached { .. })
        ));
        create_as(&stores, OTHER_AGENT, "a", 1).await.unwrap();
        assert_eq!(one.live_count("general", OTHER_AGENT).await.unwrap(), 1);

        source_is(&stores, "work").await;
        create_as(&stores, AGENT, "b", 1).await.unwrap();
        assert_eq!(one.live_count("work", AGENT).await.unwrap(), 1);
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 1);
        assert!(create_as(&stores, AGENT, "c", 1).await.is_err());
    }

    /// The Management Client's creates and imports go through the uncapped
    /// insert and are never counted, so they neither pass through the cap
    /// nor use a client's slots.
    #[tokio::test]
    async fn the_persons_creates_and_imports_are_not_counted() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        for t in ["a", "b", "c"] {
            assert!(
                stores
                    .insert_entry(&person_entry("general_preferences", t))
                    .await
                    .unwrap()
            );
        }
        let mut imported = person_entry("general_preferences", "imported");
        imported.author = EntryAuthorRecord::Imported {
            admin: Vid::new(PERSON),
            provenance: json!({ "source": "integration", "submittedByClient": AGENT }),
        };
        assert!(stores.insert_entry(&imported).await.unwrap());
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 0);
        assert_eq!(one.live_count("general", PERSON).await.unwrap(), 0);
        create_as(&stores, AGENT, "mine", 1).await.unwrap();
        assert_eq!(stores.entries_managed().await.unwrap().len(), 5);
    }

    /// Concurrent creates by one client never pass the cap: the count, the
    /// audit and the store share the namespace lock.
    #[tokio::test]
    async fn concurrent_creates_never_pass_the_cap() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tasks: Vec<_> = (0..16)
            .map(|i| {
                let stores = stores.clone();
                let ran = ran.clone();
                tokio::spawn(async move {
                    let rec = client_entry(AGENT, &format!("t{i}"));
                    stores.insert_client_entry(&rec, 5, audit_step(&ran)).await
                })
            })
            .collect();
        let mut stored = 0;
        let mut refused = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(true) => stored += 1,
                Err(HcpError::EntryLimitReached { .. }) => refused += 1,
                other => panic!("{other:?}"),
            }
        }
        assert_eq!((stored, refused), (5, 11));
        assert_eq!(
            ran.load(std::sync::atomic::Ordering::SeqCst),
            5,
            "one audit per create"
        );
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 5);
        assert_eq!(stores.entries_managed().await.unwrap().len(), 5);
    }

    /// The boot recount rebuilds every row from the heads: a wrong count is
    /// corrected, a row no head supports is removed, a missing one written;
    /// a second run changes nothing.
    #[tokio::test]
    async fn the_recount_rebuilds_the_counts_from_the_heads() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        for t in ["a", "b", "c"] {
            create_as(&stores, AGENT, t, 10).await.unwrap();
        }
        let gone = create_as(&stores, OTHER_AGENT, "x", 10).await.unwrap();
        let read = stores.entry_for_update(&gone.id).await.unwrap().unwrap();
        let mut withdrawn = read.record.clone();
        withdrawn.status = EntryStatus::Deleted;
        assert!(stores.replace_entry(&read, &withdrawn).await.unwrap());

        one.memory
            .insert(
                count_key("general", AGENT),
                &ClientCount {
                    context_id: "general".into(),
                    client: AGENT.into(),
                    live: 99,
                },
            )
            .await
            .unwrap();
        one.memory
            .insert(
                count_key("general", OTHER_AGENT),
                &ClientCount {
                    context_id: "general".into(),
                    client: OTHER_AGENT.into(),
                    live: 4,
                },
            )
            .await
            .unwrap();
        one.memory
            .insert(
                count_key("other", AGENT),
                &ClientCount {
                    context_id: "other".into(),
                    client: AGENT.into(),
                    live: 7,
                },
            )
            .await
            .unwrap();
        assert_eq!(one.recount().await.unwrap(), 3);
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 3);
        assert_eq!(one.live_count("general", OTHER_AGENT).await.unwrap(), 0);
        assert_eq!(one.live_count("other", AGENT).await.unwrap(), 0);

        one.memory
            .remove(count_key("general", AGENT))
            .await
            .unwrap();
        assert_eq!(one.recount().await.unwrap(), 1, "a missing row is written");
        assert_eq!(one.live_count("general", AGENT).await.unwrap(), 3);
        assert_eq!(one.recount().await.unwrap(), 0, "idempotent");
    }

    /// Design §10 item 22: a delete that would withdraw an entry is served
    /// only for its writer or the Management Client; anyone else is refused
    /// before anything is staged, as is everyone when the Management Client
    /// check fails (closed). A delete of an item that is not an entry never
    /// asks.
    #[tokio::test]
    async fn a_withdrawal_through_memory_is_the_writers_or_the_management_clients() {
        let (_d, stores, one) = fixture();
        set(&stores, &[("user/", "preferences")], &["notes/"]).await;
        for key in ["user/a", "user/b"] {
            one.memory_put("general", key, key, None, &writer(PERSON, true))
                .await
                .unwrap();
        }
        one.memory_put("general", "user/c", "c", None, &writer(AGENT, false))
            .await
            .unwrap();
        one.memory_put("general", "notes/x", "x", None, &writer(PERSON, true))
            .await
            .unwrap();
        let active = || async {
            stores
                .entries_managed()
                .await
                .unwrap()
                .into_iter()
                .filter(EntryRecord::is_active)
                .count()
        };
        assert_eq!(active().await, 3);

        const OTHER: &str = "did:key:z6MkOther";
        let refused = one
            .memory_delete_with("general", "user/a", None, OTHER, || async { Ok(false) })
            .await;
        assert!(
            matches!(refused, Err(AppStateError::PermissionDenied(ref m)) if m == WITHDRAW_REFUSED),
            "{refused:?}"
        );
        let failed = one
            .memory_delete_with("general", "user/a", None, OTHER, || async {
                Err(HcpError::Internal("acl unreadable".into()))
            })
            .await;
        assert!(
            matches!(failed, Err(AppStateError::Internal(_))),
            "{failed:?}"
        );
        // The ungated form never takes the caller for the Management Client.
        let refused = one.memory_delete("general", "user/a", None, AGENT).await;
        assert!(matches!(refused, Err(AppStateError::PermissionDenied(_))));
        assert_eq!(active().await, 3, "nothing withdrawn");

        // An overwrite does not make its writer the entry's: version 2 is
        // AGENT's, version 1 (the creator) PERSON's.
        one.memory_put("general", "user/a", "a2", None, &writer(AGENT, false))
            .await
            .unwrap();
        let refused = one.memory_delete("general", "user/a", None, AGENT).await;
        assert!(
            matches!(refused, Err(AppStateError::PermissionDenied(ref m)) if m == WITHDRAW_REFUSED),
            "{refused:?}"
        );
        assert_eq!(active().await, 3, "nothing withdrawn");

        // Not an entry: deleted, the check never asked.
        let out = one
            .memory_delete_with("general", "notes/x", None, OTHER, || async {
                panic!("asked for an item that is not an entry")
            })
            .await
            .unwrap();
        assert!(out.existed);

        // The writer, never asked whether it is the Management Client.
        one.memory_delete_with("general", "user/c", None, AGENT, || async {
            panic!("asked for the writer")
        })
        .await
        .unwrap();
        // A Management Client author holds no creator's right: off the list,
        // its delete is refused; on it, served.
        let refused = one.memory_delete("general", "user/a", None, PERSON).await;
        assert!(matches!(refused, Err(AppStateError::PermissionDenied(_))));
        one.memory_delete_with("general", "user/a", None, PERSON, || async { Ok(true) })
            .await
            .unwrap();
        // The Management Client, on an entry another key wrote.
        one.memory_delete_with("general", "user/b", None, OTHER, || async { Ok(true) })
            .await
            .unwrap();
        assert_eq!(active().await, 0);
    }

    /// "Classifying items" rule 3: the category is frozen when the item
    /// becomes an entry; a later map change does not reclassify it, but an
    /// exclusion takes it out of HCP without deleting anything, and lifting
    /// the exclusion brings it back as it was.
    #[tokio::test]
    async fn the_category_is_frozen_and_an_exclusion_hides_without_deleting() {
        let (_d, stores, one) = fixture();
        set(&stores, &[("user/", "preferences")], &[]).await;
        one.memory_put(
            "general",
            "user/tz",
            "Europe/Berlin",
            None,
            &writer(PERSON, true),
        )
        .await
        .unwrap();
        set(&stores, &[("user/", "contacts")], &[]).await;
        let e = stores.entries().await.unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].categories(), vec!["preferences".to_owned()]);
        set(&stores, &[], &["user/"]).await;
        assert!(stores.entries_managed().await.unwrap().is_empty());
        set(&stores, &[], &[]).await;
        assert_eq!(stores.entries().await.unwrap()[0].id, e[0].id);
    }

    /// Items already in a source when it is set become entries at
    /// materialization, their provenance from the recorded writer: an unknown
    /// or agent writer is `model-inferred`, hidden from Context Clients.
    #[tokio::test]
    async fn materialize_classifies_and_attributes_existing_items() {
        let (_d, stores, one) = fixture();
        let locks = NamespaceLocks::default();
        let ks = &one.memory;
        crate::operations::memory::put_by(ks, &locks, "general", "a", "x", None, PERSON)
            .await
            .unwrap();
        crate::operations::memory::put_by(ks, &locks, "general", "b", "y", None, AGENT)
            .await
            .unwrap();
        crate::operations::memory::put_by(ks, &locks, "general", "credential/k", "s", None, PERSON)
            .await
            .unwrap();
        set(&stores, &[], &[]).await;
        assert_eq!(one.materialize(Some(PERSON), "urn:x:s").await.unwrap(), 2);
        assert_eq!(
            one.materialize(Some(PERSON), "urn:x:s").await.unwrap(),
            0,
            "idempotent"
        );
        assert_eq!(stores.entries().await.unwrap().len(), 1);
        assert_eq!(stores.entries_managed().await.unwrap().len(), 2);
    }

    /// HCP 5.2.4, 5.4.2: a revision keeps the prior version and moves the
    /// item; a stale read is refused; a hard delete erases item value,
    /// versions and sidecar, leaves the marker, and a restore erases again.
    #[tokio::test]
    async fn revise_and_hard_delete_through_the_item() {
        let (_d, stores, one) = fixture();
        set(&stores, &[("pref/", "preferences")], &[]).await;
        let rec = person_entry("preferences", "Window");
        assert!(stores.insert_entry(&rec).await.unwrap());
        assert!(!stores.insert_entry(&rec).await.unwrap(), "the id is taken");
        let key = format!("pref/{}", rec.id);
        let read = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        let next = read.record.next_version(
            memory_write(&["preferences".into()], "Aisle", true, "urn:x:s").unwrap(),
            rec.author.clone(),
            std::time::SystemTime::now(),
        );
        assert!(stores.revise_entry(&read, &next).await.unwrap());
        assert!(!stores.revise_entry(&read, &next).await.unwrap(), "stale");
        let (found, _, _) = crate::operations::memory::get_many(
            &one.memory,
            "general",
            std::slice::from_ref(&key),
            false,
        )
        .await
        .unwrap();
        assert_eq!(found[0].value, Some(json!("Aisle")));
        assert_eq!(stores.entry_versions(&rec.id).await.unwrap().len(), 1);

        let read = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        assert!(stores.hard_delete_entry(&read).await.unwrap());
        assert!(stores.entry_managed(&rec.id).await.unwrap().is_none());
        assert!(stores.is_erased(&rec.id).await.unwrap());
        assert_eq!(stores.erased_ids().await.unwrap(), vec![rec.id.clone()]);
        let (found, _, _) =
            crate::operations::memory::get_many(&one.memory, "general", &[key], true)
                .await
                .unwrap();
        assert!(found[0].deleted && found[0].value.is_none());
        assert!(one.memory.prefix_keys(VERSION).await.unwrap().is_empty());
        assert_eq!(
            stores
                .erase_restored(std::slice::from_ref(&rec.id))
                .await
                .unwrap(),
            0
        );
    }

    /// Design §9 phase 2: an entry recorded in `hcp_entries` before the one
    /// store is still served, once; a create with no source has nowhere to go.
    #[tokio::test]
    async fn legacy_entries_are_served_and_no_source_refuses() {
        let (_d, stores, _one) = fixture();
        let old = person_entry("preferences", "Old");
        assert!(
            stores
                .without_entry_backend()
                .insert_entry(&old)
                .await
                .unwrap()
        );
        assert!(matches!(
            stores
                .insert_entry(&person_entry("preferences", "New"))
                .await,
            Err(HcpError::NotPermitted(_))
        ));
        assert!(matches!(
            stores
                .check_entry_write(&serde_json::to_value(&old.write).unwrap())
                .await,
            Err(HcpError::NotPermitted(_))
        ));
        set(&stores, &[], &[]).await;
        assert!(
            stores
                .insert_entry(&person_entry("preferences", "New"))
                .await
                .unwrap()
        );
        let all = stores.entries().await.unwrap();
        assert_eq!(all.len(), 2);
        assert!(stores.entry(&old.id).await.unwrap().is_some());
        let not_text = json!({ "content": { "profile": "p", "value": { "a": 1 } } });
        assert!(matches!(
            stores.check_entry_write(&not_text).await,
            Err(HcpError::Malformed(NOT_TEXT))
        ));
    }

    /// Design §8: the context purge removes every sidecar row.
    #[tokio::test]
    async fn the_context_purge_removes_sidecars() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        one.memory_put("general", "a", "x", None, &writer(PERSON, true))
            .await
            .unwrap();
        one.memory_put("general", "a", "y", None, &writer(PERSON, true))
            .await
            .unwrap();
        crate::operations::memory::purge_context(&one.memory, "general")
            .await
            .unwrap();
        for prefix in [HEAD, VERSION, ITEM, ID] {
            assert!(
                one.memory.prefix_keys(prefix).await.unwrap().is_empty(),
                "{prefix}"
            );
        }
    }

    const TASK: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
    const PERSONAL: &str = "https://registry.trustoverip.org/dtg/purpose/personalisation/1";

    async fn item(one: &OneStore, key: &str) -> vta_sdk::protocols::app_state::AppStateRecord {
        app_state::read_with_writer(&one.memory, "general", NAMESPACE, key)
            .await
            .unwrap()
            .unwrap()
            .0
    }

    /// Review finding 1 (design §6, §10 item 21): the person's narrowing
    /// binds `vta/memory` reads: an item that is a narrowed entry is withheld
    /// from a read whose purpose maps to no permitted IRI, an unstated or
    /// unmapped purpose included; an unnarrowed item never is.
    #[tokio::test]
    async fn the_persons_narrowing_withholds_memory_reads_for_other_purposes() {
        assert_eq!(
            dtg_purpose("taskExecution", &[TASK.into(), PERSONAL.into()]).as_deref(),
            Some(TASK)
        );
        assert_eq!(
            dtg_purpose(PERSONAL, &[PERSONAL.into()]).as_deref(),
            Some(PERSONAL)
        );
        assert_eq!(dtg_purpose("analytics", &[TASK.into()]), None);
        assert_eq!(dtg_purpose("https://other/purpose/1", &[TASK.into()]), None);

        let (_d, stores, one) = fixture();
        set(&stores, &[("pref/", "preferences")], &[]).await;
        one.memory_put(
            "general",
            "pref/seat",
            "Window",
            None,
            &writer(PERSON, true),
        )
        .await
        .unwrap();
        one.memory_put("general", "pref/open", "Aisle", None, &writer(PERSON, true))
            .await
            .unwrap();
        let id = one
            .item_entry("general", "pref/seat")
            .await
            .unwrap()
            .unwrap();
        let read = stores.entry_for_update(&id).await.unwrap().unwrap();
        let mut narrowed = read.record.clone();
        narrowed.restricted_purposes = Some(vec![TASK.into()]);
        assert!(stores.replace_entry(&read, &narrowed).await.unwrap());

        let configured = [TASK.to_owned(), PERSONAL.to_owned()];
        let keys = ["pref/seat", "pref/open", "plain"];
        let w = |p: Option<&'static str>| {
            let one = one.clone();
            let configured = configured.clone();
            async move {
                one.withheld("general", &keys, p, &configured)
                    .await
                    .unwrap()
            }
        };
        assert!(w(Some("taskExecution")).await.is_empty(), "permitted");
        assert!(w(Some(TASK)).await.is_empty(), "the IRI itself");
        let seat = BTreeSet::from(["pref/seat".to_owned()]);
        assert_eq!(w(Some("personalisation")).await, seat, "not permitted");
        assert_eq!(w(Some("analytics")).await, seat, "unmapped: fail closed");
        assert_eq!(w(None).await, seat, "unstated: fail closed");
        // Still binding once the context leaves the setting.
        stores
            .put_context_sources(&ContextSourcesRecord {
                sources: vec![],
                set_by: PERSON.into(),
                set_at: std::time::SystemTime::now(),
                request: None,
            })
            .await
            .ok();
        assert_eq!(w(Some("personalisation")).await, seat);
    }

    /// Review finding 4: a put into a context that is not a source never asks
    /// who wrote it; an item that is an entry keeps its sidecar whatever the
    /// setting now says; an item written past the sidecar (before this
    /// release) is withdrawn cleanly by the next write, not stuck behind
    /// "item drift"; and the Management Client can still reach (and erase)
    /// an entry the setting no longer covers, or one that drifted.
    #[tokio::test]
    async fn a_write_is_judged_under_the_lock_and_no_entry_is_left_stuck() {
        let (_d, stores, one) = fixture();
        one.memory_put_with("elsewhere", "k", "v", None, AGENT, || async {
            panic!("no entry here: the writer is never resolved")
        })
        .await
        .unwrap();
        assert!(one.memory.prefix_keys(HEAD).await.unwrap().is_empty());

        set(&stores, &[("pref/", "preferences")], &[]).await;
        one.memory_put("general", "pref/a", "one", None, &writer(PERSON, true))
            .await
            .unwrap();
        let id = one.item_entry("general", "pref/a").await.unwrap().unwrap();
        // Out of the setting: the sidecar still follows the item.
        set(&stores, &[], &["pref/"]).await;
        one.memory_put("general", "pref/a", "two", None, &writer(PERSON, true))
            .await
            .unwrap();
        assert!(stores.entry_managed(&id).await.unwrap().is_none(), "hidden");
        let read = stores
            .entry_for_update(&id)
            .await
            .unwrap()
            .expect("managed reach");
        assert_eq!(read.record.version.get(), 2);
        assert_eq!(
            serde_json::to_value(&read.record.write.content.value).unwrap(),
            json!("two")
        );
        set(&stores, &[("pref/", "preferences")], &[]).await;

        // A write past the sidecar, as an older release could leave one.
        crate::operations::memory::put_by(
            &one.memory,
            &NamespaceLocks::default(),
            "general",
            "pref/a",
            "drifted",
            None,
            AGENT,
        )
        .await
        .unwrap();
        assert!(stores.entry(&id).await.unwrap().is_none(), "not served");
        assert!(
            stores.entry_for_update(&id).await.unwrap().is_some(),
            "reachable"
        );
        one.memory_put("general", "pref/a", "three", None, &writer(PERSON, true))
            .await
            .expect("no longer stuck");
        let old = stores.entry_for_update(&id).await.unwrap().unwrap();
        assert_eq!(old.record.status, EntryStatus::Deleted, "withdrawn cleanly");
        assert_eq!(
            stores.entry_versions(&id).await.unwrap().len(),
            1,
            "versions kept"
        );
        let new = one.item_entry("general", "pref/a").await.unwrap().unwrap();
        assert_ne!(new, id, "the write is a new entry");
        let three = stores.entry(&new).await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&three.write.content.value).unwrap(),
            json!("three")
        );
        // The old one can still be erased, and erasing it leaves the new.
        assert!(stores.hard_delete_entry(&old).await.unwrap());
        assert_eq!(item(&one, "pref/a").await.value, Some(json!("three")));

        // A delete of a drifted item withdraws it too.
        crate::operations::memory::put_by(
            &one.memory,
            &NamespaceLocks::default(),
            "general",
            "pref/a",
            "again",
            None,
            AGENT,
        )
        .await
        .unwrap();
        one.memory_delete_with("general", "pref/a", None, PERSON, || async { Ok(true) })
            .await
            .unwrap();
        let gone = stores.entry_for_update(&new).await.unwrap().unwrap();
        assert_eq!(gone.record.status, EntryStatus::Deleted);
        assert!(one.item_entry("general", "pref/a").await.unwrap().is_none());
    }

    /// Review finding 3: the hard-delete marker records where the content
    /// lived, and a restore of a backup taken before the item became an
    /// entry (or before the delete) empties that item before anything can
    /// materialize it again; a later write at a higher version is kept.
    #[tokio::test]
    async fn a_restore_empties_the_erased_address_before_materializing() {
        let (_d, stores, one) = fixture();
        let locks = NamespaceLocks::default();
        crate::operations::memory::put_by(
            &one.memory,
            &locks,
            "general",
            "seat",
            "Window",
            None,
            PERSON,
        )
        .await
        .unwrap();
        set(&stores, &[], &[]).await;
        assert_eq!(one.materialize(Some(PERSON), "urn:x:s").await.unwrap(), 1);
        let id = one.item_entry("general", "seat").await.unwrap().unwrap();
        let read = stores.entry_for_update(&id).await.unwrap().unwrap();
        assert!(stores.hard_delete_entry(&read).await.unwrap());
        let markers = one.erased_markers().await.unwrap();
        assert_eq!(markers.len(), 1);
        assert_eq!(markers[0].1.address(), Some(("general", "seat", 1)));

        // The restored store: the backup held the item, not yet an entry.
        let (_d2, stores2, two) = fixture();
        crate::operations::memory::put_by(
            &two.memory,
            &locks,
            "general",
            "seat",
            "Window",
            None,
            PERSON,
        )
        .await
        .unwrap();
        crate::operations::memory::put_by(
            &two.memory,
            &locks,
            "general",
            "later",
            "x",
            None,
            PERSON,
        )
        .await
        .unwrap();
        assert_eq!(two.erase_addresses(&markers).await.unwrap(), 1);
        let emptied = item(&two, "seat").await;
        assert!(emptied.deleted && emptied.value.is_none());
        set(&stores2, &[], &[]).await;
        assert_eq!(
            two.materialize(Some(PERSON), "urn:x:s").await.unwrap(),
            1,
            "only `later`"
        );
        assert!(
            two.is_erased(&id).await.unwrap(),
            "the marker is kept, with its address"
        );
        assert_eq!(two.erased_markers().await.unwrap()[0].1, markers[0].1);

        // A write after the delete is newer than the address: kept.
        let (_d3, _s3, three) = fixture();
        for v in ["a", "b"] {
            crate::operations::memory::put_by(
                &three.memory,
                &locks,
                "general",
                "seat",
                v,
                None,
                PERSON,
            )
            .await
            .unwrap();
        }
        assert_eq!(three.erase_addresses(&markers).await.unwrap(), 0);
        assert_eq!(item(&three, "seat").await.value, Some(json!("b")));
    }

    /// Review findings 2 and 5: a copy erased in `hcp_entries` is never
    /// served from the one store, and the boot pass finishes a hard delete a
    /// crash left half done in either store.
    #[tokio::test]
    async fn the_boot_pass_finishes_a_half_done_hard_delete() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        // The one store erased, the crash before `hcp_entries`.
        let old = person_entry("preferences", "Old");
        let legacy = stores.without_entry_backend();
        assert!(legacy.insert_entry(&old).await.unwrap());
        one.memory
            // A marker as phase 2 first wrote it: a bare timestamp.
            .insert(erased_key(&old.id), &Utc::now())
            .await
            .unwrap();
        assert!(stores.entry_managed(&old.id).await.unwrap().is_none());
        // The other order: erased in `hcp_entries`, still in the one store.
        let rec = person_entry("preferences", "New");
        assert!(stores.insert_entry(&rec).await.unwrap());
        assert!(legacy.insert_entry(&rec).await.unwrap());
        legacy
            .erase_restored(std::slice::from_ref(&rec.id))
            .await
            .unwrap();
        assert!(
            stores.entry(&rec.id).await.unwrap().is_none(),
            "erased anywhere: not served"
        );
        assert!(stores.entries_managed().await.unwrap().is_empty());

        assert_eq!(one.finish_erasures().await.unwrap(), 2);
        assert!(legacy.entry(&old.id).await.unwrap().is_none());
        // Every marker names its entry in its value now (keys may be re-keyed).
        for (id, m) in one.erased_markers().await.unwrap() {
            let raw = one.memory.get_raw(erased_key(&id)).await.unwrap().unwrap();
            assert_eq!(
                ErasedMarker::read(&raw).id.as_deref(),
                Some(id.as_str()),
                "{m:?}"
            );
        }
        assert!(one.locate(&rec.id).await.unwrap().is_none());
        assert_eq!(
            one.finish_erasures().await.unwrap(),
            0,
            "a settled boot writes nothing"
        );
    }

    /// Design §9 phase 3: `hcp_entries` moves into the source, versions,
    /// status and erasures with it, once (a re-run moves nothing), and is
    /// left as it was; a hard delete afterwards erases both copies.
    #[tokio::test]
    async fn the_migration_moves_hcp_entries_once_and_leaves_them() {
        let (_d, stores, one) = fixture();
        let legacy = stores.without_entry_backend();
        let active = person_entry("preferences", "Window");
        assert!(legacy.insert_entry(&active).await.unwrap());
        let read = legacy.entry_for_update(&active.id).await.unwrap().unwrap();
        let v2 = read.record.next_version(
            memory_write(&["preferences".into()], "Aisle", true, "urn:x:s").unwrap(),
            active.author.clone(),
            std::time::SystemTime::now(),
        );
        assert!(legacy.revise_entry(&read, &v2).await.unwrap());
        let mut gone = person_entry("preferences", "Withdrawn");
        assert!(legacy.insert_entry(&gone).await.unwrap());
        let read = legacy.entry_for_update(&gone.id).await.unwrap().unwrap();
        gone.status = EntryStatus::Deleted;
        assert!(legacy.replace_entry(&read, &gone).await.unwrap());
        let erased = person_entry("preferences", "Erased");
        assert!(legacy.insert_entry(&erased).await.unwrap());
        let read = legacy.entry_for_update(&erased.id).await.unwrap().unwrap();
        assert!(legacy.hard_delete_entry(&read).await.unwrap());

        assert_eq!(one.migrate_legacy().await.unwrap(), 0, "no source yet");
        assert_eq!(
            stores.entries_managed().await.unwrap().len(),
            2,
            "served from hcp_entries"
        );
        set(&stores, &[("pref/", "preferences")], &[]).await;
        assert_eq!(one.migrate_legacy().await.unwrap(), 2);
        assert_eq!(one.migrate_legacy().await.unwrap(), 0, "idempotent");
        assert!(one.locate(&active.id).await.unwrap().is_some());
        assert_eq!(
            legacy.entries().await.unwrap().len(),
            2,
            "hcp_entries left as it was"
        );

        let all = stores.entries_managed().await.unwrap();
        assert_eq!(all.len(), 2, "each entry once");
        let e = stores.entry(&active.id).await.unwrap().unwrap();
        assert_eq!(e.version.get(), 2);
        assert_eq!(stores.entry_versions(&active.id).await.unwrap().len(), 1);
        let (found, _, _) = crate::operations::memory::get_many(
            &one.memory,
            "general",
            &[format!("pref/{}", active.id)],
            false,
        )
        .await
        .unwrap();
        assert_eq!(found[0].value, Some(json!("Aisle")));
        let w = stores.entry(&gone.id).await.unwrap().unwrap();
        assert!(!w.is_active());
        assert!(stores.is_erased(&erased.id).await.unwrap());
        assert!(
            one.memory
                .get_raw(erased_key(&erased.id))
                .await
                .unwrap()
                .is_some()
        );

        let read = stores.entry_for_update(&active.id).await.unwrap().unwrap();
        assert!(stores.hard_delete_entry(&read).await.unwrap());
        assert!(
            legacy.entry(&active.id).await.unwrap().is_none(),
            "both copies erased"
        );
        assert!(stores.entry_managed(&active.id).await.unwrap().is_none());
    }

    /// Review finding 2: a revision or hard delete of the `hcp_entries` copy
    /// racing the migration is either wholly before the move (and moved with
    /// it) or refused as stale; an erased entry is never brought back as a
    /// live item, and a revision that was answered is never lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_write_to_the_old_copy_never_races_the_migration() {
        for _round in 0..5 {
            let (_d, stores, one) = fixture();
            let legacy = stores.without_entry_backend();
            let mut erase = Vec::new();
            let mut revise = Vec::new();
            for i in 0..12 {
                let e = person_entry("preferences", &format!("text {i}"));
                assert!(legacy.insert_entry(&e).await.unwrap());
                // Read through the stores, as a caller would before the move.
                let read = stores.entry_for_update(&e.id).await.unwrap().unwrap();
                if i % 2 == 0 {
                    erase.push(read);
                } else {
                    revise.push(read);
                }
            }
            set(&stores, &[("pref/", "preferences")], &[]).await;
            let deletes = {
                let stores = stores.clone();
                let erase = erase.clone();
                tokio::spawn(async move {
                    let mut out = Vec::new();
                    for r in &erase {
                        out.push(stores.hard_delete_entry(r).await.unwrap());
                    }
                    out
                })
            };
            let revisions = {
                let stores = stores.clone();
                let revise = revise.clone();
                tokio::spawn(async move {
                    let mut out = Vec::new();
                    for r in &revise {
                        let next = r.record.next_version(
                            memory_write(&["preferences".into()], "revised", true, "urn:x:s")
                                .unwrap(),
                            r.record.author.clone(),
                            std::time::SystemTime::now(),
                        );
                        out.push(stores.revise_entry(r, &next).await.unwrap());
                    }
                    out
                })
            };
            let migrated = one.migrate_legacy();
            let (deleted, revised, _) = tokio::join!(deletes, revisions, migrated);
            let (deleted, revised) = (deleted.unwrap(), revised.unwrap());
            // Finish whatever the race left, as the next set or boot would.
            one.migrate_legacy().await.unwrap();

            for (r, done) in erase.iter().zip(deleted) {
                let id = &r.record.id;
                let key = format!("pref/{id}");
                let (found, _, _) = crate::operations::memory::get_many(
                    &one.memory,
                    "general",
                    std::slice::from_ref(&key),
                    true,
                )
                .await
                .unwrap();
                let live = found.iter().any(|f| !f.deleted);
                if done || stores.is_erased(id).await.unwrap() {
                    assert!(!live, "an erased entry came back as a live item");
                    assert!(stores.entry_managed(id).await.unwrap().is_none());
                } else {
                    assert!(
                        stores.entry_managed(id).await.unwrap().is_some(),
                        "refused: still held"
                    );
                }
            }
            for (r, done) in revise.iter().zip(revised) {
                let e = stores.entry_managed(&r.record.id).await.unwrap().unwrap();
                if done {
                    assert_eq!(e.version.get(), 2, "an answered revision was lost");
                } else {
                    assert_eq!(e.version.get(), 1);
                }
            }
        }
    }

    /// Review finding 6: once nothing is left to move, later runs stop at one
    /// read; an entry that cannot move keeps the runs going.
    #[tokio::test]
    async fn the_migration_records_when_nothing_is_left() {
        let (_d, stores, one) = fixture();
        let legacy = stores.without_entry_backend();
        assert!(
            legacy
                .insert_entry(&person_entry("preferences", "a"))
                .await
                .unwrap()
        );
        set(&stores, &[], &[]).await;
        assert_eq!(one.migrate_legacy().await.unwrap(), 1);
        assert!(one.memory.get_raw(MIGRATION_DONE).await.unwrap().is_some());

        let (_d2, stores2, two) = fixture();
        let mut odd = person_entry("preferences", "b");
        odd.write = serde_json::from_value(json!({
            "schema": vta_hcp::entries::ENTRY_SCHEMA,
            "subject": { "id": "urn:x:s" },
            "content": { "profile": "p", "value": { "structured": true } },
            "assertion": { "declarationType": "person-declared" },
            "classification": { "categories": ["preferences"] },
            "record": { "provenance": { "source": "person-input" } },
        }))
        .unwrap();
        assert!(
            stores2
                .without_entry_backend()
                .insert_entry(&odd)
                .await
                .unwrap()
        );
        set(&stores2, &[], &[]).await;
        assert_eq!(two.migrate_legacy().await.unwrap(), 0);
        assert!(two.memory.get_raw(MIGRATION_DONE).await.unwrap().is_none());
        assert!(
            stores2.entry(&odd.id).await.unwrap().is_some(),
            "still served from hcp_entries"
        );
    }

    // ---- VC Evidence content (design §10 item 12) ------------------------

    use super::vc_fixtures::{ISSUER, credential, entry_with, issuer_did, signed, verifies};

    /// The issuer's verified VC Evidence entry about `subject`, as the
    /// provider stores it after verifying (`vc_evidence` stamps it).
    async fn vc_entry(name: &str) -> (EntryRecord, Value) {
        let now = Utc::now();
        let cred = signed(credential(ISSUER, "urn:x:s", name, None, now), ISSUER, now).await;
        (entry_with(&cred, "urn:x:s", true), cred)
    }

    /// The one store holds a verified content credential as its item, the
    /// serialised credential, and reads it back so its proof still verifies;
    /// a revision with a new credential moves the item and keeps the prior
    /// version whole; a hard delete erases it all.
    #[tokio::test]
    async fn a_credential_is_stored_as_its_item_and_read_back_as_verified() {
        let (_d, stores, one) = fixture();
        set(&stores, &[("pref/", "preferences")], &[]).await;
        let (rec, cred) = vc_entry("Member").await;
        stores
            .check_entry_write(&serde_json::to_value(&rec.write).unwrap())
            .await
            .unwrap();
        assert!(stores.insert_entry(&rec).await.unwrap());
        let key = format!("pref/{}", rec.id);

        // The item holds the credential as verified, as compact JSON.
        let (found, _, _) = crate::operations::memory::get_many(
            &one.memory,
            "general",
            std::slice::from_ref(&key),
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            found[0].value,
            Some(Value::String(serde_json::to_string(&cred).unwrap()))
        );
        // The head does not keep a second copy.
        let (_, head) = one.head("general", &rec.id).await.unwrap().unwrap();
        assert_eq!(head.form, ItemForm::Credential);
        let head_write = serde_json::to_value(&head.entry.write).unwrap();
        assert!(vc_evidence::content_credential(&head_write).is_none());

        // Read back whole: the credential, its verification, the profile.
        let got = stores.entry(&rec.id).await.unwrap().unwrap();
        let w = serde_json::to_value(&got.write).unwrap();
        assert_eq!(w, serde_json::to_value(&rec.write).unwrap());
        assert_eq!(vc_evidence::content_credential(&w), Some(&cred));
        assert!(vc_evidence::content_verified(&w));
        assert!(verifies(vc_evidence::content_credential(&w).unwrap()).await);
        assert_eq!(stores.entries().await.unwrap()[0].id, rec.id);

        // A revision by the issuer with a new credential.
        let now = Utc::now();
        let cred2 = signed(
            credential(ISSUER, "urn:x:s", "Officer", None, now),
            ISSUER,
            now,
        )
        .await;
        let read = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        let next = read.record.next_version(
            entry_with(&cred2, "urn:x:s", true).write,
            rec.author.clone(),
            std::time::SystemTime::from(now),
        );
        assert!(stores.revise_entry(&read, &next).await.unwrap());
        let got = stores.entry(&rec.id).await.unwrap().unwrap();
        assert_eq!(got.version.get(), 2);
        let w = serde_json::to_value(&got.write).unwrap();
        assert_eq!(vc_evidence::content_credential(&w), Some(&cred2));
        assert!(verifies(&cred2).await);
        let prior = stores.entry_versions(&rec.id).await.unwrap();
        assert_eq!(prior.len(), 1);
        let pw = serde_json::to_value(&prior[0].write).unwrap();
        assert_eq!(vc_evidence::content_credential(&pw), Some(&cred));

        // A hard delete erases the item, the versions and the head.
        let read = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        assert!(stores.hard_delete_entry(&read).await.unwrap());
        assert!(stores.entry_managed(&rec.id).await.unwrap().is_none());
        assert!(stores.is_erased(&rec.id).await.unwrap());
        let (found, _, _) =
            crate::operations::memory::get_many(&one.memory, "general", &[key], true)
                .await
                .unwrap();
        assert!(found[0].deleted && found[0].value.is_none());
        assert!(one.memory.prefix_keys(VERSION).await.unwrap().is_empty());
        assert!(one.memory.prefix_keys(HEAD).await.unwrap().is_empty());
    }

    /// The store never holds a credential it did not verify: an unstamped
    /// one is refused at insert and at revision; content that is neither
    /// text nor a credential, or a credential over the cap, is refused by
    /// the check before anything is audited.
    #[tokio::test]
    async fn an_unverified_or_oversized_credential_is_never_stored() {
        let (_d, stores, one) = fixture();
        set(&stores, &[], &[]).await;
        let now = Utc::now();
        let cred = signed(
            credential(ISSUER, "urn:x:s", "Member", None, now),
            ISSUER,
            now,
        )
        .await;
        let unverified = entry_with(&cred, "urn:x:s", false);
        // The check is on form and size: it runs before verification.
        stores
            .check_entry_write(&serde_json::to_value(&unverified.write).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            stores.insert_entry(&unverified).await,
            Err(HcpError::Internal(_))
        ));
        assert!(one.locate(&unverified.id).await.unwrap().is_none());

        let (rec, _) = vc_entry("Member").await;
        assert!(stores.insert_entry(&rec).await.unwrap());
        let read = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        let next = read.record.next_version(
            unverified.write.clone(),
            rec.author.clone(),
            std::time::SystemTime::from(now),
        );
        assert!(matches!(
            stores.revise_entry(&read, &next).await,
            Err(HcpError::Internal(_))
        ));
        assert_eq!(
            stores.entry(&rec.id).await.unwrap().unwrap().version.get(),
            1
        );

        let mut big = credential(ISSUER, "urn:x:s", "Member", None, now);
        big["credentialSubject"]["note"] =
            json!("x".repeat(usize::try_from(MAX_VALUE_BYTES).unwrap()));
        let oversized = entry_with(&big, "urn:x:s", true);
        assert!(matches!(
            stores
                .check_entry_write(&serde_json::to_value(&oversized.write).unwrap())
                .await,
            Err(HcpError::Malformed(TOO_LARGE))
        ));
        let mut odd = serde_json::to_value(&rec.write).unwrap();
        odd["content"]["value"] = json!("text beside a credential");
        assert!(matches!(
            stores.check_entry_write(&odd).await,
            Err(HcpError::Malformed(NOT_TEXT))
        ));
    }

    /// Design §10 item 12: a `vta/memory` put on an item holding a credential
    /// is refused for everyone, the person included, and changes nothing: no
    /// memory write leaves the issuer-attested mark over unverified content.
    /// A delete withdraws the entry, the credential kept in the sidecar.
    #[tokio::test]
    async fn a_memory_write_never_replaces_a_verified_credential() {
        let (_d, stores, one) = fixture();
        set(&stores, &[("pref/", "preferences")], &[]).await;
        let (rec, cred) = vc_entry("Member").await;
        assert!(stores.insert_entry(&rec).await.unwrap());
        let key = format!("pref/{}", rec.id);
        let forged = serde_json::to_string(&credential(
            ISSUER,
            "urn:x:s",
            "Administrator",
            None,
            Utc::now(),
        ))
        .unwrap();
        for (did, person) in [
            (PERSON, true),
            (AGENT, false),
            (issuer_did().as_str(), false),
        ] {
            for value in ["plain text", forged.as_str()] {
                let err = one
                    .memory_put("general", &key, value, None, &writer(did, person))
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, AppStateError::PermissionDenied(ref m) if m == CREDENTIAL_ITEM),
                    "{err:?}"
                );
            }
        }
        let item = item(&one, &key).await;
        assert_eq!(item.version, 1, "nothing written");
        let got = stores.entry(&rec.id).await.unwrap().unwrap();
        assert_eq!(got.version.get(), 1);
        let w = serde_json::to_value(&got.write).unwrap();
        assert_eq!(vc_evidence::content_credential(&w), Some(&cred));
        assert!(vc_evidence::content_verified(&w));

        // A revoked entry still holds its credential: refused the same way.
        let read = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        let mut revoked = read.record.clone();
        revoked.status = EntryStatus::Revoked;
        assert!(stores.replace_entry(&read, &revoked).await.unwrap());
        assert!(matches!(
            one.memory_put("general", &key, "x", None, &writer(PERSON, true))
                .await,
            Err(AppStateError::PermissionDenied(_))
        ));

        // Its writer is the issuer: anyone else but the Management Client is
        // refused the withdrawal (design §10 item 22).
        assert!(matches!(
            one.memory_delete("general", &key, None, PERSON).await,
            Err(AppStateError::PermissionDenied(ref m)) if m == WITHDRAW_REFUSED
        ));
        // The person's delete withdraws: the item a tombstone, the credential
        // in the sidecar, as verified.
        one.memory_delete_with("general", &key, None, PERSON, || async { Ok(true) })
            .await
            .unwrap();
        let w = stores.entry_managed(&rec.id).await.unwrap().unwrap();
        assert_eq!(w.status, EntryStatus::Deleted);
        let ww = serde_json::to_value(&w.write).unwrap();
        assert_eq!(vc_evidence::content_credential(&ww), Some(&cred));
        // The key is then free for a new, text, entry: never issuer-attested.
        one.memory_put("general", &key, "Window", None, &writer(PERSON, true))
            .await
            .unwrap();
        let fresh = one.item_entry("general", &key).await.unwrap().unwrap();
        assert_ne!(fresh, rec.id);
        let e = stores.entry(&fresh).await.unwrap().unwrap();
        assert_eq!(
            e.write.assertion.declaration_type.to_string(),
            "person-declared"
        );
    }

    /// An item rewritten past the sidecar (an older release) no longer holds
    /// the credential: the entry is served to nobody, then withdrawn by the
    /// next write, which starts a text entry; a head whose item no longer
    /// parses as its credential is served to nobody either.
    #[tokio::test]
    async fn a_drifted_credential_item_is_never_served_as_attested() {
        let (_d, stores, one) = fixture();
        set(&stores, &[("pref/", "preferences")], &[]).await;
        let (rec, _) = vc_entry("Member").await;
        assert!(stores.insert_entry(&rec).await.unwrap());
        let key = format!("pref/{}", rec.id);
        // Past the sidecar, as an older release's put would.
        crate::operations::memory::put_by(
            &one.memory,
            &NamespaceLocks::default(),
            "general",
            &key,
            "{\"issuer\":\"forged\"}",
            None,
            AGENT,
        )
        .await
        .unwrap();
        assert!(stores.entry(&rec.id).await.unwrap().is_none());
        assert!(stores.entries_managed().await.unwrap().is_empty());
        one.memory_put("general", &key, "Window", None, &writer(AGENT, false))
            .await
            .unwrap();
        let old = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        assert_eq!(old.record.status, EntryStatus::Deleted);
        let fresh = one.item_entry("general", &key).await.unwrap().unwrap();
        let e = stores.entry_managed(&fresh).await.unwrap().unwrap();
        assert_eq!(
            e.write.assertion.declaration_type.to_string(),
            "model-inferred"
        );
    }

    /// HCP 14.7, "Before disclosure": the credential read back from the item
    /// carries its `credentialStatus` as issued, so the status re-check
    /// withholds a revoked one and discloses a clear one.
    #[tokio::test]
    async fn the_status_recheck_reads_the_stored_credential() {
        use super::vc_fixtures::{Lists, STATUS_URL};
        let (_d, stores, _one) = fixture();
        set(&stores, &[], &[]).await;
        let now = Utc::now();
        let status = json!({
            "id": format!("{STATUS_URL}#7"),
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": "7",
            "statusListCredential": STATUS_URL,
        });
        let cred = signed(
            credential(ISSUER, "urn:x:s", "Member", Some(status), now),
            ISSUER,
            now,
        )
        .await;
        let rec = entry_with(&cred, "urn:x:s", true);
        assert!(stores.insert_entry(&rec).await.unwrap());
        let got = stores.entry(&rec.id).await.unwrap().unwrap();
        let w = serde_json::to_value(&got.write).unwrap();
        let interval = std::time::Duration::from_secs(3600);
        for (revoked, disclosed) in [(None, true), (Some(7), false)] {
            let cache = std::sync::Arc::new(vc_evidence::StatusCache::new());
            let sources = vc_evidence::CredentialSources::new(
                std::sync::Arc::new(vti_common::auth::TrustTaskVmResolver::default()),
                Some(std::sync::Arc::new(Lists {
                    issuer: issuer_did(),
                    revoked,
                })),
            )
            .with_cache(cache.clone());
            let stored = vc_evidence::content_credential(&w).unwrap();
            vc_evidence::credential_state(
                stored,
                &issuer_did(),
                &sources,
                None,
                std::time::SystemTime::from(now),
            )
            .await
            .unwrap();
            assert_eq!(
                vc_evidence::status_established(
                    &w,
                    Some(&cache),
                    interval,
                    std::time::SystemTime::from(now)
                ),
                disclosed
            );
        }
    }

    /// Design §9 phase 3 with §10 item 12: a legacy VC Evidence entry moves
    /// into the source as a credential item, read back verified; one whose
    /// credential was never stamped verified stays in `hcp_entries`.
    #[tokio::test]
    async fn the_migration_moves_a_verified_credential_entry() {
        let (_d, stores, one) = fixture();
        let legacy = stores.without_entry_backend();
        let (rec, cred) = vc_entry("Member").await;
        assert!(legacy.insert_entry(&rec).await.unwrap());
        let now = Utc::now();
        let other = signed(
            credential(ISSUER, "urn:x:s", "Guest", None, now),
            ISSUER,
            now,
        )
        .await;
        let unstamped = entry_with(&other, "urn:x:s", false);
        assert!(legacy.insert_entry(&unstamped).await.unwrap());

        set(&stores, &[("pref/", "preferences")], &[]).await;
        assert_eq!(one.migrate_legacy().await.unwrap(), 1);
        assert!(one.locate(&rec.id).await.unwrap().is_some());
        assert!(one.locate(&unstamped.id).await.unwrap().is_none());
        let (found, _, _) = crate::operations::memory::get_many(
            &one.memory,
            "general",
            &[format!("pref/{}", rec.id)],
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            found[0].value,
            Some(Value::String(serde_json::to_string(&cred).unwrap()))
        );
        let got = stores.entry(&rec.id).await.unwrap().unwrap();
        let w = serde_json::to_value(&got.write).unwrap();
        assert_eq!(w, serde_json::to_value(&rec.write).unwrap());
        assert!(verifies(vc_evidence::content_credential(&w).unwrap()).await);
        assert!(
            stores.entry_managed(&unstamped.id).await.unwrap().is_some(),
            "still served from hcp_entries"
        );
        // A hard delete erases both copies.
        let read = stores.entry_for_update(&rec.id).await.unwrap().unwrap();
        assert!(stores.hard_delete_entry(&read).await.unwrap());
        assert!(legacy.entry(&rec.id).await.unwrap().is_none());
        assert!(stores.entry_managed(&rec.id).await.unwrap().is_none());
    }
}

/// VC Evidence fixtures (HCP 14) for the one store's and the spine's tests:
/// the shapes of `vta_hcp`'s `vc_evidence` tests (private to that crate),
/// with a `did:key` issuer from a test seed, which the VTA's resolver
/// resolves without I/O.
#[cfg(test)]
pub(crate) mod vc_fixtures {
    use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
    use async_trait::async_trait;
    use chrono::{DateTime, Duration, SecondsFormat, Utc};
    use serde_json::{Value, json};
    use vta_hcp::Vid;
    use vta_hcp::model::{EntryAuthorRecord, EntryId, EntryRecord, GrantId};
    use vta_hcp::vc_evidence::{self, StatusListDoc, StatusLists};

    /// The issuer the one store's tests use.
    pub(crate) const ISSUER: u8 = 0xC1;
    /// The status list the fixtures' credentials name.
    pub(crate) const STATUS_URL: &str = "https://issuer.example/status/1";

    /// The one store tests' issuer DID.
    pub(crate) fn issuer_did() -> String {
        crate::test_support::did_for_seed(ISSUER).0
    }

    fn ts(t: DateTime<Utc>) -> String {
        t.to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    /// An unsigned VC Data Model 2.0 credential by `seed`'s `did:key` about
    /// `subject`, naming `name`, with `status` as its `credentialStatus`.
    pub(crate) fn credential(
        seed: u8,
        subject: &str,
        name: &str,
        status: Option<Value>,
        now: DateTime<Utc>,
    ) -> Value {
        let mut c = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": ["VerifiableCredential"],
            "issuer": crate::test_support::did_for_seed(seed).0,
            "validFrom": ts(now - Duration::days(1)),
            "validUntil": ts(now + Duration::days(30)),
            "credentialSubject": { "id": subject, "name": name },
        });
        if let Some(s) = status {
            c["credentialStatus"] = s;
        }
        c
    }

    /// `cred` secured `eddsa-rdfc-2022` by `seed`'s key, for its
    /// `assertionMethod` (a `did:key` lists its one key there).
    pub(crate) async fn signed(mut cred: Value, seed: u8, now: DateTime<Utc>) -> Value {
        let (_, vm) = crate::test_support::did_for_seed(seed);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut prefixed = vec![0x80u8, 0x26];
        prefixed.extend_from_slice(sk.to_bytes().as_slice());
        let mb = multibase::encode(multibase::Base::Base58Btc, prefixed);
        let secret =
            affinidi_secrets_resolver::secrets::Secret::from_multibase(&mb, Some(&vm)).unwrap();
        let proof = DataIntegrityProof::sign(
            &cred,
            &secret,
            SignOptions::new()
                .with_cryptosuite(CryptoSuite::EddsaRdfc2022)
                .with_created((now - Duration::hours(1)).into()),
        )
        .await
        .unwrap();
        cred["proof"] = serde_json::to_value(proof).unwrap();
        cred
    }

    /// Whether `cred` verifies whole (no status list resolver: a credential
    /// carrying `credentialStatus` does not), through the VTA's resolver.
    pub(crate) async fn verifies(cred: &Value) -> bool {
        let sources = vc_evidence::CredentialSources::new(
            std::sync::Arc::new(vti_common::auth::TrustTaskVmResolver::default()),
            None,
        );
        vc_evidence::verify_credential(cred, Some(&sources), std::time::SystemTime::now())
            .await
            .is_ok()
    }

    /// The VC Evidence create write carrying `cred` as its content, about
    /// `subject`, in `preferences`.
    pub(crate) fn vc_write(cred: &Value, subject: &str) -> Value {
        json!({
            "schema": vta_hcp::entries::ENTRY_SCHEMA,
            "subject": { "id": subject },
            "content": { "profile": vc_evidence::VC_EVIDENCE_PROFILE, "evidence": 0 },
            "assertion": { "declarationType": "issuer-attested" },
            "classification": { "categories": ["preferences"] },
            "record": { "provenance": {
                "source": "integration",
                "assertedBy": { "id": vc_evidence::credential_issuer(cred).unwrap() },
            } },
            "evidence": [{ "role": "content", "type": "verifiable-credential", "credential": cred }],
        })
    }

    /// The issuer's entry carrying `cred`, as the provider stores it:
    /// `verified` stamps the content item as `vc_evidence` does once it
    /// verified the credential.
    pub(crate) fn entry_with(cred: &Value, subject: &str, verified: bool) -> EntryRecord {
        let mut write = vc_write(cred, subject);
        if verified {
            write["evidence"][0]["verification"] =
                json!({ "result": "verified", "at": ts(Utc::now()), "by": "provider" });
        }
        let issuer = vc_evidence::credential_issuer(cred).unwrap().to_owned();
        EntryRecord::new(
            EntryId::mint(),
            serde_json::from_value(write).unwrap(),
            EntryAuthorRecord::Client {
                client: Vid::new(&issuer),
                grant_id: GrantId::new("urn:uuid:00000000-0000-4000-8000-000000000001".to_owned()),
            },
            std::time::SystemTime::now(),
        )
    }

    /// A status list of `issuer`'s at [`STATUS_URL`], `revoked` set.
    pub(crate) struct Lists {
        pub(crate) issuer: String,
        pub(crate) revoked: Option<usize>,
    }

    #[async_trait]
    impl StatusLists for Lists {
        async fn fetch(&self, url: &str, issuer: &str) -> Result<StatusListDoc, String> {
            if url != STATUS_URL || issuer != self.issuer {
                return Err("unknown list".into());
            }
            let mut list = affinidi_status_list::BitstringStatusList::new(
                131_072,
                affinidi_status_list::StatusPurpose::Revocation,
            );
            if let Some(i) = self.revoked {
                list.set(i, true).unwrap();
            }
            Ok(StatusListDoc {
                encoded_list: list.encode().unwrap(),
                size: 131_072,
                purpose: "revocation".into(),
            })
        }
    }
}
