//! A room's retirement, as its key holder keeps it (`rooms/owner/retire/0.1`, VTI-VTA-021,
//! VTI-KEY-064).
//!
//! The **retirement record** is written before anything is signed (item 3) and kept for as
//! long as anyone may ask about the room (*Repeats*). From the moment it exists, every other
//! `rooms/owner/*` act for the room is refused ([`is_retiring`], read by
//! `trust_tasks::room_owner::require_owner_room_scope`), so no credential postdates the final
//! list. It holds no key — only the room, when it was retired, the final list, the
//! deactivating entry, the hosts it goes to, and how far the retirement got, so a retirement
//! that stopped part way resumes from it without signing anything twice — on a repeat, or on
//! its own by the retry owner ([`unfinished`], `room_list_delivery::resume_due`):
//!
//! 1. recorded — `list`, `deactivation` absent, `keys_retired` false, `hosts` as requested;
//! 2. the final list signed and kept (`list`), then delivered, each host added to
//!    `handed_off` once its delivery is retained;
//! 3. the deactivating entry signed and kept (`deactivation`), then published;
//! 4. the room's keys retired (`keys_retired`) — only after 2 and 3 are kept (item 8).
//!
//! The record lives in `room_groups` beside the room's list, which is backed up and encrypted
//! like the group secrets; nothing here removes it (`room_groups::forget` takes only member
//! rows).
//!
//! # The room's keys are retiring from the first write
//!
//! The record cannot share a write with the keys (it lives in another keyspace), so the
//! retirement's **first** write is in `keys`: one batch of *retiring marks*
//! ([`MARK_PREFIX`]) naming the room's DID (every `<room DID>#…` record, whatever its name,
//! including one made later), the signing key's record, the room DID's owner namespace, and
//! its `did:webvh` log's SCID. From that batch on, [`is_retiring`] answers yes, and every
//! door that loads a key refuses a marked one: `key_custody::key_out_of_force` (signing of
//! every kind, export, key agreement, derivation, and the re-check after a signature is
//! made, so a signature in flight across the batch is dropped) and the log's own key
//! derivation (`did_webvh::update::keys::derive_secret_for_handle`). Refusals are audited and
//! logged with `security_alert`, as every key-out-of-force refusal is.
//!
//! The only uses let through are the retirement's own — the final list's signature and the
//! deactivating entry — and only while a [`RetirementPass`] runs them. A pass is made here
//! alone ([`begin`], [`resume`]: its field is private and it has no other constructor), only
//! once the marks are written and the record kept, and it admits only its own room, only in
//! the task it scopes. The marks are never removed: once the keys are destroyed (item 8)
//! they go on refusing anything that would name the room's keys again.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use crate::operations::persona::PersonaStores;
use crate::operations::room_retirement_rights::Asked;

/// Prefix of a room's retirement record in `room_groups`: `room-retired/<roomId>`.
const PREFIX: &str = "room-retired/";

fn key(room_id: &str) -> String {
    format!("{PREFIX}{room_id}")
}

/// How the room's identifier was deactivated, as answered (`Deactivation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeptDeactivation {
    /// The identifier's DID method, such as `webvh`.
    pub(crate) method: String,
    /// The deactivating `did.jsonl` line, signed once.
    pub(crate) log_entry: Option<String>,
    /// No hosting service publishes the log for this VTA.
    pub(crate) serverless: bool,
    /// The hosting service accepted the deactivation. Always false when `serverless`.
    pub(crate) published: bool,
}

/// A room's retirement record. No key, and never the request's `reason`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
///
/// Its fields are the crate's alone: a record outside it is read, never built, and no
/// record yields a [`RetirementPass`] — [`resume`] reads the record it resumes from the store.
pub struct Retirement {
    pub(crate) room_id: String,
    /// When the retirement was recorded (item 3), RFC 3339: the same on every answer.
    pub(crate) retired_at: String,
    /// The signing key as the request named it.
    pub(crate) signing_key_id: String,
    /// The signing key's record as stored: what is retired at the end.
    pub(crate) signing_key_record: String,
    /// The trust context of the signing key, if it has one: what a repeat's caller must
    /// still reach to be answered — the key itself is gone by then.
    pub(crate) key_context: Option<String>,
    /// The owner persona whose `admin` grant the deliveries present.
    pub(crate) persona: String,
    /// The verification method the final list's proof names: the one the room's own document
    /// lists the signing key under (`assertionMethod`), matched by key material when the
    /// retirement began. Absent in a record kept before it was recorded, and re-derived by
    /// [`resume`] while the key exists.
    #[serde(default)]
    pub(crate) verification_method: Option<String>,
    /// The final list, exactly as signed.
    #[serde(default)]
    pub(crate) list: Option<Value>,
    #[serde(default)]
    pub(crate) deactivation: Option<KeptDeactivation>,
    /// Every key this VTA held for the room is retired.
    #[serde(default)]
    pub(crate) keys_retired: bool,
    /// Every host the final list goes to, as the requests named them (`hosts`): kept from the
    /// moment the retirement is recorded, so the retry owner (`room_list_delivery`) carries a
    /// retirement that stopped part way on to every one of them without a repeat. Absent in
    /// a record kept before it was recorded: such a retirement is carried on only by a repeat,
    /// which names its hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) hosts: Vec<String>,
    /// The hosts whose delivery of the final list is retained
    /// (`room_revocation::OutstandingDelivery`) or settled: from then the retry owner carries
    /// it. A host in [`hosts`](Self::hosts) and not here has had no delivery the retirement can
    /// rely on, and is delivered to when the retirement is next carried on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) handed_off: Vec<String>,
    /// What the DID asked for besides being the room's owner, when a request that held it had
    /// it retired (`room_retirement_rights`). A record kept before this was recorded says
    /// nothing more was asked.
    #[serde(default, skip_serializing_if = "Asked::is_owner")]
    pub(crate) asked: Asked,
}

/// The most hosts a retirement keeps (8 a request, repeats adding more).
pub(crate) const MAX_HOSTS: usize = 64;

impl Retirement {
    /// Every step is kept: the retirement is done, and a repeat answers from the record.
    pub fn complete(&self) -> bool {
        self.list.is_some() && self.deactivation.is_some() && self.keys_retired
    }

    /// The kept hosts with no delivery retained or settled, in order.
    pub(crate) fn undelivered(&self) -> Vec<String> {
        self.hosts
            .iter()
            .filter(|h| !self.handed_off.contains(h))
            .cloned()
            .collect()
    }

    /// Whether anything is left for the retry owner to carry on: a step not kept, or a host
    /// the final list has not been handed to.
    pub(crate) fn unfinished(&self) -> bool {
        !self.complete() || !self.undelivered().is_empty()
    }

    /// Add `hosts` to the hosts kept, up to [`MAX_HOSTS`]. Whether any was added.
    pub(crate) fn add_hosts(&mut self, hosts: &[String]) -> bool {
        let mut added = false;
        for h in hosts {
            if !self.hosts.contains(h) && self.hosts.len() < MAX_HOSTS {
                self.hosts.push(h.clone());
                added = true;
            }
        }
        added
    }
}

/// The retirement record of `room_id`, if there is one.
pub async fn get(groups: &KeyspaceHandle, room_id: &str) -> Result<Option<Retirement>, AppError> {
    groups.get(key(room_id)).await
}

/// Whether `room_id` is being retired or is retired here: every other act for it is refused
/// (`rooms/owner/retire/0.1` item 3). True from the retiring marks' batch — the retirement's
/// first write — as well as from the record. A row that does not read counts as retiring —
/// the refusal fails closed.
pub async fn is_retiring(
    groups: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    room_id: &str,
) -> Result<bool, AppError> {
    Ok(groups.get_raw(key(room_id)).await?.is_some()
        || keys_ks.get_raw(did_mark(room_id)).await?.is_some())
}

/// Whether `did`'s keys are marked retiring — the retirement's first write, so true for
/// every room being retired or retired here. Read from `keys` alone, for the collector,
/// which opens no session for such an identifier. A mark that cannot be read is an error.
#[cfg_attr(
    not(any(feature = "webvh", feature = "didcomm", feature = "tsp")),
    allow(dead_code)
)]
pub(crate) async fn did_marked_retiring(
    keys_ks: &KeyspaceHandle,
    did: &str,
) -> Result<bool, AppError> {
    Ok(keys_ks.get_raw(did_mark(did)).await?.is_some())
}

/// Prefix of a retiring mark in `keys` (see the module docs), one of
/// `room_retiring:did:<room DID>`, `room_retiring:key:<key id>`,
/// `room_retiring:ns:<owner handle>` and `room_retiring:scid:<SCID>`, each →
/// `{"roomId", "contexts"}`.
pub const MARK_PREFIX: &str = "room_retiring:";

fn did_mark(did: &str) -> String {
    format!("{MARK_PREFIX}did:{did}")
}

fn key_mark(key_id: &str) -> String {
    format!("{MARK_PREFIX}key:{key_id}")
}

fn ns_mark(handle: &str) -> String {
    format!("{MARK_PREFIX}ns:{handle}")
}

fn scid_mark(scid: &str) -> String {
    format!("{MARK_PREFIX}scid:{scid}")
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Mark {
    room_id: String,
    /// The room's contexts: its signing key's and its DID's, which may differ. `None` in a
    /// mark an earlier version wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    contexts: Option<Vec<String>>,
}

/// Whether `record` is another context's than the room `mark` is of. Named for the room, it is
/// neither used by the room nor the room's to end. A record in no context is the room's, and
/// so is every one under a mark that does not say the room's contexts.
fn of_another_context(mark: &Mark, record: &crate::keys::KeyRecord) -> bool {
    match (&mark.contexts, &record.context_id) {
        (Some(rooms), Some(context)) => !rooms.contains(context),
        _ => false,
    }
}

/// The mark at `mark_key`, if there is one. One that cannot be read is an error.
async fn mark_at(keys_ks: &KeyspaceHandle, mark_key: String) -> Result<Option<Mark>, AppError> {
    let Some(raw) = keys_ks.get_raw(mark_key.clone()).await? else {
        return Ok(None);
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| AppError::Internal(format!("the retiring mark `{mark_key}`: {e}")))
}

tokio::task_local! {
    /// The room whose retirement the running task is doing, set only by
    /// [`RetirementPass::run`].
    static RETIRING_AS: String;
}

/// The capability to use a retiring room's keys for the retirement itself: the final list's
/// signature and the deactivating entry (`rooms/owner/retire/0.1` items 4 and 6). Made only
/// by [`begin`] and [`resume`], once the room's keys are marked retiring and its record kept;
/// the field is private and there is no other constructor. It admits its own room only, and
/// only for the future [`run`](Self::run) is given: never a spawned task, never another room.
pub struct RetirementPass {
    room_id: String,
}

impl RetirementPass {
    /// Run `f` with the room's retiring keys admitted to the retirement's own uses.
    pub async fn run<F: std::future::Future>(&self, f: F) -> F::Output {
        RETIRING_AS.scope(self.room_id.clone(), f).await
    }
}

/// Whether the running task holds the [`RetirementPass`] of `room_id`.
fn admitted(room_id: &str) -> bool {
    RETIRING_AS.try_with(|r| r == room_id).unwrap_or(false)
}

/// Why the mark at `mark_key` refuses a use, if one is there and the running task does not
/// hold its room's pass. A mark that does not read refuses.
async fn refusal_of(keys_ks: &KeyspaceHandle, mark_key: String, what: &str) -> Option<String> {
    let raw = match keys_ks.get_raw(mark_key).await {
        Ok(None) => return None,
        Ok(Some(raw)) => raw,
        Err(_) => {
            return Some(format!(
                "whether {what} belongs to a room being retired cannot be read; it is used for \
                 nothing while that stands"
            ));
        }
    };
    match serde_json::from_slice::<Mark>(&raw) {
        Ok(m) if admitted(&m.room_id) => None,
        Ok(m) => Some(format!(
            "{what} belongs to room `{}`, which is being retired; it is used for nothing \
             (VTI-VTA-021, VTI-KEY-125)",
            m.room_id
        )),
        Err(_) => Some(format!(
            "{what} carries a retiring mark that cannot be read; it is used for nothing"
        )),
    }
}

/// [`refusal_of`] for the key `record` is of: none where the key is another context's.
async fn key_refusal_of(
    keys_ks: &KeyspaceHandle,
    mark_key: String,
    record: Option<&crate::keys::KeyRecord>,
    what: &str,
) -> Option<String> {
    let refusal = refusal_of(keys_ks, mark_key.clone(), what).await?;
    match (record, mark_at(keys_ks, mark_key).await) {
        (Some(record), Ok(Some(mark))) if of_another_context(&mark, record) => None,
        _ => Some(refusal),
    }
}

/// Why key `key_id` is refused every use because the room it belongs to is being retired, if
/// it is: a record under a marked DID, a marked record, or one in a marked owner namespace.
/// One of another context than the room's is not the room's, unless it is itself marked.
/// Read by `key_custody::key_out_of_force`, which every door that loads a key passes.
///
/// The owner namespace is read both from the storage id (`<handle>/<name>`) and from the
/// record's own `owner_handle`, so a record stored under a bare id before owner namespaces
/// is refused as [`room_key_records`] destroys it. A record that does not read refuses.
pub(crate) async fn key_refusal(keys_ks: &KeyspaceHandle, key_id: &str) -> Option<String> {
    if !any_mark(keys_ks).await {
        return None;
    }
    let what = format!("key `{key_id}`");
    if let Some(r) = refusal_of(keys_ks, key_mark(key_id), &what).await {
        return Some(r);
    }
    let row = keys_ks.get_raw(crate::keys::store_key(key_id)).await;
    let record = match &row {
        Ok(Some(raw)) => serde_json::from_slice::<crate::keys::KeyRecord>(raw).ok(),
        _ => None,
    };
    if vta_keys::owner::is_did_url(key_id) {
        let did = key_id.split('#').next().unwrap_or_default();
        return key_refusal_of(keys_ks, did_mark(did), record.as_ref(), &what).await;
    }
    if let Some((handle, _)) = key_id.split_once('/')
        && let Some(r) = key_refusal_of(keys_ks, ns_mark(handle), record.as_ref(), &what).await
    {
        return Some(r);
    }
    if matches!(row, Ok(None)) {
        return None;
    }
    let Some(record) = record else {
        return Some(format!(
            "the record of {what} cannot be read, so whether it belongs to a room being retired \
             cannot be told; it is used for nothing while that stands"
        ));
    };
    let handle = record.owner_handle.as_deref()?;
    key_refusal_of(keys_ks, ns_mark(handle), Some(&record), &what).await
}

/// Whether any retiring mark is held at all: one bounded read (at most one row under
/// [`MARK_PREFIX`]), so the doors that load a key — every key load passes [`key_refusal`] —
/// pay the per-key mark reads only while some room is being retired or retired here. A scan
/// that fails answers yes, and the per-key reads decide, failing closed as they do.
async fn any_mark(keys_ks: &KeyspaceHandle) -> bool {
    keys_ks
        .scan_raw(vti_common::store::ScanOpts::new(MARK_PREFIX, 1))
        .await
        .map_or(true, |rows| !rows.is_empty())
}

/// Why a key of the `did:webvh` log with `scid` is refused, if the identifier is a room being
/// retired: only the retirement's own deactivation, under its pass, signs that log again.
// Read by `did_webvh::update::keys`, which a build without `webvh` compiles but never
// reaches: it holds no log, so no SCID is marked there.
#[cfg_attr(not(feature = "webvh"), allow(dead_code))]
pub(crate) async fn log_key_refusal(keys_ks: &KeyspaceHandle, scid: &str) -> Option<String> {
    if !any_mark(keys_ks).await {
        return None;
    }
    refusal_of(
        keys_ks,
        scid_mark(scid),
        &format!("the update key of the log `{scid}`"),
    )
    .await
}

/// Write the room's retiring marks in one batch (see the module docs). Idempotent for the
/// same room.
///
/// A mark already held for **another** room — the same key record, DID, owner namespace or
/// SCID — refuses the whole batch, and nothing is written: a mark is never moved from one
/// room to another, and one room's retirement never freezes what another's began. A mark
/// that does not read refuses too. The check and the write run under one process-wide lock,
/// so two retirements never both pass it.
///
/// The contexts a mark of the room already names stay in it: when a retirement is resumed, the
/// signing key's record and the DID's may be gone, and nothing else tells the room's keys from
/// another context's.
async fn mark_retiring(
    stores: &PersonaStores<'_>,
    retirement: &Retirement,
) -> Result<(), AppError> {
    let (room_id, signing_key_record) = (
        retirement.room_id.as_str(),
        retirement.signing_key_record.as_str(),
    );
    static MARKS: LazyLock<AsyncMutex<()>> = LazyLock::new(|| AsyncMutex::new(()));
    let keys_ks = stores.keys_ks;
    let _marks = MARKS.lock().await;
    let mut contexts: Vec<String> = mark_at(keys_ks, did_mark(room_id))
        .await?
        .filter(|held| held.room_id == room_id)
        .and_then(|held| held.contexts)
        .unwrap_or_default();
    contexts.extend(retirement.key_context.clone());
    let mut marks = vec![did_mark(room_id), key_mark(signing_key_record)];
    if let Some(handle) = vta_keys::owner::handle_of(keys_ks, room_id, None).await?
        && handle != vta_keys::owner::VTA_HANDLE
    {
        marks.push(ns_mark(&handle));
    }
    #[cfg(feature = "webvh")]
    if let Some(record) = crate::webvh_store::get_did(stores.webvh_ks, room_id).await? {
        marks.push(scid_mark(&record.scid));
        contexts.push(record.context_id);
    }
    contexts.sort();
    contexts.dedup();
    let mark = Mark {
        room_id: room_id.to_string(),
        contexts: Some(contexts),
    };
    let mut batch = Batch::new();
    for m in &marks {
        if let Some(raw) = keys_ks.get_raw(m.clone()).await? {
            match serde_json::from_slice::<Mark>(&raw) {
                Ok(held) if held.room_id == room_id => {}
                _ => {
                    return Err(AppError::Forbidden(format!(
                        "`{m}` is already marked for another room's retirement; room \
                         `{room_id}` cannot be marked with it"
                    )));
                }
            }
        }
        batch.insert(m.clone(), &mark)?;
    }
    keys_ks.apply_batch(batch).await?;
    keys_ks.persist().await
}

/// The verification method under which `key` — a record this VTA holds — is one of the
/// room's own signing keys, if it is one: a method under the room's DID that the room's own
/// document lists under `assertionMethod` whose public key is `key`'s, compared by key
/// material, never by id or name. The first such method in the document's order. The
/// document is the one this VTA holds without the network (a `did:webvh` from the log it
/// keeps, a `did:key` from the identifier); a room whose document it does not hold has no key
/// here. `rooms/owner/retire` item 2 refuses any other key `noSigningKey`, and [`begin`]
/// checks it again before the first write and keeps the method in the record: the final
/// list's proof names exactly it, so a host verifying the list against the room's document
/// finds the key there (a room's method need not be the template's `#key-1`).
pub(crate) async fn key_belongs_to_room(
    stores: PersonaStores<'_>,
    room_id: &str,
    key: &crate::keys::KeyRecord,
) -> Result<Option<String>, AppError> {
    use vta_signing::did_methods::{did_key_methods, signer_methods};
    let Ok(public_key) = vta_signing::PublicKey::from_did_key(&key.public_key) else {
        return Ok(None);
    };
    let methods = if room_id.starts_with("did:key:") {
        did_key_methods(room_id).unwrap_or_default()
    } else {
        match crate::operations::persona::own_document(stores, room_id).await? {
            Some(document) => signer_methods(room_id, &document),
            None => return Ok(None),
        }
    };
    let under_room = format!("{room_id}#");
    Ok(methods
        .into_iter()
        .find(|m| {
            m.id.starts_with(&under_room)
                && m.purposes.contains(&"assertionMethod")
                && m.key == public_key
        })
        .map(|m| m.id))
}

/// The method the key record `signing_key_record` is one of `room_id`'s signing keys under
/// ([`key_belongs_to_room`]), read again from the record and the room's held document: `None`
/// when the record is gone or no longer matches. Read again just before the final list is
/// signed, so it is signed only with the record the retirement began with, while that record
/// is still the room's.
pub(crate) async fn method_of_record(
    stores: PersonaStores<'_>,
    room_id: &str,
    signing_key_record: &str,
) -> Result<Option<String>, AppError> {
    let key: Option<crate::keys::KeyRecord> = stores
        .keys_ks
        .get(crate::keys::store_key(signing_key_record))
        .await?;
    match key {
        Some(k) => key_belongs_to_room(stores, room_id, &k).await,
        None => Ok(None),
    }
}

/// Close the collection session this VTA holds for `room_id`, if any, under the identifier's
/// lock, and wake the collector, which opens none for a room whose keys are marked retiring
/// (`collector::may_open`). Called by [`begin`] and [`resume`] the moment the marks are
/// written, before anything else can fail, so no held session outlives them. Idempotent.
pub(crate) async fn stop_collection(
    collection: &crate::operations::collection::CollectionControl,
    room_id: &str,
) {
    {
        let _guard = collection.lock_identifier(room_id).await;
        collection.stop(room_id).await;
    }
    collection.kick();
}

/// Write the room's marks ([`mark_retiring`]) and stop collection for the room as soon as
/// they may be written — on success, and on a failure after which a mark of the room is (or
/// cannot be read not to be) held: a batch applied whose persist failed still refuses.
async fn mark_and_stop(
    stores: &PersonaStores<'_>,
    collection: &crate::operations::collection::CollectionControl,
    retirement: &Retirement,
) -> Result<(), AppError> {
    let room_id = retirement.room_id.as_str();
    let marked = mark_retiring(stores, retirement).await;
    if marked.is_ok()
        || did_marked_retiring(stores.keys_ks, room_id)
            .await
            .unwrap_or(true)
    {
        stop_collection(collection, room_id).await;
    }
    marked
}

/// Begin `record`'s retirement (item 3): the room's keys marked retiring — the first write —
/// collection for the room stopped at once, then the record kept, naming the verification
/// method the final list is signed under (`record.verification_method`, set here from
/// [`key_belongs_to_room`]). Returns the pass the retirement's own signatures run under.
///
/// Refused, with nothing written, when a retirement of the room is already recorded (that one
/// is [`resume`]d, never begun again), when the signing key's record is not one of the room's
/// own signing keys ([`key_belongs_to_room`]), and when a mark is held for another room.
/// Crate-private, as [`resume`] is: nothing outside the crate obtains a pass.
pub(crate) async fn begin(
    groups: &KeyspaceHandle,
    stores: PersonaStores<'_>,
    collection: &crate::operations::collection::CollectionControl,
    record: &mut Retirement,
) -> Result<RetirementPass, AppError> {
    if groups.get_raw(key(&record.room_id)).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "a retirement of room `{}` is already recorded; it is resumed, never begun again",
            record.room_id
        )));
    }
    let Some(method) =
        method_of_record(stores, &record.room_id, &record.signing_key_record).await?
    else {
        return Err(AppError::Forbidden(format!(
            "key `{}` is not a signing key of room `{}`'s own document",
            record.signing_key_record, record.room_id
        )));
    };
    record.verification_method = Some(method);
    mark_and_stop(&stores, collection, record).await?;
    keep(groups, record).await?;
    Ok(RetirementPass {
        room_id: record.room_id.clone(),
    })
}

/// Resume the retirement of `room_id` this VTA has recorded: the record read from the store —
/// never one a caller built — its marks written again (idempotent), collection for the room
/// stopped again, and its pass. `None` when no retirement of the room is recorded.
///
/// A record kept before the record named its verification method, whose final list is not
/// yet signed, has the method re-derived from the signing key's record and the room's held
/// document while the key is still there ([`key_belongs_to_room`]) and kept, so this and every
/// later resume sign under the same one. One whose key no longer matches is left without
/// it: the final list is then refused, never signed under a method the room does not list.
pub(crate) async fn resume(
    groups: &KeyspaceHandle,
    stores: PersonaStores<'_>,
    collection: &crate::operations::collection::CollectionControl,
    room_id: &str,
) -> Result<Option<(Retirement, RetirementPass)>, AppError> {
    let Some(mut record) = get(groups, room_id).await? else {
        return Ok(None);
    };
    mark_and_stop(&stores, collection, &record).await?;
    if record.list.is_none() && record.verification_method.is_none() {
        record.verification_method =
            method_of_record(stores, &record.room_id, &record.signing_key_record).await?;
        if record.verification_method.is_some() {
            keep(groups, &record).await?;
        }
    }
    let pass = RetirementPass {
        room_id: record.room_id.clone(),
    };
    Ok(Some((record, pass)))
}

/// Keep `record` durably, replacing the one held.
pub(crate) async fn keep(groups: &KeyspaceHandle, record: &Retirement) -> Result<(), AppError> {
    groups.insert(key(&record.room_id), record).await?;
    groups.persist().await
}

/// Every retirement whose deactivation a hosting service has not yet accepted: what the
/// retry owner (`trust_tasks::room_list_delivery`) publishes again. A row that does not read
/// is skipped and kept.
pub async fn unpublished(groups: &KeyspaceHandle) -> Result<Vec<Retirement>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in groups.prefix_iter_raw(PREFIX).await? {
        if let Ok(r) = serde_json::from_slice::<Retirement>(&raw)
            && r.deactivation
                .as_ref()
                .is_some_and(|d| !d.serverless && !d.published)
        {
            out.push(r);
        }
    }
    Ok(out)
}

/// Every retirement with anything left to carry on ([`Retirement::unfinished`]): what the
/// retry owner (`trust_tasks::room_list_delivery`) resumes, at boot and on each sweep, so a
/// retirement that stopped part way never waits for a repeat. A row that does not read is
/// skipped and kept.
pub async fn unfinished(groups: &KeyspaceHandle) -> Result<Vec<Retirement>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in groups.prefix_iter_raw(PREFIX).await? {
        if let Ok(r) = serde_json::from_slice::<Retirement>(&raw)
            && r.unfinished()
        {
            out.push(r);
        }
    }
    Ok(out)
}

/// Record that the hosting service accepted `room_id`'s deactivation.
pub async fn mark_published(groups: &KeyspaceHandle, room_id: &str) -> Result<(), AppError> {
    if let Some(mut r) = get(groups, room_id).await?
        && let Some(d) = r.deactivation.as_mut()
        && !d.published
    {
        d.published = true;
        keep(groups, &r).await?;
    }
    Ok(())
}

/// The lock one retirement of `room_id` runs under in this process, so two requests — or a
/// request and the retry owner resuming it — never interleave their steps.
pub async fn lock(room_id: &str) -> OwnedMutexGuard<()> {
    lock_of(room_id).lock_owned().await
}

/// [`lock`], if no one holds it: the retry owner skips a room a request is retiring this
/// pass rather than stall every other room's sweep behind it.
pub fn try_lock(room_id: &str) -> Option<OwnedMutexGuard<()>> {
    lock_of(room_id).try_lock_owned().ok()
}

fn lock_of(room_id: &str) -> Arc<AsyncMutex<()>> {
    static LOCKS: LazyLock<Mutex<HashMap<String, Weak<AsyncMutex<()>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut locks = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
    match locks.get(room_id).and_then(Weak::upgrade) {
        Some(l) => l,
        None => {
            if locks.len() >= 1024 {
                locks.retain(|_, w| w.strong_count() > 0);
            }
            let l = Arc::new(AsyncMutex::new(()));
            locks.insert(room_id.to_string(), Arc::downgrade(&l));
            l
        }
    }
}

/// Retire every key this VTA holds for the room (`rooms/owner/retire/0.1` item 8): the
/// signing key named, every key record under the room's DID (`<room DID>#…`, whatever its
/// name or number — verification-method, pre-rotation, ML-KEM or any other) and every key in
/// the room DID's owner namespace, but those of another context, each leaving the tombstone
/// [`key_custody::delete_key_record`](crate::operations::key_custody::delete_key_record)
/// writes; and — for a `did:webvh` it holds — the derivation path of every key that ever
/// authorized its log. Found by reading every key record, never by name pattern or count.
/// Called only after the final list and the deactivation are kept, so nothing needs a key
/// again; a key a seed derives is destroyed by refusing ever to derive it again
/// (VTI-KEY-125), an internal or imported one with its stored secret. The identifier's record and log stay: withdrawing them is an
/// administrator's act (VTI-VTA-021). Idempotent.
///
/// Takes the persona stores, whose `did:webvh` logs exist only in a build with `webvh`: a
/// build without it holds no log, and the handler refuses such a room `notDeactivatable`
/// before anything is written.
pub(crate) async fn retire_keys(
    stores: PersonaStores<'_>,
    secrets: crate::operations::keys::KeySecrets<'_>,
    audit: &vta_audit::SharedAuditSink,
    actor: &str,
    room_id: &str,
    signing_key_record: &str,
) -> Result<(), AppError> {
    use crate::operations::keys::delete_key_with_secret;
    let keys_ks = stores.keys_ks;
    for key_id in room_key_records(keys_ks, room_id, signing_key_record).await? {
        delete_key_with_secret(keys_ks, secrets, audit, actor, &key_id, "trust-task").await?;
    }
    #[cfg(feature = "webvh")]
    if let Some(record) = crate::webvh_store::get_did(stores.webvh_ks, room_id).await? {
        use crate::operations::did_webvh::webvh_keys;
        for handle in webvh_keys::all_handles(keys_ks, &record.scid).await? {
            crate::operations::key_custody::retire_derivation_path(
                keys_ks,
                &handle.derivation_path,
                &format!("{room_id} ({})", handle.label),
                &handle.public_key,
                key_type_of(&handle.public_key).as_ref(),
            )
            .await?;
        }
        webvh_keys::supersede_all(keys_ks, &record.scid).await?;
    }
    Ok(())
}

/// The key type a multibase public key's multicodec names, where it is one this VTA mints.
#[cfg(feature = "webvh")]
fn key_type_of(public_key: &str) -> Option<vta_sdk::keys::KeyType> {
    use vta_sdk::keys::KeyType;
    let m = crate::operations::dids::role_keys::material(public_key)?;
    match m.get(..2)? {
        [0xed, 0x01] => Some(KeyType::Ed25519),
        [0xec, 0x01] => Some(KeyType::X25519),
        [0x80, 0x24] => Some(KeyType::P256),
        _ => None,
    }
}

/// The storage id of every key record the room owns: the signing key's record, every record
/// under `<room DID>#`, and every record in the room DID's owner namespace. Read from the
/// whole of `key:`, with no cap and no assumption about names. A record that does not read is
/// taken by its storage id alone. One of another context than the room's is that context's,
/// as when a DID is deleted: it is left out. Refused where the room's mark, which names its
/// contexts, cannot be read: what is destroyed does not come back.
pub(crate) async fn room_key_records(
    keys_ks: &KeyspaceHandle,
    room_id: &str,
    signing_key_record: &str,
) -> Result<Vec<String>, AppError> {
    let did_prefix = format!("{room_id}#");
    let namespace = vta_keys::owner::handle_of(keys_ks, room_id, None)
        .await?
        .filter(|h| h != vta_keys::owner::VTA_HANDLE);
    let mark = mark_at(keys_ks, did_mark(room_id))
        .await?
        .ok_or_else(|| AppError::Internal(format!("room `{room_id}` carries no retiring mark")))?;
    let mut out = vec![signing_key_record.to_string()];
    for (raw_key, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Some(id) = std::str::from_utf8(&raw_key)
            .ok()
            .and_then(|k| k.strip_prefix("key:"))
        else {
            continue;
        };
        let record = serde_json::from_slice::<crate::keys::KeyRecord>(&value).ok();
        let in_namespace = namespace.as_deref().is_some_and(|ns| {
            id.strip_prefix(ns)
                .is_some_and(|rest| rest.starts_with('/'))
                || record
                    .as_ref()
                    .is_some_and(|r| r.owner_handle.as_deref() == Some(ns))
        });
        if !(id.starts_with(&did_prefix) || in_namespace) || out.iter().any(|o| o == id) {
            continue;
        }
        if let Some(record) = &record
            && of_another_context(&mark, record)
        {
            tracing::info!(
                room = %room_id, key_id = %id,
                kept_in = record.context_id.as_deref().unwrap_or("-"),
                "a key named for a retired room is another context's; it is kept"
            );
            continue;
        }
        out.push(id.to_string());
    }
    Ok(out)
}

/// End everything this VTA does for `room_id` on its principal's behalf
/// (`rooms/owner/retire/0.1` item 7): every watch armed on the room (its address's
/// connection closes on the watch supervisor's next pass, which this wakes), and every
/// persona's group state for it — with it the read markers, labels, pending advances and key
/// packages `room_groups::forget` takes. Collection for the room's identifier is stopped by
/// the caller, which holds the collection control. Idempotent.
pub async fn stop_acting(
    groups: &KeyspaceHandle,
    watches: &crate::operations::room_key_watch::RoomKeyWatches,
    room_id: &str,
) -> Result<(), AppError> {
    {
        let _guard = watches.lock().await;
        for w in watches.all().await? {
            if w.room_id == room_id {
                watches.forget(&w.key()).await?;
            }
        }
    }
    for member in crate::operations::room_groups::holders(groups, room_id).await? {
        crate::operations::room_groups::forget(groups, &member).await?;
    }
    Ok(())
}
