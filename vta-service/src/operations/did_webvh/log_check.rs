//! The `did:webvh` logs this VTA has stored, held to what a resolver would
//! accept from their hosts.
//!
//! A log is written here by this VTA itself, or imported once it verifies. One
//! stored by an earlier version may never have been verified, so at start every
//! stored log is verified again, and what an operator should see is reported in
//! the log and by `vta did-mgmt dids check-logs` ([`Problem`]). What says a log
//! is not the DID's ([`Problem::is_failure`]) is also in the audit trail; the
//! rest is something to look at.
//!
//! # What the resolver is given
//!
//! A log that verifies was the DID's once. It need not be now: one cut back to
//! an earlier entry verifies too, and may list a key revoked since. Only the
//! DID's host can say which is current. So at start the resolver is given a
//! stored document only where every key in it is one this VTA itself generated,
//! still keeps and has not revoked ([`Held`]).
//!
//! That alone does not make it the DID's. The DID must also have begun in the
//! context its record is in ([`began_in_its_context`]), and no key of another
//! context may have authorized its log ([`LogKeys`]). Both are security limits:
//! a log stored by an earlier version was not held to them.
//!
//! **A log this VTA wrote** is given also with a key of another's making in it,
//! an enrolled passkey or an imported key, as long as it has the version its
//! host last confirmed and lists no key this VTA revoked. It is one whose next
//! entry only keys generated for this DID in its record's context can authorize,
//! and which has every version such a key was made for ([`written_here`]):
//! nobody else could have added to it, and it was not cut back. **This VTA's own
//! DID** is held to the last two whoever wrote its log, as long as its record is
//! in the VTA's own context and no key of another authorized the log.
//!
//! Every other DID resolves from its host, as a DID not kept here does. So does
//! one that nothing here can place, and the log says that it does.
//!
//! **This VTA's own DID** is given its document even where the log does not
//! verify or is refused by the above, if each key in it is this VTA's own for this DID: generated here,
//! kept in the VTA's own context under this DID's name, and not revoked
//! ([`Held::are_its_own`]). A key of any other context could be its
//! administrator's. Such a document speaks for no other key, and without it a
//! VTA whose host it cannot reach would not resolve itself. The VTA starts
//! either way: refusing to would leave an operator, and an enclave above all,
//! with no way in to repair it. The report says how to ([`own_did_advice`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::Value;
use std::time::SystemTime;
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus};
use vta_sdk::webvh::WebvhDidRecord;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::update::{ValidatedLog, normalized, validated_from_jsonl};
use super::webvh_keys::WebvhKeyHandle;
use crate::contexts::ContextRecord;
use crate::operations::standing_documents::{OWN_IDENTITY_CONTEXT, canonical};
use crate::webvh_store;
use vta_keys::custody::lies_in_base;

/// The audit action of a stored log that fails the check.
pub const LOG_CHECK_ACTION: &str = "did.log-check";

/// The audit action of a stored log put back by an operator.
pub const LOG_RESTORED_ACTION: &str = "did.log-restored";

/// What the check has to say of a stored `did:webvh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The log does not verify, or is another DID's.
    Unverified(String),
    /// The log lacks the version last confirmed at the DID's host.
    BehindPublished { published: String },
    /// Every entry verifies, and the witness proofs it asks for are not kept.
    WitnessesUnchecked,
    /// It was authorized with a key of another context than its record's.
    AuthorizedElsewhere { keys_in: BTreeSet<String> },
    /// It has a key recorded that lies under no context's base.
    KeysUnplaced,
    /// Keys named for the DID are kept in other contexts than its record's.
    KeysElsewhere { keys_in: BTreeSet<String> },
    /// It lists, or listed, a key kept in other contexts, and none of its own
    /// keeps it.
    ListsKeysElsewhere { keys_in: BTreeSet<String> },
}

impl Problem {
    /// Whether it says the stored log is not the DID's as this VTA last had it.
    /// The rest has ordinary causes, and is there to be looked at.
    #[must_use]
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Unverified(_) | Self::BehindPublished { .. } | Self::AuthorizedElsewhere { .. }
        )
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unverified(why) => write!(f, "its stored log does not verify: {why}"),
            Self::BehindPublished { published } => write!(
                f,
                "its stored log does not have version {published}, which its host confirmed"
            ),
            Self::WitnessesUnchecked => f.write_str(
                "its log verifies; the witness proofs it asks for aren't stored, so not checked",
            ),
            Self::AuthorizedElsewhere { keys_in } => write!(
                f,
                "its stored log was signed with a key of another context than its record's: {}. \
                 An earlier version did not refuse such an entry. The log is not used or given \
                 out, and the DID cannot be updated. Compare \
                 the log with the one the DID's host publishes. Where the DID belongs to the \
                 context that keeps its keys, put its record there, with the published log: \
                 `vta did-mgmt dids restore-log --context`",
                keys_in.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
            Self::KeysUnplaced => f.write_str(
                "a key that signed its log lies under no context's keys: its context was deleted, \
                 or a version made it that kept keys elsewhere. Its log is not used at a start \
                 unless this is the VTA's own DID; the DID resolves from its host",
            ),
            Self::KeysElsewhere { keys_in } => write!(
                f,
                "its record is in another context than its keys, which are in {}. This is usual \
                 where the keys were made in, or moved to, another context on purpose. To tell: \
                 an import has a `did.create` row in the audit log (`source=didLog`), and one by \
                 an earlier version only the line `did:webvh created (final mode)` in the \
                 service's log. Check that whoever made it, and the context, are the ones you \
                 expect, and so with the DID's `did.update:` and `did.webvh.rotate_keys` rows",
                keys_in.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
            Self::ListsKeysElsewhere { keys_in } => write!(
                f,
                "it lists, or once listed, a key kept in {}, and no context of the DID keeps \
                 that key. This is usual where a DID was given another context's key on purpose. \
                 If the DID has an access-control entry that does not reach that context, the \
                 key can be released there to whoever may export it: if the key was made for the \
                 DID, and was renamed or moved since, revoke it",
                keys_in.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

/// A stored `did:webvh` the check has something to say of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub did: String,
    /// The context its record is in; `None` where the log has no record.
    pub context_id: Option<String>,
    pub problems: Vec<Problem>,
}

impl Finding {
    /// Whether any problem of it [is a failure](Problem::is_failure).
    #[must_use]
    pub fn failed(&self) -> bool {
        self.problems.iter().any(Problem::is_failure)
    }
}

/// Every stored `did:webvh` the check has something to say of, by DID.
pub async fn check_stored_logs(
    webvh_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
) -> Result<Vec<Finding>, AppError> {
    let records: BTreeMap<String, String> = webvh_store::list_dids(webvh_ks)
        .await?
        .into_iter()
        .map(|r| (r.did, r.context_id))
        .collect();
    let keys_in = contexts_of_keys(keys_ks).await?;
    let listed_from =
        crate::operations::subject_authority::keys_listed_from_elsewhere(webvh_ks, keys_ks).await?;
    let mut dids: BTreeSet<String> = super::log_authority::logged_dids(webvh_ks)
        .await?
        .into_iter()
        .collect();
    dids.extend(records.keys().cloned());

    let mut findings = Vec::new();
    for did in dids {
        let mut problems = Vec::new();
        let mut entries = Entries::default();
        if let Some(log) = webvh_store::get_did_log(webvh_ks, &did).await? {
            entries = Entries::of(&log);
            match verify(&did, &log) {
                Err(why) => problems.push(Problem::Unverified(why)),
                Ok(verified) => {
                    if let Some(published) =
                        webvh_store::get_published_version(webvh_ks, &did).await?
                        && !verified.entries.versions.contains(&published)
                    {
                        problems.push(Problem::BehindPublished { published });
                    }
                    if !verified.witnesses_checked {
                        problems.push(Problem::WitnessesUnchecked);
                    }
                }
            }
        }
        let context_id = records.get(&did).cloned();
        let mut elsewhere = false;
        if let Some(context) = &context_id {
            let keys = LogKeys::load(keys_ks, contexts_ks, &did, context, &entries).await?;
            if keys.unplaced {
                problems.push(Problem::KeysUnplaced);
            }
            if !keys.elsewhere.is_empty() {
                elsewhere = true;
                problems.push(Problem::AuthorizedElsewhere {
                    keys_in: keys.elsewhere,
                });
            }
        }
        if !elsewhere && let (Some(context), Some(keys_in)) = (&context_id, keys_in.get(&did)) {
            let elsewhere: BTreeSet<String> =
                keys_in.iter().filter(|c| *c != context).cloned().collect();
            if !elsewhere.is_empty() {
                problems.push(Problem::KeysElsewhere { keys_in: elsewhere });
            }
        }
        if let Some(keys_in) = listed_from.get(&vta_support::ties::identity(&did)) {
            let keys_in = keys_in.clone();
            problems.push(Problem::ListsKeysElsewhere { keys_in });
        }
        if !problems.is_empty() {
            findings.push(Finding {
                did,
                context_id,
                problems,
            });
        }
    }
    Ok(findings)
}

/// The contexts that keep keys named for each `did:webvh`.
async fn contexts_of_keys(
    keys_ks: &KeyspaceHandle,
) -> Result<BTreeMap<String, BTreeSet<String>>, AppError> {
    let mut keys_in: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for record in key_records(keys_ks).await? {
        if let (Some((did, _)), Some(context)) = (record.key_id.split_once('#'), record.context_id)
            && did.starts_with("did:webvh:")
        {
            keys_in.entry(did.to_string()).or_default().insert(context);
        }
    }
    Ok(keys_in)
}

/// A stored log whose entries verify as a DID's.
#[derive(Debug)]
pub(crate) struct Verified {
    entries: Entries,
    /// The document of its last entry.
    document: Value,
    /// What may authorize its next entry.
    next: NextBy,
    /// The log as this VTA would write it.
    normalized: String,
    /// `false` where it asks for witness proofs, which are not stored.
    witnesses_checked: bool,
}

/// The keys that may authorize a log's next entry.
#[derive(Debug)]
enum NextBy {
    Keys(BTreeSet<String>),
    /// Under pre-rotation, the hashes the last entry commits to.
    Hashes(BTreeSet<String>),
}

/// Which contexts the keys that authorize a DID's log are of.
///
/// Such a key is made at a path under the base of the context it is made in,
/// and no caller chooses the path ([`lies_in_base`], the rule an update is
/// signed by). What the DID's record says is no evidence of it: an
/// import writes the record, and a caller can change much of it since.
struct LogKeys {
    /// The recorded keys of the context asked for, of whatever version.
    mine: Vec<WebvhKeyHandle>,
    /// The other contexts that have a key of one of its versions. A log with one
    /// was authorized, once at least, with a key of a context its record is not
    /// in.
    elsewhere: BTreeSet<String>,
    /// Whether it has a key that lies under no context's base.
    unplaced: bool,
}

impl LogKeys {
    /// The recorded keys of `did`'s log, of these `entries`, as seen from
    /// `context`.
    async fn load(
        keys_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
        did: &str,
        context: &str,
        entries: &Entries,
    ) -> Result<Self, AppError> {
        let handles = match super::did_webvh_scid(did) {
            Some(scid) => super::webvh_keys::all_handles(keys_ks, scid).await?,
            None => Vec::new(),
        };
        // A backup of an old format has the records of keys alone.
        let first = entries.versions.first();
        let records = match handles.iter().any(|h| Some(&h.version_id) == first) {
            true => Vec::new(),
            false => key_records(keys_ks)
                .await?
                .into_iter()
                .filter(|k| {
                    k.origin == KeyOrigin::Derived && entries.first_keys.contains(&k.public_key)
                })
                .collect(),
        };
        let mut out = Self {
            mine: Vec::new(),
            elsewhere: BTreeSet::new(),
            unplaced: false,
        };
        if handles.is_empty() && records.is_empty() {
            return Ok(out);
        }
        let contexts = crate::contexts::list_contexts(contexts_ks).await?;
        for handle in handles {
            // A key of a version the log does not have is not what signed it.
            let of_the_log = entries.versions.contains(&handle.version_id);
            let its_own =
                |c: &ContextRecord| c.id == context && is_under(c, &handle.derivation_path);
            if !of_the_log && !contexts.iter().any(its_own) {
                continue;
            }
            if out.place(&contexts, context, &handle.derivation_path) {
                out.mine.push(handle);
            }
        }
        for record in records {
            out.place(&contexts, context, &record.derivation_path);
        }
        Ok(out)
    }

    /// Whether the key at `path` is of `context`; if not, note whose it is.
    fn place(&mut self, contexts: &[ContextRecord], context: &str, path: &str) -> bool {
        let over: Vec<_> = contexts.iter().filter(|c| is_under(c, path)).collect();
        if over.iter().any(|c| c.id == context) {
            return true;
        }
        // One context's base may be inside another's: the innermost is meant.
        let depth = |c: &ContextRecord| c.base_path.split('/').count();
        match over.iter().map(|c| depth(c)).max() {
            Some(deepest) => self.elsewhere.extend(
                over.iter()
                    .filter(|c| depth(c) == deepest)
                    .map(|c| c.id.clone()),
            ),
            None => self.unplaced = true,
        }
        false
    }
}

fn is_under(context: &ContextRecord, path: &str) -> bool {
    lies_in_base(&context.base_path, path).unwrap_or(false)
}

/// What a log says of its versions and of the keys that began it.
#[derive(Debug, Default)]
struct Entries {
    /// Its version ids, first to last.
    versions: Vec<String>,
    /// The keys that authorized its first entry.
    first_keys: BTreeSet<String>,
}

impl Entries {
    /// Read from the text of a log, which may not verify.
    fn of(log: &str) -> Self {
        let mut out = Self::default();
        for line in log.lines().filter(|line| !line.trim().is_empty()) {
            let Ok(entry) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if out.versions.is_empty()
                && let Some(keys) = entry
                    .pointer("/parameters/updateKeys")
                    .and_then(Value::as_array)
            {
                let keys = keys.iter().filter_map(Value::as_str);
                out.first_keys = keys.map(str::to_string).collect();
            }
            if let Some(version) = entry.get("versionId").and_then(Value::as_str) {
                out.versions.push(version.to_string());
            }
        }
        out
    }
}

/// Whether the stored log of `did` was authorized with a key of a context its
/// record is not in ([`Problem::AuthorizedElsewhere`]). Such a log is never given
/// out. This is a security limit: a log is its DID's only with the keys of the
/// DID's own context.
pub(crate) async fn authorized_elsewhere(
    webvh_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    did: &str,
    log: &str,
) -> Result<bool, AppError> {
    let Some(record) = webvh_store::get_did(webvh_ks, did).await? else {
        return Ok(false);
    };
    let entries = Entries::of(log);
    let keys = LogKeys::load(keys_ks, contexts_ks, did, &record.context_id, &entries).await?;
    Ok(!keys.elsewhere.is_empty())
}

/// The stored log of `did` as it is given to whoever asks for it: one that
/// verifies and that no key of another context authorized.
pub(crate) async fn log_to_serve(
    webvh_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    did: &str,
) -> Result<Option<String>, AppError> {
    let Some(log) = webvh_store::get_did_log(webvh_ks, did).await? else {
        return Ok(None);
    };
    if !verifies(did, &log)
        || authorized_elsewhere(webvh_ks, keys_ks, contexts_ks, did, &log).await?
    {
        return Ok(None);
    }
    Ok(Some(log))
}

/// Whether the DID of `log` began in the context of `record`: every key that
/// authorized its first entry was generated here in that context, and with
/// `since`, no earlier than then.
async fn began_in_its_context(
    kept: &Kept<'_>,
    record: &WebvhDidRecord,
    keys: &LogKeys,
    log: &Verified,
    since: Option<SystemTime>,
) -> Result<bool, AppError> {
    let in_time = |at: SystemTime| since.is_none_or(|since| since <= at);
    let mut known: BTreeSet<String> = keys
        .mine
        .iter()
        .filter(|h| log.entries.versions.first() == Some(&h.version_id) && in_time(h.created_at))
        .map(|h| h.public_key.clone())
        .collect();
    if !log.entries.first_keys.is_subset(&known)
        && let Some(context) =
            crate::contexts::get_context(kept.contexts_ks, &record.context_id).await?
    {
        // A version before the keys of a log were recorded kept only the
        // record of the key. Its name is no evidence: a caller can give it.
        known.extend(
            key_records(kept.keys_ks)
                .await?
                .into_iter()
                .filter(|k| {
                    k.origin == KeyOrigin::Derived
                        && k.context_id.as_deref() == Some(context.id.as_str())
                        && in_time(k.created_at)
                        && lies_in_base(&context.base_path, &k.derivation_path).unwrap_or(false)
                })
                .map(|k| k.public_key),
        );
    }
    Ok(!log.entries.first_keys.is_empty() && log.entries.first_keys.is_subset(&known))
}

/// Whether this VTA wrote `log`, of `record`'s DID: the DID began with this
/// record, only keys generated for it in the record's context may authorize the
/// next entry, and the log has every version a key of the DID was recorded for,
/// so none was cut off it. A log brought in with an import, of a DID made here
/// before, is not one.
async fn written_here(
    webvh_ks: &KeyspaceHandle,
    kept: &Kept<'_>,
    record: &WebvhDidRecord,
    keys: &LogKeys,
    log: &Verified,
) -> Result<bool, AppError> {
    // A create takes its record's time first and then makes the key of the
    // log's first entry. An import of a DID made here comes after that key,
    // which shows also the ones made before imports were recorded.
    if webvh_store::is_imported(webvh_ks, &record.did).await?
        || !began_in_its_context(kept, record, keys, log, Some(record.created_at)).await?
        || keys
            .mine
            .iter()
            .any(|h| !log.entries.versions.contains(&h.version_id))
    {
        return Ok(false);
    }
    let its_own = |key: &str| {
        kept.held
            .is_its_own(&record.did, key, Some(record.context_id.as_str()))
    };
    Ok(match &log.next {
        NextBy::Keys(next) => {
            !next.is_empty()
                && next
                    .iter()
                    .all(|key| keys.mine.iter().any(|h| h.public_key == *key) || its_own(key))
        }
        NextBy::Hashes(hashes) => hashes.iter().all(|hash| {
            keys.mine.iter().any(|h| h.hash == *hash)
                || kept.held.named.keys().any(|key| {
                    its_own(key) && Secret::base58_hash_string(key).is_ok_and(|h| h == *hash)
                })
        }),
    })
}

/// Verify `log` as `did`'s.
pub(crate) fn verify(did: &str, log: &str) -> Result<Verified, String> {
    use didwebvh_rs::log_entry::LogEntryMethods;
    let (state, witnesses_checked) = match validated_from_jsonl(log).map_err(|e| e.to_string())? {
        ValidatedLog::Whole(state) => (state, true),
        ValidatedLog::WitnessesUnchecked { state, .. } => (state, false),
    };
    let head = state.log_entries().last().ok_or("it has no entry")?;
    let scid = head.validated_parameters.scid.as_ref();
    if super::did_webvh_scid(did).is_none_or(|own| Some(own) != scid.map(|s| s.as_str())) {
        return Err("it is the log of another DID".into());
    }
    let document = head
        .log_entry
        .get_did_document()
        .map_err(|e| e.to_string())?;
    if document.get("id").and_then(Value::as_str) != Some(did) {
        return Err("its document is not of this DID".into());
    }
    let set = |of: Option<&std::sync::Arc<Vec<_>>>| -> BTreeSet<String> {
        of.into_iter()
            .flat_map(|of| of.iter())
            .map(ToString::to_string)
            .collect()
    };
    let hashes = set(head.validated_parameters.next_key_hashes.as_ref());
    let first = state.log_entries().first();
    Ok(Verified {
        entries: Entries {
            versions: state
                .log_entries()
                .iter()
                .map(|e| e.get_version_id().to_string())
                .collect(),
            first_keys: set(first.and_then(|e| e.validated_parameters.update_keys.as_ref())),
        },
        next: match hashes.is_empty() {
            true => NextBy::Keys(set(head.validated_parameters.update_keys.as_ref())),
            false => NextBy::Hashes(hashes),
        },
        normalized: normalized(&state).map_err(|e| e.to_string())?,
        document,
        witnesses_checked,
    })
}

/// Whether `log` is one of `did` that verifies, for what serves it or reads the
/// document from it. A log that does is remembered by its content, so one that
/// is asked for again is not verified again.
pub(crate) fn verifies(did: &str, log: &str) -> bool {
    if verified_before().contains(&content(did, log)) {
        return true;
    }
    match verify(did, log) {
        Ok(_) => {
            remember_verified(did, log);
            true
        }
        Err(why) => {
            tracing::warn!(did, error = %why, "a stored DID log does not verify; it is not used");
            false
        }
    }
}

/// The logs [`verifies`] remembers, by [`content`].
fn verified_before() -> std::sync::MutexGuard<'static, BTreeSet<[u8; 32]>> {
    static VERIFIED: std::sync::Mutex<BTreeSet<[u8; 32]>> = std::sync::Mutex::new(BTreeSet::new());
    VERIFIED.lock().unwrap_or_else(|e| e.into_inner())
}

fn content(did: &str, log: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update((did.len() as u64).to_be_bytes())
        .chain_update(did)
        .chain_update(log)
        .finalize()
        .into()
}

fn remember_verified(did: &str, log: &str) {
    const REMEMBERED: usize = 4096;
    let mut verified = verified_before();
    if verified.len() >= REMEMBERED {
        verified.clear();
    }
    verified.insert(content(did, log));
}

/// Store a log a test wrote by hand, as one that verifies.
#[cfg(test)]
pub(crate) async fn store_as_verified(
    webvh_ks: &KeyspaceHandle,
    did: &str,
    log: &str,
) -> Result<(), AppError> {
    remember_verified(did, log);
    webvh_store::store_did_log(webvh_ks, did, log).await
}

/// The document of `did` in its stored `log`, where the log verifies. Of this
/// VTA's own DID also where every key in it is its own (module docs).
pub(crate) async fn document_in(
    keys_ks: &KeyspaceHandle,
    did: &str,
    log: &str,
) -> Result<Option<Value>, AppError> {
    let verified = verifies(did, log);
    let document = match crate::operations::protocol::document::current_document_from_log(log) {
        Ok(document) => document,
        Err(_) if !verified => return Ok(None),
        Err(e) => {
            return Err(AppError::Internal(format!(
                "read the current document of {did}: {e}"
            )));
        }
    };
    Ok((verified || Held::load(keys_ks).await?.are_its_own(did, &document)).then_some(document))
}

/// Every readable key record. One that is not is the key store's to report.
async fn key_records(keys_ks: &KeyspaceHandle) -> Result<Vec<KeyRecord>, AppError> {
    Ok(keys_ks
        .prefix_iter_raw(crate::keys::store_key(""))
        .await?
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice(raw).ok())
        .collect())
}

/// Where a key stands with this VTA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Generated here and kept, not revoked.
    Held,
    /// Kept here and revoked.
    Revoked,
    /// Not kept here, or brought in from elsewhere, where it may be used, or
    /// have been revoked, unknown to this VTA.
    Foreign,
}

/// The keys this VTA keeps, by public key. Not by name: a name can be given to
/// a key. A key with several records stands as the best of them, since a
/// rotation leaves a revoked record of the key it put in place; a key brought
/// in again after it was revoked is still revoked.
#[derive(Debug, Default)]
pub(crate) struct Held {
    by_key: HashMap<String, Standing>,
    /// For each key that stands as [`Standing::Held`], the DIDs its records are
    /// named for, each in one spelling and with the record's context.
    named: HashMap<String, BTreeSet<(String, Option<String>)>>,
}

impl Held {
    pub(crate) async fn load(keys_ks: &KeyspaceHandle) -> Result<Self, AppError> {
        let mut by_key: HashMap<String, Standing> = HashMap::new();
        let mut named: HashMap<String, BTreeSet<_>> = HashMap::new();
        for record in key_records(keys_ks).await? {
            let standing = match (record.status, record.origin) {
                (KeyStatus::Active, KeyOrigin::Imported) => Standing::Foreign,
                (KeyStatus::Active, _) => Standing::Held,
                _ => Standing::Revoked,
            };
            if standing == Standing::Held
                && let Some((did, _)) = record.key_id.split_once('#')
            {
                named
                    .entry(record.public_key.clone())
                    .or_default()
                    .insert((canonical(did), record.context_id));
            }
            by_key
                .entry(record.public_key)
                .and_modify(|s| {
                    if standing == Standing::Held || *s == Standing::Foreign {
                        *s = standing;
                    }
                })
                .or_insert(standing);
        }
        Ok(Self { by_key, named })
    }

    /// Whether `public_key` was generated here for `did`, is kept under its name
    /// and, with `context`, in that context.
    fn is_its_own(&self, did: &str, public_key: &str, context: Option<&str>) -> bool {
        let did = canonical(did);
        self.named.get(public_key).is_some_and(|records| {
            records.iter().any(|(named, kept_in)| {
                *named == did && (context.is_none() || kept_in.as_deref() == context)
            })
        })
    }

    /// Whether every key of `document`, of this VTA's own `did`, is one it
    /// generated for that DID and keeps in its own context.
    fn are_its_own(&self, did: &str, document: &Value) -> bool {
        self.worst(did, document, |key| {
            match self.is_its_own(did, key, Some(OWN_IDENTITY_CONTEXT)) {
                true => Standing::Held,
                false => Standing::Foreign,
            }
        }) == Standing::Held
    }

    /// Whether every key of `document`, of `did`, is [`Standing::Held`].
    pub(crate) fn holds_all_of(&self, did: &str, document: &Value) -> bool {
        self.worst_in(did, document) == Standing::Held
    }

    /// The worst standing of any key `document`, of `did`, lists, wherever it
    /// lists it. A key it cannot read, a method of another DID and another
    /// controller are foreign.
    fn worst_in(&self, did: &str, document: &Value) -> Standing {
        self.worst(did, document, |key| {
            self.by_key.get(key).copied().unwrap_or(Standing::Foreign)
        })
    }

    fn worst(&self, did: &str, document: &Value, of: impl Fn(&str) -> Standing) -> Standing {
        let mut out = Standing::Held;
        if document
            .get("controller")
            .is_some_and(|c| c.as_str() != Some(did))
        {
            out = Standing::Foreign;
        }
        let own = |id: &str| id.starts_with('#') || id.starts_with(&format!("{did}#"));
        for member in [
            "verificationMethod",
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ] {
            let listed = match document.get(member) {
                None | Some(Value::Null) => continue,
                Some(Value::Array(listed)) => listed.as_slice(),
                Some(one) => std::slice::from_ref(one),
            };
            for entry in listed {
                let standing = match entry {
                    // A reference: its method is judged where it is listed.
                    Value::String(id) if own(id) => Standing::Held,
                    Value::Object(_)
                        if entry.get("id").and_then(Value::as_str).is_some_and(own) =>
                    {
                        entry
                            .get("publicKeyMultibase")
                            .and_then(Value::as_str)
                            .map_or(Standing::Foreign, &of)
                    }
                    _ => Standing::Foreign,
                };
                out = worst(out, standing);
            }
        }
        out
    }
}

fn worst(a: Standing, b: Standing) -> Standing {
    match (a, b) {
        (Standing::Revoked, _) | (_, Standing::Revoked) => Standing::Revoked,
        (Standing::Foreign, _) | (_, Standing::Foreign) => Standing::Foreign,
        _ => Standing::Held,
    }
}

/// What this VTA keeps that a stored log is judged by.
pub(crate) struct Kept<'a> {
    pub(crate) keys_ks: &'a KeyspaceHandle,
    pub(crate) contexts_ks: &'a KeyspaceHandle,
    pub(crate) held: &'a Held,
}

/// Whether the resolver may be given `did`'s document from `log` (module docs).
/// `kept` is `None` where the keys could not be read, `own` whether `did` is
/// this VTA's.
pub(crate) async fn may_preload(
    webvh_ks: &KeyspaceHandle,
    kept: Option<&Kept<'_>>,
    did: &str,
    log: &str,
    own: bool,
) -> bool {
    let why = match (verify(did, log), kept) {
        (Ok(verified), Some(kept)) => {
            let given = match may_be_given(webvh_ks, kept, did, &verified, own).await {
                Ok(given) => given,
                Err(e) => {
                    tracing::warn!(did, error = %e, "what is kept of a stored DID could not be read");
                    false
                }
            };
            if given {
                return true;
            }
            "it verifies, but nothing kept here shows that this VTA wrote it with the DID's own \
             keys, or that it holds all of them"
                .to_string()
        }
        (Ok(_), None) => "the keys kept here could not be read".to_string(),
        (Err(why), _) => {
            tracing::error!(
                security_alert = true,
                did,
                error = %why,
                "a stored DID log does not verify"
            );
            why
        }
    };
    if own
        && let Ok(document) = crate::operations::protocol::document::current_document_from_log(log)
        && kept.is_some_and(|kept| kept.held.are_its_own(did, &document))
    {
        tracing::warn!(
            did,
            why,
            "this VTA's own stored log is not one to go by; its document lists only keys this \
             VTA generated for this DID, and is used. {}",
            own_did_advice(did)
        );
        return true;
    }
    tracing::warn!(
        did,
        own,
        why,
        "the stored log of a DID is not used; the DID resolves from its host. `vta did-mgmt dids \
         check-logs` says whether there is something to repair"
    );
    false
}

/// [`may_preload`], of a log that verifies.
async fn may_be_given(
    webvh_ks: &KeyspaceHandle,
    kept: &Kept<'_>,
    did: &str,
    log: &Verified,
    own: bool,
) -> Result<bool, AppError> {
    let record = webvh_store::get_did(webvh_ks, did).await?;
    let context = match &record {
        Some(record) => record.context_id.as_str(),
        // The VTA's own DID may have none, where setup or an earlier version
        // stored its log alone.
        None if own => OWN_IDENTITY_CONTEXT,
        None => return Ok(false),
    };
    let keys = LogKeys::load(kept.keys_ks, kept.contexts_ks, did, context, &log.entries).await?;
    if !keys.elsewhere.is_empty() || !(own || log.witnesses_checked) {
        return Ok(false);
    }
    let standing = kept.held.worst_in(did, &log.document);
    let published = webvh_store::get_published_version(webvh_ks, did).await?;
    let current = standing != Standing::Revoked
        && published.is_none_or(|v| log.entries.versions.contains(&v));
    if own && context == OWN_IDENTITY_CONTEXT {
        return Ok(standing == Standing::Held || current);
    }
    let Some(record) = &record else {
        return Ok(false);
    };
    if standing == Standing::Held {
        return began_in_its_context(kept, record, &keys, log, None).await;
    }
    Ok(current && written_here(webvh_ks, kept, record, &keys, log).await?)
}

/// What an operator does about this VTA's own DID.
pub fn own_did_advice(did: &str) -> String {
    format!(
        "This is this VTA's own DID. Compare `vta did-mgmt dids get-log {did}` with the did.jsonl \
         its host publishes. If the published one is right, stop the VTA and put it back with \
         `vta did-mgmt dids restore-log {did} --file did.jsonl`, or restore a backup made before \
         the change; the VTA's keys are not touched by either"
    )
}

/// The check at start: report what it finds. What fails is a security alert and
/// has an audit row; the rest is a line in the log.
pub async fn report_stored_logs(
    webvh_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    vta_did: Option<&str>,
    audit: &vta_audit::SharedAuditSink,
) {
    let findings = match check_stored_logs(webvh_ks, keys_ks, contexts_ks).await {
        Ok(findings) => findings,
        Err(e) => {
            tracing::error!(error = %e, "the stored DID logs could not be checked");
            return;
        }
    };
    let failed = findings.iter().filter(|f| f.failed()).count();
    for finding in &findings {
        let own = is_own(webvh_ks, vta_did, &finding.did).await;
        let context = finding.context_id.as_deref().unwrap_or("-");
        let problems = joined(&finding.problems);
        if finding.problems == [Problem::WitnessesUnchecked] {
            tracing::info!(did = %finding.did, context, own, "a stored DID: {problems}");
            continue;
        }
        if !finding.failed() {
            tracing::warn!(
                did = %finding.did, context, own,
                "a stored DID to look at: {problems}"
            );
            continue;
        }
        tracing::error!(
            security_alert = true,
            did = %finding.did,
            context,
            own,
            "a stored DID fails the check at start: {problems}{}",
            if own { format!(". {}", own_did_advice(&finding.did)) } else { String::new() }
        );
        crate::audit::record_with_detail_best_effort(
            audit,
            LOG_CHECK_ACTION,
            "internal:start",
            Some(&finding.did),
            "failed",
            None,
            finding.context_id.as_deref(),
            Some(&problems),
        )
        .await;
    }
    if failed == 0 {
        tracing::info!(
            to_look_at = findings.len(),
            "no stored DID log fails the check at start"
        );
    } else {
        tracing::error!(
            count = failed,
            "stored DIDs fail the check at start; list them with `vta did-mgmt dids check-logs`"
        );
    }
}

/// Whether `did` is the log of this VTA's identity `vta_did`.
pub async fn is_own(webvh_ks: &KeyspaceHandle, vta_did: Option<&str>, did: &str) -> bool {
    match vta_did {
        Some(vta_did) => {
            vta_did == did
                || webvh_store::log_did_for(webvh_ks, vta_did)
                    .await
                    .is_ok_and(|log| log.as_deref() == Some(did))
        }
        None => false,
    }
}

pub fn joined(problems: &[Problem]) -> String {
    problems
        .iter()
        .map(Problem::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Put `log` back as `did`'s stored log, and its record into the context its
/// keys are kept in; that context. For the on-host operator, over a DID already
/// kept here.
///
/// The record moves by itself only where its own context keeps none of the DID's
/// keys, nor made one that signs its log, and one other does. A key can be given any DID's name, so where several
/// contexts keep one, the operator names the DID's (`context`).
///
/// A log that verifies may still be an old one, so it is refused where what is
/// kept here shows that: it lacks the version its host last confirmed, or the
/// head of the stored log where that is the DID's, or it lists a key this VTA
/// revoked. Where no version was ever confirmed and the stored log says
/// nothing, only the operator can know, and says so with `current`.
pub async fn restore_log(
    webvh_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    did: &str,
    log: &str,
    current: bool,
    context: Option<&str>,
) -> Result<String, AppError> {
    let refused = |why: String| AppError::Validation(format!("not restored: {why}"));
    let _guard = super::concurrency::DID_UPDATE_LOCKS.acquire(did).await;
    let mut record = webvh_store::get_did(webvh_ks, did)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("this VTA has no record of {did}")))?;
    let given = verify(did, log).map_err(refused)?;
    let log_keys = LogKeys::load(
        keys_ks,
        contexts_ks,
        did,
        &record.context_id,
        &given.entries,
    )
    .await?;
    // One signed with another context's key may have an entry the DID's host
    // never had, so its head says nothing.
    let stored = match webvh_store::get_did_log(webvh_ks, did).await? {
        Some(stored)
            if !authorized_elsewhere(webvh_ks, keys_ks, contexts_ks, did, &stored).await? =>
        {
            verify(did, &stored).ok()
        }
        _ => None,
    };
    let published = webvh_store::get_published_version(webvh_ks, did).await?;
    for (version, whose) in [
        (published.as_ref(), "which the DID's host confirmed"),
        (
            stored.as_ref().and_then(|s| s.entries.versions.last()),
            "the last of the log stored now, which verifies",
        ),
    ] {
        if let Some(version) = version
            && !given.entries.versions.contains(version)
        {
            return Err(refused(format!(
                "the log given is an older or another one: it does not have version {version}, \
                 {whose}. Use the log the host publishes now"
            )));
        }
    }
    if Held::load(keys_ks).await?.worst_in(did, &given.document) == Standing::Revoked {
        return Err(refused(
            "the log given ends with a document that lists a key this VTA has revoked, so it is \
             an older one. Use the log the host publishes now"
                .into(),
        ));
    }
    if published.is_none() && stored.is_none() && !current {
        return Err(refused(format!(
            "nothing kept here can tell whether the log given, which ends at version {}, is the \
             DID's current one. Compare it with what the DID's host publishes now, and then pass \
             --current",
            given.entries.versions.last().map_or("-", String::as_str)
        )));
    }
    let mut keys_in = contexts_of_keys(keys_ks)
        .await?
        .remove(did)
        .unwrap_or_default();
    if !log_keys.mine.is_empty() {
        keys_in.insert(record.context_id.clone());
    }
    keys_in.extend(log_keys.elsewhere);
    record.context_id = match context {
        Some(named) if named == record.context_id || keys_in.contains(named) => named.to_string(),
        Some(named) => {
            return Err(refused(format!(
                "context {named} keeps none of the DID's keys, and is not its record's"
            )));
        }
        None => {
            let mut contexts = keys_in.iter();
            match (contexts.next(), contexts.next()) {
                (None, _) => record.context_id,
                (Some(only), None) => only.clone(),
                _ => {
                    return Err(refused(format!(
                        "keys named for the DID are in the contexts {}, and its record is in {}. \
                         Pass --context with the one the DID belongs to; `vta audit list` shows \
                         who changed the DID (`did.update:`, `did.webvh.rotate_keys`), and who \
                         imported it since this version (`did.create`)",
                        keys_in.iter().cloned().collect::<Vec<_>>().join(", "),
                        record.context_id
                    )));
                }
            }
        }
    };
    record.log_entry_count = u32::try_from(given.entries.versions.len()).unwrap_or(u32::MAX);
    record.updated_at = crate::clock::now();
    webvh_store::store_did(webvh_ks, &record).await?;
    webvh_store::store_did_log(webvh_ks, did, &given.normalized).await?;
    Ok(record.context_id)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use didwebvh_rs::create::{CreateDIDConfig, create_did};
    use didwebvh_rs::parameters::Parameters as WebVHParameters;
    use didwebvh_rs::witness::{Witness, Witnesses};
    use serde_json::json;
    use vta_sdk::keys::{KeyPurpose, KeyType};
    use vta_sdk::webvh::WebvhDidRecord;

    use super::*;

    /// The VTA's own context, so a fixture can be its own DID.
    const HOME: &str = OWN_IDENTITY_CONTEXT;

    struct Fixture {
        ts: crate::test_support::TestStore,
        did: String,
        log: String,
    }

    /// A stored `did:webvh` as a create leaves it, its one key kept in [`HOME`].
    async fn stored() -> Fixture {
        stored_with(None).await
    }

    /// [`stored`], under a log that names a witness, whose proof is not kept.
    async fn witnessed() -> Fixture {
        stored_with(Some(Secret::generate_ed25519(None, None))).await
    }

    /// [`stored`], with a key in its document that was not generated here.
    async fn stored_with_passkey() -> Fixture {
        let passkey = Secret::generate_ed25519(None, None)
            .get_public_keymultibase()
            .unwrap();
        stored_as(None, Some(passkey)).await
    }

    async fn stored_with(witness: Option<Secret>) -> Fixture {
        stored_as(witness, None).await
    }

    async fn stored_as(witness: Option<Secret>, passkey: Option<String>) -> Fixture {
        let ts = crate::test_support::open_test_store().await;
        for (id, index) in [(HOME, 48), ("elsewhere", 49)] {
            let context = ContextRecord {
                id: id.into(),
                name: id.into(),
                did: None,
                description: None,
                parent: None,
                base_path: format!("m/26'/2'/{index}'"),
                index,
                created_at: crate::clock::now(),
                updated_at: crate::clock::now(),
                context_policy: None,
            };
            crate::contexts::store_context(&ts.contexts_ks, &context)
                .await
                .unwrap();
        }
        let mut key = Secret::generate_ed25519(None, None);
        let public = key.get_public_keymultibase().unwrap();
        key.id = format!("did:key:{public}#{public}");
        let mut config = CreateDIDConfig::builder();
        let mut witnesses = None;
        if let Some(mut witness) = witness {
            let id = witness.get_public_keymultibase().unwrap();
            witness.id = format!("did:key:{id}#{id}");
            config = config.witness_secret(format!("did:key:{id}"), witness);
            witnesses = Some(Witnesses::Value {
                threshold: 1,
                witnesses: vec![Witness { id: id.into() }],
            });
        }
        let mut document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "{DID}",
            "verificationMethod": [{ "id": "{DID}#key-0", "type": "Multikey",
                "controller": "{DID}", "publicKeyMultibase": public }],
            "authentication": ["{DID}#key-0"],
        });
        if let Some(passkey) = passkey {
            document["verificationMethod"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "id": "{DID}#passkey", "type": "Multikey",
                "controller": "{DID}", "publicKeyMultibase": passkey }));
            document["authentication"] = json!(["{DID}#key-0", "{DID}#passkey"]);
        }
        let config = config
            .address("https://stored.example/did.jsonl")
            .authorization_key(key)
            .did_document(document)
            .parameters(WebVHParameters {
                update_keys: Some(Arc::new(vec![public.clone().into()])),
                witness: witnesses.map(Arc::new),
                ..Default::default()
            })
            .build()
            .unwrap();
        let made = create_did(config).await.unwrap();
        let did = made.did().to_string();
        let log = serde_json::to_string(made.log_entry()).unwrap();
        let now = crate::clock::now();
        webvh_store::store_did(
            &ts.webvh_ks,
            &WebvhDidRecord {
                did: did.clone(),
                server_id: "serverless".into(),
                mnemonic: String::new(),
                scid: super::super::did_webvh_scid(&did).unwrap().to_string(),
                context_id: HOME.into(),
                portable: false,
                log_entry_count: 1,
                pre_rotation_count: 0,
                next_fragment_id: 2,
                created_at: now,
                updated_at: now,
            },
        )
        .await
        .unwrap();
        webvh_store::store_did_log(&ts.webvh_ks, &did, &log)
            .await
            .unwrap();
        let key_id = format!("{did}#key-0");
        crate::keys::save_key_record(
            &ts.keys_ks,
            &key_id,
            "m/26'/2'/48'/0'",
            KeyType::Ed25519,
            &public,
            &key_id,
            Some(HOME),
            Some(0),
            KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();
        Fixture { ts, did, log }
    }

    impl Fixture {
        /// Store the log with `edit` made to its document, not signed again.
        async fn store_edited(&self, edit: impl Fn(&mut Value)) {
            let mut entry: Value = serde_json::from_str(&self.log).unwrap();
            edit(&mut entry["state"]);
            webvh_store::store_did_log(&self.ts.webvh_ks, &self.did, &entry.to_string())
                .await
                .unwrap();
        }

        /// The context its record is in.
        async fn context(&self) -> String {
            webvh_store::get_did(&self.ts.webvh_ks, &self.did)
                .await
                .unwrap()
                .unwrap()
                .context_id
        }

        async fn findings(&self) -> Vec<Finding> {
            check_stored_logs(&self.ts.webvh_ks, &self.ts.keys_ks, &self.ts.contexts_ks)
                .await
                .unwrap()
        }

        /// The key ids `did` authenticates with after a start as `vta_did`,
        /// from what the resolver was given; `None` if it was given nothing.
        async fn preloaded(&self, vta_did: &str) -> Option<String> {
            let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            crate::server::preload_self_did_document(
                &mut resolver,
                vta_did,
                Some(&self.ts.webvh_ks),
                None,
                Some((&self.ts.keys_ks, &self.ts.contexts_ks)),
            )
            .await;
            let resolved = resolver.resolve(&self.did).await.ok()?;
            resolved
                .cache_hit
                .then(|| serde_json::to_string(&resolved.doc).unwrap())
        }
    }

    fn another_key(state: &mut Value) {
        let public = Secret::generate_ed25519(None, None)
            .get_public_keymultibase()
            .unwrap();
        let did = state["id"].as_str().unwrap().to_string();
        let id = format!("{did}#another");
        state["authentication"]
            .as_array_mut()
            .unwrap()
            .push(json!(id));
        state["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": id, "type": "Multikey", "controller": did,
                "publicKeyMultibase": public,
            }));
    }

    /// Its key, in a record of the given name, origin and status.
    async fn store_key(f: &Fixture, id: &str, origin: KeyOrigin, status: KeyStatus) {
        let entry: Value = serde_json::from_str(&f.log).unwrap();
        let key = &entry["state"]["verificationMethod"][0]["publicKeyMultibase"];
        let mut record = key_records(&f.ts.keys_ks)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.public_key == key.as_str().unwrap())
            .unwrap();
        record.key_id = id.into();
        record.origin = origin;
        record.status = status;
        f.ts.keys_ks
            .insert(crate::keys::store_key(id), &record)
            .await
            .unwrap();
    }

    /// A key generated here, kept under `id` in `context`; its public key.
    async fn generated(f: &Fixture, id: &str, context: &str) -> String {
        let public = Secret::generate_ed25519(None, None)
            .get_public_keymultibase()
            .unwrap();
        crate::keys::save_key_record(
            &f.ts.keys_ks,
            id,
            "m/26'/2'/49'/0'",
            KeyType::Ed25519,
            &public,
            id,
            Some(context),
            Some(0),
            KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();
        public
    }

    fn with_key(state: &mut Value, public: &str) {
        let did = state["id"].as_str().unwrap().to_string();
        let id = format!("{did}#another");
        state["authentication"]
            .as_array_mut()
            .unwrap()
            .push(json!(id));
        state["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": id, "type": "Multikey", "controller": did,
                "publicKeyMultibase": public,
            }));
    }

    /// A log of this VTA's own DID that does not verify is used only with keys
    /// of that DID in the VTA's own context: one generated here for an
    /// administrator of another is not the VTA's, under any name.
    #[tokio::test]
    async fn an_own_log_that_does_not_verify_lists_no_other_contexts_key() {
        let f = stored().await;
        for (id, context, used) in [
            ("a-key".to_string(), "elsewhere", false),
            (format!("{}#key-1", f.did), "elsewhere", false),
            ("b-key".to_string(), HOME, false),
            (format!("{}#key-2", f.did), HOME, true),
        ] {
            let public = generated(&f, &id, context).await;
            f.store_edited(|state| with_key(state, &public)).await;
            assert_eq!(f.preloaded(&f.did).await.is_some(), used, "{id} {context}");
        }
    }

    /// A DID made here with a key of another's making in it, one with no host,
    /// is known after a start; not one brought in, nor one whose log is behind
    /// a key this VTA made for it.
    #[tokio::test]
    async fn a_log_this_vta_wrote_is_preloaded_with_a_key_brought_in() {
        const ANOTHER: &str = "did:web:vta.example";
        let f = stored_with_passkey().await;
        let identity = webvh_store::ScidIdentity::of(&f.did, true, true).unwrap();
        webvh_store::store_scid_identity(&f.ts.webvh_ks, &identity)
            .await
            .unwrap();
        assert!(f.preloaded(ANOTHER).await.unwrap().contains("#passkey"));

        // Cut back: a key was made for a version it does not have.
        let handle = crate::operations::did_webvh::webvh_keys::WebvhKeyHandle {
            scid: super::super::did_webvh_scid(&f.did).unwrap().into(),
            version_id: "2-QmLater".into(),
            hash: "QmHash".into(),
            public_key: "z6MkLater".into(),
            derivation_path: "m/26'/2'/48'/9'".into(),
            seed_id: Some(0),
            role: crate::operations::did_webvh::webvh_keys::WebvhKeyRole::UpdateKey,
            label: "later".into(),
            created_at: crate::clock::now(),
        };
        crate::operations::did_webvh::webvh_keys::install(&f.ts.keys_ks, &handle)
            .await
            .unwrap();
        assert_eq!(f.preloaded(ANOTHER).await, None);
        crate::operations::did_webvh::webvh_keys::supersede_all(&f.ts.keys_ks, &handle.scid)
            .await
            .unwrap();
        assert_eq!(f.preloaded(ANOTHER).await, None);
        for (key, _) in
            f.ts.keys_ks
                .prefix_iter_raw("superseded:webvh:")
                .await
                .unwrap()
        {
            f.ts.keys_ks.remove(key).await.unwrap();
        }
        assert!(f.preloaded(ANOTHER).await.is_some());

        // Behind its host.
        webvh_store::set_published_version(&f.ts.webvh_ks, &f.did, "2-QmLater")
            .await
            .unwrap();
        assert_eq!(f.preloaded(ANOTHER).await, None);
        f.ts.webvh_ks
            .remove(format!("published:{}", f.did))
            .await
            .unwrap();

        // Its update key brought in: whoever else has it could have added to
        // the log.
        let own = format!("{}#key-0", f.did);
        store_key(&f, &own, KeyOrigin::Imported, KeyStatus::Active).await;
        assert_eq!(f.preloaded(ANOTHER).await, None);
        store_key(&f, &own, KeyOrigin::Derived, KeyStatus::Active).await;
        assert!(f.preloaded(ANOTHER).await.is_some());

        // Imported: recorded as such, or later than its first key was made.
        let mut record = webvh_store::get_did(&f.ts.webvh_ks, &f.did)
            .await
            .unwrap()
            .unwrap();
        record.next_fragment_id = 9;
        let made = record.created_at;
        record.created_at = made + std::time::Duration::from_secs(60);
        webvh_store::store_did(&f.ts.webvh_ks, &record)
            .await
            .unwrap();
        assert_eq!(f.preloaded(ANOTHER).await, None);
        record.created_at = made;
        webvh_store::store_did(&f.ts.webvh_ks, &record)
            .await
            .unwrap();
        assert!(f.preloaded(ANOTHER).await.is_some());
        webvh_store::mark_imported(&f.ts.webvh_ks, &f.did)
            .await
            .unwrap();
        assert_eq!(f.preloaded(ANOTHER).await, None);
    }

    /// Record the key of `f`'s first entry as made at `path`.
    async fn first_key_at(f: &Fixture, path: &str) {
        use crate::operations::did_webvh::webvh_keys::{WebvhKeyRole, install};
        let entry: Value = serde_json::from_str(&f.log).unwrap();
        let public = entry["parameters"]["updateKeys"][0].as_str().unwrap();
        let handle = WebvhKeyHandle {
            scid: super::super::did_webvh_scid(&f.did).unwrap().into(),
            version_id: entry["versionId"].as_str().unwrap().into(),
            hash: Secret::base58_hash_string(public).unwrap(),
            public_key: public.into(),
            derivation_path: path.into(),
            seed_id: Some(0),
            role: WebvhKeyRole::UpdateKey,
            label: "first".into(),
            created_at: crate::clock::now(),
        };
        install(&f.ts.keys_ks, &handle).await.unwrap();
    }

    /// A log with a key of another context than its record's is a failure, and
    /// is given to nobody, whoever's DID it is and whatever its document lists.
    #[tokio::test]
    async fn a_log_another_contexts_key_authorized_is_not_used() {
        const ANOTHER: &str = "did:web:vta.example";
        for f in [stored().await, stored_with_passkey().await] {
            let identity = webvh_store::ScidIdentity::of(&f.did, true, true).unwrap();
            webvh_store::store_scid_identity(&f.ts.webvh_ks, &identity)
                .await
                .unwrap();
            let (webvh, keys, contexts) = (&f.ts.webvh_ks, &f.ts.keys_ks, &f.ts.contexts_ks);
            let served = async || {
                log_to_serve(webvh, keys, contexts, &f.did)
                    .await
                    .unwrap()
                    .is_some()
            };
            first_key_at(&f, "m/26'/2'/48'/0'").await;
            assert_eq!(f.findings().await, []);
            assert!(f.preloaded(ANOTHER).await.is_some() && served().await);

            // Its record moved, as an import by the other context left it.
            let mut record = webvh_store::get_did(webvh, &f.did).await.unwrap().unwrap();
            record.context_id = "elsewhere".into();
            record.next_fragment_id = 7;
            webvh_store::store_did(webvh, &record).await.unwrap();
            let findings = f.findings().await;
            assert_eq!(
                findings[0].problems,
                [Problem::AuthorizedElsewhere {
                    keys_in: BTreeSet::from([HOME.to_string()])
                }]
            );
            assert!(findings[0].failed());
            assert_eq!(f.preloaded(ANOTHER).await, None);
            assert!(!served().await);

            // An older log than the stored one is what its host has: the head
            // of a log that is not the DID's does not hold it back. Its keys
            // say where the record belongs, whether their records are kept.
            keys.remove(crate::keys::store_key(&format!("{}#key-0", f.did)))
                .await
                .unwrap();
            let unsaid = restore_log(webvh, keys, contexts, &f.did, &f.log, false, None).await;
            assert!(unsaid.unwrap_err().to_string().contains("--current"));
            assert_eq!(
                restore_log(webvh, keys, contexts, &f.did, &f.log, true, None)
                    .await
                    .unwrap(),
                HOME
            );
            assert_eq!(f.findings().await, []);
            assert!(served().await);
        }
    }

    /// This VTA's own DID is held to that too, but for a document that lists
    /// only its own keys.
    #[tokio::test]
    async fn an_own_log_another_contexts_key_authorized_lends_no_key() {
        for (f, used) in [(stored().await, true), (stored_with_passkey().await, false)] {
            first_key_at(&f, "m/26'/2'/48'/0'").await;
            assert!(f.preloaded(&f.did).await.is_some());
            let mut record = webvh_store::get_did(&f.ts.webvh_ks, &f.did)
                .await
                .unwrap()
                .unwrap();
            record.context_id = "elsewhere".into();
            webvh_store::store_did(&f.ts.webvh_ks, &record)
                .await
                .unwrap();
            assert_eq!(f.preloaded(&f.did).await.is_some(), used);
        }
    }

    /// A key under no context's base, of a deleted context or an old layout,
    /// is no evidence either way: the VTA's own DID still starts with it, and
    /// another resolves from its host. One with the key's record alone, as
    /// before the keys of a log were recorded, is known by that.
    #[tokio::test]
    async fn a_key_of_no_context_decides_nothing() {
        const ANOTHER: &str = "did:web:vta.example";
        let f = stored_with_passkey().await;
        let identity = webvh_store::ScidIdentity::of(&f.did, true, true).unwrap();
        webvh_store::store_scid_identity(&f.ts.webvh_ks, &identity)
            .await
            .unwrap();
        assert!(f.preloaded(ANOTHER).await.is_some());
        let own = format!("{}#key-0", f.did);
        f.ts.keys_ks
            .remove(crate::keys::store_key(&own))
            .await
            .unwrap();
        assert_eq!(f.preloaded(ANOTHER).await, None);
        assert!(f.preloaded(&f.did).await.is_some());
        first_key_at(&f, "m/44'/0'/0'").await;
        assert_eq!(f.findings().await[0].problems, [Problem::KeysUnplaced]);
        assert!(!f.findings().await[0].failed());
        assert_eq!(f.preloaded(ANOTHER).await, None);
        assert!(f.preloaded(&f.did).await.is_some());
    }

    /// The record moves by itself only where nothing says it is in its place.
    #[tokio::test]
    async fn a_restore_moves_a_record_only_from_where_no_key_is() {
        let f = stored().await;
        let (webvh, keys) = (&f.ts.webvh_ks, &f.ts.keys_ks);
        generated(&f, &format!("{}#extra", f.did), "elsewhere").await;
        let restore = |context: Option<&'static str>| {
            let f = &f;
            async move {
                restore_log(
                    webvh,
                    keys,
                    &f.ts.contexts_ks,
                    &f.did,
                    &f.log,
                    true,
                    context,
                )
                .await
            }
        };
        let unsaid = restore(None).await.unwrap_err().to_string();
        assert!(unsaid.contains("--context"), "{unsaid}");
        assert_eq!(f.context().await, HOME);
        assert!(restore(Some("a-third")).await.is_err());
        assert_eq!(restore(Some(HOME)).await.unwrap(), HOME);
        assert_eq!(f.context().await, HOME);
        assert_eq!(restore(Some("elsewhere")).await.unwrap(), "elsewhere");
        assert_eq!(restore(Some(HOME)).await.unwrap(), HOME);
    }

    /// What is put back is the log that was verified, not the text it came in.
    #[tokio::test]
    async fn a_restored_log_is_kept_as_it_was_verified() {
        let f = stored().await;
        let mut forged: Value = serde_json::from_str(&f.log).unwrap();
        with_key(&mut forged["state"], "z6MkAnother");
        let twice = f
            .log
            .replacen('{', &format!("{{\"state\":{},", forged["state"]), 1);
        restore_log(
            &f.ts.webvh_ks,
            &f.ts.keys_ks,
            &f.ts.contexts_ks,
            &f.did,
            &twice,
            true,
            None,
        )
        .await
        .unwrap();
        let kept = webvh_store::get_did_log(&f.ts.webvh_ks, &f.did)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.matches("\"state\"").count(), 1);
        assert!(!kept.contains("#another"));
        assert_eq!(f.findings().await, vec![]);
    }

    /// A key stands for itself whatever it is named, and one brought in, or
    /// revoked and brought in again, is not one this VTA holds itself.
    #[tokio::test]
    async fn only_a_did_of_keys_held_here_is_preloaded() {
        let f = stored().await;
        let own = format!("{}#key-0", f.did);
        let identity = webvh_store::ScidIdentity::of(&f.did, true, true).unwrap();
        webvh_store::store_scid_identity(&f.ts.webvh_ks, &identity)
            .await
            .unwrap();
        const ANOTHER: &str = "did:web:vta.example";
        assert!(f.preloaded(ANOTHER).await.is_some());
        // The record a rotation leaves beside the key it put in place.
        store_key(&f, "staged", KeyOrigin::Derived, KeyStatus::Revoked).await;
        assert!(f.preloaded(ANOTHER).await.is_some());

        store_key(&f, &own, KeyOrigin::Derived, KeyStatus::Revoked).await;
        assert_eq!(f.preloaded(ANOTHER).await, None);
        store_key(&f, "again", KeyOrigin::Imported, KeyStatus::Active).await;
        assert_eq!(f.preloaded(ANOTHER).await, None);
        // Nor is this VTA's own given a key it revoked.
        assert_eq!(f.preloaded(&f.did).await, None);

        let g = stored().await;
        let identity = webvh_store::ScidIdentity::of(&g.did, true, true).unwrap();
        webvh_store::store_scid_identity(&g.ts.webvh_ks, &identity)
            .await
            .unwrap();
        store_key(
            &g,
            &format!("{}#key-0", g.did),
            KeyOrigin::Imported,
            KeyStatus::Active,
        )
        .await;
        assert_eq!(g.preloaded(ANOTHER).await, None);
        // This VTA's own is, while its log is current.
        assert!(g.preloaded(&g.did).await.is_some());
        webvh_store::set_published_version(&g.ts.webvh_ks, &g.did, "2-QmLater")
            .await
            .unwrap();
        assert_eq!(g.preloaded(&g.did).await, None);
    }

    /// A log that names witnesses is told apart from one that does not verify.
    #[tokio::test]
    async fn missing_witness_proofs_are_their_own_result() {
        let f = witnessed().await;
        let findings = f.findings().await;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].problems, vec![Problem::WitnessesUnchecked]);
        assert!(!findings[0].failed());
        let identity = webvh_store::ScidIdentity::of(&f.did, true, true).unwrap();
        webvh_store::store_scid_identity(&f.ts.webvh_ks, &identity)
            .await
            .unwrap();
        assert_eq!(f.preloaded("did:web:vta.example").await, None);
        assert!(f.preloaded(&f.did).await.is_some());

        // And an entry of such a log that does not verify is a failure.
        f.store_edited(another_key).await;
        let findings = f.findings().await;
        assert!(matches!(findings[0].problems[..], [Problem::Unverified(_)]));
    }

    #[tokio::test]
    async fn a_stored_did_as_a_create_leaves_it_passes() {
        let f = stored().await;
        assert_eq!(f.findings().await, vec![]);
        assert!(f.preloaded(&f.did).await.is_some());
    }

    /// Whichever identity it is, a stored log that does not verify gives the
    /// resolver no key this VTA does not keep.
    #[tokio::test]
    async fn a_stored_log_that_does_not_verify_is_reported_and_not_preloaded() {
        let f = stored().await;
        f.store_edited(another_key).await;
        let findings = f.findings().await;
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].did, f.did);
        assert!(matches!(findings[0].problems[..], [Problem::Unverified(_)]));
        assert_eq!(f.preloaded(&f.did).await, None);

        // As a did:scid identity of a VTA that is another DID.
        let identity = webvh_store::ScidIdentity::of(&f.did, true, true).unwrap();
        webvh_store::store_scid_identity(&f.ts.webvh_ks, &identity)
            .await
            .unwrap();
        assert_eq!(f.preloaded("did:web:vta.example").await, None);
        assert_eq!(f.preloaded(&identity.scid_did).await, None);

        report_stored_logs(
            &f.ts.webvh_ks,
            &f.ts.keys_ks,
            &f.ts.contexts_ks,
            Some(&f.did),
            &f.ts.audit,
        )
        .await;
    }

    /// The VTA's own document is used while it lists only the VTA's own keys.
    #[tokio::test]
    async fn an_own_log_with_only_own_keys_still_serves_the_vta() {
        let f = stored().await;
        f.store_edited(|state| state["service"] = json!([])).await;
        assert_eq!(f.findings().await.len(), 1);
        assert!(f.preloaded(&f.did).await.is_some());
        f.store_edited(|state| state["controller"] = json!("did:web:other.example"))
            .await;
        assert_eq!(f.preloaded(&f.did).await, None);
    }

    #[tokio::test]
    async fn a_moved_record_and_a_log_behind_its_host_are_reported() {
        let f = stored().await;
        let mut record = webvh_store::get_did(&f.ts.webvh_ks, &f.did)
            .await
            .unwrap()
            .unwrap();
        record.context_id = "elsewhere".into();
        webvh_store::store_did(&f.ts.webvh_ks, &record)
            .await
            .unwrap();
        webvh_store::set_published_version(&f.ts.webvh_ks, &f.did, "2-QmLater")
            .await
            .unwrap();
        let findings = f.findings().await;
        assert_eq!(findings[0].context_id.as_deref(), Some("elsewhere"));
        assert!(findings[0].failed());
        assert_eq!(
            findings[0].problems,
            vec![
                Problem::BehindPublished {
                    published: "2-QmLater".into()
                },
                Problem::AuthorizedElsewhere {
                    keys_in: BTreeSet::from([HOME.to_string()])
                },
            ]
        );
    }

    /// A key named for the DID, and not one that signed its log, is only to look
    /// at where another context keeps it.
    #[tokio::test]
    async fn a_named_key_elsewhere_is_no_failure() {
        let f = stored().await;
        generated(&f, &format!("{}#extra", f.did), "elsewhere").await;
        let findings = f.findings().await;
        assert_eq!(
            findings[0].problems,
            [Problem::KeysElsewhere {
                keys_in: BTreeSet::from(["elsewhere".to_string()])
            }]
        );
        assert!(!findings[0].failed());
    }

    #[tokio::test]
    async fn an_operator_puts_a_verified_log_back() {
        let f = stored().await;
        f.store_edited(another_key).await;
        let edited = webvh_store::get_did_log(&f.ts.webvh_ks, &f.did)
            .await
            .unwrap()
            .unwrap();
        let mut record = webvh_store::get_did(&f.ts.webvh_ks, &f.did)
            .await
            .unwrap()
            .unwrap();
        record.context_id = "elsewhere".into();
        webvh_store::store_did(&f.ts.webvh_ks, &record)
            .await
            .unwrap();

        let (webvh, keys) = (&f.ts.webvh_ks, &f.ts.keys_ks);
        assert!(
            restore_log(webvh, keys, &f.ts.contexts_ks, &f.did, &edited, true, None)
                .await
                .is_err()
        );
        let other = stored().await;
        assert!(
            restore_log(
                webvh,
                keys,
                &f.ts.contexts_ks,
                &f.did,
                &other.log,
                true,
                None
            )
            .await
            .is_err()
        );
        assert!(
            restore_log(
                webvh,
                keys,
                &f.ts.contexts_ks,
                &other.did,
                &other.log,
                true,
                None
            )
            .await
            .is_err()
        );

        // Nothing kept here says whether it is the current one.
        let unsaid = restore_log(webvh, keys, &f.ts.contexts_ks, &f.did, &f.log, false, None).await;
        assert!(unsaid.unwrap_err().to_string().contains("--current"));
        assert_eq!(
            restore_log(webvh, keys, &f.ts.contexts_ks, &f.did, &f.log, true, None)
                .await
                .unwrap(),
            HOME
        );
        assert_eq!(f.findings().await, vec![]);
        // The log stored now says it.
        restore_log(webvh, keys, &f.ts.contexts_ks, &f.did, &f.log, false, None)
            .await
            .unwrap();

        // An older one is refused whatever the operator says.
        webvh_store::set_published_version(webvh, &f.did, "2-QmLater")
            .await
            .unwrap();
        assert!(
            restore_log(webvh, keys, &f.ts.contexts_ks, &f.did, &f.log, true, None)
                .await
                .is_err()
        );
        webvh.remove(format!("published:{}", f.did)).await.unwrap();
        store_key(
            &f,
            &format!("{}#key-0", f.did),
            KeyOrigin::Derived,
            KeyStatus::Revoked,
        )
        .await;
        let revoked = restore_log(webvh, keys, &f.ts.contexts_ks, &f.did, &f.log, true, None).await;
        assert!(revoked.unwrap_err().to_string().contains("revoked"));
    }

    /// A DID that lists a key only another context keeps is one to look at.
    #[tokio::test]
    async fn a_did_that_lists_another_contexts_key_is_reported() {
        let f = stored_with_passkey().await;
        assert_eq!(f.findings().await, []);
        let entry: Value = serde_json::from_str(&f.log).unwrap();
        let listed = entry["state"]["verificationMethod"][1]["publicKeyMultibase"]
            .as_str()
            .unwrap()
            .to_string();
        crate::keys::save_key_record(
            &f.ts.keys_ks,
            "did:example:plain#key",
            "m/26'/2'/49'/0'",
            KeyType::Ed25519,
            &listed,
            "a key",
            Some("elsewhere"),
            Some(0),
            KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();
        let findings = f.findings().await;
        assert_eq!(
            findings[0].problems,
            [Problem::ListsKeysElsewhere {
                keys_in: BTreeSet::from(["elsewhere".to_string()])
            }]
        );
        assert!(!findings[0].failed());
    }
}
