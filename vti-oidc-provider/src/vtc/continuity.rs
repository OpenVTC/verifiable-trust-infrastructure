//! The continuity ledger (note §5): what keeps a member's `sub` across a DID
//! rotation without an operator step.
//!
//! The VTC moves a member's row to the new DID and keeps `joinedAt` and the
//! status-list slot, so a digest of the two names the person whatever DID they
//! use. The first DID the provider saw for that digest is the `subject_key`
//! (the DID the pairwise `sub` derives from), exactly as the allow list's oldest
//! DID is. The ledger is the one durable keyspace of the provider
//! ([`crate::store::VTC_SUBJECTS`]); the slot is kept only inside the digest.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vti_common::store::KeyspaceHandle;

use super::cache::normalise;

/// Domain separation of the continuity digest.
const DOMAIN: &str = "vti-oidc-provider/vtc-continuity/v1";
/// Most DIDs kept in one continuity row (the oldest is `subject_key`, kept apart).
const MAX_DIDS: usize = 64;

/// The continuity id of a member: the hex digest of join time and slot, or
/// `did:<did>` for a member with no slot (note §5). Join time is taken as the
/// parsed instant, as seconds and nanoseconds since the epoch (assumption V9).
pub fn continuity_id(joined_at: SystemTime, slot: Option<u32>, did: &str) -> String {
    let Some(slot) = slot else {
        return format!("did:{did}");
    };
    let since = joined_at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(DOMAIN.as_bytes());
    h.update([0]);
    h.update(format!("{}.{:09}", since.as_secs(), since.subsec_nanos()));
    h.update([0]);
    h.update(slot.to_string());
    hex::encode(h.finalize())
}

/// The `c:<continuity id>` row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Continuity {
    /// The first DID seen (or the operator file's oldest DID): the `sub` input.
    subject_key: String,
    /// DIDs seen, bounded.
    dids: Vec<String>,
    /// Unix seconds.
    first_seen: u64,
}

/// One `[[continuity]]` entry of the operator file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContinuityEntry {
    /// The DID the VTC knows now.
    pub did: String,
    /// Earlier DIDs, oldest first; the oldest is the `subject_key`.
    pub previous_dids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileShape {
    #[serde(default)]
    continuity: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    did: String,
    #[serde(default)]
    previous_dids: Vec<String>,
}

/// Parse and validate the text of a continuity file. A DID may appear once
/// across all entries (as in the allow list).
pub fn parse_continuity_file(raw: &str) -> Result<Vec<ContinuityEntry>, String> {
    let shape: FileShape = toml::from_str(raw).map_err(|e| format!("does not parse: {e}"))?;
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(shape.continuity.len());
    for (i, e) in shape.continuity.into_iter().enumerate() {
        let n = i + 1;
        for did in std::iter::once(&e.did).chain(&e.previous_dids) {
            if !did.starts_with("did:") || did.trim() != did || did.len() < 8 {
                return Err(format!("entry {n}: {did:?} is not a DID"));
            }
            if let Some(first) = seen.insert(normalise(did), n) {
                return Err(format!(
                    "{did} appears more than once (entries {first} and {n}); a DID may appear \
                     once across `did` and `previous_dids`"
                ));
            }
        }
        out.push(ContinuityEntry {
            did: e.did,
            previous_dids: e.previous_dids,
        });
    }
    Ok(out)
}

/// Read and validate the continuity file at `path`.
pub fn load_continuity_file(path: &Path) -> Result<Vec<ContinuityEntry>, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_continuity_file(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

/// Why a DID has no `subject_key`. Both are `Unavailable` to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    /// The DID, or the operator file, contradicts the ledger (`subject_conflict`).
    Conflict(&'static str),
    /// The ledger could not be read or written.
    Store(String),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(why) => write!(
                f,
                "this member cannot sign in yet: {why}, so the provider will not give this DID a \
                 sign-in identity (`sub`) that might belong to someone else (reason: \
                 subject_conflict). If it is the same person, add a `[[continuity]]` entry for \
                 them to the file named by `[vtc] continuity_file` (`did` is their DID at the \
                 VTC now, `previous_dids` the DIDs they used before, oldest first) and restart \
                 the provider. If it is someone else, they need a different DID: the member can \
                 remove themselves from the community and join again under a new DID"
            ),
            Self::Store(why) => write!(f, "the continuity ledger failed: {why}"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// The ledger over its keyspace and the operator file.
pub struct ContinuityStore {
    ks: KeyspaceHandle,
    /// Normalised current DID to the `subject_key` the operator file gives it.
    file: HashMap<String, String>,
    /// One resolve at a time: the two rows of a continuity are written together.
    lock: tokio::sync::Mutex<()>,
    /// The last ledger access worked.
    healthy: AtomicBool,
}

impl std::fmt::Debug for ContinuityStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContinuityStore")
            .field("file_entries", &self.file.len())
            .finish_non_exhaustive()
    }
}

fn c_key(cid: &str) -> String {
    format!("c:{cid}")
}

fn d_key(did: &str) -> String {
    format!("d:{did}")
}

fn store_err(e: impl std::fmt::Display) -> ResolveError {
    ResolveError::Store(e.to_string())
}

impl ContinuityStore {
    /// A ledger over `ks`, with the entries of the operator file (if any).
    pub fn new(ks: KeyspaceHandle, entries: Vec<ContinuityEntry>) -> Self {
        let file = entries
            .into_iter()
            .map(|e| {
                let key = e.previous_dids.first().unwrap_or(&e.did).clone();
                (normalise(&e.did), normalise(&key))
            })
            .collect();
        Self {
            ks,
            file,
            lock: tokio::sync::Mutex::new(()),
            healthy: AtomicBool::new(true),
        }
    }

    /// Whether the ledger worked the last time it was used (for `/readyz`).
    pub fn ready(&self) -> Result<(), String> {
        if self.healthy.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err("the continuity ledger could not be read or written".to_string())
        }
    }

    /// Check the keyspace answers (startup).
    pub async fn probe(&self) -> Result<(), String> {
        let r = self.ks.probe().await.map_err(|e| e.to_string());
        self.healthy.store(r.is_ok(), Ordering::Relaxed);
        r
    }

    /// The `subject_key` for the member `did` (normalised) with this join time
    /// and slot (note §5). Creates the continuity on first sight.
    pub async fn resolve(
        &self,
        did: &str,
        joined_at: SystemTime,
        slot: Option<u32>,
    ) -> Result<String, ResolveError> {
        let _one = self.lock.lock().await;
        let r = self.resolve_locked(did, joined_at, slot).await;
        self.healthy
            .store(!matches!(r, Err(ResolveError::Store(_))), Ordering::Relaxed);
        r
    }

    async fn resolve_locked(
        &self,
        did: &str,
        joined_at: SystemTime,
        slot: Option<u32>,
    ) -> Result<String, ResolveError> {
        let cid = continuity_id(joined_at, slot, did);
        let spoken = self.file.get(did);
        let d_row = self
            .ks
            .get_raw(d_key(did))
            .await
            .map_err(store_err)?
            .and_then(|b| String::from_utf8(b).ok());
        let known: Option<Continuity> = self.ks.get(c_key(&cid)).await.map_err(store_err)?;

        // The operator's "same person": the file names this DID, and the key it
        // names is the one the continuity the DID is tied to already has. A
        // member who leaves and rejoins gets a new join time and a new slot from
        // the VTC (vtc-service `create_membership`: `Member::fresh`, a new
        // slot), so the digest is new while the `d:` row still names the old
        // one; refusing that is right by default (the DID may have changed
        // hands), and this is how the operator says it did not.
        let same_person = match (&d_row, spoken) {
            (Some(other), Some(spoken)) if *other != cid => {
                let old: Option<Continuity> = self.ks.get(c_key(other)).await.map_err(store_err)?;
                old.is_some_and(|o| o.subject_key == *spoken)
            }
            _ => false,
        };

        if let Some(mut rec) = known {
            if spoken.is_some_and(|s| *s != rec.subject_key) {
                return Err(ResolveError::Conflict(
                    "the continuity file contradicts the ledger",
                ));
            }
            if d_row.as_ref().is_some_and(|other| *other != cid) && !same_person {
                return Err(ResolveError::Conflict("the DID belongs to another member"));
            }
            if !rec.dids.iter().any(|d| d == did) {
                rec.dids.push(did.to_string());
                if rec.dids.len() > MAX_DIDS {
                    rec.dids.remove(1);
                }
                self.ks.insert(c_key(&cid), &rec).await.map_err(store_err)?;
            }
            if d_row.as_ref() != Some(&cid) {
                // First sight of the DID, or the operator said the returning
                // member is the same person: the DID now names this continuity.
                self.put_d(did, &cid).await?;
            }
            return Ok(rec.subject_key);
        }

        // A new continuity. A DID already tied to another one has belonged to
        // someone else, with one exception: a member first seen with no slot
        // and now with one keeps the `sub` they had.
        let mut inherited = None;
        if let Some(other) = &d_row {
            if slot.is_some() && *other == format!("did:{did}") {
                let old: Option<Continuity> = self.ks.get(c_key(other)).await.map_err(store_err)?;
                inherited = old.map(|o| o.subject_key);
            }
            if inherited.is_none() && same_person {
                let old: Option<Continuity> = self.ks.get(c_key(other)).await.map_err(store_err)?;
                inherited = old.map(|o| o.subject_key);
            }
            if inherited.is_none() {
                return Err(ResolveError::Conflict("the DID belongs to another member"));
            }
        }
        let upgraded_from = inherited.is_some().then(|| d_row.clone()).flatten();
        let subject_key = match (spoken, inherited) {
            (Some(s), Some(i)) if *s != i => {
                return Err(ResolveError::Conflict(
                    "the continuity file contradicts the ledger",
                ));
            }
            (Some(s), _) => s.clone(),
            (None, Some(i)) => i,
            (None, None) => did.to_string(),
        };
        if subject_key != did {
            let tied = self
                .ks
                .get_raw(d_key(&subject_key))
                .await
                .map_err(store_err)?
                .and_then(|b| String::from_utf8(b).ok());
            // The key's own row may name the continuity this member upgraded
            // from (slotless, now with a slot): that is the same person.
            if tied.is_some_and(|t| t != cid && Some(&t) != upgraded_from.as_ref()) {
                return Err(ResolveError::Conflict(
                    "the subject DID belongs to another member",
                ));
            }
        }
        let mut dids = vec![subject_key.clone()];
        if subject_key != did {
            dids.push(did.to_string());
        }
        let rec = Continuity {
            subject_key: subject_key.clone(),
            dids,
            first_seen: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };
        self.ks.insert(c_key(&cid), &rec).await.map_err(store_err)?;
        self.put_d(did, &cid).await?;
        if subject_key != did {
            self.put_d(&subject_key, &cid).await?;
        }
        Ok(subject_key)
    }

    async fn put_d(&self, did: &str, cid: &str) -> Result<(), ResolveError> {
        self.ks
            .insert_raw(d_key(did), cid.as_bytes().to_vec())
            .await
            .map_err(store_err)
    }
}
