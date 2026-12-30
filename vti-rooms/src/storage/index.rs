//! The indexes kept beside a room's records, so a read costs what it returns (#2595).
//!
//! # Rows
//!
//! ```text
//! room_leaf/v1:<len>:<roomId>:<key>            -> version (u64, big-endian) ‖ leaf hash (32 bytes)
//! room_by_version/v1:<len>:<roomId>:<version>  -> the record key at that version (20 digits)
//! room_head/v1:<len>:<roomId>                  -> HeadRow (JSON)
//! ```
//!
//! All three live in the **records keyspace**, beside the records, so every change to a
//! record and to its index rows is one atomic [`Batch`]: there is no moment at which a
//! reader can see a record whose leaf, or whose place in the version order, is another
//! version's.
//!
//! # What each buys
//!
//! - The **leaf rows** hold each record's leaf hash, computed once when the record is
//!   written. The data commitment is a tree over leaves ordered by key, so its root and
//!   any trace come from a scan of 40-byte rows — no record is read, decoded,
//!   canonicalised or hashed on a read. The tree's shape is fixed by its leaf count
//!   ([`crate::merkle::root_of`]), and a new key lands among the others, so a write moves
//!   the position of every later leaf: no incremental frontier reproduces this
//!   commitment, and a root is `O(n)` 64-byte node hashes. That is the cheap part; the
//!   per-record JCS and SHA-256 over whole records was the expensive one.
//! - The **version rows** order the room by version, so `since_version` and a cursor
//!   seek (`ScanOpts::after`) instead of reading and sorting every record.
//! - The **head row** caches the room's [`TreeHead`]. Every write replaces it with
//!   `stale` and a fresh nonce in the same batch; a reader that finds it stale computes
//!   the head from the leaf rows and caches it only if the row is still the stale marker
//!   it read (`require_unchanged`). A writer's marker is never equal to an earlier one,
//!   so a head computed before a write can never be cached after it — a stale root is
//!   worse than a slow one (`merkle` docs), and this is how it is never served.
//!
//! # Rooms written before these rows existed
//!
//! No migration step. **A room is indexed exactly when its head row exists and is not
//! a build marker**: every read and write first calls [`ensure`], which builds the index
//! from the records when it is not — leaves and version rows first, the head row last,
//! so an interrupted build is finished by the next caller.
//!
//! A build claims the head row with a `building` marker before it lists the records,
//! and every row it writes requires that marker to be still in place. A write replaces
//! the head row, so a build a write has overtaken writes nothing more: its listing no
//! longer says what the records hold, and the leaf rows it would remove as strays may
//! be the write's own (VTI-B158). Callers that find a build under way finish it under
//! the same marker; they list the same records and converge on the same rows.
//!
//! The commitment is unchanged: the same leaves, in the same order, through the same
//! [`crate::merkle::root_of`] and [`crate::merkle::inclusion_proof`]. A test holds it
//! against [`crate::merkle::tree_head`] over the records.

use serde::{Deserialize, Serialize};
use vti_common::error::AppError;
use vti_common::store::{Batch, BatchOutcome, KeyspaceHandle, ScanOpts};

use super::{RecordOrder, room_scope};
use crate::Record;
use crate::merkle::{self, Hash, InclusionProof, TreeHead};

const LEAVES_PREFIX: &str = "room_leaf/v1:";
const BY_VERSION_PREFIX: &str = "room_by_version/v1:";
const HEAD_PREFIX: &str = "room_head/v1:";

/// Rows per batch when a room's index is built.
const BUILD_CHUNK: usize = 256;

fn leaf_prefix(room_id: &str) -> String {
    room_scope(LEAVES_PREFIX, room_id)
}

fn leaf_key(room_id: &str, key: &str) -> String {
    format!("{}{key}", leaf_prefix(room_id))
}

fn by_version_prefix(room_id: &str) -> String {
    room_scope(BY_VERSION_PREFIX, room_id)
}

/// Twenty digits: `u64::MAX` is twenty, so the version order is the key order.
fn by_version_key(room_id: &str, version: u64) -> String {
    format!("{}{version:020}", by_version_prefix(room_id))
}

pub(super) fn head_key(room_id: &str) -> String {
    room_scope(HEAD_PREFIX, room_id)
}

/// Every index row of one room, for [`super::purge_room_rows`].
pub(super) fn prefixes(room_id: &str) -> [String; 2] {
    [leaf_prefix(room_id), by_version_prefix(room_id)]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum HeadRow {
    /// A write landed since the head was last computed.
    Stale { nonce: String },
    /// The head over the leaf rows as they stand.
    Fresh {
        root: String,
        record_count: u64,
        head_version: u64,
    },
    /// The index is being built ([`build`]) and is not to be read: the room is not
    /// indexed yet. Never equal to an earlier marker.
    Building { nonce: String },
}

impl HeadRow {
    fn stale() -> Self {
        Self::Stale {
            nonce: uuid::Uuid::new_v4().to_string(),
        }
    }

    fn building() -> Self {
        Self::Building {
            nonce: uuid::Uuid::new_v4().to_string(),
        }
    }

    fn is_building(&self) -> bool {
        matches!(self, Self::Building { .. })
    }

    fn fresh(head: &TreeHead) -> Self {
        Self::Fresh {
            root: merkle::to_multibase(&head.root),
            record_count: head.record_count,
            head_version: head.head_version,
        }
    }
}

fn internal(room_id: &str, what: impl std::fmt::Display) -> AppError {
    AppError::Internal(format!("record index of `{room_id}`: {what}"))
}

fn leaf_of(room_id: &str, record: &Record) -> Result<Hash, AppError> {
    merkle::leaf_hash(&record.committed()).map_err(|e| internal(room_id, e))
}

fn encode_leaf(version: u64, hash: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(hash);
    out
}

fn decode_leaf(raw: &[u8]) -> Option<(u64, Hash)> {
    let (version, hash) = raw.split_first_chunk::<8>()?;
    Some((u64::from_be_bytes(*version), hash.try_into().ok()?))
}

/// Add to `batch` the index rows for record `old` becoming `new` at the same key —
/// `None` for "not there". The caller puts the record row itself in the same batch.
///
/// The version row `old` leaves behind is removed only if it names `old`: two records may
/// share a version until [`super::repair_shared_versions`] has seen the room, and the row
/// is then the other's.
///
/// The room must be indexed ([`ensure`]) before the batch is built, and the caller holds
/// the record-write lock.
pub(super) async fn stage(
    batch: &mut Batch,
    records: &KeyspaceHandle,
    room_id: &str,
    old: Option<&Record>,
    new: Option<&Record>,
) -> Result<(), AppError> {
    // A batch writes each key once, so a row that would be removed and rewritten is only
    // rewritten.
    if let Some(old) = old
        && new.is_none_or(|n| n.version != old.version)
    {
        let row = by_version_key(room_id, old.version);
        if records.get_raw(row.clone()).await?.as_deref() == Some(old.key.as_bytes()) {
            batch.remove(row);
        }
    }
    match (old, new) {
        (_, Some(new)) => {
            batch
                .insert_raw(
                    leaf_key(room_id, &new.key),
                    encode_leaf(new.version, &leaf_of(room_id, new)?),
                )
                .insert_raw(
                    by_version_key(room_id, new.version),
                    new.key.as_bytes().to_vec(),
                );
        }
        (Some(old), None) => {
            batch.remove(leaf_key(room_id, &old.key));
        }
        (None, None) => {}
    }
    batch.insert(head_key(room_id), &HeadRow::stale())?;
    Ok(())
}

/// Apply a batch that carries no preconditions.
pub(super) async fn apply(records: &KeyspaceHandle, batch: Batch) -> Result<(), AppError> {
    match records.apply_batch(batch).await? {
        BatchOutcome::Applied => Ok(()),
        BatchOutcome::Refused { check } => Err(AppError::Internal(format!(
            "a record write without preconditions was refused at check {check}"
        ))),
    }
}

fn decode_head(room_id: &str, raw: &[u8]) -> Result<HeadRow, AppError> {
    serde_json::from_slice(raw).map_err(|e| internal(room_id, e))
}

/// Index the room if it is not yet (module docs). Cheap when it is: one row read.
///
/// A build that a write, a [`forget`] or a finished build overtakes stops; this then
/// looks again, a bounded number of times.
pub(super) async fn ensure(records: &KeyspaceHandle, room_id: &str) -> Result<(), AppError> {
    for _ in 0..CONSISTENT_SCAN_ATTEMPTS {
        let marker = match records.get_raw(head_key(room_id)).await? {
            None => match claim(records, room_id).await? {
                Some(marker) => marker,
                // Another caller claimed or indexed it first: look again.
                None => continue,
            },
            Some(raw) => {
                if !decode_head(room_id, &raw)?.is_building() {
                    return Ok(());
                }
                // A build is under way, or was interrupted: finish it under its marker.
                raw
            }
        };
        build(records, room_id, marker).await?;
    }
    Err(AppError::Conflict(format!(
        "record index of `{room_id}`: the room kept changing while it was indexed; retry"
    )))
}

/// The room's head row once the room is indexed — never a build marker.
async fn indexed_head(
    records: &KeyspaceHandle,
    room_id: &str,
) -> Result<(Vec<u8>, HeadRow), AppError> {
    for _ in 0..CONSISTENT_SCAN_ATTEMPTS {
        ensure(records, room_id).await?;
        // Gone or rebuilding again since `ensure` returned: index it again.
        if let Some(raw) = records.get_raw(head_key(room_id)).await? {
            let row = decode_head(room_id, &raw)?;
            if !row.is_building() {
                return Ok((raw, row));
            }
        }
    }
    Err(AppError::Conflict(format!(
        "record index of `{room_id}`: the room kept being reindexed while it was read; retry"
    )))
}

/// Drop the room's head row, so the next caller rebuilds the whole index from the
/// records. For a host that rewrote a record row directly ([`super::record_storage_key`]).
pub(super) async fn forget(records: &KeyspaceHandle, room_id: &str) -> Result<(), AppError> {
    records.remove(head_key(room_id)).await
}

/// Claim an unindexed room's head row for a build. The marker as stored, or `None`
/// if the row is no longer absent.
pub(super) async fn claim(
    records: &KeyspaceHandle,
    room_id: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let marker = serde_json::to_vec(&HeadRow::building()).map_err(|e| internal(room_id, e))?;
    let mut batch = Batch::new();
    batch
        .require_absent(head_key(room_id))
        .insert_raw(head_key(room_id), marker.clone());
    Ok(match records.apply_batch(batch).await? {
        BatchOutcome::Applied => Some(marker),
        BatchOutcome::Refused { .. } => None,
    })
}

/// Build the room's index from its records, under `marker`, the head row as it was
/// before they are listed (module docs). Returns whether it finished.
async fn build(records: &KeyspaceHandle, room_id: &str, marker: Vec<u8>) -> Result<bool, AppError> {
    let all = super::list_records(records, room_id, None, None).await?;
    build_over(records, room_id, marker, all).await
}

/// Write the index `all` says the room has: upsert every leaf and version row, remove
/// any `all` does not account for, then write the head — last, so its presence means
/// the rest is in place. Every batch requires the head row to be still `marker`, so
/// none lands once a write has made `all` out of date. Returns whether the build
/// finished.
pub(super) async fn build_over(
    records: &KeyspaceHandle,
    room_id: &str,
    marker: Vec<u8>,
    all: Vec<Record>,
) -> Result<bool, AppError> {
    let room = room_id.to_string();
    // Canonicalising and hashing every record is the one expensive step, done once per
    // room, off the async executor.
    let mut rows = tokio::task::spawn_blocking(move || {
        all.into_iter()
            .map(|r| {
                let hash = leaf_of(&room, &r)?;
                Ok((r.key, r.version, hash))
            })
            .collect::<Result<Vec<_>, AppError>>()
    })
    .await
    .map_err(|e| internal(room_id, e))??;
    rows.sort_by(|a, b| a.0.cmp(&b.0));

    // A host that stopped between a record's write and the room's counter gave the next
    // record the same version. A version row names one key, so one of them is listed: the
    // last by key, so that two builders agree. [`super::repair_shared_versions`] gives each a
    // version of its own.
    let named: std::collections::HashMap<u64, &str> =
        rows.iter().map(|(k, v, _)| (*v, k.as_str())).collect();
    for (key, version, _) in &rows {
        if named.get(version) != Some(&key.as_str()) {
            tracing::warn!(
                room = room_id,
                record = ?key,
                version,
                "two records of a room share a version; this one is left out of its listings"
            );
        }
    }

    let wanted_leaves: std::collections::HashSet<Vec<u8>> = rows
        .iter()
        .map(|(k, _, _)| leaf_key(room_id, k).into_bytes())
        .collect();
    let wanted_versions: std::collections::HashSet<Vec<u8>> = rows
        .iter()
        .map(|(_, v, _)| by_version_key(room_id, *v).into_bytes())
        .collect();
    let mut stray = Vec::new();
    for k in records.prefix_keys(leaf_prefix(room_id)).await? {
        if !wanted_leaves.contains(&k) {
            stray.push(k);
        }
    }
    for k in records.prefix_keys(by_version_prefix(room_id)).await? {
        if !wanted_versions.contains(&k) {
            stray.push(k);
        }
    }
    // Applied only while the head row is still `marker`, i.e. no write has landed
    // since `all` was listed. Refused: the room moved on; the caller looks again.
    let under_marker = |fill: &dyn Fn(&mut Batch)| {
        let mut batch = Batch::new();
        batch.require_unchanged(head_key(room_id), marker.clone());
        fill(&mut batch);
        batch
    };
    for chunk in stray.chunks(BUILD_CHUNK) {
        let batch = under_marker(&|batch| {
            for k in chunk {
                batch.remove(k.clone());
            }
        });
        if records.apply_batch(batch).await? != BatchOutcome::Applied {
            return Ok(false);
        }
    }
    for chunk in rows.chunks(BUILD_CHUNK) {
        let batch = under_marker(&|batch| {
            for (key, version, hash) in chunk {
                batch.insert_raw(leaf_key(room_id, key), encode_leaf(*version, hash));
                if named.get(version) == Some(&key.as_str()) {
                    batch.insert_raw(by_version_key(room_id, *version), key.as_bytes().to_vec());
                }
            }
        });
        if records.apply_batch(batch).await? != BatchOutcome::Applied {
            return Ok(false);
        }
    }

    let leaves = rows
        .into_iter()
        .map(|(k, v, h)| Leaf {
            key: k,
            version: v,
            hash: h,
        })
        .collect::<Vec<_>>();
    let (head, _) = compute(leaves, None).await?;
    let mut batch = Batch::new();
    batch
        .require_unchanged(head_key(room_id), marker)
        .insert(head_key(room_id), &HeadRow::fresh(&head))?;
    // Refused: another caller under the same marker finished first, from the same
    // records, or the room moved on.
    Ok(records.apply_batch(batch).await? == BatchOutcome::Applied)
}

struct Leaf {
    key: String,
    version: u64,
    hash: Hash,
}

/// A version whose row does not account for every record at it: several records hold it, or
/// its row is missing or names another record.
pub(super) struct SharedVersion {
    pub(super) version: u64,
    /// The records at it, by key.
    pub(super) keys: Vec<String>,
    /// The record its row names, if that is one of `keys`: the one listings return.
    pub(super) listed: Option<String>,
}

/// The room's [`SharedVersion`]s in order, and the highest version any record holds.
pub(super) async fn shared_versions(
    records: &KeyspaceHandle,
    room_id: &str,
) -> Result<(Vec<SharedVersion>, u64), AppError> {
    ensure(records, room_id).await?;
    let rows: std::collections::HashMap<Vec<u8>, Vec<u8>> = records
        .prefix_iter_raw(by_version_prefix(room_id))
        .await?
        .into_iter()
        .collect();
    let mut at = std::collections::BTreeMap::<u64, Vec<String>>::new();
    for leaf in load_leaves(records, room_id).await? {
        at.entry(leaf.version).or_default().push(leaf.key);
    }
    let highest = at.last_key_value().map_or(0, |(v, _)| *v);
    let shared = at
        .into_iter()
        .filter_map(|(version, keys)| {
            let row = rows.get(by_version_key(room_id, version).as_bytes());
            let listed = keys
                .iter()
                .find(|k| row.map(Vec::as_slice) == Some(k.as_bytes()))
                .cloned();
            (keys.len() > 1 || listed.is_none()).then_some(SharedVersion {
                version,
                keys,
                listed,
            })
        })
        .collect();
    Ok((shared, highest))
}

/// Add to `batch` the index rows for records `moved` from `version` to versions no record
/// holds, where `version`'s row then names `stays`. The caller puts the records in it.
pub(super) fn stage_moved(
    batch: &mut Batch,
    room_id: &str,
    version: u64,
    moved: &[Record],
    stays: Option<&str>,
) -> Result<(), AppError> {
    let row = by_version_key(room_id, version);
    match stays {
        Some(key) => batch.insert_raw(row, key.as_bytes().to_vec()),
        None => batch.remove(row),
    };
    for record in moved {
        batch
            .insert_raw(
                leaf_key(room_id, &record.key),
                encode_leaf(record.version, &leaf_of(room_id, record)?),
            )
            .insert_raw(
                by_version_key(room_id, record.version),
                record.key.as_bytes().to_vec(),
            );
    }
    batch.insert(head_key(room_id), &HeadRow::stale())?;
    Ok(())
}

/// Every leaf row of the room, ordered by key — the commitment's order.
async fn load_leaves(records: &KeyspaceHandle, room_id: &str) -> Result<Vec<Leaf>, AppError> {
    let prefix = leaf_prefix(room_id);
    let mut out = Vec::new();
    for (k, v) in records.prefix_iter_raw(prefix.clone()).await? {
        let key = k
            .strip_prefix(prefix.as_bytes())
            .and_then(|k| std::str::from_utf8(k).ok())
            .ok_or_else(|| internal(room_id, "a leaf row's key is not a record key"))?
            .to_string();
        let (version, hash) =
            decode_leaf(&v).ok_or_else(|| internal(room_id, "a leaf row is not 40 bytes"))?;
        out.push(Leaf { key, version, hash });
    }
    // The store yields key order already; the commitment's order is not left to it.
    out.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(out)
}

/// How many times [`load_leaves_consistent`] rescans a room that keeps changing
/// under it before giving up. Callers that hold the room's record lock never
/// rescan; this bounds the work of one that does not.
const CONSISTENT_SCAN_ATTEMPTS: usize = 8;

/// The room's leaf rows as they stood at one moment, with the head row read at
/// that moment (VTI-B158).
///
/// The store offers no snapshot scan, and a plain prefix scan can straddle a
/// write: a root over leaves from two moments is one no member could ever
/// reproduce, and reads as the host equivocating. The head row is the room's
/// sequence lock: every write replaces it in the same atomic batch as its leaf
/// rows (`stale` with a fresh nonce, never equal to an earlier marker; a cached
/// head is only written over the marker it was computed after, and versions
/// only grow, so a `Fresh` row is never repeated either). So if the head row
/// reads byte-for-byte the same after the scan as before it, no write committed
/// in between and the scan saw exactly that state. A changed row means the scan
/// may be torn: rescan against the new row, a bounded number of times.
///
/// Hosts also hold the room's record lock while computing an answer's head
/// ([`crate::blobs::BlobHost::read_snapshot`]), under which the first scan
/// always validates; this check is what keeps the storage API honest for a
/// caller that does not.
async fn load_leaves_consistent(
    records: &KeyspaceHandle,
    room_id: &str,
    mut raw: Vec<u8>,
    mut row: HeadRow,
) -> Result<(Vec<u8>, HeadRow, Vec<Leaf>), AppError> {
    // `raw` is never a build marker ([`indexed_head`]), so a match below is a room
    // indexed throughout the scan.
    for _ in 0..CONSISTENT_SCAN_ATTEMPTS {
        let leaves = load_leaves(records, room_id).await?;
        if records.get_raw(head_key(room_id)).await?.as_deref() == Some(raw.as_slice()) {
            return Ok((raw, row, leaves));
        }
        // Written, or dropped for a rebuild ([`forget`]) mid-scan: rescan against the
        // row of the room as indexed now.
        (raw, row) = indexed_head(records, room_id).await?;
    }
    Err(AppError::Conflict(format!(
        "record index of `{room_id}`: the room kept changing while its head was computed; retry"
    )))
}

/// The head over `leaves`, and the trace for `key` if it is one of them — computed off
/// the async executor, since a large room is a lot of node hashes.
async fn compute(
    leaves: Vec<Leaf>,
    key: Option<String>,
) -> Result<(TreeHead, Option<InclusionProof>), AppError> {
    tokio::task::spawn_blocking(move || {
        let hashes: Vec<Hash> = leaves.iter().map(|l| l.hash).collect();
        let head = TreeHead {
            root: merkle::root_of(&hashes),
            record_count: hashes.len() as u64,
            head_version: leaves.iter().map(|l| l.version).max().unwrap_or(0),
        };
        let trace = key
            .and_then(|k| leaves.binary_search_by(|l| l.key.as_str().cmp(&k)).ok())
            .and_then(|index| merkle::inclusion_proof(&hashes, index));
        (head, trace)
    })
    .await
    .map_err(|e| AppError::Internal(format!("commit a room's records: {e}")))
}

/// The room's head and, when `key` is given, that record's trace — from one scan of the
/// leaf rows. A fresh cached head answers a head-only read without the scan.
pub(super) async fn head(
    records: &KeyspaceHandle,
    room_id: &str,
    key: Option<&str>,
) -> Result<(TreeHead, Option<InclusionProof>), AppError> {
    let (raw, row) = indexed_head(records, room_id).await?;
    if key.is_none()
        && let HeadRow::Fresh {
            root,
            record_count,
            head_version,
        } = &row
    {
        let root = merkle::from_multibase(root).map_err(|e| internal(room_id, e))?;
        return Ok((
            TreeHead {
                root,
                record_count: *record_count,
                head_version: *head_version,
            },
            None,
        ));
    }
    let (raw, row, leaves) = load_leaves_consistent(records, room_id, raw, row).await?;
    let (head, trace) = compute(leaves, key.map(str::to_string)).await?;
    if matches!(row, HeadRow::Stale { .. }) {
        // Cached only over the marker this read saw: a write since has replaced it, and
        // this head is then already old.
        let mut batch = Batch::new();
        batch
            .require_unchanged(head_key(room_id), raw)
            .insert(head_key(room_id), &HeadRow::fresh(&head))?;
        records.apply_batch(batch).await?;
    }
    Ok((head, trace))
}

/// Up to `want` of the room's records in `order`, by the version rows: versions above
/// `above` and below `below` (both exclusive, either absent), keys starting with
/// `key_prefix`. Reads only the version rows it walks and the records it returns.
pub(super) async fn page(
    records: &KeyspaceHandle,
    room_id: &str,
    key_prefix: Option<&str>,
    above: Option<u64>,
    below: Option<u64>,
    order: RecordOrder,
    want: usize,
) -> Result<Vec<Record>, AppError> {
    ensure(records, room_id).await?;
    let prefix = by_version_prefix(room_id);
    // A prefix filter may skip rows, so read ahead of the page — bounded per read.
    let batch = want.clamp(16, 1024);
    let opts = match order {
        RecordOrder::OldestFirst => {
            let opts = ScanOpts::new(prefix.clone(), batch);
            match above {
                Some(v) => opts.after(by_version_key(room_id, v)),
                None => opts,
            }
        }
        RecordOrder::NewestFirst => {
            let opts = ScanOpts::newest_first(prefix.clone(), batch);
            match below {
                Some(v) => opts.after(by_version_key(room_id, v)),
                None => opts,
            }
        }
    };
    let mut pager = records.scan_pager(opts);
    let mut out = Vec::with_capacity(want.min(1024));
    'walk: loop {
        let rows = pager.next_page().await?;
        if rows.is_empty() {
            break;
        }
        for (k, v) in rows {
            let version = version_of(&prefix, &k)
                .ok_or_else(|| internal(room_id, "a version row's key is not a version"))?;
            match order {
                RecordOrder::OldestFirst if below.is_some_and(|b| version >= b) => break 'walk,
                RecordOrder::NewestFirst if above.is_some_and(|a| version <= a) => break 'walk,
                _ => {}
            }
            let key = String::from_utf8(v)
                .map_err(|_| internal(room_id, "a version row does not name a key"))?;
            if key_prefix.is_some_and(|p| !key.starts_with(p)) {
                continue;
            }
            let record = match super::get_record(records, room_id, &key).await {
                Ok(r) => r,
                Err(AppError::NotFound(_)) => continue,
                Err(e) => return Err(e),
            };
            // Written in one batch with the record, so this holds; a row that does not
            // is not served under a version it no longer has.
            if record.version != version {
                continue;
            }
            out.push(record);
            if out.len() >= want {
                break 'walk;
            }
        }
    }
    Ok(out)
}

/// The highest version any record of the room holds, tombstones included: one seek on the
/// version rows. `None` for a room with no record. The room must be indexed ([`ensure`]).
pub(super) async fn highest_version(
    records: &KeyspaceHandle,
    room_id: &str,
) -> Result<Option<u64>, AppError> {
    let prefix = by_version_prefix(room_id);
    let rows = records
        .scan_pager(ScanOpts::newest_first(prefix.clone(), 1))
        .next_page()
        .await?;
    rows.first()
        .map(|(k, _)| {
            version_of(&prefix, k)
                .ok_or_else(|| internal(room_id, "a version row's key is not a version"))
        })
        .transpose()
}

/// The version a `by_version` row's key names.
fn version_of(prefix: &str, key: &[u8]) -> Option<u64> {
    std::str::from_utf8(key.strip_prefix(prefix.as_bytes())?)
        .ok()?
        .parse()
        .ok()
}

/// Remove every index row of the room, head first: an interrupted removal leaves the
/// room unindexed rather than indexed wrongly.
pub(super) async fn purge(records: &KeyspaceHandle, room_id: &str) -> Result<(), AppError> {
    forget(records, room_id).await?;
    for prefix in prefixes(room_id) {
        for k in records.prefix_keys(prefix).await? {
            records.remove(k).await?;
        }
    }
    Ok(())
}
