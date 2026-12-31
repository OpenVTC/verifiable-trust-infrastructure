//! Pulling a room from its write-primary — §7.3's read mirrors.
//!
//! # What a mirror is, and what it is not
//!
//! A mirror holds a **read-only copy** of a room primaried somewhere else. It
//! serves reads from that copy and refuses every write, naming the primary
//! (`vti_rooms::authz`). It is not a replica in the multi-writer sense: a room
//! has exactly one write-primary, MLS needs a single sequencer anyway, and
//! multi-primary replication is a stated non-goal.
//!
//! What a mirror **cannot** do is tamper. Records are signed and their AEAD
//! binds `roomId | key | version | epoch`, so a mirror that altered or
//! relocated one produces something that does not verify and does not open. The
//! only failures available to it are being **stale** or being **silent**, and
//! both are visible to a client watching the version watermark.
//!
//! # A mirror pulls as a member, because there is no other way to read
//!
//! This is the design decision the note left implicit, and it is worth stating
//! plainly: **a mirror presents a room-issued chain conferring `read`**, exactly
//! as any other reader does. There is no mirror-shaped exemption at the primary
//! and no new verb — the room admits the mirror the same way it admits a person,
//! and can stop admitting it the same way.
//!
//! Two consequences follow, and neither is hidden:
//!
//! - On `attributed` / `private` the mirror reads **ciphertext**, which is all
//!   it needs to store and all it can ever have. Mirroring one of those rooms
//!   gives the mirror operator nothing the primary's operator does not already
//!   have.
//! - On `open` the mirror reads cleartext, because everything on that tier is
//!   cleartext to whoever holds it. Mirroring an `open` room to a host you would
//!   not let read it is not a thing this can do, and pretending otherwise would
//!   be the dishonest option.
//!
//! # Credentials come from a file, deliberately
//!
//! A mirror is a service, not an agent: nothing mints presentations for it, so
//! it holds its own room credentials. They are read from an operator-supplied
//! file rather than a flag, because a credential on a command line is a
//! credential in the process table and in the shell history.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use vtc_client::rooms::RoomSession;
use vtc_client::{VtcClient, VtcError};
use vti_rooms::{Record, storage};

use crate::HostState;

/// One room this host mirrors, and everything needed to keep it current.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MirroredRoom {
    /// The room's DID — the same identifier the primary knows it by. A mirror
    /// that renamed what it copied would be a different room.
    pub room_id: String,
    /// Base URL of the write-primary.
    pub primary_url: String,
    /// The primary's DID. Binds this mirror's presentation to it, so a captured
    /// one is worthless elsewhere, and is the DID every answer from the primary
    /// must be signed by: a pull without it is refused. (Absent in a stored
    /// config reads as absent, so the refusal names the room.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_did: Option<String>,
    /// The membership credential the room issued this mirror.
    pub membership: String,
    /// Its authority chain, leaf first, conferring `read`.
    pub authority: Vec<String>,
    /// The DID this mirror signs its requests as — the party the chain's leaf
    /// grants to. A mismatch is refused at the primary, correctly and
    /// confusingly, so the two travel together.
    pub signer_did: String,
    /// That DID's private key, multibase.
    pub signer_key_multibase: String,
}

/// Written by hand so the signer's private key never reaches a log: a derived `Debug` would print it.
impl std::fmt::Debug for MirroredRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MirroredRoom")
            .field("room_id", &self.room_id)
            .field("primary_url", &self.primary_url)
            .field("primary_did", &self.primary_did)
            .field("membership", &self.membership)
            .field("authority", &self.authority)
            .field("signer_did", &self.signer_did)
            .field("signer_key_multibase", &"<redacted>")
            .finish()
    }
}

/// The file an operator points `--mirror-config` at.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MirrorConfig {
    #[serde(default)]
    pub rooms: Vec<MirroredRoom>,
}

impl MirrorConfig {
    /// Read the config, hardening it to owner-only first.
    ///
    /// It holds a private key and a room's credentials, so it gets the same
    /// treatment as every other secret this workspace writes to disk. The
    /// hardening is applied rather than merely asserted: a config an operator
    /// created with a permissive umask is the common case, so it is tightened to
    /// `0600` rather than refused. What is refused is a file that is *still*
    /// readable by other accounts afterwards — a filesystem that ignores the
    /// mode used to earn a warning and the key was read anyway (SEC-4254,
    /// VTI-B023). Keep the config on a filesystem that honours file modes.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        vti_common::secure_file::ensure_file_owner_only(path).map_err(|e| {
            anyhow::anyhow!("refusing to read the mirror config, which holds a private key: {e}")
        })?;
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }
}

/// What one pull did, for the log and for the tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PullOutcome {
    /// Records copied.
    pub copied: usize,
    /// The watermark this mirror now holds.
    pub watermark: u64,
}

/// How often one pull lists again because a record changed before it was fetched. A record
/// that is still changing after that waits for the next pull; no other record does.
const MAX_LISTINGS: usize = 3;

/// How many fetches in a row may fail at the primary itself before [`fill_gaps`] stops.
const MAX_PRIMARY_FAILURES: usize = 3;

/// The longest wait before a room whose comparison failed is compared again.
const MAX_COMPARISON_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// Pull everything the primary has that this mirror does not.
///
/// Resumes from the mirror's own watermark, so a pull is incremental and
/// interrupting one costs at most the records it had not yet stored. Tombstones
/// come through like any other record — that is why they exist, and a mirror
/// that skipped them would resurrect deletions on its next full rebuild.
///
/// # The watermark passes nothing that is not here
///
/// The next pull asks only for what is above the watermark, so a record below it
/// that was not stored would stay missing until somebody writes it again. A
/// listing is complete up to the last version it names, and nothing is known of
/// the versions above that. So the listed records are stored in version order,
/// and **only at the version the listing names**: one rewritten since then is left
/// alone, because its new version may lie above others this mirror has not seen.
/// The next listing names it again, at its new version.
///
/// # Failure is stale, never wrong
///
/// Any error leaves the mirror exactly as current as it was: each record is
/// stored as it arrives, and the watermark only advances past a record already
/// written. That holds for a record the primary removed between the listing and
/// the fetch too: the pull ends there, and the next listing no longer names it.
/// A mirror that cannot reach its primary keeps serving what it has,
/// which is the failure mode the design allows it — silent or stale, never
/// forged.
pub async fn pull_once(state: &HostState, mirror: &MirroredRoom) -> anyhow::Result<PullOutcome> {
    let primary = Primary::of(state, mirror).await?;
    let mut copied = 0;
    let mut result = Ok(());
    for _ in 0..MAX_LISTINGS {
        match pull_listed(state, &primary, &mut copied).await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    // A copy moved too: a watch armed at this host fires as at the primary.
    if copied > 0 {
        state.room_moved(&mirror.room_id).await;
    }
    result?;
    Ok(PullOutcome {
        copied,
        watermark: storage::get_room(state.rooms(), &mirror.room_id)
            .await?
            .watermark(),
    })
}

/// List what is above the watermark once and store it, counting into `copied`. Whether a
/// record had changed before it was fetched, so that a new listing has more to name.
async fn pull_listed(
    state: &HostState,
    primary: &Primary<'_>,
    copied: &mut usize,
) -> anyhow::Result<bool> {
    let room_id = &primary.mirror.room_id;
    let since = storage::get_room(state.rooms(), room_id).await?.watermark();

    // Read the listing to its END. A host pages now, and **absence of the
    // cursor is the only end-of-listing signal** — a mirror that took the first
    // page would silently stop replicating at the page size and look perfectly
    // healthy doing it. A short page says nothing.
    let mut pending: Vec<Listed> = Vec::new();
    let mut cursor: Option<String> = None;
    // A far side that will not end is a fault rather than a large room: at the
    // host's maximum page this is a quarter of a million records, and returning
    // what had been collected would reintroduce the silent-truncation defect
    // one layer up and with a longer array.
    const MAX_PAGES: usize = 500;
    for page in 0..=MAX_PAGES {
        if page == MAX_PAGES {
            anyhow::bail!(
                "room `{room_id}` did not finish listing after {MAX_PAGES} pages; refusing to \
                 replicate a prefix as though it were the room"
            );
        }
        let page = primary.list(Some(since), cursor.as_deref()).await?;
        pending.extend(page.rows);
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    // Ordered by version so an interrupted pull leaves a prefix rather than a
    // hole: the watermark then resumes from the last record actually stored,
    // and nothing between it and the primary's head is silently skipped.
    pending.sort_by_key(|r| r.version);

    let mut changed = false;
    for listed in pending {
        let Some(record) = primary.fetch(&listed).await? else {
            changed = true;
            continue;
        };
        // Under the room's record lock, as every record write is: a read pairs a record, its
        // index rows and the room's head from one moment (`vti_rooms::storage`).
        let _lock = state.files.records_lock(room_id).await;
        match storage::store_mirrored_record(state.rooms(), state.records(), room_id, record, now())
            .await
        {
            Ok(_) => *copied += 1,
            // A record the mirror already has is not an error: two pulls can
            // overlap, and refusing to go backwards is the storage layer doing
            // its job rather than a fault to abort on.
            Err(vti_common::error::AppError::Conflict(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(changed)
}

/// Fetch what the primary holds at or below this mirror's watermark and this mirror does not,
/// returning how many records that were.
///
/// No pull asks for those again, and a mirror whose pulls once moved the watermark past a
/// record it had not stored may miss some. So [`run`] does this once for each room after a
/// start. It costs the listing of the whole room, without a body: one request for each page. A body is
/// fetched only for a record that is missing here or older than the primary's.
///
/// A primary whose highest version is below the watermark has gone back, and gives the versions
/// after it out again: nothing is taken from it here.
///
/// A record that fails is passed over, and the error at the end says so. After
/// [`MAX_PRIMARY_FAILURES`] fetches in a row that failed at the primary itself, no more are
/// tried: each could take the client's whole timeout, and the other rooms wait meanwhile.
///
/// The watermark does not move, and nothing is removed: a record the primary no longer lists
/// stays, as it does on a pull. An interrupted run loses nothing, since the next one looks at
/// everything again.
pub async fn fill_gaps(state: &HostState, mirror: &MirroredRoom) -> anyhow::Result<usize> {
    let primary = Primary::of(state, mirror).await?;
    let room_id = &mirror.room_id;
    let through = storage::get_room(state.rooms(), room_id).await?.watermark();
    let mut filled = 0;
    let mut failed = 0;
    let mut primary_failures = 0;
    let mut cursor: Option<String> = None;
    let mut reached = 0;
    loop {
        let Page { rows, next, head } = primary.list(None, cursor.as_deref()).await?;
        if let Some(head) = head.filter(|h| *h < through) {
            tracing::warn!(
                room = %room_id,
                primary = %mirror.primary_url,
                head,
                watermark = through,
                "the primary is behind this mirror, as after a restore; nothing is filled from it"
            );
            return Ok(filled);
        }
        let last = rows.iter().map(|r| r.version).max().unwrap_or(0);
        for listed in rows {
            // Above the watermark it is the next pull's.
            if listed.version > through {
                continue;
            }
            // One record that fails holds up no other.
            match fill_gap(state, &primary, room_id, &listed).await {
                Ok(None) => {}
                Ok(Some(added)) => {
                    filled += usize::from(added);
                    primary_failures = 0;
                }
                Err(e)
                    if is_primary_failure(&e) && primary_failures + 1 == MAX_PRIMARY_FAILURES =>
                {
                    return Err(e.context(format!(
                        "room `{room_id}`: the primary failed {MAX_PRIMARY_FAILURES} times in a row; \
                         {filled} missing record(s) were filled"
                    )));
                }
                Err(e) => {
                    failed += 1;
                    primary_failures += usize::from(is_primary_failure(&e));
                    tracing::warn!(
                        room = %room_id,
                        version = listed.version,
                        error = %e,
                        "a record this mirror is missing could not be filled; going on with the others"
                    );
                }
            }
        }
        // Oldest first: past the watermark there is nothing more to look at.
        let Some(next) = next.filter(|_| last <= through) else {
            if failed > 0 {
                anyhow::bail!(
                    "room `{room_id}`: {failed} missing record(s) could not be filled, {filled} were"
                );
            }
            return Ok(filled);
        };
        if last <= reached {
            anyhow::bail!("room `{room_id}`: the primary's listing does not advance");
        }
        reached = last;
        cursor = Some(next);
    }
}

/// Whether the primary itself failed — not reached, too slow, overloaded or broken — rather
/// than one record.
fn is_primary_failure(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<VtcError>() {
        Some(VtcError::Transport(_)) => true,
        Some(VtcError::Http { status, .. } | VtcError::HttpStatus { status, .. }) => {
            matches!(status, 429 | 500..=599)
        }
        _ => false,
    }
}

/// Fetch and store one listed record, if this mirror lacks it. `None` when it does not, and
/// the primary was not asked; else whether there was something to add.
async fn fill_gap(
    state: &HostState,
    primary: &Primary<'_>,
    room_id: &str,
    listed: &Listed,
) -> anyhow::Result<Option<bool>> {
    if holds(state, room_id, listed).await? {
        return Ok(None);
    }
    // Rewritten meanwhile: its new version is above the watermark.
    let Some(record) = primary.fetch(listed).await? else {
        return Ok(Some(false));
    };
    let _lock = state.files.records_lock(room_id).await;
    match storage::fill_mirrored_record(state.rooms(), state.records(), room_id, record, now())
        .await
    {
        Ok(added) => Ok(Some(added)),
        Err(vti_common::error::AppError::Conflict(e)) => {
            tracing::warn!(
                room = %room_id,
                error = %e,
                "a record the primary lists cannot be added to this mirror"
            );
            Ok(Some(false))
        }
        Err(e) => Err(e.into()),
    }
}

/// Whether this mirror has the listed record, at its listed version or a later one.
async fn holds(state: &HostState, room_id: &str, listed: &Listed) -> anyhow::Result<bool> {
    match storage::get_record(state.records(), room_id, &listed.key).await {
        Ok(held) => Ok(held.version >= listed.version),
        Err(vti_common::error::AppError::NotFound(_)) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A row of the primary's listing.
struct Listed {
    key: String,
    version: u64,
}

/// One page of the primary's listing, the cursor of the next, and the room's highest version
/// there where the primary says it.
struct Page {
    rows: Vec<Listed>,
    next: Option<String>,
    head: Option<u64>,
}

/// A mirrored room's primary, asked as the member this mirror is.
struct Primary<'a> {
    mirror: &'a MirroredRoom,
    client: VtcClient,
    session: RoomSession,
}

impl<'a> Primary<'a> {
    async fn of(state: &HostState, mirror: &'a MirroredRoom) -> anyhow::Result<Self> {
        let room = storage::get_room(state.rooms(), &mirror.room_id).await?;
        if !room.is_mirror() {
            anyhow::bail!(
                "room `{}` is not registered here as a mirror; refusing to pull into a primary",
                mirror.room_id
            );
        }

        // Every answer is believed only if the primary signed it, so the primary's DID must be
        // known: without it there is no one to hold the proof to.
        let Some(primary_did) = mirror.primary_did.as_deref() else {
            anyhow::bail!(
                "room `{}` names no primary DID (`primary_did`); a mirror checks the proof on each answer against it",
                mirror.room_id
            );
        };
        Ok(Self {
            mirror,
            client: VtcClient::anonymous(&mirror.primary_url, primary_did),
            session: RoomSession::new(
                &mirror.room_id,
                mirror.membership.clone(),
                mirror.authority.clone(),
            )?,
        })
    }

    /// One page of the listing above `since`, and the cursor of the next.
    async fn list(&self, since: Option<u64>, cursor: Option<&str>) -> anyhow::Result<Page> {
        let page = self
            .client
            .list_records(
                &self.session,
                None,
                since,
                cursor,
                &self.mirror.signer_did,
                &self.mirror.signer_key_multibase,
            )
            .await?;
        let rows = page.records.iter().map(|row| {
            let key = row.get("key").and_then(serde_json::Value::as_str);
            let version = row.get("version").and_then(serde_json::Value::as_u64);
            // A row passed over would be a record the watermark moves past.
            let (Some(key), Some(version)) = (key, version) else {
                anyhow::bail!(
                    "room `{}`: the primary listed a record without its key or version",
                    self.mirror.room_id
                );
            };
            Ok(Listed {
                key: key.to_string(),
                version,
            })
        });
        Ok(Page {
            rows: rows.collect::<anyhow::Result<_>>()?,
            next: page.cursor,
            head: page.head_version,
        })
    }

    /// The listed record, or `None` where it has been rewritten since it was listed.
    async fn fetch(&self, listed: &Listed) -> anyhow::Result<Option<Record>> {
        // The listing carries metadata only, so the body is a second call. That
        // is the same shape a member's read takes, and it is why a mirror needs
        // `read` rather than some listing-only grant.
        let full = self
            .client
            .get_record(
                &self.session,
                &listed.key,
                &self.mirror.signer_did,
                &self.mirror.signer_key_multibase,
            )
            .await?;
        // The wire is not this host's storage format. It used to be — a get
        // response deserialised straight into `Record`, which worked only
        // because the response *was* the storage record — and that coupling is
        // what put a storage type on the wire. `Record::from_wire` is the stated
        // inverse of `Record::committed`, so the mirror now reads a response and
        // rebuilds a record, rather than assuming they are one thing.
        let wire: vti_rooms::wire::GetRecordResponse = serde_json::from_value(full.clone())?;
        let mut record = Record::from_wire(&wire.record)?;
        if record.key != listed.key || record.version < listed.version {
            anyhow::bail!(
                "room `{}`: the primary answered `{}` at version {} for `{}`, listed at {}",
                self.mirror.room_id,
                record.key,
                record.version,
                listed.key,
                listed.version
            );
        }
        if record.version > listed.version {
            return Ok(None);
        }
        // The primary's record times, as `rooms/records/get/0.3` serves them: a copy keeps
        // what the primary recorded, never its own arrival time, and a primary that served
        // none (an older one, or a record it stored before it kept them) leaves them absent.
        let at = |name: &str| {
            full.get(name)
                .and_then(serde_json::Value::as_str)
                .and_then(vti_rooms::clock::parse_rfc3339)
                .filter(|t| *t >= std::time::UNIX_EPOCH)
                .map(vti_rooms::clock::unix_secs)
        };
        record.created_at = at("createdAt");
        record.body_stored_at = at("bodyStoredAt");
        record.created_by = full
            .get("createdBy")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        Ok(Some(record))
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where one room's comparison with its primary stands ([`run`]).
#[derive(Debug, Default)]
enum Comparison {
    #[default]
    Due,
    /// It failed: not again before `at`, `wait` after the failure.
    Waiting {
        at: Instant,
        wait: Duration,
    },
    Done,
}

impl Comparison {
    fn is_due(&self, now: Instant) -> bool {
        match self {
            Self::Due => true,
            Self::Waiting { at, .. } => now >= *at,
            Self::Done => false,
        }
    }

    /// It failed at `now`: wait twice as long as before, starting from the pull interval, up
    /// to [`MAX_COMPARISON_WAIT`]. The new wait.
    fn failed(&mut self, now: Instant, interval: Duration) -> Duration {
        let before = match self {
            Self::Waiting { wait, .. } => *wait,
            _ => interval,
        };
        let wait = before.saturating_mul(2).min(MAX_COMPARISON_WAIT);
        *self = Self::Waiting {
            at: now + wait,
            wait,
        };
        wait
    }
}

/// Keep every configured mirror current, forever.
///
/// One sequential pass per interval rather than a task per room: a mirror is
/// not latency-critical (it serves a copy, and a client that needs the newest
/// record reads the primary), and a task per room turns one unreachable primary
/// into unbounded concurrent retries.
///
/// After a room's first successful pull it is compared once with its primary
/// ([`fill_gaps`]), and again while that fails, each time after twice the wait.
pub async fn run(state: std::sync::Arc<HostState>, config: MirrorConfig, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs.max(1));
    let mut comparisons: HashMap<&str, Comparison> = HashMap::new();
    loop {
        for mirror in &config.rooms {
            let pulled = pull_once(&state, mirror).await;
            let reached = pulled.is_ok();
            match pulled {
                Ok(outcome) if outcome.copied > 0 => tracing::info!(
                    room = %mirror.room_id,
                    copied = outcome.copied,
                    watermark = outcome.watermark,
                    "mirror pulled from primary"
                ),
                Ok(_) => tracing::debug!(room = %mirror.room_id, "mirror already current"),
                // Logged and carried on: an unreachable primary makes this
                // mirror stale, which is a state the design allows it to be and
                // a client can detect. Stopping the loop would make every other
                // mirror stale too.
                Err(e) => tracing::warn!(
                    room = %mirror.room_id,
                    primary = %mirror.primary_url,
                    error = %e,
                    "mirror pull failed; serving what we have"
                ),
            }
            let comparison = comparisons.entry(&mirror.room_id).or_default();
            if !reached || !comparison.is_due(Instant::now()) {
                continue;
            }
            match fill_gaps(&state, mirror).await {
                Ok(filled) => {
                    *comparison = Comparison::Done;
                    if filled > 0 {
                        tracing::info!(
                            room = %mirror.room_id,
                            filled,
                            "mirror was missing records its primary holds; they are here now"
                        );
                    }
                }
                Err(e) => {
                    let wait = comparison.failed(Instant::now(), interval);
                    tracing::warn!(
                        room = %mirror.room_id,
                        primary = %mirror.primary_url,
                        error = format!("{e:#}"),
                        again_in_secs = wait.as_secs(),
                        "mirror could not be compared with its primary; it will be tried again"
                    );
                }
            }
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
#[path = "mirror_tests.rs"]
mod pull_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MirroredRoom {
        MirroredRoom {
            room_id: "did:webvh:room.example".into(),
            primary_url: "https://primary.example.org".into(),
            primary_did: Some("did:web:primary.example.org".into()),
            membership: "vmc".into(),
            authority: vec!["vac-read".into()],
            signer_did: "did:key:zMirror".into(),
            signer_key_multibase: "z6Mk…".into(),
        }
    }

    /// The config is operator-authored JSON, so its member names are a contract.
    #[test]
    fn the_config_round_trips_under_its_wire_names() {
        let config = MirrorConfig {
            rooms: vec![sample()],
        };
        let v = serde_json::to_value(&config).unwrap();
        let room = &v["rooms"][0];
        assert!(room.get("roomId").is_some(), "{v}");
        assert!(room.get("primaryUrl").is_some(), "{v}");
        assert!(room.get("signerKeyMultibase").is_some(), "{v}");

        let back: MirrorConfig = serde_json::from_value(v).unwrap();
        assert_eq!(back.rooms[0].room_id, sample().room_id);
    }

    /// A primary's DID is optional, and its absence must not read as an empty
    /// string — that would bind the presentation to a party named "".
    #[test]
    fn an_absent_primary_did_stays_absent() {
        let json = serde_json::json!({
            "rooms": [{
                "roomId": "did:webvh:room.example",
                "primaryUrl": "https://primary.example.org",
                "membership": "vmc",
                "authority": ["vac"],
                "signerDid": "did:key:zMirror",
                "signerKeyMultibase": "z6Mk",
            }]
        });
        let config: MirrorConfig = serde_json::from_value(json).unwrap();
        assert_eq!(config.rooms[0].primary_did, None);
    }

    /// An empty config is a valid one: a host with no mirrors is the ordinary
    /// case, and it must not need the member spelled out.
    #[test]
    fn an_empty_config_is_valid() {
        let config: MirrorConfig = serde_json::from_str("{}").unwrap();
        assert!(config.rooms.is_empty());
    }
}
