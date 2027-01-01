//! Background memtable flusher for a local fjall database.
//!
//! fjall 3.1 (checked against 3.1.12 and 3.1.13) only flushes a keyspace's
//! memtable to disk once that one keyspace holds `max_memtable_size`
//! (64 MiB by default) of unflushed writes. Its database-wide write-buffer
//! limit (`Builder::max_write_buffer_size`) is stored but never read, and
//! its journal limit (`max_journaling_size`) is only checked while a flush
//! runs. A service that spreads its writes over many small keyspaces — the
//! VTA has ~37 — therefore never flushes at all: every write it has ever
//! made, including every overwritten version of a record, stays in memory
//! and is replayed from the journal at startup. On staging this OOM-killed
//! keyring runner VTAs whose live data was under 1 MB.
//!
//! [`Flusher`] closes that gap from the outside. A background thread checks
//! the database's unflushed bytes every [`FlushPolicy::interval`] and seals
//! (`rotate_memtable`) every non-empty keyspace when the total reaches
//! [`FlushPolicy::write_buffer_limit`], or when anything has sat unflushed
//! for [`FlushPolicy::max_idle`]. Sealing *every* keyspace, not just the
//! largest, matters: fjall can only delete a journal file once every
//! keyspace has flushed past it, so one quiet keyspace would otherwise pin
//! the whole journal. The first check runs as soon as the thread starts, so
//! a database that replayed a large journal on open drains it right away.
//!
//! `max_memtable_size` is not a usable fix on its own: fjall persists it
//! when a keyspace is created and reads it back on every open, so changing
//! it only affects keyspaces created afterwards.
//!
//! Two things the flusher reports, because nothing else can see them:
//!
//! - **A stalled flush.** fjall frees unflushed bytes only when a flush
//!   worker *finishes*. If flushes stop finishing (a stalled disk, or a
//!   worker that failed and poisoned the database) every later pass seals
//!   nothing new and the backlog sits in memory and in the journal. Once
//!   unflushed bytes have stayed at or over the limit for
//!   [`FlushPolicy::stall_after`] the flusher logs it at `error`, with the
//!   queued flushes and journal files, and logs again when it clears. On the
//!   VTA Farm a store reached 24.49 MiB unflushed against a 16 MiB limit
//!   before it was poisoned, and the only sign was the replay at restart.
//! - **Where the disk goes.** fjall logs keyspaces by numeric id only. At
//!   start and every [`FlushPolicy::report_every`] the flusher logs one line
//!   naming each keyspace with its id, disk use and table count, plus the
//!   journal's, so a full volume can be traced to a keyspace from the logs.
//!
//! - **Fragmented keyspaces.** A keyspace written in ascending key order
//!   (audit checkpoints, keyed by sequence) gets one new table per seal, and
//!   fjall's leveled compaction moves such non-overlapping tables down a
//!   level without merging them. Each seal leaves one more table for good:
//!   a VTA's `audit_checkpoint` reached 911 tables of about 740 bytes in
//!   three days, its open files passed the process's limit of 1024, and the
//!   flush workers failed with "Too many open files" and poisoned the store
//!   (VTI dev server, 17 Dec 2026). At start and with every size report the
//!   flusher major-compacts each keyspace of more than
//!   [`FRAGMENTED_TABLES`] tables that is small enough to rewrite quickly
//!   ([`MAJOR_COMPACT_MAX_BYTES`]), and names a larger one at `warn`.
//!
//! The fjall calls used here (`write_buffer_size`, `rotate_memtable`,
//! `outstanding_flushes`, `Keyspace::id`, `journal_disk_space`,
//! `table_count`, `major_compact`) are
//! public but `#[doc(hidden)]`. Re-check this module when bumping fjall:
//! if upstream starts enforcing the write-buffer limit itself, it can go.

use std::sync::{PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use fjall::{Database, KeyspaceCreateOptions};
use tracing::{debug, error, info, warn};

/// Unflushed-bytes limit used when `fjall.write_buffer` is not configured.
/// Small enough to sit comfortably inside a 64 MiB pod alongside the
/// service itself; large enough that a busy service writes tables of a
/// reasonable size rather than many tiny ones.
pub const DEFAULT_WRITE_BUFFER_LIMIT: u64 = 8 * 1024 * 1024; // 8 MiB

/// How often the flusher checks the database. The check is two atomic
/// reads, so this is cheap.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);

/// Longest a write may sit only in memory before it is flushed, however
/// small the backlog is. Keeps a quiet service's journal short, so a
/// restart replays little.
pub const DEFAULT_MAX_IDLE: Duration = Duration::from_secs(300);

/// How long unflushed bytes may stay at or over the limit before the
/// flusher reports flushes as stalled. A healthy flush of a few MiB takes
/// well under a second and the flusher seals every [`DEFAULT_INTERVAL`], so
/// a minute over the limit means flushes are not finishing.
pub const DEFAULT_STALL_AFTER: Duration = Duration::from_secs(60);

/// How often the flusher logs each keyspace's disk use.
pub const DEFAULT_REPORT_EVERY: Duration = Duration::from_secs(60 * 60);

/// Longest [`Flusher`]'s `Drop` waits for the thread to stop. A seal only
/// queues work for fjall's own flush workers, so the thread normally stops
/// at once; this bounds shutdown if a disk stalls mid-call.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest a store waits, as it opens, for one this process closed before whose
/// flusher outlasted [`STOP_TIMEOUT`].
const LEFT_TIMEOUT: Duration = Duration::from_secs(60);

/// Flushers left to finish on their own. Until one has, its database, and so
/// that directory's lock, is held by this process.
static LEFT: std::sync::Mutex<Vec<JoinHandle<()>>> = std::sync::Mutex::new(Vec::new());

/// Wait, at most [`LEFT_TIMEOUT`], for the flushers this process left behind.
/// Whether there were any: if so, a store found locked may be free now.
pub(super) fn wait_for_left() -> bool {
    let deadline = Instant::now() + LEFT_TIMEOUT;
    let mut any = false;
    loop {
        let waiting = {
            let mut left = LEFT.lock().unwrap_or_else(PoisonError::into_inner);
            let before = !left.is_empty();
            left.retain(|thread| !thread.is_finished());
            if before && !any && !left.is_empty() {
                warn!("the store was closed while its disk was slow; waiting for its last writes");
            }
            any |= before;
            !left.is_empty()
        };
        if !waiting || Instant::now() >= deadline {
            return any;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A keyspace with more tables than this is compacted (see the module
/// docs). A healthy leveled keyspace holds a handful.
pub const FRAGMENTED_TABLES: usize = 32;

/// Largest keyspace the flusher major-compacts. Major compaction rewrites the
/// whole keyspace on the flusher's thread, so it is kept to keyspaces that
/// rewrite in well under a second; a larger fragmented one is reported.
pub const MAJOR_COMPACT_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// When the [`Flusher`] seals the database's memtables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlushPolicy {
    /// How often to check.
    pub interval: Duration,
    /// Flush as soon as this many bytes are unflushed across all keyspaces.
    pub write_buffer_limit: u64,
    /// Flush anything still unflushed after this long.
    pub max_idle: Duration,
    /// Report flushes as stalled once unflushed bytes have stayed at or
    /// over `write_buffer_limit` this long.
    pub stall_after: Duration,
    /// Log each keyspace's disk use this often (and once at start).
    pub report_every: Duration,
}

impl Default for FlushPolicy {
    fn default() -> Self {
        Self {
            interval: DEFAULT_INTERVAL,
            write_buffer_limit: DEFAULT_WRITE_BUFFER_LIMIT,
            max_idle: DEFAULT_MAX_IDLE,
            stall_after: DEFAULT_STALL_AFTER,
            report_every: DEFAULT_REPORT_EVERY,
        }
    }
}

impl FlushPolicy {
    /// The default policy with the write-buffer limit taken from
    /// `fjall.write_buffer` / `STORAGE_FJALL_WRITE_BUFFER` when set.
    pub fn from_write_buffer(write_buffer: Option<u64>) -> Self {
        Self {
            write_buffer_limit: write_buffer.unwrap_or(DEFAULT_WRITE_BUFFER_LIMIT),
            ..Self::default()
        }
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn with_max_idle(mut self, max_idle: Duration) -> Self {
        self.max_idle = max_idle;
        self
    }

    pub fn with_stall_after(mut self, stall_after: Duration) -> Self {
        self.stall_after = stall_after;
        self
    }

    pub fn with_report_every(mut self, report_every: Duration) -> Self {
        self.report_every = report_every;
        self
    }
}

/// What [`StallWatch::observe`] saw change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stall {
    /// Unflushed bytes have stayed at or over the limit for `for_`.
    Began { for_: Duration },
    /// They came back under the limit after a reported stall lasting `for_`.
    Cleared { for_: Duration },
}

/// Tracks how long unflushed bytes have stayed at or over the limit, and
/// says once when that becomes a stall and once when it clears.
#[derive(Debug, Default)]
struct StallWatch {
    over_since: Option<Instant>,
    reported: bool,
}

impl StallWatch {
    fn observe(&mut self, now: Instant, over_limit: bool, stall_after: Duration) -> Option<Stall> {
        if !over_limit {
            let since = self.over_since.take()?;
            return std::mem::take(&mut self.reported).then(|| Stall::Cleared {
                for_: now.saturating_duration_since(since),
            });
        }
        let since = *self.over_since.get_or_insert(now);
        let for_ = now.saturating_duration_since(since);
        if !self.reported && for_ >= stall_after {
            self.reported = true;
            return Some(Stall::Began { for_ });
        }
        None
    }
}

/// One keyspace's line in a [`SizeReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyspaceSize {
    pub name: String,
    /// fjall's internal id: the number its own log lines and on-disk paths
    /// (`keyspaces/<id>/`) use.
    pub id: u64,
    pub disk_bytes: u64,
    pub tables: usize,
}

/// The database's disk use, by keyspace and journal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SizeReport {
    /// Largest first.
    pub keyspaces: Vec<KeyspaceSize>,
    pub journal_bytes: u64,
    pub journal_files: usize,
}

impl SizeReport {
    pub fn total_bytes(&self) -> u64 {
        self.journal_bytes + self.keyspaces.iter().map(|k| k.disk_bytes).sum::<u64>()
    }
}

/// Read the database's disk use. The loop is over the database's own
/// keyspaces, as in [`flush_all`]; a keyspace that cannot be opened is
/// left out.
pub fn size_report(db: &Database) -> SizeReport {
    let mut keyspaces: Vec<KeyspaceSize> = db
        .list_keyspace_names()
        .into_iter()
        .filter_map(|name| {
            let name: &str = &name;
            let ks = db.keyspace(name, KeyspaceCreateOptions::default).ok()?;
            Some(KeyspaceSize {
                name: name.to_string(),
                id: ks.id(),
                disk_bytes: ks.disk_space(),
                tables: ks.table_count(),
            })
        })
        .collect();
    keyspaces.sort_by(|a, b| b.disk_bytes.cmp(&a.disk_bytes).then(a.name.cmp(&b.name)));
    SizeReport {
        keyspaces,
        // Fails only if the journal writer's lock was poisoned by a panic;
        // the report is advisory, so it then reads as zero.
        journal_bytes: db.journal_disk_space().unwrap_or(0),
        journal_files: db.journal_count(),
    }
}

fn log_sizes(db: &Database) {
    let report = size_report(db);
    let keyspaces = report
        .keyspaces
        .iter()
        .map(|k| {
            format!(
                "{}#{} {} ({} tables)",
                k.name,
                k.id,
                crate::config::human_bytes(k.disk_bytes),
                k.tables
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    info!(
        total = %crate::config::human_bytes(report.total_bytes()),
        journal = %crate::config::human_bytes(report.journal_bytes),
        journal_files = report.journal_files,
        %keyspaces,
        "store disk use by keyspace"
    );
}

/// What one [`flush_all`] pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlushPass {
    /// Keyspaces sealed and queued for flushing.
    pub sealed: usize,
    /// Keyspaces that could not be sealed. Each is logged at `error`.
    pub failed: usize,
}

/// Seal every keyspace that holds unflushed writes, queueing each for
/// fjall's flush workers. Empty keyspaces are skipped by fjall itself, so
/// this is safe to call at any time.
///
/// The loop is over the database's own keyspaces, whose names are fixed by
/// the services (`vta-keyspaces`, the VTC's keyspace list), not by callers.
pub fn flush_all(db: &Database) -> FlushPass {
    let mut pass = FlushPass::default();
    for name in db.list_keyspace_names() {
        let name: &str = &name;
        // Opening an existing keyspace returns the live handle; the create
        // options are only used when the keyspace does not exist yet, which
        // cannot happen for a name the database just listed (barring a
        // concurrent delete, which then simply fails below).
        match db
            .keyspace(name, KeyspaceCreateOptions::default)
            .and_then(|ks| ks.rotate_memtable())
        {
            Ok(true) => pass.sealed += 1,
            Ok(false) => {}
            Err(e) => {
                pass.failed += 1;
                error!(keyspace = name, error = %e, "flusher: could not seal memtable; its writes stay in memory");
            }
        }
    }
    pass
}

/// What one [`compact_fragmented`] pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompactPass {
    /// Keyspaces major-compacted.
    pub compacted: usize,
    /// Tables before and after, over the compacted keyspaces.
    pub tables_before: usize,
    pub tables_after: usize,
    /// Fragmented keyspaces left alone because they are over
    /// [`MAJOR_COMPACT_MAX_BYTES`], or whose compaction failed. Each is
    /// logged at `warn`.
    pub skipped: usize,
}

/// Major-compact every keyspace holding more than [`FRAGMENTED_TABLES`]
/// tables and at most [`MAJOR_COMPACT_MAX_BYTES`] on disk. See the module
/// docs for why fjall leaves such keyspaces fragmented.
///
/// The loop is over the database's own keyspaces, as in [`flush_all`].
pub fn compact_fragmented(db: &Database) -> CompactPass {
    let mut pass = CompactPass::default();
    for name in db.list_keyspace_names() {
        let name: &str = &name;
        let Ok(ks) = db.keyspace(name, KeyspaceCreateOptions::default) else {
            continue;
        };
        let tables = ks.table_count();
        if tables <= FRAGMENTED_TABLES {
            continue;
        }
        let disk = ks.disk_space();
        if disk > MAJOR_COMPACT_MAX_BYTES {
            pass.skipped += 1;
            warn!(
                keyspace = name,
                tables,
                disk = %crate::config::human_bytes(disk),
                "store keyspace is fragmented but too large to compact in the background; each table holds an open file"
            );
            continue;
        }
        match ks.major_compact() {
            Ok(()) => {
                let after = ks.table_count();
                pass.compacted += 1;
                pass.tables_before += tables;
                pass.tables_after += after;
                info!(
                    keyspace = name,
                    tables_before = tables,
                    tables_after = after,
                    "flusher: compacted a fragmented keyspace"
                );
            }
            Err(e) => {
                pass.skipped += 1;
                warn!(keyspace = name, tables, error = %e, "flusher: could not compact a fragmented keyspace");
            }
        }
    }
    pass
}

/// A running background flusher. Stops, and releases its handle on the
/// database, when dropped.
pub struct Flusher {
    stop: Option<mpsc::Sender<()>>,
    /// Disconnects when the thread exits, so `Drop` can wait with a bound.
    /// In a `Mutex` only to make `Flusher` `Sync`; `Drop` reaches it
    /// through `get_mut`, without locking.
    stopped: std::sync::Mutex<mpsc::Receiver<()>>,
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for Flusher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Flusher").finish_non_exhaustive()
    }
}

impl Flusher {
    /// Start flushing `db` according to `policy`. Fails only if the OS
    /// refuses to start a thread.
    ///
    /// Callers fail store startup on that error rather than run without a
    /// flusher: a store that never flushes grows until it is OOM-killed, so a
    /// refusal at startup is the safer and more visible failure.
    pub fn spawn(db: Database, policy: FlushPolicy) -> std::io::Result<Self> {
        Self::spawn_with(db, policy, || {})
    }

    /// [`Flusher::spawn`], running `on_start` first on the new thread. Lets
    /// a test hold the thread back, as a busy host's scheduler can.
    fn spawn_with(
        db: Database,
        policy: FlushPolicy,
        on_start: impl FnOnce() + Send + 'static,
    ) -> std::io::Result<Self> {
        // What the journal replay put back in memory, read here, before the
        // caller has the store and can write to it. Read on the thread
        // instead, it also counted whatever the caller wrote before the
        // thread got to run, and sealed that too: the flush advanced the
        // database's sequence number under the caller's feet, which made
        // the "one write is one journal record" tests flaky on CI.
        let replayed = db.write_buffer_size();
        let (stop, stop_rx) = mpsc::channel::<()>();
        let (exited, stopped) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("fjall-flusher".into())
            .spawn(move || {
                // Dropped when the thread returns, however it returns.
                let _exited = exited;
                on_start();
                run(&db, policy, replayed, &stop_rx);
            })?;
        Ok(Self {
            stop: Some(stop),
            stopped: std::sync::Mutex::new(stopped),
            thread: Some(thread),
        })
    }
}

impl Drop for Flusher {
    fn drop(&mut self) {
        // Dropping the sender wakes the thread at once (Disconnected).
        // Waiting for it guarantees its clone of the database is gone before
        // we return, so a caller that drops the store and reopens the same
        // directory does not find it still locked. The wait is bounded: if the
        // thread is stuck in a stalled disk call, shutdown goes on without it
        // and the thread finishes (and releases the database) on its own. An
        // open that comes before that waits for it ([`wait_for_left`]).
        drop(self.stop.take());
        let Some(thread) = self.thread.take() else {
            return;
        };
        let stopped = self
            .stopped
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match stopped.recv_timeout(STOP_TIMEOUT) {
            Err(mpsc::RecvTimeoutError::Disconnected) | Ok(()) => {
                let _ = thread.join();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                error!(
                    timeout_secs = STOP_TIMEOUT.as_secs(),
                    "flusher: thread did not stop in time; leaving it to finish on its own"
                );
                LEFT.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(thread);
            }
        }
    }
}

/// `replayed` is the unflushed bytes the database held when it was handed
/// to the flusher, i.e. what its journal replay restored.
fn run(db: &Database, policy: FlushPolicy, replayed: u64, stopped: &mpsc::Receiver<()>) {
    log_sizes(db);
    compact_fragmented(db);
    let mut last_report = Instant::now();
    let mut stall = StallWatch::default();

    // Startup: whatever the journal replay put back in memory goes to disk.
    // Writes made since are left to the loop below, like any other.
    let mut failing_passes: u64 = 0;
    if replayed > 0 {
        let pass = flush_all(db);
        info!(
            unflushed = %crate::config::human_bytes(replayed),
            keyspaces = pass.sealed,
            "flusher: flushing writes replayed from the journal"
        );
        note_failures(pass, &mut failing_passes);
    }

    let mut dirty_since: Option<Instant> = None;
    loop {
        match stopped.recv_timeout(policy.interval) {
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // Disconnected (the Flusher was dropped) or an explicit stop.
            _ => return,
        }

        if last_report.elapsed() >= policy.report_every {
            compact_fragmented(db);
            log_sizes(db);
            last_report = Instant::now();
        }

        let unflushed = db.write_buffer_size();
        note_stall(
            stall.observe(
                Instant::now(),
                unflushed >= policy.write_buffer_limit,
                policy.stall_after,
            ),
            db,
            unflushed,
            policy.write_buffer_limit,
        );
        if unflushed == 0 {
            dirty_since = None;
            continue;
        }
        let since = *dirty_since.get_or_insert_with(Instant::now);

        let over_limit = unflushed >= policy.write_buffer_limit;
        if over_limit || since.elapsed() >= policy.max_idle {
            let pass = flush_all(db);
            debug!(
                unflushed = %crate::config::human_bytes(unflushed),
                keyspaces = pass.sealed,
                reason = if over_limit { "write buffer limit" } else { "idle" },
                "flusher: sealed memtables"
            );
            note_failures(pass, &mut failing_passes);
            dirty_since = None;
        }
    }
}

fn note_stall(stall: Option<Stall>, db: &Database, unflushed: u64, limit: u64) {
    match stall {
        Some(Stall::Began { for_ }) => error!(
            unflushed = %crate::config::human_bytes(unflushed),
            limit = %crate::config::human_bytes(limit),
            over_limit_secs = for_.as_secs(),
            queued_flushes = db.outstanding_flushes(),
            journal_files = db.journal_count(),
            "flusher: flushes are not finishing; unflushed writes stay in memory and the \
             journal keeps growing (a stalled disk, or a failed flush that poisoned the store)"
        ),
        Some(Stall::Cleared { for_ }) => warn!(
            unflushed = %crate::config::human_bytes(unflushed),
            after_secs = for_.as_secs(),
            "flusher: flushes are finishing again"
        ),
        None => {}
    }
}

/// Track passes in a row that failed to seal some keyspace, so a persistent
/// failure reads as one in the logs instead of as isolated errors.
fn note_failures(pass: FlushPass, failing_passes: &mut u64) {
    if pass.failed == 0 {
        if *failing_passes > 0 {
            warn!(
                after_failing_passes = *failing_passes,
                "flusher: sealing memtables recovered"
            );
        }
        *failing_passes = 0;
        return;
    }
    *failing_passes += 1;
    error!(
        failed_keyspaces = pass.failed,
        consecutive_failing_passes = *failing_passes,
        "flusher: memtables could not be sealed; memory will keep growing until this clears"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_until(mut f: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if f() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// Writes spread across many keyspaces, none reaching fjall's own
    /// 64 MiB per-keyspace trigger. Without the flusher fjall keeps all of
    /// it in memory (the staging OOM); with it, unflushed bytes come back
    /// down and data lands in on-disk tables.
    fn write_spread(db: &Database, keyspaces: usize, per_keyspace: usize) -> Vec<fjall::Keyspace> {
        let kss: Vec<_> = (0..keyspaces)
            .map(|i| {
                db.keyspace(&format!("ks{i}"), KeyspaceCreateOptions::default)
                    .unwrap()
            })
            .collect();
        let value = vec![7u8; 1024];
        for n in 0..per_keyspace as u32 {
            for ks in &kss {
                ks.insert(n.to_be_bytes(), &value).unwrap();
            }
        }
        kss
    }

    #[test]
    fn without_flusher_small_keyspaces_never_flush() {
        // Documents the fjall behaviour this module exists for. If this
        // starts failing after a fjall bump, upstream may have fixed it.
        let dir = tempfile::tempdir().unwrap();
        let db = Database::builder(dir.path()).open().unwrap();
        let kss = write_spread(&db, 10, 2_000); // ~20 MiB
        std::thread::sleep(Duration::from_millis(500));
        assert!(db.write_buffer_size() > 16 * 1024 * 1024);
        assert_eq!(kss.iter().map(|k| k.table_count()).sum::<usize>(), 0);
    }

    #[test]
    fn flusher_enforces_the_write_buffer_limit() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::builder(dir.path()).open().unwrap();
        let _flusher = Flusher::spawn(
            db.clone(),
            FlushPolicy::from_write_buffer(Some(2 * 1024 * 1024))
                .with_interval(Duration::from_millis(50)),
        )
        .unwrap();

        let kss = write_spread(&db, 10, 2_000); // ~20 MiB
        assert!(
            wait_until(|| db.write_buffer_size() < 2 * 1024 * 1024),
            "unflushed bytes stayed at {}",
            db.write_buffer_size()
        );
        assert!(kss.iter().map(|k| k.table_count()).sum::<usize>() > 0);
        // Every key is still readable after the flush.
        for ks in &kss {
            assert_eq!(ks.len().unwrap(), 2_000);
        }
    }

    #[test]
    fn flusher_flushes_a_small_backlog_once_idle() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::builder(dir.path()).open().unwrap();
        let _flusher = Flusher::spawn(
            db.clone(),
            FlushPolicy::default()
                .with_interval(Duration::from_millis(50))
                .with_max_idle(Duration::from_millis(200)),
        )
        .unwrap();

        let ks = db
            .keyspace("quiet", KeyspaceCreateOptions::default)
            .unwrap();
        ks.insert("k", "v").unwrap();
        assert!(wait_until(|| db.write_buffer_size() == 0));
        assert!(ks.table_count() > 0);
    }

    #[test]
    fn flusher_drains_a_replayed_journal_on_start() {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = Database::builder(dir.path()).open().unwrap();
            write_spread(&db, 5, 1_000); // ~5 MiB, never flushed
            db.persist(fjall::PersistMode::SyncAll).unwrap();
        }
        let db = Database::builder(dir.path()).open().unwrap();
        assert!(
            db.write_buffer_size() > 0,
            "journal replay should refill memtables"
        );
        let _flusher = Flusher::spawn(
            db.clone(),
            // Long interval and idle time: only the startup pass can flush.
            FlushPolicy::default()
                .with_interval(Duration::from_secs(3600))
                .with_max_idle(Duration::from_secs(3600)),
        )
        .unwrap();
        assert!(wait_until(|| db.write_buffer_size() == 0));
    }

    /// The startup pass flushes only what the journal replay restored. A
    /// thread that starts late (a loaded CI host) must not take writes made
    /// after open for replayed ones: sealing them advances the database's
    /// sequence number between a caller's reads of it.
    #[test]
    fn a_late_start_leaves_writes_made_after_open_alone() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::builder(dir.path()).open().unwrap();
        let ks = db.keyspace("ks", KeyspaceCreateOptions::default).unwrap();
        let (go, wait) = mpsc::channel::<()>();
        let _flusher = Flusher::spawn_with(
            db.clone(),
            // Short interval, so the loop runs; long idle time, so it has
            // no reason to flush a small backlog.
            FlushPolicy::default()
                .with_interval(Duration::from_millis(20))
                .with_max_idle(Duration::from_secs(3600)),
            move || {
                let _ = wait.recv();
            },
        )
        .unwrap();

        ks.insert("k", "v").unwrap();
        let seqno = db.seqno();
        go.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(500));

        assert_eq!(ks.table_count(), 0, "the write was flushed as replayed");
        assert!(db.write_buffer_size() > 0);
        assert_eq!(db.seqno(), seqno);
    }

    #[test]
    fn a_stall_is_reported_once_after_the_threshold_and_once_when_it_clears() {
        let after = Duration::from_secs(60);
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let mut w = StallWatch::default();
        assert_eq!(w.observe(at(0), true, after), None);
        assert_eq!(w.observe(at(59), true, after), None);
        assert_eq!(
            w.observe(at(60), true, after),
            Some(Stall::Began {
                for_: Duration::from_secs(60)
            })
        );
        // Reported once, not on every pass while it lasts.
        assert_eq!(w.observe(at(120), true, after), None);
        assert_eq!(
            w.observe(at(125), false, after),
            Some(Stall::Cleared {
                for_: Duration::from_secs(125)
            })
        );
        assert_eq!(w.observe(at(130), false, after), None);
    }

    #[test]
    fn a_short_spell_over_the_limit_is_no_stall() {
        let after = Duration::from_secs(60);
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        let mut w = StallWatch::default();
        assert_eq!(w.observe(at(0), true, after), None);
        // Drained before the threshold: nothing to report either way.
        assert_eq!(w.observe(at(5), false, after), None);
        // A new spell starts its own clock.
        assert_eq!(w.observe(at(10), true, after), None);
        assert_eq!(w.observe(at(65), true, after), None);
        assert!(matches!(
            w.observe(at(70), true, after),
            Some(Stall::Began { .. })
        ));
    }

    /// Ascending keys, one seal per write: fjall moves each new table down
    /// without merging, so the count only grows (the 911-table
    /// `audit_checkpoint` that exhausted a VTA's open files). The compaction
    /// pass folds them back and leaves a healthy keyspace alone.
    #[test]
    fn a_fragmented_keyspace_is_compacted_and_a_healthy_one_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::builder(dir.path()).open().unwrap();
        let ascending = db
            .keyspace("ascending", KeyspaceCreateOptions::default)
            .unwrap();
        let healthy = db
            .keyspace("healthy", KeyspaceCreateOptions::default)
            .unwrap();
        healthy.insert("k", [1u8; 16]).unwrap();
        healthy.rotate_memtable_and_wait().unwrap();
        for n in 0..(FRAGMENTED_TABLES as u64 + 20) {
            ascending.insert(n.to_be_bytes(), [0u8; 700]).unwrap();
            ascending.rotate_memtable_and_wait().unwrap();
        }
        assert!(
            wait_until(|| ascending.table_count() > FRAGMENTED_TABLES),
            "the ascending keyspace did not fragment: {} tables",
            ascending.table_count()
        );

        let pass = compact_fragmented(&db);

        assert_eq!(pass.compacted, 1);
        assert_eq!(pass.skipped, 0);
        assert!(pass.tables_after < pass.tables_before);
        assert!(
            ascending.table_count() <= 2,
            "{} tables",
            ascending.table_count()
        );
        assert_eq!(healthy.table_count(), 1);
        assert_eq!(ascending.len().unwrap(), FRAGMENTED_TABLES + 20);
        assert_eq!(compact_fragmented(&db), CompactPass::default());
    }

    /// The case the stall report exists for: once a flush fails (here into
    /// a removed directory) fjall never frees those bytes, so unflushed
    /// writes stay over the limit however often the flusher seals.
    #[test]
    fn a_failed_flush_leaves_unflushed_bytes_over_the_limit() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("db");
        let db = Database::builder(&data).open().unwrap();
        let kss: Vec<_> = (0..4)
            .map(|i| {
                db.keyspace(&format!("ks{i}"), KeyspaceCreateOptions::default)
                    .unwrap()
            })
            .collect();
        let _flusher = Flusher::spawn(
            db.clone(),
            FlushPolicy::from_write_buffer(Some(1024 * 1024))
                .with_interval(Duration::from_millis(50)),
        )
        .unwrap();
        std::fs::remove_dir_all(&data).unwrap();
        let value = vec![7u8; 1024];
        'write: for n in 0..1_000u32 {
            for ks in &kss {
                if ks.insert(n.to_be_bytes(), &value).is_err() {
                    break 'write;
                }
            }
        }
        std::thread::sleep(Duration::from_secs(1));
        assert!(db.write_buffer_size() >= 1024 * 1024);
    }

    #[test]
    fn the_size_report_names_every_keyspace_with_its_id() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::builder(dir.path()).open().unwrap();
        let kss = write_spread(&db, 3, 500);
        for ks in &kss {
            ks.rotate_memtable_and_wait().unwrap();
        }
        let report = size_report(&db);
        let mut names: Vec<_> = report.keyspaces.iter().map(|k| k.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["ks0", "ks1", "ks2"]);
        for (i, ks) in kss.iter().enumerate() {
            let line = report
                .keyspaces
                .iter()
                .find(|k| k.name == format!("ks{i}"))
                .unwrap();
            assert_eq!(line.id, ks.id());
            assert!(line.disk_bytes > 0, "{} reported no disk use", line.name);
            assert!(line.tables > 0);
        }
        assert!(report.total_bytes() >= report.keyspaces.iter().map(|k| k.disk_bytes).sum());
        // Largest first.
        assert!(
            report
                .keyspaces
                .windows(2)
                .all(|w| w[0].disk_bytes >= w[1].disk_bytes)
        );
    }

    #[test]
    fn dropping_the_flusher_releases_the_database() {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = Database::builder(dir.path()).open().unwrap();
            let _flusher = Flusher::spawn(db.clone(), FlushPolicy::default()).unwrap();
            db.keyspace("a", KeyspaceCreateOptions::default)
                .unwrap()
                .insert("k", "v")
                .unwrap();
        }
        // The flusher's clone is gone, so the directory can be reopened.
        let db = Database::builder(dir.path()).open().unwrap();
        let ks = db.keyspace("a", KeyspaceCreateOptions::default).unwrap();
        assert_eq!(ks.get("k").unwrap().as_deref(), Some(&b"v"[..]));
    }

    /// A flusher that outlasts [`STOP_TIMEOUT`], as one whose disk stalls does, still holds the
    /// database. A store this process opens there again waits for it.
    #[test]
    fn a_store_opens_again_after_its_flusher_was_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = Database::builder(dir.path()).open().unwrap();
            let late = STOP_TIMEOUT + Duration::from_secs(2);
            let stalls = move || std::thread::sleep(late);
            let _flusher = Flusher::spawn_with(db, FlushPolicy::default(), stalls).unwrap();
        }
        let held = Database::builder(dir.path()).open();
        assert!(matches!(held, Err(fjall::Error::Locked)));
        super::super::LocalStore::open(&crate::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
    }
}
