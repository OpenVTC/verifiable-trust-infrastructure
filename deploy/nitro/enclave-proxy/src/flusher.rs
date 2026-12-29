//! Background memtable flusher for the parent-side fjall database.
//!
//! A copy of `vti_common::store::flusher` (this proxy deliberately links no
//! enclave or workspace code) — keep the two in sync. fjall 3.1 only flushes
//! a keyspace once it alone holds 64 MiB of unflushed writes and never
//! enforces its database-wide write-buffer limit, so a store spread over
//! many small keyspaces keeps every write in memory and replays it all from
//! the journal at startup. See the vti-common module for the full story.
//!
//! Two things the flusher reports, because nothing else can see them:
//!
//! - **A stalled flush.** fjall frees unflushed bytes only when a flush
//!   worker *finishes*. If flushes stop finishing (a stalled disk, or a
//!   worker that failed and poisoned the database) every later pass seals
//!   nothing new and the backlog sits in memory and in the journal. Once
//!   unflushed bytes have stayed at or over the limit for
//!   [`FlushPolicy::stall_after`] the flusher logs it at `error`, with the
//!   queued flushes and journal files, and logs again when it clears.
//! - **Where the disk goes.** fjall logs keyspaces by numeric id only. At
//!   start and every [`FlushPolicy::report_every`] the flusher logs one line
//!   naming each keyspace with its id, disk use and table count, plus the
//!   journal's, so a full volume can be traced to a keyspace from the logs.
//!
//! The fjall calls used here (`write_buffer_size`, `rotate_memtable`,
//! `outstanding_flushes`, `Keyspace::id`, `journal_disk_space`) are public
//! but `#[doc(hidden)]`. Re-check this module when bumping fjall.

use std::sync::mpsc;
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

// The proxy itself runs the defaults. Some builders are used by the tests;
// the rest are kept so this copy matches `vti_common::store::flusher`.
#[allow(dead_code)]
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

/// A byte count for a log line, as `vti_common::config::human_bytes`
/// renders it (this proxy links no workspace code).
fn human_bytes(bytes: u64) -> String {
    const UNITS: &[(&str, u64)] = &[
        ("TiB", 1024 * 1024 * 1024 * 1024),
        ("GiB", 1024 * 1024 * 1024),
        ("MiB", 1024 * 1024),
        ("KiB", 1024),
    ];
    for (unit, size) in UNITS {
        if bytes >= *size {
            return format!("{:.2} {unit}", bytes as f64 / *size as f64);
        }
    }
    format!("{bytes} B")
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
                human_bytes(k.disk_bytes),
                k.tables
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    info!(
        total = %human_bytes(report.total_bytes()),
        journal = %human_bytes(report.journal_bytes),
        journal_files = report.journal_files,
        %keyspaces,
        "[storage] store disk use by keyspace"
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
/// the enclave's store code, not by callers.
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
                error!(keyspace = name, error = %e, "[storage] flusher: could not seal memtable; its writes stay in memory");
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
        let (stop, stop_rx) = mpsc::channel::<()>();
        let (exited, stopped) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("fjall-flusher".into())
            .spawn(move || {
                // Dropped when the thread returns, however it returns.
                let _exited = exited;
                run(&db, policy, &stop_rx);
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
        // directory never finds it still locked. The wait is bounded: if the
        // thread is stuck in a stalled disk call, shutdown goes on without it
        // and the thread finishes (and releases the database) on its own.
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
                    "[storage] flusher: thread did not stop in time; leaving it to finish on its own"
                );
            }
        }
    }
}

fn run(db: &Database, policy: FlushPolicy, stopped: &mpsc::Receiver<()>) {
    log_sizes(db);
    let mut last_report = Instant::now();
    let mut stall = StallWatch::default();

    // Startup: whatever the journal replay put back in memory goes to disk.
    let replayed = db.write_buffer_size();
    let mut failing_passes: u64 = 0;
    if replayed > 0 {
        let pass = flush_all(db);
        info!(
            unflushed_bytes = replayed,
            keyspaces = pass.sealed,
            "[storage] flusher: flushing writes replayed from the journal"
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
                unflushed_bytes = unflushed,
                keyspaces = pass.sealed,
                reason = if over_limit {
                    "write buffer limit"
                } else {
                    "idle"
                },
                "[storage] flusher: sealed memtables"
            );
            note_failures(pass, &mut failing_passes);
            dirty_since = None;
        }
    }
}

fn note_stall(stall: Option<Stall>, db: &Database, unflushed: u64, limit: u64) {
    match stall {
        Some(Stall::Began { for_ }) => error!(
            unflushed = %human_bytes(unflushed),
            limit = %human_bytes(limit),
            over_limit_secs = for_.as_secs(),
            queued_flushes = db.outstanding_flushes(),
            journal_files = db.journal_count(),
            "[storage] flusher: flushes are not finishing; unflushed writes stay in memory and the \
             journal keeps growing (a stalled disk, or a failed flush that poisoned the store)"
        ),
        Some(Stall::Cleared { for_ }) => warn!(
            unflushed = %human_bytes(unflushed),
            after_secs = for_.as_secs(),
            "[storage] flusher: flushes are finishing again"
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
                "[storage] flusher: sealing memtables recovered"
            );
        }
        *failing_passes = 0;
        return;
    }
    *failing_passes += 1;
    error!(
        failed_keyspaces = pass.failed,
        consecutive_failing_passes = *failing_passes,
        "[storage] flusher: memtables could not be sealed; memory will keep growing until this clears"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir() -> std::path::PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "enclave-proxy-flusher-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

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

    #[test]
    fn flusher_enforces_the_write_buffer_limit() {
        let dir = temp_dir();
        let db = Database::builder(&dir).open().unwrap();
        let _flusher = Flusher::spawn(
            db.clone(),
            FlushPolicy::from_write_buffer(Some(2 * 1024 * 1024))
                .with_interval(Duration::from_millis(50)),
        )
        .unwrap();
        // Ten keyspaces, ~2 MiB each: none reaches fjall's own 64 MiB trigger.
        let kss: Vec<_> = (0..10)
            .map(|i| {
                db.keyspace(&format!("ks{i}"), KeyspaceCreateOptions::default)
                    .unwrap()
            })
            .collect();
        let value = vec![7u8; 1024];
        for n in 0..2_000u32 {
            for ks in &kss {
                ks.insert(n.to_be_bytes(), &value).unwrap();
            }
        }
        assert!(wait_until(|| db.write_buffer_size() < 2 * 1024 * 1024));
        assert!(kss.iter().map(|k| k.table_count()).sum::<usize>() > 0);
        drop((kss, _flusher, db));
        let _ = std::fs::remove_dir_all(&dir);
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

    /// The case the stall report exists for: once a flush fails (here into
    /// a removed directory) fjall never frees those bytes, so unflushed
    /// writes stay over the limit however often the flusher seals.
    #[test]
    fn a_failed_flush_leaves_unflushed_bytes_over_the_limit() {
        let dir = temp_dir();
        let db = Database::builder(&dir).open().unwrap();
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
        std::fs::remove_dir_all(&dir).unwrap();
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
        let dir = temp_dir();
        let db = Database::builder(&dir).open().unwrap();
        let kss: Vec<_> = (0..3)
            .map(|i| {
                db.keyspace(&format!("ks{i}"), KeyspaceCreateOptions::default)
                    .unwrap()
            })
            .collect();
        let value = vec![7u8; 1024];
        for n in 0..500u32 {
            for ks in &kss {
                ks.insert(n.to_be_bytes(), &value).unwrap();
            }
        }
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
        drop((kss, db));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn human_bytes_matches_vti_common() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.50 KiB");
        assert_eq!(human_bytes(16 * 1024 * 1024), "16.00 MiB");
    }

    #[test]
    fn dropping_the_flusher_releases_the_database() {
        let dir = temp_dir();
        {
            let db = Database::builder(&dir).open().unwrap();
            let _flusher = Flusher::spawn(db.clone(), FlushPolicy::default()).unwrap();
            db.keyspace("a", KeyspaceCreateOptions::default)
                .unwrap()
                .insert("k", "v")
                .unwrap();
        }
        let db = Database::builder(&dir).open().unwrap();
        let ks = db.keyspace("a", KeyspaceCreateOptions::default).unwrap();
        assert_eq!(ks.get("k").unwrap().as_deref(), Some(&b"v"[..]));
        drop((ks, db));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
