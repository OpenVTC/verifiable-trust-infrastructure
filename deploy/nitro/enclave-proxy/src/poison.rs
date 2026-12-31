//! Ends the proxy when its database is poisoned.
//!
//! After a failed flush or journal write fjall refuses every write until the
//! database is reopened, which only a new process does. The enclave's VTA then
//! answers `/readyz` with 503, but nothing outside restarts this process for
//! that, so it ends itself with exit code 1 for its supervisor to start it
//! again. The VTA and the VTC do the same for a store of their own
//! (`vti_common::health::PoisonWatch`; this proxy links no workspace code).
//!
//! Only a poisoned database does it. A failed write, a full disk fjall has not
//! poisoned the database over, and a slow or stalled disk do not: a restart
//! cures none of them.

use std::time::Duration;

use fjall::{Database, PersistMode};
use tracing::error;

/// Longest the exit waits for a line to be logged.
const LOG_WAIT: Duration = Duration::from_secs(1);

/// When the watch acts. [`Default`] is what the proxy runs with.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// Time between two looks at a working database.
    pub check_every: Duration,
    /// How long the proxy goes on, still serving reads and the enclave's other
    /// channels, after it finds the database poisoned. On a disk that fails
    /// every time, a restart loop turns at most this fast.
    pub grace: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            check_every: Duration::from_secs(5),
            grace: Duration::from_secs(30),
        }
    }
}

/// Watch `db` from a thread of its own and end the process with exit code 1
/// once it has been poisoned for `timing.grace`. Fails only if the OS refuses
/// to start the thread.
///
/// The proxy has nothing to shut down first: a poisoned database takes no more
/// writes, and every channel it bridges is reconnected by the enclave.
pub fn exit_when_poisoned(db: Database, timing: Timing) -> std::io::Result<()> {
    watch(db, timing, || std::process::exit(1))
}

fn watch(db: Database, timing: Timing, end: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("store-poison-watch".into())
        .spawn(move || {
            while !is_poisoned(&db) {
                std::thread::sleep(timing.check_every);
            }
            log_aside(
                "[storage] the database is poisoned and refuses every write until it is reopened",
            );
            // It never recovers while it is open, so one look is enough.
            std::thread::sleep(timing.grace);
            log_aside(
                "[storage] stopping: the database refuses every write and only reopening it cures \
                 that, so this process exits with an error for its supervisor to start it again. \
                 If it is not started again, start it by hand. If this repeats, the disk under \
                 the data directory is full or failing: check its free space and its I/O errors",
            );
            end();
        })
        .map(|_| ())
}

/// Whether fjall has poisoned `db`: a flush of the journal to OS buffers,
/// never an fsync, which a poisoned database refuses with `Poisoned`.
fn is_poisoned(db: &Database) -> bool {
    matches!(db.persist(PersistMode::Buffer), Err(fjall::Error::Poisoned))
}

/// Log from a thread of its own and wait only briefly: the disk that failed
/// may hold up the log as well, and that must not keep the process running.
fn log_aside(line: &'static str) {
    let (written, wait) = std::sync::mpsc::channel();
    let writer = std::thread::Builder::new()
        .name("store-poison-log".into())
        .spawn(move || {
            error!("{line}");
            let _ = written.send(());
        });
    if writer.is_ok() {
        let _ = wait.recv_timeout(LOG_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fjall::KeyspaceCreateOptions;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::Instant;

    const CHILD: &str = "ENCLAVE_PROXY_TEST_POISONED";
    const QUICK: Timing = Timing {
        check_every: Duration::from_millis(20),
        grace: Duration::from_millis(500),
    };

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("enclave-proxy-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Poison `db`, open at `dir`, as a failed flush does: here the tables'
    /// directory is gone.
    fn poison(db: &Database, dir: &Path) {
        let ks = db.keyspace("a", KeyspaceCreateOptions::default).unwrap();
        ks.insert("k", "v").unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        ks.rotate_memtable().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !is_poisoned(db) {
            assert!(Instant::now() < deadline, "the database never poisoned");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_working_database_is_left_alone_and_a_poisoned_one_ends_the_process_after_the_grace() {
        let dir = temp_dir("poison-watch");
        let db = Database::builder(&dir).open().unwrap();
        let (ended, end) = channel();
        watch(db.clone(), QUICK, move || {
            let _ = ended.send(());
        })
        .unwrap();
        // Well past the grace.
        assert_eq!(
            end.recv_timeout(QUICK.grace * 3),
            Err(RecvTimeoutError::Timeout)
        );

        let started = Instant::now();
        poison(&db, &dir);
        end.recv_timeout(Duration::from_secs(30))
            .expect("the watch did not end the process");
        assert!(started.elapsed() >= QUICK.grace, "ended before the grace");
    }

    /// Not a test of its own: the process the test below starts.
    #[test]
    #[ignore = "started by the test that watches it exit"]
    fn poisoned_proxy_child() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        let dir = temp_dir("poison-child");
        let db = Database::builder(&dir).open().unwrap();
        exit_when_poisoned(db.clone(), QUICK).unwrap();
        poison(&db, &dir);
        println!("poisoned");
        std::thread::sleep(Duration::from_secs(60));
    }

    #[test]
    fn the_process_exits_with_code_1() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "poison::tests::poisoned_proxy_child",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("poisoned\n"), "{stdout}");
        // Not libtest's 101, nor 0.
        assert_eq!(out.status.code(), Some(1), "{stdout}");
    }
}
