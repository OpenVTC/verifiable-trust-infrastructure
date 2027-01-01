//! Kubernetes-style liveness and readiness probes, `GET /livez` and
//! `GET /readyz`, shared by the VTA and the VTC.
//!
//! The two answer different questions, and the difference is what an
//! orchestrator does with a failure:
//!
//! - **`/livez`** — is the process alive? `503` only once the store has
//!   been **poisoned**: fjall refuses every write after a failed flush,
//!   journal write or background worker until the database is reopened, and
//!   says "it's best to let the application crash and try to recover"
//!   (`fjall::Error::Poisoned`). A restart is that reopen. Nothing else fails
//!   liveness — not other storage trouble (a missing data directory, a slow
//!   disk) and not an unreachable mediator — because a restart cures neither
//!   and would throw away the state that might.
//! - **`/readyz`** — can this instance take traffic right now? `503` while it
//!   cannot (the store is gone or failing), so a load balancer stops routing
//!   to it until it can.
//!
//! A poisoned store fails both probes: readiness drains the instance at
//! once, and liveness gets it restarted. Before liveness checked for it, a
//! VTA sat poisoned, unready and refusing every write, for 100 minutes until
//! an operator restarted it (VTA Farm, 6 Dec 2026).
//!
//! A probe helps only where something calls it. systemd, launchd and plain
//! Docker restart a process that exits and probe nothing, so the VTA and the
//! VTC also watch for it themselves and stop ([`PoisonWatch`]).
//!
//! Readiness covers what every request needs: the store. It deliberately
//! does not cover the mediator. Messaging has its own reconnect supervisor,
//! and a REST caller is served without it, so draining the instance would
//! turn a degraded transport into an outage.
//!
//! Both routes are unauthenticated, so neither body says more than `/health`
//! already does: a status word, and for readiness which check failed. Never
//! the cause, which can name paths and hosts. That goes to the log.
//!
//! Probes come every few seconds and from anyone who can reach the port, so
//! [`ReadinessProbe`] runs the store check at most once per
//! [`PROBE_CACHE`] and answers every caller in between from that result.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tokio::sync::{Mutex, oneshot, watch};
use tracing::{error, warn};

use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// How long one store check answers for. Bounds the store work an
/// unauthenticated caller can cause to one check per this interval.
pub const PROBE_CACHE: Duration = Duration::from_secs(1);

/// Longest a store check may take before it counts as a failure. A stalled
/// disk or proxy then gets the instance drained, rather than holding the
/// probe open past the orchestrator's own timeout (Kubernetes defaults to 1s).
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// `/livez` body: `ok`, or `storePoisoned` with `503`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LiveResponse {
    status: &'static str,
}

impl LiveResponse {
    const OK: Self = Self { status: "ok" };
    const STORE_POISONED: Self = Self {
        status: "storePoisoned",
    };

    pub fn is_live(&self) -> bool {
        *self == Self::OK
    }
}

impl IntoResponse for LiveResponse {
    fn into_response(self) -> Response {
        let code = if self.is_live() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (code, Json(self)).into_response()
    }
}

/// `GET /livez` for a service with no store: always `200 {"status":"ok"}`
/// while the server answers. A service with a store answers
/// [`ReadinessProbe::liveness`] instead, so a poisoned store gets it
/// restarted.
pub async fn livez() -> Json<LiveResponse> {
    Json(LiveResponse::OK)
}

/// Whether a store error is one only reopening the database cures.
fn needs_restart(e: &AppError) -> bool {
    matches!(e, AppError::Store(fjall::Error::Poisoned))
}

fn log_poisoned(e: &AppError) {
    error!(
        error = %e,
        "store is poisoned and refuses every write until it is reopened; \
         /livez now answers 503, and this process has to be restarted"
    );
}

/// How long the poisoned-store exit waits for a line to be logged.
const LOG_WAIT: Duration = Duration::from_secs(1);

/// When a service whose store is poisoned stops itself ([`PoisonWatch`]).
/// [`Default`] is what the services run with; tests shorten it.
#[derive(Debug, Clone, Copy)]
pub struct PoisonExit {
    /// Time between two looks at a working store.
    pub check_every: Duration,
    /// How long the service goes on after it finds the store poisoned: what is
    /// in flight can finish, an orchestrator that probes can drain it, and on
    /// a disk that fails every time a restart loop turns at most this fast.
    pub grace: Duration,
    /// Longest the ordinary shutdown may then take before the process exits
    /// without it.
    pub shutdown_limit: Duration,
}

impl Default for PoisonExit {
    fn default() -> Self {
        Self {
            check_every: Duration::from_secs(5),
            grace: Duration::from_secs(30),
            shutdown_limit: Duration::from_secs(60),
        }
    }
}

/// Stops a service whose store is poisoned, so that whatever supervises the
/// process starts it again and the database is reopened.
///
/// Only a poisoned store does it. A failed write, a full disk fjall has not
/// poisoned the database over, a missing data directory and a slow or stalled
/// disk do not: a restart cures none of them. A poisoned database never
/// recovers while it is open, so waiting longer than the grace time gains
/// nothing either.
///
/// The service stops as it does on SIGTERM. The caller then returns
/// [`Self::outcome`], which is an error, so that the process exits non-zero:
/// supervisors set to restart on failure leave a zero exit alone.
///
/// The watch has a thread of its own and never waits for the log. The disk
/// that failed may hold up the log as well, and with it every task of the
/// service that writes a line; the process ends all the same.
///
/// Dropped before the store is found poisoned for good, it ends.
pub struct PoisonWatch {
    stopped: Arc<AtomicBool>,
    /// Its drop ends the watch.
    _held: Option<oneshot::Sender<()>>,
}

impl PoisonWatch {
    /// No watch: for a service that nothing restarts, or that does not own its
    /// process.
    pub fn off() -> Self {
        Self {
            stopped: Arc::new(AtomicBool::new(false)),
            _held: None,
        }
    }

    /// Watch the store behind `probe` and send `true` on `stop`, the service's
    /// shutdown channel, once it has been poisoned for `timing.grace`. Ends
    /// when anything else sends it first. If the process is still there
    /// `timing.shutdown_limit` later, it is ended with exit code 1.
    ///
    /// # Errors
    /// The watch's thread could not be started.
    pub fn spawn(
        probe: ReadinessProbe,
        timing: PoisonExit,
        stop: watch::Sender<bool>,
    ) -> Result<Self, AppError> {
        let cannot = |e| AppError::Internal(format!("failed to start the store watch: {e}"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(cannot)?;
        let (held, dropped) = oneshot::channel();
        let stopped = Arc::new(AtomicBool::new(false));
        let watch = Self {
            stopped: Arc::clone(&stopped),
            _held: Some(held),
        };
        let mut stopping = stop.subscribe();
        std::thread::Builder::new()
            .name("store-poison-watch".into())
            .spawn(move || {
                // Owns the probe, which holds the database open, no longer than it needs it.
                let poisoned = runtime.block_on(async move {
                    tokio::select! {
                        _ = stopping.wait_for(|stop| *stop) => false,
                        _ = dropped => false,
                        () = probe.poisoned_for(timing) => true,
                    }
                });
                // Not a drop, which waits for a store check that a stalled disk holds up.
                runtime.shutdown_background();
                if poisoned {
                    Self::end_process(&stopped, &stop, timing.shutdown_limit);
                }
            })
            .map_err(cannot)?;
        Ok(watch)
    }

    /// Ask the service to stop, and end the process if it is still there
    /// `limit` later. That is never called off, so it also bounds closing the
    /// database, which happens after the service has returned.
    fn end_process(stopped: &AtomicBool, stop: &watch::Sender<bool>, limit: Duration) -> ! {
        let asked = Instant::now();
        log_aside(|| {
            error!(
                "stopping: the store refuses every write and only reopening it cures that, so \
                 this process exits with an error for its supervisor to start it again. If it \
                 is not started again, start it by hand. If this repeats, the disk under the \
                 data directory is full or failing: check its free space and its I/O errors"
            );
        });
        stopped.store(true, Ordering::Release);
        let _ = stop.send(true);
        std::thread::sleep(limit.saturating_sub(asked.elapsed()));
        log_aside(move || {
            error!(
                limit_secs = limit.as_secs(),
                "the shutdown for a poisoned store did not finish in time; exiting"
            );
        });
        std::process::exit(1)
    }

    /// What the service returns once it has shut down: an error if this watch
    /// stopped it.
    pub fn outcome(&self) -> Result<(), AppError> {
        if self.stopped.load(Ordering::Acquire) {
            Err(AppError::Internal(
                "stopped because the store was poisoned; restart to reopen it".into(),
            ))
        } else {
            Ok(())
        }
    }
}

/// Write to the log from a thread of its own, and wait for it only briefly: a
/// log that is held up must not hold up the caller. Without a thread to spare
/// the line is lost.
fn log_aside(write: impl FnOnce() + Send + 'static) {
    let (written, wait) = std::sync::mpsc::channel();
    let writer = std::thread::Builder::new()
        .name("store-poison-log".into())
        .spawn(move || {
            write();
            let _ = written.send(());
        });
    if writer.is_ok() {
        let _ = wait.recv_timeout(LOG_WAIT);
    }
}

/// One readiness check's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckState {
    Ok,
    Unavailable,
}

/// `/readyz` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyResponse {
    /// `ready` or `notReady`.
    pub status: &'static str,
    pub storage: CheckState,
}

impl ReadyResponse {
    pub fn is_ready(&self) -> bool {
        self.storage == CheckState::Ok
    }
}

impl IntoResponse for ReadyResponse {
    fn into_response(self) -> Response {
        let code = if self.is_ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (code, Json(self)).into_response()
    }
}

/// Runs the store check behind `GET /readyz` and `GET /livez`, at most once
/// per [`PROBE_CACHE`]. Cheap to clone; clones share the cache.
#[derive(Clone)]
pub struct ReadinessProbe {
    storage: KeyspaceHandle,
    last: Arc<Mutex<Option<(Instant, ReadyResponse)>>>,
    /// Set once a check finds the store poisoned, and never cleared: fjall
    /// keeps a poisoned database poisoned until it is reopened, which only a
    /// new process does. Not a latched status in the R6.2 sense — the
    /// condition it reports cannot go false in this process.
    poisoned: Arc<AtomicBool>,
}

impl ReadinessProbe {
    /// A probe over the store `storage` was opened from. Any keyspace will
    /// do: every check is store-wide.
    pub fn new(storage: KeyspaceHandle) -> Self {
        Self {
            storage,
            last: Arc::new(Mutex::new(None)),
            poisoned: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The current liveness, for `GET /livez`: `storePoisoned` (`503`) once
    /// the store has been found poisoned, else `ok`. Runs the same cached
    /// store check as [`Self::check`], so an orchestrator that probes only
    /// liveness still learns of it. A check that fails any other way, or
    /// times out, leaves the process live.
    pub async fn liveness(&self) -> LiveResponse {
        self.check().await;
        if self.poisoned.load(Ordering::Acquire) {
            LiveResponse::STORE_POISONED
        } else {
            LiveResponse::OK
        }
    }

    /// Remember that a store check failed because the store is poisoned.
    /// Whether this is the first to find it so, and has to log it.
    fn first_poisoned(&self, e: &AppError) -> bool {
        needs_restart(e) && !self.poisoned.swap(true, Ordering::AcqRel)
    }

    /// Whether the store is poisoned now. No time limit and no cache, unlike
    /// [`Self::check`]: on a stalled disk the one caller waits on one check
    /// instead of starting another every few seconds.
    async fn poisoned_now(&self) -> bool {
        let Err(e) = self.storage.probe().await else {
            return false;
        };
        let poisoned = needs_restart(&e);
        if self.first_poisoned(&e) {
            log_aside(move || log_poisoned(&e));
        }
        poisoned
    }

    /// Resolve once the store has been poisoned for `timing.grace`: found so,
    /// and found so again after it.
    async fn poisoned_for(&self, timing: PoisonExit) {
        loop {
            if self.poisoned_now().await {
                tokio::time::sleep(timing.grace).await;
                if self.poisoned_now().await {
                    return;
                }
            }
            tokio::time::sleep(timing.check_every).await;
        }
    }

    /// The current readiness. Concurrent callers wait on one check rather
    /// than each running their own.
    pub async fn check(&self) -> ReadyResponse {
        let mut last = self.last.lock().await;
        if let Some((at, answer)) = *last
            && at.elapsed() < PROBE_CACHE
        {
            return answer;
        }
        let storage = match tokio::time::timeout(PROBE_TIMEOUT, self.storage.probe()).await {
            Ok(Ok(())) => CheckState::Ok,
            Ok(Err(e)) => {
                warn!(error = %e, "readiness: store check failed");
                if self.first_poisoned(&e) {
                    log_poisoned(&e);
                }
                CheckState::Unavailable
            }
            Err(_) => {
                warn!(
                    timeout_ms = PROBE_TIMEOUT.as_millis() as u64,
                    "readiness: store check timed out"
                );
                CheckState::Unavailable
            }
        };
        let answer = ReadyResponse {
            status: if storage == CheckState::Ok {
                "ready"
            } else {
                "notReady"
            },
            storage,
        };
        *last = Some((Instant::now(), answer));
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoreConfig;
    use crate::store::Store;

    fn store_in(dir: &std::path::Path) -> Store {
        Store::open(&StoreConfig {
            data_dir: dir.to_path_buf(),
        })
        .expect("open store")
    }

    /// A store in `data` that fjall has poisoned, as a failed flush does: here
    /// the tables' directory is gone; on the Farm it was a disk I/O error.
    async fn poisoned_store(data: &std::path::Path) -> (Store, ReadinessProbe) {
        let tuning = crate::config::FjallTuning {
            write_buffer: Some(1024 * 1024),
            ..Default::default()
        };
        let store = Store::open_with(
            &StoreConfig {
                data_dir: data.to_path_buf(),
            },
            &tuning,
        )
        .expect("open store");
        let ks = store.keyspace("probe").unwrap();
        let probe = ReadinessProbe::new(ks.clone());
        assert!(probe.liveness().await.is_live());

        std::fs::remove_dir_all(data).unwrap();
        // Past the write-buffer limit, so the flusher seals and fjall's
        // flush worker fails writing a table into the missing directory.
        let value = vec![7u8; 1024];
        for n in 0..2_048u32 {
            if ks
                .insert_raw(n.to_be_bytes().to_vec(), value.clone())
                .await
                .is_err()
            {
                break;
            }
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while !ks.probe().await.is_err_and(|e| needs_restart(&e)) {
            assert!(Instant::now() < deadline, "the store never poisoned");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (store, probe)
    }

    /// Checks often, and never forces an exit: that would end the test runner.
    fn quick(grace: Duration) -> PoisonExit {
        PoisonExit {
            check_every: Duration::from_millis(20),
            grace,
            shutdown_limit: Duration::from_secs(3600),
        }
    }

    const CHILD: &str = "VTI_TEST_POISONED_SERVICE";
    const CHILD_GRACE: Duration = Duration::from_millis(1500);

    /// Not a test of its own: the process the two tests below start, a service
    /// over a poisoned store that ends as the VTA's and VTC's `main` do.
    #[tokio::test]
    #[ignore = "started by the tests that watch it exit"]
    async fn poisoned_service_child() {
        let Ok(kind) = std::env::var(CHILD) else {
            return;
        };
        let parent = tempfile::tempdir().unwrap();
        let (_store, probe) = poisoned_store(&parent.path().join("data")).await;
        let (stop, mut stopping) = watch::channel(false);
        let mut timing = quick(CHILD_GRACE);
        let started = Instant::now();
        if kind != "stops" {
            timing.shutdown_limit = Duration::from_millis(500);
        }
        let watch = PoisonWatch::spawn(probe, timing, stop).unwrap();
        if kind == "log-held-up" {
            tracing::subscriber::set_global_default(HeldUpLog).unwrap();
            println!("log held up");
            // The runtime's one thread, as any request that logs a line.
            error!("never written");
        }
        stopping.changed().await.unwrap();
        assert!(started.elapsed() >= CHILD_GRACE, "stopped before the grace");
        println!("shutting down");
        if kind == "hangs" {
            std::thread::sleep(Duration::from_secs(3600));
        }
        if watch.outcome().is_err() {
            // Not 1, which the forced exit uses, nor libtest's 101.
            std::process::exit(7);
        }
    }

    /// A log whose every line waits for ever, as one on a stalled disk does.
    struct HeldUpLog;

    impl tracing::Subscriber for HeldUpLog {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, _: &tracing::Event<'_>) {
            loop {
                std::thread::park();
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// Start [`poisoned_service_child`] and return its exit code, having
    /// checked that it printed `reached` first.
    fn exit_code_of_poisoned_service(kind: &str, reached: &str) -> Option<i32> {
        // The child ends without dropping its store, so it is given a place
        // that goes when this process is done with it.
        let place = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "health::tests::poisoned_service_child",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, kind)
            .env("TMPDIR", place.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(reached),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.status.code()
    }

    #[test]
    fn a_poisoned_service_shuts_down_and_exits_non_zero() {
        assert_eq!(
            exit_code_of_poisoned_service("stops", "shutting down"),
            Some(7)
        );
    }

    #[test]
    fn a_shutdown_that_hangs_is_cut_short_with_a_non_zero_exit() {
        assert_eq!(
            exit_code_of_poisoned_service("hangs", "shutting down"),
            Some(1)
        );
    }

    /// Every log line is held up from before the store is found poisoned, and
    /// the service's only runtime thread with them.
    #[test]
    fn a_log_that_is_held_up_does_not_keep_a_poisoned_service_running() {
        assert_eq!(
            exit_code_of_poisoned_service("log-held-up", "log held up"),
            Some(1)
        );
    }

    /// A watch that its service let go of, as one that failed to start does,
    /// stops nothing and lets go of the store.
    #[tokio::test]
    async fn a_dropped_watch_stops_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let (_store, probe) = poisoned_store(&parent.path().join("data")).await;
        let (stop, stopping) = watch::channel(false);
        drop(PoisonWatch::spawn(probe, quick(Duration::from_millis(300)), stop).unwrap());
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!*stopping.borrow());
        assert!(stopping.has_changed().is_err(), "the watch is still there");
    }

    #[tokio::test]
    async fn a_poisoned_service_runs_on_through_the_grace_time() {
        let parent = tempfile::tempdir().unwrap();
        let (_store, probe) = poisoned_store(&parent.path().join("data")).await;
        let (stop, stopping) = watch::channel(false);
        let watch =
            PoisonWatch::spawn(probe.clone(), quick(Duration::from_secs(3600)), stop).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!probe.liveness().await.is_live());
        assert!(!*stopping.borrow());
        assert!(watch.outcome().is_ok());
    }

    /// An operator who stops the service during the grace time gets the
    /// ordinary exit, not an error a supervisor answers with a restart.
    #[tokio::test]
    async fn a_stop_during_the_grace_time_stays_an_ordinary_one() {
        let parent = tempfile::tempdir().unwrap();
        let (_store, probe) = poisoned_store(&parent.path().join("data")).await;
        let (stop, _stopping) = watch::channel(false);
        let watch =
            PoisonWatch::spawn(probe, quick(Duration::from_millis(300)), stop.clone()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        stop.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(watch.outcome().is_ok());
    }

    #[tokio::test]
    async fn a_healthy_service_is_not_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        let (stop, stopping) = watch::channel(false);
        let watch = PoisonWatch::spawn(probe, quick(Duration::ZERO), stop).unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!*stopping.borrow());
        assert!(watch.outcome().is_ok());
    }

    /// Storage that fails and comes back, without fjall having poisoned the
    /// database: here the data directory is away for many checks.
    #[tokio::test]
    async fn a_store_that_fails_and_recovers_does_not_stop_the_service() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let away = parent.path().join("away");
        let store = store_in(&data);
        let ks = store.keyspace("probe").unwrap();
        let (stop, stopping) = watch::channel(false);
        let watch =
            PoisonWatch::spawn(ReadinessProbe::new(ks.clone()), quick(Duration::ZERO), stop)
                .unwrap();

        std::fs::rename(&data, &away).unwrap();
        assert!(ks.probe().await.is_err());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !*stopping.borrow(),
            "stopped over a failure that is no poison"
        );

        std::fs::rename(&away, &data).unwrap();
        ks.probe().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!*stopping.borrow());
        assert!(watch.outcome().is_ok());
    }

    #[tokio::test]
    async fn livez_is_ok() {
        assert_eq!(livez().await.0.status, "ok");
    }

    #[tokio::test]
    async fn liveness_is_ok_over_a_working_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        let answer = probe.liveness().await;
        assert!(answer.is_live());
        assert_eq!(answer.into_response().status(), StatusCode::OK);
    }

    /// A missing data directory fails readiness but not liveness: a restart
    /// cannot bring the volume back.
    #[tokio::test]
    async fn liveness_survives_a_missing_data_directory() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let store = store_in(&data);
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        std::fs::remove_dir_all(&data).unwrap();
        assert!(!probe.check().await.is_ready());
        assert!(probe.liveness().await.is_live());
    }

    /// The case liveness exists for: fjall poisons the database when a flush
    /// fails, and from then on refuses every write until it is reopened.
    #[tokio::test]
    async fn liveness_fails_once_the_store_is_poisoned() {
        let parent = tempfile::tempdir().unwrap();
        let (_store, probe) = poisoned_store(&parent.path().join("data")).await;
        tokio::time::sleep(PROBE_CACHE).await;
        let answer = probe.liveness().await;
        assert_eq!(answer.status, "storePoisoned");
        assert_eq!(
            answer.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(!probe.check().await.is_ready());
    }

    #[test]
    fn only_a_poisoned_store_needs_a_restart() {
        assert!(needs_restart(&AppError::Store(fjall::Error::Poisoned)));
        assert!(!needs_restart(&AppError::Internal(
            "store directory data no longer holds the database".into()
        )));
    }

    #[tokio::test]
    async fn readyz_is_ready_over_a_working_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        let answer = probe.check().await;
        assert!(answer.is_ready());
        assert_eq!(answer.status, "ready");
        let resp = answer.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The case the probe exists for: the volume under an open database goes
    /// away (a detached PVC, a deleted data directory). The open database
    /// would go on answering from memory; readiness must not.
    #[tokio::test]
    async fn readyz_is_not_ready_once_the_data_directory_is_gone() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let store = store_in(&data);
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        assert!(probe.check().await.is_ready());

        std::fs::remove_dir_all(&data).unwrap();
        tokio::time::sleep(PROBE_CACHE).await;

        let answer = probe.check().await;
        assert!(!answer.is_ready());
        assert_eq!(answer.status, "notReady");
        assert_eq!(answer.storage, CheckState::Unavailable);
        assert_eq!(
            answer.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn readyz_answers_from_cache_within_the_window() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let store = store_in(&data);
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        assert!(probe.check().await.is_ready());
        std::fs::remove_dir_all(&data).unwrap();
        // Still inside the window: the cached answer stands.
        assert!(probe.check().await.is_ready());
    }

    #[test]
    fn ready_body_is_camel_case() {
        let body = serde_json::to_value(ReadyResponse {
            status: "notReady",
            storage: CheckState::Unavailable,
        })
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({"status": "notReady", "storage": "unavailable"})
        );
    }
}
