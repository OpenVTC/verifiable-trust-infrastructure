//! Cancel safety for the session connects.
//!
//! A connect builds live state across several `.await`s: the identity's claim,
//! its secrets and its profile on the hub, then (for DIDComm) a websocket
//! transport the ATM spawns and that reconnects on its own timer, and for a
//! private hub the ATM's own background tasks. If the connect future is
//! dropped part way — a caller's timeout, a `select!` that lost — none of that
//! stops by itself: the ATM has no `Drop`, its websocket task holds the only
//! sender of its own command channel, and nothing hands out a task handle to
//! abort. The only things that end it are async: `ATM::profile_remove` (via
//! [`SessionHub::detach`](crate::session_hub::SessionHub)) and
//! `ATM::graceful_shutdown` (via `SessionHub::shutdown`).
//!
//! So a connect arms a [`Teardown`] as soon as it owns something, and disarms
//! it once it has handed the finished session to its caller (or torn it down
//! itself on an error path). An armed `Teardown` that is dropped — the future
//! was cancelled — spawns its teardown on the current runtime and records it
//! under the DID until it ends. The next connect for that DID calls [`settle`]
//! first and waits (bounded) for every such teardown to end.
//!
//! The mediator's limit is one websocket per DID *at that mediator*, so a
//! teardown is recorded with the mediator its socket is on, and a connect
//! waits only for those on the mediator it is about to use. Otherwise a
//! mediator that stopped answering part way through a dial, whose transport
//! takes a minute to end, would hold up a connect through a working one.
//!
//! A teardown ends only once the websocket transport task has exited, not
//! when `Stop` has been queued to it: a task part way through a dial
//! (`/authenticate`, then the upgrade) reads its commands only after the dial
//! finishes, and would otherwise open its socket beside the next connect's,
//! which the mediator evicts as `duplicate-channel`. The signal is the
//! transport's connection-state channel: its only sender lives in the task, so
//! the channel closes exactly when the task ends (see
//! `session_hub::wait_for_transport_exit`).
//!
//! A teardown releases only its own attach: the hub's claim on the DID carries
//! a generation, and a teardown that finds another generation there touches
//! nothing (see `SessionHub::detach`).
//!
//! A detach itself cannot be cancelled part way, and runs once per attach. Its
//! body is spawned (recorded here, so [`settle`] waits for it), and every
//! caller of that attach's detach — the session's error path, an armed
//! teardown that fires because that error path was itself cancelled, several
//! clones calling `shutdown()` at once — awaits the one task. Otherwise a
//! cancelled first detach that had already stopped the transport left a
//! second with no connection-state receiver to wait on, which released the
//! claim while the transport was still dialling.
//!
//! The teardown is spawned rather than aborted because there is nothing to
//! abort: the resources belong to the ATM and are released only by awaiting
//! it. A finished session dropped without `shutdown()` is not this module's
//! business: its `LeakGuard` still reports it.
//!
//! What remains, inside affinidi-messaging-sdk 0.58 and out of reach from here:
//!
//! - a connect cancelled within `profile_enable_websocket` after
//!   `WebSocketTransport::start` has spawned the transport and before the ATM
//!   has stored that transport's command sender (one uncontended lock await)
//!   leaves a transport nothing can stop, `profile_remove` included;
//! - one cancelled after the sender is stored and before the connection-state
//!   receiver is (`profile_enable_websocket` stores them in that order) leaves
//!   a transport that is stopped but cannot be waited for;
//! - when `profile_enable_websocket`'s own ready timeout fires,
//!   `cleanup_failed_websocket` stops the transport and takes the receiver
//!   with it, so the detach that follows stops nothing more and cannot wait
//!   either (the DIDComm session's own 15s bound fires before that 60s one,
//!   but a caller with a longer bound meets it);
//! - one cancelled within `ATM::new` leaves the deletion handler it spawned.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tracing::{debug, warn};

type TeardownFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// A DID and the mediator its session goes through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) did: String,
    pub(crate) mediator_did: String,
}

impl Route {
    pub(crate) fn new(did: impl Into<String>, mediator_did: impl Into<String>) -> Self {
        Self {
            did: did.into(),
            mediator_did: mediator_did.into(),
        }
    }
}

/// A teardown still running for a DID.
struct Entry {
    id: u64,
    mediator_did: String,
    /// Its sender is held by the teardown task: closes when the task ends,
    /// however it ends.
    running: watch::Receiver<()>,
}

/// Teardowns still running for cancelled connects, by DID. The task removes
/// its own entry as it ends, so the map holds only what is running.
static PENDING: LazyLock<Mutex<HashMap<String, Vec<Entry>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// How long [`settle`] waits, in all, for the teardowns pending for a DID.
/// A teardown waits for the DIDComm websocket transport to exit, which is
/// bounded by `session_hub::TRANSPORT_EXIT_BOUND` (75s); this sits above that,
/// so it is a backstop rather than an expected wait.
const SETTLE_TIMEOUT: Duration = Duration::from_secs(90);

fn pending_map() -> std::sync::MutexGuard<'static, HashMap<String, Vec<Entry>>> {
    PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Removes a teardown's entry from [`PENDING`] when the task holding it ends,
/// then (as its fields drop) closes the channel [`settle`] waits on.
struct Finished {
    dids: Vec<String>,
    id: u64,
    _done: watch::Sender<()>,
}

impl Drop for Finished {
    fn drop(&mut self) {
        let mut map = pending_map();
        for did in &self.dids {
            if let Some(entries) = map.get_mut(did) {
                entries.retain(|e| e.id != self.id);
                if entries.is_empty() {
                    map.remove(did);
                }
            }
        }
    }
}

/// What a connect has started and must stop if it is cancelled.
#[must_use = "an armed teardown runs on drop; disarm it once the connect has finished"]
pub(crate) struct Teardown {
    route: Route,
    what: &'static str,
    task: Option<TeardownFuture>,
}

impl Teardown {
    /// Arm a teardown of `what` on `route`; `task` runs only if this is dropped
    /// armed.
    pub(crate) fn arm(
        route: Route,
        what: &'static str,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            route,
            what,
            task: Some(Box::pin(task)),
        }
    }

    /// The connect finished (or cleaned up after itself): nothing to do.
    pub(crate) fn disarm(mut self) {
        self.task = None;
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        let Some(task) = self.task.take() else {
            return;
        };
        // No current runtime: the connect was dropped outside any Tokio
        // context, or while its runtime was shutting down. In the second case
        // the ATM's tasks end with the runtime; in the first nothing here can
        // stop them, so say so.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            warn!(
                did = %self.route.did,
                what = self.what,
                "connect cancelled outside a Tokio runtime; what it had started cannot be torn down here"
            );
            return;
        };
        debug!(
            did = %self.route.did,
            what = self.what,
            "connect cancelled part way; tearing down what it had started"
        );
        let _ = spawn_recorded(&runtime, self.route.clone(), task);
    }
}

/// Spawn `task` on `runtime`, recorded under `route` until it ends, so
/// [`settle`] waits for it. The receiver closes when the task ends, however
/// it ends; wait on it with [`finished`].
pub(crate) fn spawn_recorded(
    runtime: &tokio::runtime::Handle,
    route: Route,
    task: impl Future<Output = ()> + Send + 'static,
) -> watch::Receiver<()> {
    spawn_recorded_under(runtime, &[route], task)
}

/// [`spawn_recorded`], recorded under each of `routes` (a hub shutdown stops
/// every identity on the hub). With none, the task is still spawned and its
/// receiver still closes when it ends.
pub(crate) fn spawn_recorded_under(
    runtime: &tokio::runtime::Handle,
    routes: &[Route],
    task: impl Future<Output = ()> + Send + 'static,
) -> watch::Receiver<()> {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let (done, waiting) = watch::channel(());
    // Recorded before the spawn, so the task's own removal always finds it.
    {
        let mut map = pending_map();
        for route in routes {
            map.entry(route.did.clone()).or_default().push(Entry {
                id,
                mediator_did: route.mediator_did.clone(),
                running: waiting.clone(),
            });
        }
    }
    let finished = Finished {
        dids: routes.iter().map(|r| r.did.clone()).collect(),
        id,
        _done: done,
    };
    runtime.spawn(async move {
        let _finished = finished;
        task.await;
    });
    waiting
}

/// Wait until the task behind `rx` (from [`spawn_recorded`]) has ended.
pub(crate) async fn finished(mut rx: watch::Receiver<()>) {
    while rx.changed().await.is_ok() {}
}

/// Wait until no teardown a cancelled connect for `did` left is still running
/// at `mediator_did`, or, with `None`, at any mediator.
///
/// Every caller waits on the same teardowns, and an entry leaves only when its
/// task ends, so two connects settling the same DID at once both wait. One
/// overall bound, [`SETTLE_TIMEOUT`].
pub(crate) async fn settle(did: &str, mediator_did: Option<&str>) {
    let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
    loop {
        let waiting: Vec<watch::Receiver<()>> = match pending_map().get(did) {
            Some(entries) => entries
                .iter()
                .filter(|e| mediator_did.is_none_or(|m| m == e.mediator_did))
                .map(|e| e.running.clone())
                .collect(),
            None => return,
        };
        if waiting.is_empty() {
            return;
        }
        for rx in waiting {
            if tokio::time::timeout_at(deadline, finished(rx))
                .await
                .is_err()
            {
                warn!(
                    did,
                    "a cancelled connect's teardown did not finish within {}s; connecting anyway",
                    SETTLE_TIMEOUT.as_secs()
                );
                return;
            }
        }
        // A connect cancelled meanwhile may have added another: look again.
    }
}

/// Whether a teardown for `did` is still running (tests).
#[cfg(test)]
pub(crate) fn pending(did: &str) -> bool {
    pending_map().contains_key(did)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn a_disarmed_teardown_does_nothing() {
        let ran = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&ran);
        Teardown::arm(
            Route::new("did:key:zDisarmed", "did:m"),
            "test",
            async move { r.store(true, Ordering::SeqCst) },
        )
        .disarm();
        settle("did:key:zDisarmed", Some("did:m")).await;
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn an_armed_teardown_runs_on_drop_and_settle_waits_for_it() {
        let ran = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&ran);
        drop(Teardown::arm(
            Route::new("did:key:zArmed", "did:m"),
            "test",
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                r.store(true, Ordering::SeqCst)
            },
        ));
        settle("did:key:zArmed", Some("did:m")).await;
        assert!(
            ran.load(Ordering::SeqCst),
            "settle returned before the teardown finished"
        );
        assert!(!pending("did:key:zArmed"));
    }

    /// Two connects settling the same DID at once both wait for its teardown:
    /// neither takes it away from the other.
    #[tokio::test]
    async fn concurrent_settles_both_wait_for_the_teardown() {
        let ran = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&ran);
        drop(Teardown::arm(
            Route::new("did:key:zShared", "did:m"),
            "test",
            async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                r.store(true, Ordering::SeqCst)
            },
        ));
        let (a, b) = (Arc::clone(&ran), Arc::clone(&ran));
        let first = async move {
            settle("did:key:zShared", Some("did:m")).await;
            a.load(Ordering::SeqCst)
        };
        let second = async move {
            settle("did:key:zShared", Some("did:m")).await;
            b.load(Ordering::SeqCst)
        };
        let (first, second) = tokio::join!(first, second);
        assert!(
            first && second,
            "a settle returned before the teardown finished"
        );
    }

    /// A teardown at another mediator does not hold a connect up; settling the
    /// DID everywhere still waits for it.
    #[tokio::test(start_paused = true)]
    async fn a_teardown_at_another_mediator_is_not_waited_for() {
        let did = "did:key:zElsewhere";
        drop(Teardown::arm(Route::new(did, "did:m"), "test", async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }));
        let start = tokio::time::Instant::now();
        settle(did, Some("did:other")).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        settle(did, None).await;
        assert!(start.elapsed() >= Duration::from_secs(60));
    }

    /// A teardown nobody settles still leaves the record once it ends, so the
    /// record holds only what is running.
    #[tokio::test]
    async fn a_finished_teardown_leaves_the_record() {
        drop(Teardown::arm(
            Route::new("did:key:zUnsettled", "did:m"),
            "test",
            async {},
        ));
        for _ in 0..100 {
            if !pending("did:key:zUnsettled") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the finished teardown is still recorded");
    }
}
