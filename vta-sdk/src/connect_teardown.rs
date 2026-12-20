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
//! was cancelled — spawns its teardown on the current runtime and records the
//! task under the DID. The next connect for that DID calls [`settle`] first
//! and waits (bounded) for any such teardown to finish, so it never opens a
//! socket beside one still being closed, which the mediator would evict as
//! `duplicate-channel`, and never meets a claim still held on a shared hub.
//!
//! The teardown is spawned rather than aborted because there is nothing to
//! abort: the resources belong to the ATM and are released only by awaiting
//! it. A finished session dropped without `shutdown()` is not this module's
//! business: its `LeakGuard` still reports it.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{debug, warn};

type TeardownFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// Teardowns spawned for cancelled connects, by DID, not yet waited for.
static PENDING: LazyLock<Mutex<HashMap<String, Vec<JoinHandle<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// How long [`settle`] waits for one pending teardown. Each step of a
/// teardown is itself bounded (`ATM::graceful_shutdown`), so this is a
/// backstop, not an expected wait.
const SETTLE_TIMEOUT: Duration = Duration::from_secs(10);

/// What a connect has started and must stop if it is cancelled.
#[must_use = "an armed teardown runs on drop; disarm it once the connect has finished"]
pub(crate) struct Teardown {
    did: String,
    what: &'static str,
    task: Option<TeardownFuture>,
}

impl Teardown {
    /// Arm a teardown of `what` for `did`; `task` runs only if this is dropped
    /// armed.
    pub(crate) fn arm(
        did: &str,
        what: &'static str,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self {
            did: did.to_string(),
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
        // No runtime means it is shutting down, and every task the ATM spawned
        // goes with it.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        debug!(
            did = %self.did,
            what = self.what,
            "connect cancelled part way; tearing down what it had started"
        );
        #[cfg(test)]
        SPAWNED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((self.did.clone(), self.what));
        let handle = runtime.spawn(task);
        PENDING
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(self.did.clone())
            .or_default()
            .push(handle);
    }
}

/// Wait for every teardown a cancelled connect for `did` left running.
pub(crate) async fn settle(did: &str) {
    let handles = PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(did)
        .unwrap_or_default();
    for handle in handles {
        if tokio::time::timeout(SETTLE_TIMEOUT, handle).await.is_err() {
            warn!(
                did,
                "a cancelled connect's teardown did not finish within {}s; connecting anyway",
                SETTLE_TIMEOUT.as_secs()
            );
        }
    }
}

/// Every teardown spawned, as `(did, what)` (tests).
#[cfg(test)]
static SPAWNED: LazyLock<Mutex<Vec<(String, &'static str)>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));

/// What was torn down for `did` (tests).
#[cfg(test)]
pub(crate) fn spawned_for(did: &str) -> Vec<&'static str> {
    SPAWNED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter(|(d, _)| d == did)
        .map(|(_, w)| *w)
        .collect()
}

/// Whether a teardown for `did` is still recorded (tests).
#[cfg(test)]
pub(crate) fn pending(did: &str) -> bool {
    PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(did)
        .is_some_and(|h| h.iter().any(|h| !h.is_finished()))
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
        Teardown::arm("did:key:zDisarmed", "test", async move {
            r.store(true, Ordering::SeqCst)
        })
        .disarm();
        settle("did:key:zDisarmed").await;
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn an_armed_teardown_runs_on_drop_and_settle_waits_for_it() {
        let ran = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&ran);
        drop(Teardown::arm("did:key:zArmed", "test", async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            r.store(true, Ordering::SeqCst)
        }));
        settle("did:key:zArmed").await;
        assert!(
            ran.load(Ordering::SeqCst),
            "settle returned before the teardown finished"
        );
        assert!(!pending("did:key:zArmed"));
    }
}
