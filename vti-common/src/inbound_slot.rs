//! The shared slot an inbound frame's handler holds, released before a
//! deliberate wait.
//!
//! A messaging transport bounds the frames it handles at once with a shared
//! pool (a semaphore of a few dozen permits), and each handler holds one
//! permit until it ends. A handler that deliberately holds its answer back —
//! `auth/oob/prove` holds every refusal to a time floor so that its timing
//! does not say whether a DID is in the service's records (T15, VTI-OPS-035) —
//! would keep that permit for the whole wait, and a burst of such answers would
//! pin the pool and stall every other frame.
//!
//! So the transport runs each handler inside [`hold`], handing it the permit,
//! and a handler about to wait calls [`release`] first: the permit goes back
//! to the pool and the handler goes on with nothing shared, its reply sent
//! when the wait ends. Outside a [`hold`] (the HTTPS door, whose connection is
//! the caller's own, or a transport that installs none) [`release`] does
//! nothing.

use std::any::Any;
use std::future::Future;
use std::sync::Mutex;

tokio::task_local! {
    static SLOT: Mutex<Option<Box<dyn Any + Send>>>;
}

/// Run `handler` holding `slot` (a semaphore permit, typically), which is
/// dropped when `handler` ends or when it calls [`release`], whichever is
/// first.
pub async fn hold<S, F>(slot: S, handler: F) -> F::Output
where
    S: Send + 'static,
    F: Future,
{
    SLOT.scope(Mutex::new(Some(Box::new(slot))), handler).await
}

/// Give back the slot the current handler holds, if it holds one. Returns
/// whether one was released.
pub fn release() -> bool {
    SLOT.try_with(|slot| {
        slot.lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .is_some()
    })
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::Semaphore;

    /// A handler that releases its slot before a long wait gives the permit
    /// back at once; one that does not keeps it until it ends.
    #[tokio::test]
    async fn a_released_slot_returns_to_the_pool_before_the_handler_ends() {
        let pool = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&pool).acquire_owned().await.unwrap();
        let (go, wait) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(hold(permit, async move {
            assert!(release());
            assert!(!release(), "released once");
            let _ = wait.await;
        }));
        tokio::time::timeout(Duration::from_secs(5), pool.acquire())
            .await
            .expect("the permit came back while the handler still runs")
            .unwrap()
            .forget();
        let _ = go.send(());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn an_unreleased_slot_is_held_to_the_end() {
        let pool = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&pool).acquire_owned().await.unwrap();
        hold(permit, async {
            assert_eq!(pool.available_permits(), 0);
        })
        .await;
        assert_eq!(pool.available_permits(), 1);
    }

    #[test]
    fn release_outside_a_hold_does_nothing() {
        assert!(!release());
    }
}
