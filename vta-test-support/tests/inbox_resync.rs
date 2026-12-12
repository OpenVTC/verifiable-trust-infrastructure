//! A message the mediator could not push live is collected on the mediator's
//! resync signal, not at the inbox watch's next check.
//!
//! When the mediator cannot queue a live push to a connected socket it keeps
//! the message in the inbox and sends the socket an unthreaded Message Pickup
//! 3.0 `status` saying how many messages wait. The VTA's dispatcher used to
//! drop that status, and the messaging SDK does not act on it, so the message
//! waited for the inbox watch's periodic check: it is asked for again only once
//! it has waited [`STALE_AFTER_SECS`], at a check every [`CHECK_INTERVAL`] —
//! 30 to 60 s. Now the dispatcher hands the status to the inbox watch, which
//! asks for redelivery at once.
//!
//! Neither path collected the message against this mediator before: the watch
//! asked for redelivery by turning live delivery on, which a mediator ignores
//! on a socket already live, so the frame here waited until a reconnect. The
//! watch now turns live delivery off and on, which is what redelivers.
//!
//! The test stores a frame in the VTA's inbox without the live push (the
//! mediator's own store, bypassing the push), then has the mediator deliver
//! its resync signal. The wait is on the inbox health's own change signal;
//! the bound is half the check interval, so a frame that reached the VTA only
//! through the periodic check — the behaviour before — cannot pass.

#![cfg(feature = "transport-harness")]

use std::time::{Duration, Instant};

use vta_test_support::MockVta;
use vti_common::inbox::{CHECK_INTERVAL, InboxHealth, InboxWatch, STALE_AFTER_SECS};

/// How long the resync may take. Well under [`STALE_AFTER_SECS`] and
/// [`CHECK_INTERVAL`], so only the resync path can meet it.
const BOUND: Duration = Duration::from_secs(STALE_AFTER_SECS / 2);

/// Wait until `done` holds for `inbox`, or fail after `bound` with what the
/// listener saw and how many frames the mediator still holds for it.
async fn wait_for(
    mock: &MockVta,
    did: &str,
    inbox: &InboxWatch,
    bound: Duration,
    what: &str,
    done: impl FnMut(&InboxHealth) -> bool,
) {
    if tokio::time::timeout(bound, inbox.wait_until(done))
        .await
        .is_err()
    {
        panic!(
            "{what} within {bound:?}: {:?}; still waiting at the mediator: {}",
            inbox.snapshot(),
            mock.mediator_inbox_count(did).await,
        );
    }
}

fn counted(h: &InboxHealth, n: u64) -> bool {
    h.unprocessable_seen >= n
        && h.receive
            .as_ref()
            .is_some_and(|r| r.unprocessable_deleted >= n)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_the_live_push_missed_is_collected_on_the_mediators_resync_signal() {
    assert!(BOUND < CHECK_INTERVAL);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let mock = MockVta::start_with_transports().await;
    let vta_did = mock.vta_did().to_string();
    let inbox = mock.inbox_watch();

    // A frame whose live push never happened: it waits in the inbox, and the
    // VTA has no way to know it is there. Nothing else is in the inbox, so
    // nothing but this frame can be counted below (a frame delivered live
    // first would be redelivered too, if its deletion were still in flight).
    mock.store_unreadable_frame_unpushed(&vta_did).await;
    assert_eq!(
        mock.mediator_inbox_count(&vta_did).await,
        1,
        "the unpushed frame waits at the mediator"
    );
    assert_eq!(
        inbox.snapshot().unprocessable_seen,
        0,
        "and has not reached the VTA"
    );

    // The mediator's resync signal reports it, and the VTA collects it.
    let signalled = Instant::now();
    mock.send_mediator_resync_signal(&vta_did, 1).await;
    wait_for(
        &mock,
        &vta_did,
        &inbox,
        BOUND,
        "the frame the live push missed was collected on the resync signal",
        |h| counted(h, 1),
    )
    .await;
    let took = signalled.elapsed();
    eprintln!("collected {took:?} after the mediator's resync signal");
    assert!(
        took < Duration::from_secs(STALE_AFTER_SECS),
        "collected by the resync, not the periodic check ({took:?})"
    );
}
