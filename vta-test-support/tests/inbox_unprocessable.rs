//! Frames the VTA cannot unpack are counted from the moment its listener can
//! receive one.
//!
//! The SDK reports each such frame on a broadcast channel, which reaches only
//! the receivers that exist when it is sent. The VTA used to subscribe in
//! `run_inbound_loop`, after `build_messaging` had opened the mediator socket,
//! so a frame delivered in between — the mediator flushes whatever waited for
//! the listener as soon as the socket goes live — was deleted by the SDK and
//! never counted. The VTC had the same ordering (#2936). `build_messaging` now
//! subscribes before the socket opens.
//!
//! Both tests wait on the inbox health's own change signal, not a timer: they
//! end as soon as the last frame is counted. `send_unreadable_frames` returns
//! only once the mediator has stored every frame, so each one is certain to
//! reach the listener; the bound below is only how long a broken listener
//! gets before the test says what it saw.

#![cfg(feature = "transport-harness")]

use std::time::Duration;

use vta_test_support::MockVta;
use vti_common::inbox::{InboxHealth, InboxWatch};

const FRAMES: u64 = 3;

/// How long a listener that has stopped counting gets before the test fails.
/// Not a wait for anything: every frame is stored at the mediator before the
/// wait starts, and the wait ends on the change that completes it.
const BOUND: Duration = Duration::from_secs(20);

/// Wait until `done` holds for `inbox`, or fail after [`BOUND`] with what the
/// listener saw and how many frames the mediator still holds for it — which
/// tells a frame never delivered from one delivered and not counted.
async fn wait_for(
    mock: &MockVta,
    did: &str,
    inbox: &InboxWatch,
    what: &str,
    done: impl FnMut(&InboxHealth) -> bool,
) {
    if tokio::time::timeout(BOUND, inbox.wait_until(done))
        .await
        .is_err()
    {
        panic!(
            "{what} within {BOUND:?}: {:?}; still waiting at the mediator: {}",
            inbox.snapshot(),
            mock.mediator_inbox_count(did).await,
        );
    }
}

/// Frames waiting at the mediator when the listener connects are counted by the
/// listener `build_messaging` returns — before any `run_inbound_loop` runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_waiting_when_the_listener_connects_are_counted() {
    let mock = MockVta::start_with_transports().await;
    let (did, secrets) = mock.listener_identity().await;

    mock.send_unreadable_frames(&did, FRAMES as usize).await;
    assert_eq!(
        mock.mediator_inbox_count(&did).await,
        FRAMES,
        "every frame waits at the mediator before the listener connects"
    );

    let listener = mock.build_listener(&did, secrets).await;
    wait_for(
        &mock,
        &did,
        &listener.inbox,
        "every waiting unreadable frame was counted",
        |h| h.unprocessable_seen >= FRAMES,
    )
    .await;
    listener.atm.graceful_shutdown().await;
}

/// And a frame arriving once the VTA is running is reported and deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_frame_is_deleted_by_the_sdk_and_counted() {
    let mock = MockVta::start_with_transports().await;

    let vta_did = mock.vta_did().to_string();
    mock.send_unreadable_frames(&vta_did, FRAMES as usize).await;

    wait_for(
        &mock,
        &vta_did,
        &mock.inbox_watch(),
        "every unreadable frame was reported and deleted",
        |h| {
            h.unprocessable_seen >= FRAMES
                && h.receive
                    .as_ref()
                    .is_some_and(|r| r.unprocessable_deleted >= FRAMES)
        },
    )
    .await;
}
