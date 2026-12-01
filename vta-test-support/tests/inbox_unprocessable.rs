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

#![cfg(feature = "transport-harness")]

use std::time::Duration;

use vta_test_support::MockVta;

/// Frames waiting at the mediator when the listener connects are counted by the
/// listener `build_messaging` returns — before any `run_inbound_loop` runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frames_waiting_when_the_listener_connects_are_counted() {
    let mock = MockVta::start_with_transports().await;
    let (did, secrets) = mock.listener_identity().await;

    const FRAMES: u64 = 3;
    mock.send_unreadable_frames(&did, FRAMES as usize).await;

    let listener = mock.build_listener(&did, secrets).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let h = listener.inbox.snapshot();
        if h.unprocessable_seen >= FRAMES {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            listener.atm.graceful_shutdown().await;
            panic!("every waiting unreadable frame was counted: {h:?}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    listener.atm.graceful_shutdown().await;
}

/// And a frame arriving once the VTA is running is reported and deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_frame_is_deleted_by_the_sdk_and_counted() {
    let mock = MockVta::start_with_transports().await;

    const FRAMES: u64 = 3;
    let vta_did = mock.vta_did().to_string();
    mock.send_unreadable_frames(&vta_did, FRAMES as usize).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let h = mock.inbox_health();
        let deleted = h.receive.as_ref().map_or(0, |r| r.unprocessable_deleted);
        if h.unprocessable_seen >= FRAMES && deleted >= FRAMES {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "every unreadable frame was reported and deleted: {h:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
