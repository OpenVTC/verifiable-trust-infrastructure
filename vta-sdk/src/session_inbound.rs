//! The inbound side of a [`DIDCommSession`](crate::didcomm_session::DIDCommSession):
//! **one** `subscribe()` stream, read **all the time**.
//!
//! # Why one subscriber, always read
//!
//! The delivery layer's subscribers are a broadcast with a bounded buffer each,
//! and it acks (deletes at the mediator) an unsolicited frame only once every
//! subscriber has taken it. A subscriber that stays full holds the frame
//! unacked — and every later one with it — for redelivery "only to the
//! subscribers that missed it", which, while that subscriber is still full,
//! is nobody.
//!
//! The session used to take two subscribers, one per protocol, each read only
//! when its own consumer called in: the DIDComm inbox by `receive_next`, the
//! TSP leg while a TSP request was waiting. A client that only ever sent TSP
//! requests — the normal shape of a long-running service holding a VTA session
//! for key refreshes — never read the DIDComm inbox. Every TSP reply was
//! broadcast into it too, so after 256 replies it was full for good: each reply
//! after that was left unacked at the mediator, offered again on every pickup
//! to nobody, and the mediator's queue for the client's DID grew without bound
//! while the client's own requests timed out (`RepliesNotArriving`).
//!
//! Now the session takes one subscriber and spawns [`run`], which reads it for
//! the life of the session and routes every frame at once: a TSP reply to the
//! request waiting for it, a TSP push and a DIDComm push into their own
//! [`PushQueue`]. The delivery layer's buffer is drained whether or not anyone
//! consumes pushes, so nothing a consumer does or fails to do can hold up the
//! acks of the session's traffic.
//!
//! The push queues are bounded and drop their **oldest** entry, loudly, when
//! full. A frame is acked once the pump has it, so a push nobody reads is lost
//! after 256 newer ones — the price of not letting an unread queue stall the
//! session. A consumer that reads its pushes at all never comes near it.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use affinidi_messaging_core::{Inbound, Protocol};
use affinidi_tdk::didcomm::Message;
use futures_util::StreamExt;
use futures_util::stream::BoxStream;
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::{debug, warn};

/// How many unread pushes one [`PushQueue`] holds before it drops its oldest.
/// The same bound as the TSP parking lot (`tsp_demux::PARKED_CAPACITY`), and
/// for the same reason: far above any backlog a consumer that reads at all
/// builds, and finite for one that never does.
pub(crate) const PUSH_CAPACITY: usize = 256;

/// Unsolicited inbound documents of one protocol, waiting for their consumer
/// (`receive_next` or `receive_next_tsp`). Filled by [`run`].
pub(crate) struct PushQueue {
    /// What the queue holds, for its warnings.
    what: &'static str,
    queue: std::sync::Mutex<VecDeque<String>>,
    arrived: Notify,
    /// Set once the session's inbound stream has ended (or the session shut
    /// down): nothing more will arrive.
    closed: AtomicBool,
}

/// What [`PushQueue::next`] produced.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// The oldest unread document.
    Item(String),
    /// Nothing arrived before the deadline.
    Idle,
    /// The inbound stream has ended and the queue is empty: nothing more will
    /// ever arrive.
    Closed,
}

impl PushQueue {
    pub(crate) fn new(what: &'static str) -> Self {
        Self {
            what,
            queue: std::sync::Mutex::new(VecDeque::new()),
            arrived: Notify::new(),
            closed: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<String>> {
        self.queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queue `doc`, dropping the oldest unread document if the queue is full.
    pub(crate) fn push(&self, doc: String) {
        {
            let mut queue = self.lock();
            if queue.len() >= PUSH_CAPACITY {
                queue.pop_front();
                warn!(
                    queue = self.what,
                    capacity = PUSH_CAPACITY,
                    "unread push queue is full — dropping the oldest document. Nothing is reading \
                     this session's pushes; the session's own traffic is unaffected"
                );
            }
            queue.push_back(doc);
        }
        self.arrived.notify_waiters();
    }

    /// Mark the queue closed: what is queued can still be read, then
    /// [`next`](Self::next) reports [`Next::Closed`].
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.arrived.notify_waiters();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// The oldest unread document, waiting until `deadline` for one. Each
    /// document goes to exactly one caller.
    pub(crate) async fn next(&self, deadline: Instant) -> Next {
        loop {
            // Registered before looking, so a push between the look and the
            // wait still wakes this caller.
            let arrived = self.arrived.notified();
            tokio::pin!(arrived);
            arrived.as_mut().enable();
            if let Some(doc) = self.lock().pop_front() {
                return Next::Item(doc);
            }
            if self.is_closed() {
                return Next::Closed;
            }
            tokio::select! {
                () = &mut arrived => {}
                () = tokio::time::sleep_until(deadline) => return Next::Idle,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

/// The TSP half of what the pump routes into: replies to the requests waiting
/// on them, pushes into their queue.
#[cfg(feature = "tsp")]
pub(crate) struct TspInbound {
    /// In-flight `request_tsp` waiters. Shared correlation rules with
    /// [`TspSession`](crate::session::TspSession).
    pub(crate) demux: crate::tsp_demux::TspDemux,
    /// TSP documents no request wanted: VTA pushes, late replies.
    pub(crate) pushes: PushQueue,
}

#[cfg(feature = "tsp")]
impl TspInbound {
    pub(crate) fn new() -> Self {
        Self {
            demux: crate::tsp_demux::TspDemux::new(),
            pushes: PushQueue::new("TSP"),
        }
    }
}

/// Where the pump puts what it reads.
pub(crate) struct Sinks {
    pub(crate) didcomm: Arc<PushQueue>,
    #[cfg(feature = "tsp")]
    pub(crate) tsp: Arc<TspInbound>,
}

impl Sinks {
    /// Close everything: the stream ended or the session shut down. The push
    /// queues first, so a request registering now sees the leg closed rather
    /// than waiting on a demux nobody will route into again.
    pub(crate) async fn close(&self) {
        self.didcomm.close();
        #[cfg(feature = "tsp")]
        {
            self.tsp.pushes.close();
            self.tsp.demux.clear().await;
        }
    }
}

/// Read `stream` until it ends, routing every frame as it arrives; then close
/// the sinks, so consumers learn the session is no longer live.
pub(crate) async fn run(mut stream: BoxStream<'static, Inbound>, sinks: Sinks) {
    while let Some(inbound) = stream.next().await {
        route(inbound, &sinks).await;
    }
    debug!("the session's inbound stream ended");
    sinks.close().await;
}

/// Route one frame.
pub(crate) async fn route(inbound: Inbound, sinks: &Sinks) {
    if inbound.message.protocol == Protocol::TSP {
        #[cfg(feature = "tsp")]
        route_tsp(inbound, &sinks.tsp).await;
        #[cfg(not(feature = "tsp"))]
        debug!("skipping an inbound TSP frame (built without TSP)");
        return;
    }
    // A thread-correlated DIDComm reply never gets here: the dispatcher hands
    // it to its `request` waiter. What is left is unsolicited. `payload` is the
    // full plaintext DIDComm `Message` JSON; re-serialised to keep the
    // `{ id, type, body, from, … }` shape callers (`InboundMessage::parse`)
    // expect.
    let msg: Message = match serde_json::from_slice(&inbound.message.payload) {
        Ok(msg) => msg,
        Err(e) => {
            warn!(error = %e, "dropping an inbound DIDComm message that does not parse");
            return;
        }
    };
    debug!(msg_type = %msg.typ, "received inbound DIDComm message");
    match serde_json::to_string(&msg) {
        Ok(json) => sinks.didcomm.push(json),
        Err(e) => warn!(error = %e, "dropping an inbound DIDComm message that does not serialise"),
    }
}

#[cfg(feature = "tsp")]
async fn route_tsp(inbound: Inbound, tsp: &TspInbound) {
    // Carriage comes off here — the mirror of `send_tsp_document` putting it
    // on. A frame that is not our binding is skipped rather than surfaced: this
    // socket also carries the mediator's own management traffic (the bare
    // document — see `tsp_binding`) and TSP control frames, so "not an
    // envelope" means "not addressed to this layer", not "malformed".
    let document = match crate::tsp_binding::open_envelope(&inbound.message.payload) {
        Ok(document) => document,
        Err(reason) => {
            debug!(%reason, "skipping a TSP frame that is not a binding envelope");
            return;
        }
    };
    let json = match String::from_utf8(document) {
        Ok(json) => json,
        Err(e) => {
            warn!(error = %e, "dropping a TSP payload that is not UTF-8");
            return;
        }
    };
    // The sender VID the TSP unpack proved. A reply is matched to a request
    // only when it comes from the request's peer, so a sender the transport did
    // not verify is passed as none.
    let sender = inbound
        .message
        .verified
        .then_some(inbound.message.sender.as_deref())
        .flatten();
    if let crate::tsp_demux::Routed::Uncorrelated(doc) = tsp.demux.route(json, sender).await {
        tsp.pushes.push(doc);
    }
}

/// Aborts the pump when the last session clone goes, shut down or not: the
/// task must not outlive the session it reads for.
pub(crate) struct PumpTask(pub(crate) tokio::task::AbortHandle);

impl Drop for PumpTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_messaging_core::{InboundAck, ReceivedMessage};
    use std::time::Duration;

    const VTA: &str = "did:key:z6MkVta";

    fn frame(protocol: Protocol, payload: Vec<u8>, sender: Option<&str>) -> Inbound {
        Inbound::new(
            ReceivedMessage {
                id: "m".into(),
                sender: sender.map(str::to_string),
                recipient: "did:key:z6MkClient".into(),
                payload,
                protocol,
                verified: sender.is_some(),
                encrypted: true,
            },
            None,
            InboundAck("ack".into()),
        )
    }

    fn didcomm_push(n: usize) -> Inbound {
        let msg = serde_json::json!({
            "id": format!("push-{n}"),
            "type": "https://example.org/push/0.1",
            "body": {},
        });
        frame(Protocol::DIDComm, serde_json::to_vec(&msg).unwrap(), None)
    }

    fn sinks() -> Sinks {
        Sinks {
            didcomm: Arc::new(PushQueue::new("DIDComm")),
            #[cfg(feature = "tsp")]
            tsp: Arc::new(TspInbound::new()),
        }
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_millis(50)
    }

    #[tokio::test]
    async fn a_queue_hands_out_in_order_and_reports_idle() {
        let q = PushQueue::new("t");
        q.push("a".into());
        q.push("b".into());
        assert_eq!(q.next(soon()).await, Next::Item("a".into()));
        assert_eq!(q.next(soon()).await, Next::Item("b".into()));
        assert_eq!(q.next(soon()).await, Next::Idle);
    }

    #[tokio::test]
    async fn a_waiting_consumer_is_woken_by_a_push() {
        let q = Arc::new(PushQueue::new("t"));
        let waiter = {
            let q = Arc::clone(&q);
            tokio::spawn(async move { q.next(Instant::now() + Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        q.push("x".into());
        assert_eq!(waiter.await.unwrap(), Next::Item("x".into()));
    }

    #[tokio::test]
    async fn a_closed_queue_still_hands_out_what_it_holds_then_reports_closed() {
        let q = PushQueue::new("t");
        q.push("last".into());
        q.close();
        assert_eq!(q.next(soon()).await, Next::Item("last".into()));
        assert_eq!(q.next(soon()).await, Next::Closed);
    }

    #[tokio::test]
    async fn a_full_queue_drops_its_oldest() {
        let q = PushQueue::new("t");
        for n in 0..=PUSH_CAPACITY {
            q.push(n.to_string());
        }
        assert_eq!(q.len(), PUSH_CAPACITY);
        assert_eq!(q.next(soon()).await, Next::Item("1".into()));
    }

    /// The defect this module exists for: with nobody reading pushes, the pump
    /// still takes every frame off the delivery layer's subscriber, so its
    /// bounded buffer never fills and the session's acks never stall.
    #[tokio::test]
    async fn the_pump_drains_the_stream_with_no_consumer() {
        let total = PUSH_CAPACITY * 3;
        let stream = futures_util::stream::iter((0..total).map(didcomm_push)).boxed();
        let s = sinks();
        let didcomm = Arc::clone(&s.didcomm);
        run(stream, s).await;
        // Everything was read; only the newest PUSH_CAPACITY are kept.
        assert_eq!(didcomm.len(), PUSH_CAPACITY);
        assert_eq!(
            didcomm.next(soon()).await,
            Next::Item(didcomm_json(total - PUSH_CAPACITY))
        );
    }

    fn didcomm_json(n: usize) -> String {
        let msg: Message =
            serde_json::from_slice(&didcomm_push(n).message.payload).expect("a DIDComm message");
        serde_json::to_string(&msg).unwrap()
    }

    #[tokio::test]
    async fn the_end_of_the_stream_closes_the_queues() {
        let s = sinks();
        let didcomm = Arc::clone(&s.didcomm);
        run(futures_util::stream::empty().boxed(), s).await;
        assert_eq!(didcomm.next(soon()).await, Next::Closed);
    }

    #[tokio::test]
    async fn an_unparseable_didcomm_frame_is_dropped_not_queued() {
        let s = sinks();
        route(frame(Protocol::DIDComm, b"not json".to_vec(), None), &s).await;
        assert_eq!(s.didcomm.len(), 0);
    }

    #[cfg(feature = "tsp")]
    mod tsp {
        use super::*;

        fn tsp_frame(doc: &serde_json::Value, sender: Option<&str>) -> Inbound {
            let body = serde_json::to_vec(doc).unwrap();
            frame(
                Protocol::TSP,
                crate::tsp_binding::wrap_envelope(&body),
                sender,
            )
        }

        #[tokio::test]
        async fn a_tsp_reply_goes_to_its_waiter_and_nowhere_else() {
            let s = sinks();
            let rx = s.tsp.demux.register("req-1".into(), VTA.into(), None).await;
            let reply = serde_json::json!({ "id": "r", "threadId": "req-1" });
            route(tsp_frame(&reply, Some(VTA)), &s).await;
            let got: serde_json::Value = serde_json::from_str(&rx.await.unwrap()).unwrap();
            assert_eq!(got["threadId"], "req-1");
            // A TSP reply is not a DIDComm push, and not a TSP one either.
            assert_eq!(s.didcomm.len(), 0);
            assert_eq!(s.tsp.pushes.len(), 0);
        }

        #[tokio::test]
        async fn an_uncorrelated_tsp_document_is_queued_as_a_tsp_push() {
            let s = sinks();
            let push = serde_json::json!({ "id": "p", "type": "consent" });
            route(tsp_frame(&push, Some(VTA)), &s).await;
            assert_eq!(s.tsp.pushes.len(), 1);
            assert_eq!(s.didcomm.len(), 0);
        }

        #[tokio::test]
        async fn a_tsp_frame_that_is_not_a_binding_envelope_is_skipped() {
            let s = sinks();
            route(frame(Protocol::TSP, b"{}".to_vec(), Some(VTA)), &s).await;
            assert_eq!(s.tsp.pushes.len(), 0);
        }

        #[tokio::test]
        async fn closing_fails_the_waiting_requests_and_closes_the_tsp_leg() {
            let s = sinks();
            let rx = s.tsp.demux.register("req-1".into(), VTA.into(), None).await;
            s.close().await;
            assert!(rx.await.is_err(), "the waiter is dropped");
            assert!(s.tsp.pushes.is_closed());
        }
    }
}
