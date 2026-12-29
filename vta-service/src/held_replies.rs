//! Replies held for the next mediator session (VTI-KEY-125).
//!
//! # Why a reply is held
//!
//! A request that replaces this VTA's own keys — `vta/dids/upgrade` raising
//! its own identity, `vta/dids/posture/set`, a rotation or retirement of its
//! own keys — ends the mediator session it arrived on before its answer is
//! sent: that session was authenticated by a key now retired, and a retired
//! key is used for nothing, a session it opened included (VTI-KEY-125,
//! `operations::own_identity::replace_own_secrets`). Sending the answer on the
//! old session first would be exactly such a use, so the answer is not sent
//! there. Dropped, though, it leaves the caller waiting for the outcome of a
//! change that has already been published.
//!
//! So a reply whose session has ended is held here, as the unsealed reply —
//! the Trust Task document, or the unpacked DIDComm message — and the next
//! session seals, signs and sends it with the keys it holds
//! (`messaging::service::deliver_held_replies`). Those are the keys of the
//! version the caller will resolve, so it verifies the reply (a verifier with
//! the old document cached refreshes it on the failure and retries,
//! VTI-KEY-134). Nothing the retired keys produced is carried over.
//!
//! # Bounds
//!
//! At most [`HELD_REPLIES_MAX`] replies are held, the oldest dropped first,
//! each for at most [`HELD_REPLY_TTL`]: long enough for the reconnect that
//! follows a replacement (the mediator may take its DID cache's lifetime,
//! five minutes by default, to accept the new key), short enough that a reply
//! is not delivered to a caller that has long given up.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use affinidi_tdk::didcomm::Message;
use tracing::warn;

/// Most replies held at once.
pub const HELD_REPLIES_MAX: usize = 64;

/// Longest a reply is held: past this it is dropped, not delivered.
pub const HELD_REPLY_TTL: Duration = Duration::from_secs(600);

/// A reply that could not be sent on its own session.
#[derive(Debug, Clone, PartialEq)]
pub enum HeldReply {
    /// A Trust Task reply over TSP: the framed body, sealed to `recipient`
    /// when it is sent.
    Tsp { recipient: String, body: Vec<u8> },
    /// A DIDComm reply, unpacked: packed for `to` when it is sent.
    DIDComm { to: String, message: Box<Message> },
}

impl HeldReply {
    /// Who the reply is for.
    pub fn recipient(&self) -> &str {
        match self {
            Self::Tsp { recipient, .. } => recipient,
            Self::DIDComm { to, .. } => to,
        }
    }
}

struct Entry {
    reply: HeldReply,
    held_at: Instant,
}

/// The replies held for the next session: bounded, each for a bounded time.
pub struct HeldReplies {
    entries: Mutex<VecDeque<Entry>>,
    max: usize,
    ttl: Duration,
}

impl Default for HeldReplies {
    fn default() -> Self {
        Self::new(HELD_REPLIES_MAX, HELD_REPLY_TTL)
    }
}

impl HeldReplies {
    /// Hold at most `max` replies, each for at most `ttl`.
    pub fn new(max: usize, ttl: Duration) -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
            max,
            ttl,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Entry>> {
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Hold `reply` from now.
    pub fn hold(&self, reply: HeldReply) {
        self.hold_since(reply, Instant::now());
    }

    /// Hold `reply` as held since `held_at`: a reply taken for delivery and
    /// held again keeps its first time, so its TTL is never extended.
    pub fn hold_since(&self, reply: HeldReply, held_at: Instant) {
        if self.max == 0 {
            return;
        }
        let mut entries = self.lock();
        while entries.len() >= self.max {
            if let Some(dropped) = entries.pop_front() {
                warn!(
                    recipient = %dropped.reply.recipient(),
                    max = self.max,
                    "dropping the oldest reply held for the next mediator session: too many held"
                );
            }
        }
        entries.push_back(Entry { reply, held_at });
    }

    /// Take every reply held, oldest first, with the time each was held
    /// since; those past the TTL are dropped, not returned.
    pub fn take(&self) -> Vec<(HeldReply, Instant)> {
        let now = Instant::now();
        let taken: Vec<Entry> = self.lock().drain(..).collect();
        taken
            .into_iter()
            .filter_map(|e| {
                if now.saturating_duration_since(e.held_at) > self.ttl {
                    warn!(
                        recipient = %e.reply.recipient(),
                        held_secs = now.saturating_duration_since(e.held_at).as_secs(),
                        "dropping a reply held for the next mediator session: it waited too long"
                    );
                    None
                } else {
                    Some((e.reply, e.held_at))
                }
            })
            .collect()
    }

    /// How many replies are held.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no reply is held.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// Deliver every reply `held` holds on the session `live` reports on.
///
/// A reply is sent with `send_tsp` or `send_didcomm`; one that cannot be sent
/// because this session has ended too (`live` turned false) is held again,
/// keeping its first time; one that fails otherwise is dropped, with a
/// warning. Returns how many were sent.
pub async fn deliver<T, TF, D, DF>(
    held: &HeldReplies,
    live: impl Fn() -> bool,
    mut send_tsp: T,
    mut send_didcomm: D,
) -> usize
where
    T: FnMut(String, Vec<u8>) -> TF,
    TF: std::future::Future<Output = Result<(), String>>,
    D: FnMut(String, Message) -> DF,
    DF: std::future::Future<Output = Result<(), String>>,
{
    let mut sent = 0;
    for (reply, held_at) in held.take() {
        if !live() {
            held.hold_since(reply, held_at);
            continue;
        }
        let outcome = match reply.clone() {
            HeldReply::Tsp { recipient, body } => send_tsp(recipient, body).await,
            HeldReply::DIDComm { to, message } => send_didcomm(to, *message).await,
        };
        match outcome {
            Ok(()) => sent += 1,
            Err(_) if !live() => held.hold_since(reply, held_at),
            Err(e) => warn!(
                recipient = %reply.recipient(),
                error = %e,
                "failed to deliver a reply held for this mediator session; dropped"
            ),
        }
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn tsp(n: u8) -> HeldReply {
        HeldReply::Tsp {
            recipient: format!("did:key:z6Mk{n}"),
            body: vec![n],
        }
    }

    #[test]
    fn held_replies_are_bounded_oldest_dropped_first() {
        let held = HeldReplies::new(2, HELD_REPLY_TTL);
        held.hold(tsp(1));
        held.hold(tsp(2));
        held.hold(tsp(3));
        let taken: Vec<HeldReply> = held.take().into_iter().map(|(r, _)| r).collect();
        assert_eq!(taken, vec![tsp(2), tsp(3)]);
        assert!(held.is_empty(), "taking empties the store");
    }

    #[test]
    fn a_reply_past_its_ttl_is_dropped_not_delivered() {
        let held = HeldReplies::new(8, Duration::from_secs(60));
        let Some(long_ago) = Instant::now().checked_sub(Duration::from_secs(120)) else {
            return; // a clock too young to say; nothing to test
        };
        held.hold_since(tsp(1), long_ago);
        held.hold(tsp(2));
        let taken: Vec<HeldReply> = held.take().into_iter().map(|(r, _)| r).collect();
        assert_eq!(taken, vec![tsp(2)]);
    }

    #[tokio::test]
    async fn held_replies_are_delivered_on_a_live_session_and_kept_on_an_ended_one() {
        let held = HeldReplies::default();
        held.hold(tsp(1));
        let message = Message::build(
            "id-1".to_string(),
            "https://example.org/t".to_string(),
            json(),
        )
        .from("did:web:vta.example".into())
        .to("did:key:z6MkPeer".into())
        .finalize();
        held.hold(HeldReply::DIDComm {
            to: "did:key:z6MkPeer".into(),
            message: Box::new(message.clone()),
        });

        // An ended session sends nothing and keeps them.
        let sent = deliver(
            &held,
            || false,
            |_, _| async { panic!("nothing is sent on an ended session") },
            |_, _| async { panic!("nothing is sent on an ended session") },
        )
        .await;
        assert_eq!(sent, 0);
        assert_eq!(held.len(), 2);

        // A session that ends mid-delivery keeps what it could not send.
        let live = Arc::new(AtomicBool::new(true));
        let ending = live.clone();
        let sent = deliver(
            &held,
            || live.load(Ordering::SeqCst),
            |_, _| {
                ending.store(false, Ordering::SeqCst);
                async { Err("the session ended".to_string()) }
            },
            |_, _| async { panic!("not reached: the session ended") },
        )
        .await;
        assert_eq!(sent, 0);
        assert_eq!(held.len(), 2, "both kept for the session after");

        // A live session sends each once.
        let sent_tsp = Arc::new(Mutex::new(Vec::new()));
        let sent_didcomm = Arc::new(Mutex::new(Vec::new()));
        let (t, d) = (sent_tsp.clone(), sent_didcomm.clone());
        let sent = deliver(
            &held,
            || true,
            move |to, body| {
                t.lock().unwrap().push((to, body));
                async { Ok(()) }
            },
            move |to, message| {
                d.lock().unwrap().push((to, message));
                async { Ok(()) }
            },
        )
        .await;
        assert_eq!(sent, 2);
        assert!(held.is_empty());
        assert_eq!(
            *sent_tsp.lock().unwrap(),
            vec![("did:key:z6Mk1".to_string(), vec![1u8])]
        );
        assert_eq!(
            *sent_didcomm.lock().unwrap(),
            vec![("did:key:z6MkPeer".to_string(), message)]
        );
    }

    #[tokio::test]
    async fn a_reply_that_fails_on_a_live_session_is_dropped() {
        let held = HeldReplies::default();
        held.hold(tsp(1));
        let sent = deliver(
            &held,
            || true,
            |_, _| async { Err("unreachable peer".to_string()) },
            |_, _| async { Ok(()) },
        )
        .await;
        assert_eq!(sent, 0);
        assert!(
            held.is_empty(),
            "not held again: it is not the session that failed"
        );
    }

    fn json() -> serde_json::Value {
        serde_json::json!({ "ok": true })
    }
}
