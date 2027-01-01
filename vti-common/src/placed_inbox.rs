//! The inbox of a [`MessagingService`](affinidi_messaging_delivery::MessagingService)
//! that takes a message only when the service has room to handle it.
//!
//! The delivery layer asks its [`InboxStore`] before it hands a message on and
//! acknowledges it. [`PlacedInbox`] decides there, by [`InboundPlaces`]: a
//! message there is no room for is refused, so the mediator keeps it. The
//! dispatcher then collects the decision with the message
//! ([`PlacedInbox::admit`]).
//!
//! It keeps its records in memory, as the default store does. They are what
//! tells a copy: a message sent again while it is held, or after it was
//! handled, is acknowledged and goes no further, whether there is room or not.
//! A record keeps the names in its message, so their length is bounded
//! ([`LONGEST_ID`], [`LONGEST_DID`]) and few records of handled messages are
//! kept. A digest of each handled message is remembered beyond that, those of
//! known senders apart: no stranger can push them out.
//!
//! One for each messaging service: what is not collected goes with it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use affinidi_messaging_core::Inbound;
use affinidi_messaging_delivery::{
    InMemoryInboxStore, InboxAdmission, InboxError, InboxKey, InboxLimits, InboxReapReport,
    InboxRecord, InboxRefusal, InboxRetention, InboxState, InboxStore, Recorded, SenderClass,
};
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tracing::warn;

use crate::inbound_places::{Admission, InboundPlaces, Verdict};

/// Whether the service knows a DID the transport proved.
pub type Known = Arc<dyn Fn(String) -> BoxFuture<'static, bool> + Send + Sync>;

/// How long [`Known`] may take. The delivery layer asks for one message at a
/// time, so a slow answer holds up all of them; none in time is a no.
const KNOWN_WITHIN: Duration = Duration::from_millis(500);

/// How long an admission waits for the dispatcher. A message it collects later
/// is decided afresh.
const COLLECTED_WITHIN: Duration = Duration::from_secs(60);

/// The longest message id and thread id taken, in bytes. A sender chooses them.
pub const LONGEST_ID: usize = 1024;

/// The longest DID of a sender or a recipient taken, in bytes.
pub const LONGEST_DID: usize = 8192;

/// How many records are kept: more than the places admit. The oldest of handled
/// messages go first, and their digests stay.
const RECORDS: usize = 2000;

/// How many handled messages of known senders are remembered, and as many of
/// everybody else.
const HANDLED: usize = 100_000;

/// What is remembered of handled messages: a digest of each, and since when.
#[derive(Default)]
struct Handled {
    digests: HashSet<[u8; 32]>,
    order: VecDeque<(u64, [u8; 32])>,
}

impl Handled {
    fn add(&mut self, digest: [u8; 32], now_ms: u64) {
        if self.digests.insert(digest) {
            self.order.push_back((now_ms, digest));
        }
        if self.order.len() > HANDLED {
            self.forget_oldest();
        }
    }

    fn forget_oldest(&mut self) {
        if let Some((_, digest)) = self.order.pop_front() {
            self.digests.remove(&digest);
        }
    }

    fn forget_before(&mut self, ms: u64) {
        while self.order.front().is_some_and(|(since, _)| *since < ms) {
            self.forget_oldest();
        }
    }
}

fn digest(key: &InboxKey) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update((key.sender.len() as u64).to_be_bytes());
    hash.update(&key.sender);
    hash.update((key.id.len() as u64).to_be_bytes());
    hash.update(&key.id);
    hash.update(key.payload_digest);
    hash.finalize().into()
}

/// Whether every name in `record` is as short as it may be.
fn names_fit(record: &InboxRecord) -> bool {
    let thread_id = record.thread_id.as_deref().unwrap_or_default();
    [&record.key.id, &record.message_id, thread_id]
        .iter()
        .all(|id| id.len() <= LONGEST_ID)
        && [&record.key.sender, &record.recipient]
            .iter()
            .all(|did| did.len() <= LONGEST_DID)
}

/// How much content the records hold at most: twice what the places admit.
const PENDING_BYTES: usize = 256 * 1024 * 1024;

/// The records. What is pending is bounded by the places: a message this
/// refused would stay with the mediator and not count as left. That happens
/// only past [`PENDING_BYTES`], which takes a dispatcher that is stuck, so that
/// places are given back ([`COLLECTED_WITHIN`]) while messages pile up.
fn records(pending_bytes: usize) -> InMemoryInboxStore {
    let mut admission = InboxAdmission::default();
    admission.unknown_max_pending_per_sender = usize::MAX;
    admission.unknown_max_pending_bytes_per_sender = usize::MAX;
    admission.unknown_max_pending = usize::MAX;
    admission.unknown_max_pending_bytes = usize::MAX;
    InMemoryInboxStore::with_limits(InboxLimits {
        max_records: RECORDS,
        max_records_per_sender: RECORDS,
        max_pending_per_sender: usize::MAX,
        max_pending_bytes_per_sender: usize::MAX,
        max_pending_bytes: pending_bytes,
    })
    .with_admission(admission)
}

/// How often a warning is repeated.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// See the module documentation.
pub struct PlacedInbox {
    records: InMemoryInboxStore,
    /// Handled messages of known senders, and of the others.
    handled: Mutex<[Handled; 2]>,
    places: Arc<InboundPlaces>,
    /// Until it is set, every sender is unknown ([`PlacedInbox::for_strangers`]).
    known: OnceLock<Known>,
    admitted: Mutex<HashMap<InboxKey, (Instant, Admission)>>,
    /// When [`Self::warn_of_long_names`] last did.
    warned: Mutex<Option<Instant>>,
}

/// The inboxes in use, for [`PlacedInbox::of`].
static IN_USE: Mutex<Vec<Weak<PlacedInbox>>> = Mutex::new(Vec::new());

impl PlacedInbox {
    /// An inbox for a loop with `places`.
    pub fn new(places: InboundPlaces, known: Known) -> Arc<Self> {
        Self::holding(places, known, PENDING_BYTES)
    }

    /// An inbox that takes every sender for unknown until [`Self::set_known`].
    pub fn for_strangers(places: InboundPlaces) -> Arc<Self> {
        Self::made(places, OnceLock::new(), PENDING_BYTES)
    }

    /// Whom the service knows, unless that is set already.
    pub fn set_known(&self, known: Known) {
        let _ = self.known.set(known);
    }

    /// The `PlacedInbox` that `inbox`, the inbox of a messaging service, is;
    /// `None` if it is another kind of store.
    pub fn of(inbox: &Arc<dyn InboxStore>) -> Option<Arc<Self>> {
        let this = Arc::as_ptr(inbox).cast::<()>();
        IN_USE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(Weak::upgrade)
            .find(|placed| Arc::as_ptr(placed).cast::<()>() == this)
    }

    fn holding(places: InboundPlaces, known: Known, pending_bytes: usize) -> Arc<Self> {
        Self::made(places, OnceLock::from(known), pending_bytes)
    }

    fn made(places: InboundPlaces, known: OnceLock<Known>, pending_bytes: usize) -> Arc<Self> {
        let placed = Arc::new(Self {
            records: records(pending_bytes),
            handled: Mutex::default(),
            places: Arc::new(places),
            known,
            admitted: Mutex::default(),
            warned: Mutex::default(),
        });
        let mut in_use = IN_USE.lock().unwrap_or_else(PoisonError::into_inner);
        in_use.retain(|other| other.strong_count() > 0);
        in_use.push(Arc::downgrade(&placed));
        placed
    }

    /// The places, to ask again for what was left ([`InboundPlaces::ask_again`]).
    pub fn places(&self) -> Arc<InboundPlaces> {
        Arc::clone(&self.places)
    }

    /// The admission of `inbound`, as it reaches the dispatcher; `None` for a
    /// message to be dropped. One without, because the store is not asked about
    /// a message that is no application message or proves no sender, is decided
    /// here: it is acknowledged already.
    pub async fn admit(&self, inbound: &Inbound) -> Option<Admission> {
        let key = InboxKey::of(inbound);
        if let Some(key) = &key
            && let Some((_, admission)) = self.admitted().remove(key)
        {
            return Some(admission);
        }
        let message = &inbound.message;
        let sender = message.sender.as_deref().filter(|_| message.verified);
        let known = match sender {
            Some(sender) => self.knows(sender).await,
            None => false,
        };
        self.places
            .admit_taken(sender, known, key.is_none(), message.payload.len())
    }

    async fn knows(&self, sender: &str) -> bool {
        let Some(known) = self.known.get() else {
            return false;
        };
        tokio::time::timeout(KNOWN_WITHIN, known(sender.to_string()))
            .await
            .unwrap_or(false)
    }

    /// Say that a message was dropped for a long name, once a minute at most.
    fn warn_of_long_names(&self) {
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        if warned.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
            *warned = Some(Instant::now());
            warn!(
                LONGEST_ID,
                LONGEST_DID, "dropping inbound messages: an id or a DID in them is too long"
            );
        }
    }

    fn handled(&self) -> MutexGuard<'_, [Handled; 2]> {
        self.handled.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn admitted(&self) -> MutexGuard<'_, HashMap<InboxKey, (Instant, Admission)>> {
        self.admitted.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait::async_trait]
impl InboxStore for PlacedInbox {
    async fn record(&self, mut record: InboxRecord) -> Result<Recorded, InboxError> {
        if !names_fit(&record) {
            self.warn_of_long_names();
            return Ok(Recorded::Duplicate(InboxState::Consumed));
        }
        self.admitted()
            .retain(|_, (since, _)| since.elapsed() < COLLECTED_WITHIN);
        let key = record.key.clone();
        if self.records.get(&key).await?.is_some() {
            // Another entry at the mediator may hold the same message.
            self.places.acknowledged(&record.ack);
            return self.records.record(record).await;
        }
        let this = digest(&key);
        if self.handled().iter().any(|h| h.digests.contains(&this)) {
            self.places.acknowledged(&record.ack);
            return Ok(Recorded::Duplicate(InboxState::Consumed));
        }
        let known = self.knows(&key.sender).await;
        // Read when it is handled, to remember it among those it belongs to.
        record.sender_class = if known {
            SenderClass::Known
        } else {
            SenderClass::Unknown
        };
        let bytes = record.payload.len();
        let verdict = self
            .places
            .decide(&record.ack, Some(&key.sender), known, bytes);
        let admission = match verdict {
            Verdict::Admitted(admission) => admission,
            Verdict::Left if known => return Ok(Recorded::Refused(InboxRefusal::StoreFull)),
            Verdict::Left => return Ok(Recorded::Refused(InboxRefusal::UnknownSenders)),
            // The answer that has it acknowledged and not handed on. It is not
            // recorded, so that it is taken when it is sent again.
            Verdict::Dropped => return Ok(Recorded::Duplicate(InboxState::Consumed)),
        };
        let recorded = self.records.record(record).await?;
        if matches!(recorded, Recorded::New { .. }) {
            self.admitted().insert(key, (Instant::now(), admission));
        }
        Ok(recorded)
    }

    async fn get(&self, key: &InboxKey) -> Result<Option<InboxRecord>, InboxError> {
        self.records.get(key).await
    }

    async fn mark_acked(&self, key: &InboxKey) -> Result<bool, InboxError> {
        self.records.mark_acked(key).await
    }

    async fn mark_consumed(&self, key: &InboxKey, now_ms: u64) -> Result<bool, InboxError> {
        if let Some(record) = self.records.get(key).await? {
            let class = usize::from(record.sender_class == SenderClass::Unknown);
            self.handled()[class].add(digest(key), now_ms);
        }
        self.records.mark_consumed(key, now_ms).await
    }

    async fn pending(&self) -> Result<Vec<InboxRecord>, InboxError> {
        self.records.pending().await
    }

    async fn mark_handed_off(
        &self,
        key: &InboxKey,
        subscribers: &[String],
    ) -> Result<bool, InboxError> {
        self.records.mark_handed_off(key, subscribers).await
    }

    async fn reap(
        &self,
        now_ms: u64,
        retention: &InboxRetention,
    ) -> Result<InboxReapReport, InboxError> {
        let kept_ms = u64::try_from(retention.consumed_ttl.as_millis()).unwrap_or(u64::MAX);
        for handled in self.handled().iter_mut() {
            handled.forget_before(now_ms.saturating_sub(kept_ms));
        }
        self.records.reap(now_ms, retention).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound_places::{Held, KNOWN, UNKNOWN};
    use crate::inbox::InboxWatch;
    use affinidi_messaging_core::{
        ConnState, InboundAck, MessageTransport, MessagingError, Protocol, ReceivedMessage,
        SendReceipt, TransportKind,
    };
    use affinidi_messaging_delivery::{InMemoryOutboxStore, MessagingService};
    use futures_util::StreamExt;
    use futures_util::stream::BoxStream;
    use std::collections::HashSet;
    use tokio::sync::{mpsc, watch};

    fn as_store(placed: &Arc<PlacedInbox>) -> Arc<dyn InboxStore> {
        placed.clone()
    }

    #[test]
    fn an_inbox_is_found_again_from_the_store_a_service_holds() {
        let never = || PlacedInbox::for_strangers(InboundPlaces::default());
        let (one, other) = (never(), never());
        for placed in [&one, &other] {
            let found = PlacedInbox::of(&as_store(placed)).expect("it is in use");
            assert!(Arc::ptr_eq(&found, placed));
        }
        let plain: Arc<dyn InboxStore> = Arc::new(InMemoryInboxStore::new());
        assert!(PlacedInbox::of(&plain).is_none());
    }

    #[tokio::test]
    async fn every_sender_is_unknown_until_it_is_said_who_is_known() {
        let placed = PlacedInbox::for_strangers(InboundPlaces::default());
        assert!(!placed.knows("did:known:one").await);
        placed.set_known(known_is("did:known:"));
        assert!(placed.knows("did:known:one").await);
        // The first word stands.
        placed.set_known(known_is("did:"));
        assert!(!placed.knows("did:other:one").await);
    }

    /// A mediator that keeps each message until it is acknowledged, and offers
    /// what it keeps again when asked.
    struct Mediator {
        inbox: Mutex<Vec<Inbound>>,
        socket: mpsc::UnboundedSender<Inbound>,
        stream: Mutex<Option<mpsc::UnboundedReceiver<Inbound>>>,
        conn: watch::Sender<ConnState>,
        /// Messages whose first acknowledgement gets lost.
        lose_ack_of: Mutex<HashSet<String>>,
    }

    impl Mediator {
        fn new() -> Arc<Self> {
            let (socket, stream) = mpsc::unbounded_channel();
            Arc::new(Self {
                inbox: Mutex::default(),
                socket,
                stream: Mutex::new(Some(stream)),
                conn: watch::channel(ConnState::Connected).0,
                lose_ack_of: Mutex::default(),
            })
        }

        fn take_in(&self, message: Inbound) {
            self.inbox.lock().unwrap().push(message.clone());
            let _ = self.socket.send(message);
        }

        fn offer_again(&self) {
            for message in self.inbox.lock().unwrap().iter() {
                let _ = self.socket.send(message.clone());
            }
        }

        fn kept(&self) -> usize {
            self.inbox.lock().unwrap().len()
        }
    }

    #[async_trait::async_trait]
    impl MessageTransport for Mediator {
        fn kind(&self) -> TransportKind {
            TransportKind::Didcomm
        }
        async fn send(&self, _: &str, _: Vec<u8>) -> Result<SendReceipt, MessagingError> {
            Ok(SendReceipt {
                via: TransportKind::Didcomm,
                hop_id: None,
            })
        }
        fn connection_state(&self) -> watch::Receiver<ConnState> {
            self.conn.subscribe()
        }
        fn inbound(&self) -> BoxStream<'static, Inbound> {
            let stream = self.stream.lock().unwrap().take().expect("one session");
            futures_util::stream::unfold(stream, |mut stream| async move {
                stream.recv().await.map(|message| (message, stream))
            })
            .boxed()
        }
        async fn ack(&self, ack: InboundAck) -> Result<(), MessagingError> {
            if !self.lose_ack_of.lock().unwrap().remove(&ack.0) {
                self.inbox.lock().unwrap().retain(|m| m.ack.0 != ack.0);
            }
            Ok(())
        }
    }

    fn message(id: &str, sender: &str) -> Inbound {
        let message = ReceivedMessage {
            id: id.to_string(),
            sender: Some(sender.to_string()),
            recipient: "did:example:service".to_string(),
            payload: id.as_bytes().to_vec(),
            protocol: Protocol::DIDComm,
            verified: true,
            encrypted: true,
        };
        Inbound::new(message, None, InboundAck(id.to_string()))
    }

    fn known_is(prefix: &'static str) -> Known {
        Arc::new(move |did: String| Box::pin(std::future::ready(did.starts_with(prefix))))
    }

    /// How often each message was handled.
    type Runs = Arc<Mutex<HashMap<String, usize>>>;

    /// A service whose handlers take `work` each, as the VTA and the VTC run it.
    fn serve(mediator: &Arc<Mediator>, work: Duration) -> (MessagingService, Runs) {
        let placed = PlacedInbox::new(InboundPlaces::default(), known_is("did:known:"));
        serve_from(mediator, placed, work, std::future::ready(()))
    }

    /// As [`serve`], with a loop that takes its first message after `start`.
    fn serve_from(
        mediator: &Arc<Mediator>,
        placed: Arc<PlacedInbox>,
        work: Duration,
        start: impl Future<Output = ()> + Send + 'static,
    ) -> (MessagingService, Runs) {
        let service = MessagingService::new(mediator.clone(), Arc::new(InMemoryOutboxStore::new()))
            .with_inbox(placed.clone());
        let runs = Runs::default();
        let mut stream = service.subscribe();
        let places = placed.places();
        let asked = mediator.clone();
        tokio::spawn(async move {
            places
                .ask_again(&InboxWatch::new(), || {
                    asked.offer_again();
                    std::future::ready(Ok::<(), String>(()))
                })
                .await;
        });
        let handled = runs.clone();
        tokio::spawn(async move {
            start.await;
            while let Some(message) = stream.next().await {
                let Some(admission) = placed.admit(&message).await else {
                    continue;
                };
                let handled = handled.clone();
                tokio::spawn(async move {
                    let _place = admission.place().await;
                    tokio::time::sleep(work).await;
                    *handled
                        .lock()
                        .unwrap()
                        .entry(message.message.id)
                        .or_default() += 1;
                });
            }
        });
        (service, runs)
    }

    fn each_ran_once(runs: &Runs, messages: usize) {
        let runs = runs.lock().unwrap();
        assert_eq!(runs.len(), messages, "every message is handled");
        assert!(runs.values().all(|n| *n == 1), "and none of them twice");
    }

    /// What waits after the service was away arrives whole, whoever sent it.
    #[tokio::test(start_paused = true)]
    async fn a_backlog_is_handled_whole() {
        for (senders, each) in [(1, 20), (1, 50), (1, 200), (4, 50)] {
            for who in ["did:known:", "did:key:"] {
                let mediator = Mediator::new();
                for n in 0..each {
                    for s in 0..senders {
                        mediator.take_in(message(&format!("{s}-{n}"), &format!("{who}{s}")));
                    }
                }
                let (_service, runs) = serve(&mediator, Duration::from_millis(50));
                tokio::time::sleep(Duration::from_secs(30)).await;
                each_ran_once(&runs, senders * each);
                assert_eq!(mediator.kept(), 0);
            }
        }
    }

    /// More than fits: the rest stays with the mediator and is handled later.
    #[tokio::test(start_paused = true)]
    async fn what_does_not_fit_is_handled_later() {
        let mediator = Mediator::new();
        for n in 0..150 {
            for s in 0..4 {
                mediator.take_in(message(&format!("{s}-{n}"), &format!("did:known:{s}")));
            }
        }
        let (_service, runs) = serve(&mediator, Duration::from_secs(2));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(mediator.kept(), 4 * 150 - KNOWN.held.frames);
        tokio::time::sleep(Duration::from_secs(600)).await;
        each_ran_once(&runs, 4 * 150);
        assert_eq!(mediator.kept(), 0);
    }

    /// The mediator offers everything again while messages wait, are handled
    /// and are done with, and some acknowledgements are lost.
    #[tokio::test(start_paused = true)]
    async fn a_message_offered_again_is_handled_once() {
        let mediator = Mediator::new();
        for n in 0..60 {
            mediator.lose_ack_of.lock().unwrap().insert(n.to_string());
            mediator.take_in(message(&n.to_string(), "did:known:one"));
        }
        let (_service, runs) = serve(&mediator, Duration::from_secs(1));
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            mediator.offer_again();
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
        each_ran_once(&runs, 60);
        assert_eq!(mediator.kept(), 0);
    }

    /// Whatever strangers send, the mediator keeps room for others, and a
    /// message of a known sender is handled at once.
    #[tokio::test(start_paused = true)]
    async fn strangers_fill_neither_the_places_nor_the_inbox() {
        let mediator = Mediator::new();
        let (_service, runs) = serve(&mediator, Duration::from_secs(20));
        for n in 0..3000 {
            mediator.take_in(message(&format!("s-{n}"), &format!("did:key:{n}")));
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(mediator.kept(), UNKNOWN.left.frames);
        mediator.take_in(message("member", "did:known:one"));
        tokio::time::sleep(Duration::from_secs(21)).await;
        assert_eq!(runs.lock().unwrap().get("member"), Some(&1));
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert!(mediator.kept() <= UNKNOWN.left.frames);
    }

    /// The entry a message is at the mediator, whatever its sender calls it.
    fn entry(n: usize, id: &str, content: &str, sender: &str) -> Inbound {
        let mut entry = message(id, sender);
        entry.message.payload = content.as_bytes().to_vec();
        entry.ack = InboundAck(format!("entry-{n}"));
        entry
    }

    /// As above, when each sender gives all its messages one id, with one
    /// content or with many.
    #[tokio::test(start_paused = true)]
    async fn messages_of_one_id_do_not_fill_the_inbox() {
        for same_content in [true, false] {
            let mediator = Mediator::new();
            let (_service, runs) = serve(&mediator, Duration::from_secs(20));
            for n in 0..UNKNOWN.held.frames {
                mediator.take_in(message(&format!("s-{n}"), &format!("did:key:{n}")));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut n = 0;
            for sender in 0..12 {
                for copy in 0..50 {
                    let content = if same_content { 0 } else { copy };
                    let sender = format!("did:key:more-{sender}");
                    mediator.take_in(entry(n, "one id", &content.to_string(), &sender));
                    n += 1;
                }
            }
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert_eq!(mediator.kept(), UNKNOWN.left.frames);
            mediator.take_in(message("member", "did:known:one"));
            tokio::time::sleep(Duration::from_secs(21)).await;
            assert_eq!(runs.lock().unwrap().get("member"), Some(&1));
        }
    }

    /// Entries that hold one message are all acknowledged once it is taken,
    /// and none of them counts as left after that.
    #[tokio::test]
    async fn entries_of_one_message_count_until_it_is_taken() {
        let placed = PlacedInbox::new(InboundPlaces::default(), known_is("did:known:"));
        let full = fill(&placed).await;
        let copies = [0, 1].map(|n| entry(n, "one", "same", "did:key:one"));
        for copy in &copies {
            let recorded = placed.record(record(copy)).await.unwrap();
            assert!(matches!(recorded, Recorded::Refused(_)));
        }
        drop(full);
        let first = placed.record(record(&copies[0])).await.unwrap();
        assert!(matches!(first, Recorded::New { .. }));
        let second = placed.record(record(&copies[1])).await.unwrap();
        assert!(matches!(second, Recorded::Duplicate(_)));
        let watch = InboxWatch::new();
        let nothing = || std::future::ready(Ok::<(), String>(()));
        let ask = placed.places.ask_again(&watch, nothing);
        let _ = tokio::time::timeout(Duration::from_millis(10), ask).await;
        assert_eq!(watch.left(), 0);
    }

    /// A message that was dropped is handled when it is sent again unchanged.
    #[tokio::test]
    async fn a_dropped_message_can_be_sent_again() {
        let placed = PlacedInbox::new(InboundPlaces::default(), known_is("did:known:"));
        let full = fill(&placed).await;
        for n in 0..UNKNOWN.left.per_sender {
            let left = entry(n, "left", &n.to_string(), "did:key:one");
            let recorded = placed.record(record(&left)).await.unwrap();
            assert!(matches!(recorded, Recorded::Refused(_)));
        }
        let next = entry(100, "next", "next", "did:key:one");
        let dropped = placed.record(record(&next)).await.unwrap();
        assert!(matches!(dropped, Recorded::Duplicate(InboxState::Consumed)));
        drop(full);
        let again = placed.record(record(&next)).await.unwrap();
        assert!(matches!(again, Recorded::New { .. }));
        assert!(placed.admit(&next).await.is_some());
    }

    /// A message with a name in it that is too long is acknowledged, not
    /// handled and not recorded.
    #[tokio::test]
    async fn a_message_with_a_long_name_leaves_no_record() {
        let placed = PlacedInbox::new(InboundPlaces::default(), known_is("did:known:"));
        type Field = fn(&mut InboxRecord) -> &mut String;
        let fields: [(Field, usize); 5] = [
            (|r| &mut r.message_id, LONGEST_ID),
            (|r| &mut r.key.id, LONGEST_ID),
            (|r| r.thread_id.get_or_insert_default(), LONGEST_ID),
            (|r| &mut r.key.sender, LONGEST_DID),
            (|r| &mut r.recipient, LONGEST_DID),
        ];
        for (n, (field, longest)) in fields.into_iter().enumerate() {
            let mut long = record(&entry(n, "id", &n.to_string(), "did:key:one"));
            *field(&mut long) = "x".repeat(longest + 1);
            let recorded = placed.record(long.clone()).await.unwrap();
            assert!(matches!(
                recorded,
                Recorded::Duplicate(InboxState::Consumed)
            ));
            assert_eq!(placed.records.len(), n, "no record of it");
            field(&mut long).pop();
            let recorded = placed.record(long).await.unwrap();
            assert!(matches!(recorded, Recorded::New { .. }));
        }
    }

    /// The same, through the messaging service.
    #[tokio::test(start_paused = true)]
    async fn a_message_with_a_long_id_is_acknowledged_and_not_handled() {
        let mediator = Mediator::new();
        let (_service, runs) = serve(&mediator, Duration::ZERO);
        let long = "x".repeat(LONGEST_ID + 1);
        let mut long_thread = message("thread", "did:key:one");
        long_thread.thread_id = Some(long.clone());
        mediator.take_in(message(&long, "did:key:one"));
        mediator.take_in(long_thread);
        mediator.take_in(message("next", "did:key:one"));
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(mediator.kept(), 0);
        assert_eq!(*runs.lock().unwrap(), HashMap::from([("next".into(), 1)]));
    }

    async fn handle(placed: &PlacedInbox, message: &Inbound) {
        let recorded = placed.record(record(message)).await.unwrap();
        assert!(matches!(recorded, Recorded::New { .. }));
        drop(placed.admit(message).await);
        let key = InboxKey::of(message).unwrap();
        placed.mark_consumed(&key, 2).await.unwrap();
    }

    /// Whatever strangers send after it, a copy of a known sender's message is
    /// not handled again. The records themselves are few.
    #[tokio::test]
    async fn a_flood_of_strangers_pushes_out_no_known_senders_message() {
        let placed = PlacedInbox::new(InboundPlaces::default(), known_is("did:known:"));
        let first = message("first", "did:key:0");
        let members = message("member", "did:known:one");
        handle(&placed, &first).await;
        handle(&placed, &members).await;
        // Past the records, then past what is remembered of strangers.
        for n in 1..=RECORDS {
            handle(&placed, &message("m", &format!("did:key:{n}"))).await;
        }
        assert_eq!(placed.records.len(), RECORDS);
        for copy in [&first, &members] {
            let key = InboxKey::of(copy).unwrap();
            assert!(placed.records.get(&key).await.unwrap().is_none());
            let again = placed.record(record(copy)).await.unwrap();
            assert!(matches!(again, Recorded::Duplicate(InboxState::Consumed)));
        }
        for n in 0..HANDLED as u64 {
            let mut stranger = [0; 32];
            stranger[..8].copy_from_slice(&n.to_be_bytes());
            placed.handled()[1].add(stranger, 3);
        }
        assert_eq!(placed.handled()[1].digests.len(), HANDLED);
        let again = placed.record(record(&members)).await.unwrap();
        assert!(matches!(again, Recorded::Duplicate(InboxState::Consumed)));
        let again = placed.record(record(&first)).await.unwrap();
        assert!(matches!(again, Recorded::New { .. }), "that one is gone");
    }

    /// The same through the messaging service: the member's message is offered
    /// again after a flood, and is not handled again.
    #[tokio::test(start_paused = true)]
    async fn a_member_message_offered_after_a_flood_is_handled_once() {
        let mediator = Mediator::new();
        let (_service, runs) = serve(&mediator, Duration::ZERO);
        mediator.lose_ack_of.lock().unwrap().insert("member".into());
        mediator.take_in(message("member", "did:known:one"));
        for n in 0..RECORDS + 500 {
            mediator.take_in(message(&format!("s-{n}"), &format!("did:key:{n}")));
            if n % 100 == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(mediator.kept(), 1, "its acknowledgement was lost");
        mediator.offer_again();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(mediator.kept(), 0);
        assert!(runs.lock().unwrap().len() > RECORDS);
        assert_eq!(runs.lock().unwrap().get("member"), Some(&1));
    }

    /// While the loop is stuck, places are given back and messages pile up. Past
    /// the most the records hold, a message stays with the mediator. Once the
    /// loop goes on, all are handled, once, and every place is free.
    #[tokio::test(start_paused = true)]
    async fn a_stuck_loop_leaves_messages_with_the_mediator_and_recovers() {
        const TAKEN: usize = 100;
        const REFUSED: usize = 50;
        let mediator = Mediator::new();
        let held = Held::default();
        let name = |n: usize| format!("m-{n:03}");
        let placed = PlacedInbox::holding(
            InboundPlaces::new(held.clone()),
            known_is("did:known:"),
            TAKEN * name(0).len(),
        );
        let (go_on, stuck) = tokio::sync::oneshot::channel::<()>();
        let (_service, runs) = serve_from(&mediator, placed.clone(), Duration::ZERO, async {
            let _ = stuck.await;
        });
        for n in 0..TAKEN {
            mediator.take_in(message(&name(n), &format!("did:key:{n}")));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!((mediator.kept(), held.frames()), (0, TAKEN));

        // The places are given back; the content is still held.
        tokio::time::sleep(COLLECTED_WITHIN).await;
        for n in TAKEN..TAKEN + REFUSED {
            mediator.take_in(message(&name(n), &format!("did:key:{n}")));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(held.frames(), 0, "a refused message takes no place");
        assert_eq!(mediator.kept(), REFUSED, "it is not acknowledged");
        assert_eq!(placed.records.len(), TAKEN, "nor recorded");
        assert!(runs.lock().unwrap().is_empty());

        go_on.send(()).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        each_ran_once(&runs, TAKEN);
        assert_eq!(held.frames(), 0);
        mediator.offer_again();
        tokio::time::sleep(Duration::from_secs(1)).await;
        each_ran_once(&runs, TAKEN + REFUSED);
        assert_eq!((mediator.kept(), held.frames()), (0, 0));
    }

    /// A large message is not refused by the store when the places admit it.
    #[tokio::test]
    async fn the_places_alone_decide_on_size() {
        let placed = PlacedInbox::new(InboundPlaces::default(), known_is("did:known:"));
        let mut large = message("large", "did:key:large");
        large.message.payload = vec![0; 3 * 1024 * 1024];
        let recorded = placed.record(record(&large)).await.unwrap();
        assert!(matches!(recorded, Recorded::New { .. }));
    }

    /// One member that sends without end leaves room for another.
    #[tokio::test(start_paused = true)]
    async fn one_member_does_not_hold_up_another() {
        let mediator = Mediator::new();
        let (_service, runs) = serve(&mediator, Duration::from_secs(20));
        for n in 0..600 {
            mediator.take_in(message(&format!("h-{n}"), "did:known:hostile"));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        mediator.take_in(message("honest", "did:known:honest"));
        tokio::time::sleep(Duration::from_secs(21)).await;
        assert_eq!(runs.lock().unwrap().get("honest"), Some(&1));
    }

    fn record(message: &Inbound) -> InboxRecord {
        InboxRecord::from_inbound(InboxKey::of(message).unwrap(), message, 1)
    }

    /// Fill `placed` with messages of unknown senders its dispatcher collects.
    async fn fill(placed: &PlacedInbox) -> Vec<Admission> {
        let mut held = Vec::new();
        for n in 0..UNKNOWN.held.frames {
            let m = message(&format!("f-{n}"), &format!("did:key:{n}"));
            let recorded = placed.record(record(&m)).await.unwrap();
            assert!(matches!(recorded, Recorded::New { .. }));
            held.push(placed.admit(&m).await.expect("admitted"));
        }
        held
    }

    /// A copy of a message that was handled is told from a new one, room or not.
    #[tokio::test]
    async fn a_copy_is_a_copy_without_room_too() {
        let placed = PlacedInbox::new(InboundPlaces::default(), known_is("did:known:"));
        let done = message("done", "did:key:done");
        placed.record(record(&done)).await.unwrap();
        drop(placed.admit(&done).await);
        let key = InboxKey::of(&done).unwrap();
        placed.mark_consumed(&key, 2).await.unwrap();
        let _full = fill(&placed).await;
        assert!(matches!(
            placed.record(record(&done)).await.unwrap(),
            Recorded::Duplicate(InboxState::Consumed)
        ));
        let new = message("new", "did:key:new");
        assert!(matches!(
            placed.record(record(&new)).await.unwrap(),
            Recorded::Refused(InboxRefusal::UnknownSenders)
        ));
    }

    /// Room set aside for messages the dispatcher never collects is given back.
    #[tokio::test(start_paused = true)]
    async fn what_is_not_collected_keeps_no_room() {
        let held = Held::default();
        let placed = PlacedInbox::new(InboundPlaces::new(held.clone()), known_is("did:known:"));
        for n in 0..UNKNOWN.held.frames {
            let m = message(&format!("f-{n}"), &format!("did:key:{n}"));
            placed.record(record(&m)).await.unwrap();
        }
        assert_eq!(held.frames(), UNKNOWN.held.frames);
        tokio::time::sleep(COLLECTED_WITHIN).await;
        let next = message("next", "did:key:next");
        placed.record(record(&next)).await.unwrap();
        assert_eq!(held.frames(), 1);
        drop(placed);
        assert_eq!(held.frames(), 0, "the rest goes with the inbox");
    }

    /// A look-up of the sender that hangs holds up no other message for long.
    #[tokio::test(start_paused = true)]
    async fn a_slow_answer_about_a_sender_is_a_no() {
        let never: Known = Arc::new(|_| Box::pin(std::future::pending()));
        let placed = PlacedInbox::new(InboundPlaces::default(), never);
        let start = Instant::now();
        placed
            .record(record(&message("m", "did:key:one")))
            .await
            .unwrap();
        assert_eq!(start.elapsed(), KNOWN_WITHIN);
    }

    #[tokio::test]
    async fn it_keeps_the_contract_of_an_inbox_store() {
        use affinidi_messaging_delivery::inbox::conformance;
        let new = || PlacedInbox::new(InboundPlaces::default(), known_is("did:"));
        conformance::check_inbox_store(&*new()).await;
        conformance::check_handoff_tracking(&*new()).await;
    }
}
