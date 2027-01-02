//! How many inbound frames a messaging loop handles at once, and for whom.
//!
//! A loop bounds its handlers so that a burst cannot grow tasks without limit.
//!
//! Senders the service knows and those it does not take places from separate
//! pools ([`KNOWN`], [`UNKNOWN`]), and no sender may have more than a share
//! of either. A frame waits for its place on its own task
//! ([`Admission::place`]), so one that waits holds up nobody.
//!
//! How many frames are held, waiting or handled, is bounded too, for the whole
//! process ([`Held`]). A sender's share of that counts only from half full on,
//! so what piled up for the service while it was away is taken whole. A frame
//! there is no room for is ([`Verdict`]):
//!
//! - **left** with the mediator, unacknowledged, and asked for again
//!   ([`InboundPlaces::ask_again`]);
//! - **dropped**, when as many are left as may be. What is left fills the
//!   service's inbox at the mediator, and a full inbox takes nothing from
//!   anybody.
//!
//! The order of one sender's frames is not kept across this: a frame left
//! behind is handled after later ones that found room.
//!
//! Nothing a sender chooses decides what counts against a bound: not a message
//! id, a time or a type. A frame counts under the DID the transport proved, by
//! its size, and as left by the name the mediator gave it.

use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::inbox::InboxWatch;

/// How many frames and bytes, in all and of one sender.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
    pub frames: usize,
    pub per_sender: usize,
    pub bytes: usize,
    pub bytes_per_sender: usize,
}

/// The bounds of one pool.
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    /// Frames one loop handles at once.
    pub places: usize,
    /// Of those, frames of one sender.
    pub places_per_sender: usize,
    /// Frames the process holds: those handled and those waiting for a place.
    /// The share of a sender counts from half full on.
    pub held: Limit,
    /// Frames left in one inbox at the mediator, which by default takes 200.
    pub left: Limit,
}

const MIB: usize = 1024 * 1024;

/// Relationship messages of known senders that are acknowledged already. They
/// count here alone, so that they take no room of other messages.
pub const CONTROL: Limit = Limit {
    frames: 2048,
    per_sender: 128,
    bytes: 64 * MIB,
    bytes_per_sender: 4 * MIB,
};

/// Senders the service knows.
pub const KNOWN: Bounds = Bounds {
    places: 32,
    places_per_sender: 8,
    held: Limit {
        frames: 512,
        per_sender: 128,
        bytes: 64 * MIB,
        bytes_per_sender: 16 * MIB,
    },
    left: Limit {
        frames: 100,
        per_sender: 25,
        bytes: 16 * MIB,
        bytes_per_sender: 4 * MIB,
    },
};

/// Everybody else. Senders whose DID the transport did not prove count as one.
pub const UNKNOWN: Bounds = Bounds {
    places: 16,
    places_per_sender: 4,
    held: Limit {
        frames: 512,
        per_sender: 8,
        bytes: 64 * MIB,
        bytes_per_sender: 16 * MIB,
    },
    left: Limit {
        frames: 50,
        per_sender: 8,
        bytes: 8 * MIB,
        bytes_per_sender: 2 * MIB,
    },
};

/// The first wait before asking for frames left behind. It doubles while some
/// stay behind, up to [`ASK_AGAIN_MAX`].
pub const ASK_AGAIN_MIN: Duration = Duration::from_secs(5);

/// The longest wait before asking, room or not.
pub const ASK_AGAIN_MAX: Duration = Duration::from_secs(60);

/// How long a frame counts as left without being offered again: the mediator
/// deletes a message that expires, and says so to nobody.
const LEFT_FOR: Duration = Duration::from_secs(5 * 60);

/// What becomes of a frame.
#[must_use]
pub enum Verdict {
    /// It will be handled.
    Admitted(Admission),
    /// Leave it with the mediator: do not acknowledge it.
    Left,
    /// Acknowledge it and forget it.
    Dropped,
}

/// Frames counted, in all and by sender.
#[derive(Default)]
struct Load {
    frames: usize,
    bytes: usize,
    /// Frames and bytes.
    by_did: HashMap<String, (usize, usize)>,
}

impl Load {
    fn fits(&self, limit: &Limit, bytes: usize) -> bool {
        self.frames < limit.frames && self.bytes.saturating_add(bytes) <= limit.bytes
    }

    fn in_share(&self, limit: &Limit, did: &str, more: usize) -> bool {
        let (frames, bytes) = self.by_did.get(did).copied().unwrap_or_default();
        frames < limit.per_sender && bytes.saturating_add(more) <= limit.bytes_per_sender
    }

    /// Whether less than so many quarters of `limit` are taken.
    fn below(&self, quarters: usize, limit: &Limit) -> bool {
        self.frames < limit.frames / 4 * quarters && self.bytes < limit.bytes / 4 * quarters
    }

    fn add(&mut self, did: &str, bytes: usize) {
        self.frames += 1;
        self.bytes += bytes;
        let of_did = self.by_did.entry(did.to_string()).or_default();
        of_did.0 += 1;
        of_did.1 += bytes;
    }

    fn remove(&mut self, did: &str, bytes: usize) {
        self.frames -= 1;
        self.bytes -= bytes;
        if let Some(of_did) = self.by_did.get_mut(did) {
            of_did.0 -= 1;
            of_did.1 -= bytes;
            if of_did.0 == 0 {
                self.by_did.remove(did);
            }
        }
    }
}

/// Something of the pool of known senders and of the other.
#[derive(Default)]
struct Both<T> {
    known: T,
    unknown: T,
}

impl<T> Both<T> {
    fn of(&mut self, known: bool) -> &mut T {
        if known {
            &mut self.known
        } else {
            &mut self.unknown
        }
    }
}

fn bounds(known: bool) -> &'static Bounds {
    if known { &KNOWN } else { &UNKNOWN }
}

/// The frames a process holds, for every loop that shares it.
#[derive(Clone, Default)]
pub struct Held(Arc<Mutex<Loads>>);

#[derive(Default)]
struct Loads {
    frames: Both<Load>,
    /// Against [`CONTROL`].
    control: Load,
}

impl Loads {
    fn of(&mut self, known: bool, control: bool) -> &mut Load {
        if control {
            &mut self.control
        } else {
            self.frames.of(known)
        }
    }
}

#[cfg(test)]
impl Held {
    /// All frames held.
    pub(crate) fn frames(&self) -> usize {
        let held = lock(&self.0);
        held.frames.known.frames + held.frames.unknown.frames
    }
}

/// One frame held, no longer counted when dropped.
struct Counted {
    held: Held,
    known: bool,
    control: bool,
    did: String,
    bytes: usize,
}

impl Drop for Counted {
    fn drop(&mut self) {
        lock(&self.held.0)
            .of(self.known, self.control)
            .remove(&self.did, self.bytes);
    }
}

/// The frames left with the mediator.
#[derive(Default)]
struct Left {
    load: Both<Load>,
    by_entry: HashMap<String, LeftFrame>,
    /// Whether frames are being dropped, so that this is logged once.
    dropping: bool,
}

struct LeftFrame {
    did: String,
    known: bool,
    bytes: usize,
    offered: Instant,
}

impl Left {
    /// Note that the frame `entry` is left, if as many more may be.
    fn leave(&mut self, entry: &str, frame: LeftFrame) -> bool {
        self.forget_unoffered();
        self.forget(entry);
        let limit = &bounds(frame.known).left;
        let load = self.load.of(frame.known);
        if !load.fits(limit, frame.bytes) || !load.in_share(limit, &frame.did, frame.bytes) {
            return false;
        }
        load.add(&frame.did, frame.bytes);
        self.by_entry.insert(entry.to_string(), frame);
        true
    }

    fn forget(&mut self, entry: &str) {
        if let Some(frame) = self.by_entry.remove(entry) {
            self.load.of(frame.known).remove(&frame.did, frame.bytes);
        }
    }

    fn forget_unoffered(&mut self) {
        let gone: Vec<String> = self
            .by_entry
            .iter()
            .filter(|(_, frame)| frame.offered.elapsed() > LEFT_FOR)
            .map(|(entry, _)| entry.clone())
            .collect();
        for entry in gone {
            self.forget(&entry);
        }
    }
}

/// The places of one messaging loop.
pub struct InboundPlaces {
    held: Held,
    known: Places,
    unknown: Places,
    left: Arc<Mutex<Left>>,
    some_left: Arc<Notify>,
}

impl Default for InboundPlaces {
    fn default() -> Self {
        Self::new(Held::default())
    }
}

impl InboundPlaces {
    /// The places of a loop that counts what it holds in `held`, which every
    /// loop of the process shares.
    #[must_use]
    pub fn new(held: Held) -> Self {
        Self {
            held,
            known: Places::new(&KNOWN),
            unknown: Places::new(&UNKNOWN),
            left: Arc::default(),
            some_left: Arc::default(),
        }
    }

    /// Places for another class of senders of the same loop, counted in `held`.
    /// What they leave at the mediator counts with what is left here, and is
    /// asked for with it.
    #[must_use]
    pub fn beside(&self, held: Held) -> Self {
        Self {
            left: Arc::clone(&self.left),
            some_left: Arc::clone(&self.some_left),
            ..Self::new(held)
        }
    }

    /// Decide on a frame that is not yet acknowledged. `entry` is what the
    /// mediator calls it and it is acknowledged by, never an id its sender gave
    /// it: many could bear the same. `sender` is the DID the transport proved,
    /// if it proved one, and `known` whether the service knows it.
    pub fn decide(&self, entry: &str, sender: Option<&str>, known: bool, bytes: usize) -> Verdict {
        let known = known && sender.is_some();
        if let Some(admission) = self.admit(sender, known, bytes) {
            lock(&self.left).forget(entry);
            return Verdict::Admitted(admission);
        }
        let mut left = lock(&self.left);
        let frame = LeftFrame {
            did: bare(sender),
            known,
            bytes,
            offered: Instant::now(),
        };
        if left.leave(entry, frame) {
            self.some_left.notify_one();
            return Verdict::Left;
        }
        // Better held past its share than lost, for a known sender. The last
        // quarter is for those within theirs.
        let spare = {
            let held = lock(&self.held.0);
            let load = &held.frames.known;
            load.below(3, &KNOWN.held) && load.fits(&KNOWN.held, bytes)
        };
        if known && spare {
            return Verdict::Admitted(self.admission(sender, true, false, bytes));
        }
        if !std::mem::replace(&mut left.dropping, true) {
            warn!(
                known,
                "dropping inbound messages: their senders have all this service may hold for \
                 them, and all it may leave with its mediator"
            );
        }
        Verdict::Dropped
    }

    /// The frame `entry` is acknowledged: it is not left any more.
    pub fn acknowledged(&self, entry: &str) {
        lock(&self.left).forget(entry);
    }

    /// Admit a frame that is acknowledged already, so that it cannot be left;
    /// `None` when there is no room for it, and it is lost. A relationship
    /// message (`control`) of a known sender has room of its own
    /// ([`CONTROL`]): what the sender sends next depends on it.
    pub fn admit_taken(
        &self,
        sender: Option<&str>,
        known: bool,
        control: bool,
        bytes: usize,
    ) -> Option<Admission> {
        let known = known && sender.is_some();
        if known && control {
            let room = {
                let held = lock(&self.held.0);
                held.control.fits(&CONTROL, bytes)
                    && held.control.in_share(&CONTROL, &bare(sender), bytes)
            };
            return room.then(|| self.admission(sender, true, true, bytes));
        }
        self.admit(sender, known, bytes)
    }

    fn admit(&self, sender: Option<&str>, known: bool, bytes: usize) -> Option<Admission> {
        let limit = &bounds(known).held;
        // Loops that share `held` may pass a bound by a frame each: between
        // this and the count another may have counted one.
        let room = {
            let mut held = lock(&self.held.0);
            let load = held.frames.of(known);
            load.fits(limit, bytes)
                && (load.below(2, limit) || load.in_share(limit, &bare(sender), bytes))
        };
        room.then(|| self.admission(sender, known, false, bytes))
    }

    fn admission(
        &self,
        sender: Option<&str>,
        known: bool,
        control: bool,
        bytes: usize,
    ) -> Admission {
        let did = &bare(sender);
        let places = if known { &self.known } else { &self.unknown };
        lock(&self.held.0).of(known, control).add(did, bytes);
        Admission {
            of_sender: places.of(did),
            places: Arc::clone(&places.all),
            counted: Counted {
                held: self.held.clone(),
                known,
                control,
                did: did.to_string(),
                bytes,
            },
        }
    }

    /// Ask the mediator, by `ask`, for the frames left behind, for as long as
    /// this is polled and any are: once less than half of what may be held is,
    /// no sooner than [`ASK_AGAIN_MIN`] and no later than [`ASK_AGAIN_MAX`]
    /// after the last time. It sends the whole inbox again. `watch` is told how
    /// many are left, so that it does not take them for messages it missed.
    pub async fn ask_again<F, Fut, E>(&self, watch: &InboxWatch, ask: F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<(), E>>,
        E: Display,
    {
        let mut wait = ASK_AGAIN_MIN;
        let mut from = Instant::now();
        loop {
            let left = self.left_behind();
            watch.note_left(left);
            if left == 0 {
                self.some_left.notified().await;
                if from.elapsed() > 2 * ASK_AGAIN_MAX {
                    wait = ASK_AGAIN_MIN;
                }
                from = Instant::now();
                continue;
            }
            let waited = from.elapsed();
            if waited < ASK_AGAIN_MAX && (waited < wait || !self.has_eased()) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            info!(
                left,
                "asking the mediator for messages there was no room for"
            );
            if let Err(e) = ask().await {
                debug!(error = %e, "could not ask for them; trying again");
            }
            from = Instant::now();
            wait = (2 * wait).min(ASK_AGAIN_MAX);
        }
    }

    fn left_behind(&self) -> usize {
        let mut left = lock(&self.left);
        left.forget_unoffered();
        if left.by_entry.is_empty() {
            left.dropping = false;
        }
        left.by_entry.len()
    }

    /// Whether a pool that frames were left for is below half again. It does
    /// not see a pool [`beside`](Self::beside) this one; the longest and the
    /// growing wait bound what that costs.
    fn has_eased(&self) -> bool {
        let mut left = lock(&self.left);
        let mut held = lock(&self.held.0);
        [true, false].into_iter().any(|known| {
            left.load.of(known).frames > 0 && held.frames.of(known).below(2, &bounds(known).held)
        })
    }
}

/// The places of one pool, in one loop.
struct Places {
    bounds: &'static Bounds,
    all: Arc<Semaphore>,
    by_did: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl Places {
    fn new(bounds: &'static Bounds) -> Self {
        Self {
            bounds,
            all: Arc::new(Semaphore::new(bounds.places)),
            by_did: Mutex::default(),
        }
    }

    /// The places of one sender.
    fn of(&self, did: &str) -> Arc<Semaphore> {
        let mut by_did = lock(&self.by_did);
        // Those of senders with nothing held go once there are many.
        if by_did.len() >= 2 * self.bounds.held.frames {
            by_did.retain(|_, places| Arc::strong_count(places) > 1);
        }
        Arc::clone(
            by_did
                .entry(did.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(self.bounds.places_per_sender))),
        )
    }
}

/// A frame that will be handled: [`Self::place`] waits until it may be.
pub struct Admission {
    of_sender: Arc<Semaphore>,
    places: Arc<Semaphore>,
    counted: Counted,
}

impl Admission {
    /// The place to hold while the frame is handled. Await it on the frame's
    /// own task, after anything it waits on first: a frame waiting for another
    /// must not keep that one's place.
    pub async fn place(self) -> Place {
        // The sender's share first, so a sender past it waits in no one's way.
        let of_sender = acquire(self.of_sender).await;
        let place = acquire(self.places).await;
        Place {
            _place: place,
            _of_sender: of_sender,
            _counted: self.counted,
        }
    }
}

/// A frame's place, given back when dropped.
pub struct Place {
    _place: OwnedSemaphorePermit,
    _of_sender: OwnedSemaphorePermit,
    _counted: Counted,
}

/// The DID of a sender, which may be named by one of its keys, and a `did:scid`
/// with any source: the sender chooses that.
fn bare(sender: Option<&str>) -> String {
    vta_sdk::did_scid::identity(sender.unwrap_or_default())
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn acquire(pool: Arc<Semaphore>) -> OwnedSemaphorePermit {
    pool.acquire_owned()
        .await
        .expect("the pools are never closed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    const ONE: Option<&str> = Some("did:key:zOne");
    const TWO: Option<&str> = Some("did:key:zTwo");

    fn did(i: usize) -> String {
        format!("did:key:z{i}")
    }

    /// Hold `frames` frames, each of another sender.
    fn fill(places: &InboundPlaces, known: bool, frames: usize) -> Vec<Admission> {
        (0..frames)
            .map(|i| places.admission(Some(&did(i)), known, false, 1))
            .collect()
    }

    fn fill_both(places: &InboundPlaces) -> Vec<Admission> {
        let mut all = fill(places, true, KNOWN.held.frames);
        all.extend(fill(places, false, UNKNOWN.held.frames));
        all
    }

    fn admitted(verdict: Verdict) -> Option<Admission> {
        match verdict {
            Verdict::Admitted(admission) => Some(admission),
            _ => None,
        }
    }

    #[tokio::test]
    async fn unknown_senders_take_no_place_of_a_known_one() {
        let places = InboundPlaces::default();
        let _unknown = fill(&places, false, UNKNOWN.held.frames);
        let mut handled = Vec::new();
        for i in 0..KNOWN.places {
            let admission = admitted(places.decide("m", Some(&did(i)), true, 1)).unwrap();
            handled.push(admission.place().now_or_never().expect("a place"));
        }
        let next = || admitted(places.decide("m", ONE, true, 1)).unwrap();
        assert!(next().place().now_or_never().is_none());
        handled.pop();
        assert!(next().place().now_or_never().is_some());
    }

    /// A `did:scid` is one sender, whatever source it gives.
    #[test]
    fn a_source_makes_no_other_sender() {
        let scid = format!("did:scid:vh:1:{}", "Q".repeat(46));
        for form in ["", "?src=one.example", "?src=two.example#key-0"] {
            assert_eq!(bare(Some(&format!("{scid}{form}"))), scid);
        }
    }

    /// A sender at its share of the places waits; the others do not notice.
    #[tokio::test]
    async fn one_sender_leaves_places_for_the_others() {
        for known in [true, false] {
            let places = InboundPlaces::default();
            let mut handled = Vec::new();
            for i in 0..bounds(known).places_per_sender {
                // Another key of the same DID is the same sender.
                let key = format!("did:key:zOne#key-{i}");
                let admission = admitted(places.decide("m", Some(&key), known, 1)).unwrap();
                handled.push(admission.place().now_or_never().expect("a place"));
            }
            let admission = admitted(places.decide("m", ONE, known, 1)).unwrap();
            let mut next = Box::pin(admission.place());
            assert!(next.as_mut().now_or_never().is_none());
            let other = admitted(places.decide("m", TWO, known, 1)).unwrap();
            assert!(other.place().now_or_never().is_some());
            handled.pop();
            assert!(next.now_or_never().is_some(), "the freed place is its own");
        }
    }

    /// One sender's backlog is taken whole while there is room, and its share
    /// counts once there is little.
    #[test]
    fn a_share_counts_from_half_full() {
        for known in [true, false] {
            let places = InboundPlaces::default();
            let backlog: Vec<_> = (0..bounds(known).held.frames / 2)
                .map(|_| admitted(places.decide("m", ONE, known, 1)).expect("room"))
                .collect();
            assert!(matches!(places.decide("m", ONE, known, 1), Verdict::Left));
            assert!(admitted(places.decide("m2", TWO, known, 1)).is_some());
            drop(backlog);
            assert!(admitted(places.decide("m", ONE, known, 1)).is_some());
            assert!(lock(&places.held.0).frames.of(known).by_did.is_empty());
            assert_eq!(places.left_behind(), 0);
        }
    }

    /// A known sender past its share is held while three quarters are not, and
    /// the rest is for the others.
    #[test]
    fn one_known_sender_does_not_take_the_whole_pool() {
        for bytes in [1, MIB] {
            let places = InboundPlaces::default();
            let mut held = Vec::new();
            let mut lost = 0;
            for i in 0..600 {
                match places.decide(&format!("m-{i}"), ONE, true, bytes) {
                    Verdict::Admitted(admission) => held.push(admission),
                    Verdict::Left => {}
                    Verdict::Dropped => lost += 1,
                }
            }
            let most = KNOWN.held.frames.min(KNOWN.held.bytes / bytes);
            assert_eq!(held.len(), most / 4 * 3);
            assert!(lost > 0);
            let own = most / 4;
            for i in 0..own {
                let other = admitted(places.decide(&format!("o-{i}"), TWO, true, bytes));
                held.push(other.expect("room for the other"));
            }
        }
    }

    #[test]
    fn the_bytes_held_and_left_are_bounded() {
        for known in [true, false] {
            let places = InboundPlaces::default();
            let Bounds { held, left, .. } = *bounds(known);
            let mut all = Vec::new();
            let mut decide = |i: usize, sender: usize, bytes| {
                let verdict = places.decide(&format!("m-{i}"), Some(&did(sender)), known, bytes);
                match verdict {
                    Verdict::Admitted(admission) => {
                        all.push(admission);
                        "held"
                    }
                    Verdict::Left => "left",
                    Verdict::Dropped => "dropped",
                }
            };
            // Four senders with a quarter each: all there is.
            for i in 0..4 {
                assert_eq!(decide(i, i, held.bytes_per_sender), "held");
            }
            // One may leave its share, and all together what may be left.
            for i in 0..4 {
                assert_eq!(decide(10 + i, i, left.bytes_per_sender), "left");
                assert_eq!(decide(20 + i, i, 1), "dropped");
            }
            assert_eq!(decide(30, 9, 1), "dropped");
        }
    }

    /// Another class of senders has room and places of its own, and leaves no
    /// more at the mediator.
    #[test]
    fn a_class_beside_another_leaves_no_more_with_it() {
        let one = InboundPlaces::default();
        let two = one.beside(Held::default());
        let _full = fill(&one, false, UNKNOWN.held.frames);
        let _full_too = fill(&two, false, UNKNOWN.held.frames - 1);
        assert!(admitted(two.decide("m", ONE, false, 1)).is_some());
        let _last = two.admission(ONE, false, false, 1);
        let left = (0..UNKNOWN.left.frames + 1)
            .filter(|i| {
                let places = if i % 2 == 0 { &one } else { &two };
                let sender = did(1000 + i);
                let verdict = places.decide(&format!("m-{i}"), Some(&sender), false, 1);
                matches!(verdict, Verdict::Left)
            })
            .count();
        assert_eq!(left, UNKNOWN.left.frames);
        assert_eq!(one.left_behind(), left);
    }

    /// Two loops of one process share what they hold, not their places.
    #[test]
    fn loops_share_the_bound_on_what_is_held() {
        let held = Held::default();
        let one = InboundPlaces::new(held.clone());
        let two = InboundPlaces::new(held);
        let _held = fill(&one, false, UNKNOWN.held.frames);
        assert!(matches!(two.decide("m", ONE, false, 1), Verdict::Left));
    }

    /// Neither one sender nor all of a pool fill the inbox at the mediator, and
    /// a copy of a frame that is left counts once.
    #[test]
    fn only_so_many_frames_are_left() {
        let places = InboundPlaces::default();
        let _full = fill_both(&places);
        for known in [true, false] {
            let limit = bounds(known).left;
            for sender in 0..limit.frames.div_ceil(limit.per_sender) {
                let before = lock(&places.left).load.of(known).frames;
                for i in 0..50 {
                    let id = format!("{known}-{sender}-{i}");
                    let verdict = places.decide(&id, Some(&did(sender)), known, 1);
                    let copy = places.decide(&id, Some(&did(sender)), known, 1);
                    let left = i < limit.per_sender && before + i < limit.frames;
                    assert_eq!(matches!(verdict, Verdict::Left), left, "{id}");
                    assert_eq!(matches!(copy, Verdict::Left), left, "{id}");
                }
            }
            assert_eq!(lock(&places.left).load.of(known).frames, limit.frames);
            assert!(matches!(
                places.decide("m", ONE, known, 1),
                Verdict::Dropped
            ));
        }
    }

    /// Relationship messages of a known sender have room of their own, and
    /// take none of others'.
    #[test]
    fn relationship_messages_of_known_senders_have_their_own_room() {
        let places = InboundPlaces::default();
        let mut all: Vec<_> = (0..CONTROL.per_sender)
            .map(|_| places.admit_taken(ONE, true, true, 1).expect("room"))
            .collect();
        assert!(places.admit_taken(ONE, true, true, 1).is_none());
        assert!(places.admit_taken(TWO, true, true, 1).is_some());
        assert_eq!(places.held.frames(), 0);

        all.extend(fill_both(&places));
        assert!(places.admit_taken(TWO, true, true, 1).is_some());
        assert!(places.admit_taken(TWO, true, false, 1).is_none());
        assert!(places.admit_taken(TWO, false, true, 1).is_none());
        assert!(places.admit_taken(None, true, true, 1).is_none());
    }

    /// A frame the mediator no longer offers makes room for another.
    #[tokio::test(start_paused = true)]
    async fn a_frame_that_expired_is_not_counted_as_left() {
        let places = InboundPlaces::default();
        let _full = fill_both(&places);
        for i in 0..UNKNOWN.left.per_sender {
            let _ = places.decide(&format!("m-{i}"), ONE, false, 1);
        }
        assert!(matches!(
            places.decide("new", ONE, false, 1),
            Verdict::Dropped
        ));
        tokio::time::advance(LEFT_FOR + Duration::from_secs(1)).await;
        assert!(matches!(places.decide("new", ONE, false, 1), Verdict::Left));
        assert_eq!(places.left_behind(), 1);
    }

    /// Runs [`InboundPlaces::ask_again`], and says when it asked.
    fn asking(
        places: &Arc<InboundPlaces>,
        watch: &InboxWatch,
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::UnboundedReceiver<Instant>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (places, watch) = (places.clone(), watch.clone());
        let task = tokio::spawn(async move {
            places
                .ask_again(&watch, || {
                    let _ = tx.send(Instant::now());
                    // A request that fails is made again.
                    std::future::ready(Err::<(), _>("not sent"))
                })
                .await;
        });
        (task, rx)
    }

    #[tokio::test(start_paused = true)]
    async fn frames_left_are_asked_for_once_there_is_room() {
        let places = Arc::new(InboundPlaces::default());
        let watch = InboxWatch::new();
        let (task, mut asked) = asking(&places, &watch);
        let start = Instant::now();
        let full = fill(&places, true, KNOWN.held.frames);
        assert!(matches!(places.decide("m", ONE, true, 1), Verdict::Left));
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(asked.try_recv().is_err(), "there is no room yet");
        assert_eq!(watch.left(), 1);
        drop(full);
        let at = asked.recv().await.unwrap() - start;
        assert!(at <= Duration::from_secs(22), "{at:?}");
        assert!(admitted(places.decide("m", ONE, true, 1)).is_some());
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert!(asked.try_recv().is_err(), "nothing is left");
        assert_eq!(watch.left(), 0);
        task.abort();
    }

    /// It is asked for without room too, and less and less often.
    #[tokio::test(start_paused = true)]
    async fn asking_neither_waits_for_room_forever_nor_repeats_quickly() {
        for (full, expected) in [(false, [5, 10, 20, 40, 60]), (true, [60; 5])] {
            let places = Arc::new(InboundPlaces::default());
            let _full = full.then(|| fill_both(&places));
            let (task, mut asked) = asking(&places, &InboxWatch::new());
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut last = Instant::now();
            for after in expected {
                lock(&places.left).leave(
                    "m",
                    LeftFrame {
                        did: "did:key:zOne".into(),
                        known: true,
                        bytes: 1,
                        offered: Instant::now(),
                    },
                );
                places.some_left.notify_one();
                let at = asked.recv().await.unwrap();
                assert!((at - last).as_secs().abs_diff(after) <= 1, "{after}");
                last = at;
            }
            task.abort();
        }
    }
}
