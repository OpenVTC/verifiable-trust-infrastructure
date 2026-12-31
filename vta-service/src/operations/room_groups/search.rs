//! Finding the version a body was sealed at, when the record has moved past it and
//! nothing says from where ([`Search::Earlier`]).
//!
//! The version to start from is the caller's or the host's word, and versions come from the
//! **room's** counter: one curation can move a record past its body by as many versions as
//! the room had writes in between. So neither a small limit nor none will do.
//!
//! 1. A signed body names its version ([`SealedBody::named_version`]): one attempt there.
//! 2. For any other, the earlier versions are tried in turn, newest first, on the blocking
//!    pool, as far as the request's [`SearchBudget`] goes.
//!
//! Only the second is work somebody could ask for on purpose, and only it waits for a
//! [`Turn`]. An open that needs no search never does.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;

use tokio::sync::{OwnedMutexGuard, Semaphore, SemaphorePermit};
use vti_rooms::sealed::SealedBody;

use super::*;

/// The most versions one request tries, over all the records it opens.
const MAX_VERSIONS: u64 = 16_384;

/// The most ciphertext one request reads in searches, over all its attempts.
const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// The most searches running at once.
const MOST_RUNNING: usize = 4;

/// How long a search waits for its turn before it is refused as [`OpenError::Busy`]. A
/// request that waits holds its body, and over messaging one of the few places every
/// sender shares.
const LONGEST_WAIT: Duration = Duration::from_secs(5);

/// The most searches one caller has, running and waiting. The next is refused at once.
const MOST_PER_CALLER: usize = 3;

/// The most searches there are at once, running and waiting, whoever asks. Below the
/// number of messages the service takes in at once over DIDComm and TSP (32), so searches
/// never hold all of those.
const MOST_PLACES: usize = 16;

/// The searches of the whole service, which every request shares.
static SERVICE: LazyLock<Searches> = LazyLock::new(Searches::new);

/// The searches that share one set of limits.
struct Searches {
    running: Semaphore,
    places: Semaphore,
    /// Who is searching or waiting to. An entry is dead once its last holder is gone.
    turns: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
}

/// What one request may spend on searches, however many records it opens and however often:
/// the keys of a batch, the second pass after a repair, each epoch of a walk to a profile.
pub(crate) struct SearchBudget {
    caller: String,
    searches: &'static Searches,
    left: Mutex<Left>,
}

struct Left {
    versions: u64,
    bytes: u64,
}

impl SearchBudget {
    /// The budget of one request by `caller`, its authenticated DID.
    #[must_use]
    pub fn for_request(caller: &str) -> Self {
        Self::of(&SERVICE, caller, MAX_VERSIONS, MAX_BYTES)
    }

    fn of(searches: &'static Searches, caller: &str, versions: u64, bytes: u64) -> Self {
        Self {
            caller: caller.to_string(),
            searches,
            left: Mutex::new(Left { versions, bytes }),
        }
    }

    /// Take up to `wanted` attempts at a body of `len` bytes, and say how many there were.
    fn take(&self, wanted: u64, len: u64) -> u64 {
        let mut left = self.left.lock().unwrap_or_else(|e| e.into_inner());
        let tries = wanted.min(left.versions).min(left.bytes / len);
        left.versions -= tries;
        left.bytes -= tries * len;
        tries
    }

    fn give_back(&self, unused: u64, len: u64) {
        let mut left = self.left.lock().unwrap_or_else(|e| e.into_inner());
        left.versions += unused;
        left.bytes += unused * len;
    }
}

/// The right to run one search: at most one for each caller and one for each room, so
/// neither a caller nor a room's host keeps the others out, and a few in all. Whoever waits
/// holds no thread, and leaves the queue when its request ends or after [`LONGEST_WAIT`].
struct Turn {
    _caller: OwnedMutexGuard<()>,
    _room: OwnedMutexGuard<()>,
    _running: SemaphorePermit<'static>,
    _place: SemaphorePermit<'static>,
}

impl Searches {
    fn new() -> Self {
        Self {
            running: Semaphore::new(MOST_RUNNING),
            places: Semaphore::new(MOST_PLACES),
            turns: Mutex::default(),
        }
    }

    async fn turn(&'static self, caller: &str, room_id: &str) -> Result<Turn, OpenError> {
        // Its count is the searches this caller has, with this one: each holds one.
        let (caller, has) = self.one(format!("caller|{caller}"));
        if has > MOST_PER_CALLER {
            return Err(OpenError::Busy);
        }
        let place = self.places.try_acquire().map_err(|_| OpenError::Busy)?;
        tokio::time::timeout(LONGEST_WAIT, self.queue(place, caller, room_id))
            .await
            .map_err(|_| OpenError::Busy)?
    }

    async fn queue(
        &'static self,
        place: SemaphorePermit<'static>,
        caller: Arc<tokio::sync::Mutex<()>>,
        room_id: &str,
    ) -> Result<Turn, OpenError> {
        // Always the caller's first, so two searches never wait for each other.
        let caller = caller.lock_owned().await;
        let room = self.one(format!("room|{room_id}")).0.lock_owned().await;
        let running = self
            .running
            .acquire()
            .await
            .map_err(|e| AppError::Internal(format!("wait to search a record: {e}")))?;
        Ok(Turn {
            _caller: caller,
            _room: room,
            _running: running,
            _place: place,
        })
    }

    /// The turn of `who`, and how many hold or wait for it, this one included.
    fn one(&self, who: String) -> (Arc<tokio::sync::Mutex<()>>, usize) {
        let mut turns = self.turns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(held) = turns.get(&who).and_then(Weak::upgrade) {
            let holders = Arc::strong_count(&held);
            return (held, holders);
        }
        turns.retain(|_, t| t.strong_count() > 0);
        let new = Arc::default();
        turns.insert(who, Arc::downgrade(&new));
        (new, 1)
    }
}

/// Raised when the request that asked for a search ends before it.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

/// Open `body`, which did not open at `version` (`refused`), at the version below it that
/// it was sealed at.
pub(super) async fn earlier(
    body: SealedBody,
    room_id: &str,
    version: u64,
    refused: OpenError,
    budget: &SearchBudget,
) -> Result<(Vec<u8>, u64), OpenError> {
    // A body that names where it was sealed was sealed there, or no reader takes it: the
    // author signed that location. So there is nothing to look for anywhere else.
    if let Some(named) = body.named_version() {
        return match (1..version).contains(&named).then(|| body.open_at(named)) {
            Some(Ok(plaintext)) => Ok((plaintext, named)),
            _ => Err(refused),
        };
    }
    let below = version.saturating_sub(1);
    if below == 0 {
        return Err(refused);
    }
    let turn = budget.searches.turn(&budget.caller, room_id).await?;
    let len = u64::try_from(body.ciphertext_len())
        .unwrap_or(u64::MAX)
        .max(1);
    let tries = budget.take(below, len);
    let last = version - tries;

    let stop = StopOnDrop(Arc::default());
    let stopped = stop.0.clone();
    let found = tokio::task::spawn_blocking(move || {
        // Kept to the end of the work, which can outlive a request that is dropped.
        let _turn = turn;
        (last..version)
            .rev()
            .take_while(|_| !stopped.load(Relaxed))
            .find_map(|v| body.open_at(v).ok().map(|plaintext| (plaintext, v)))
    })
    .await
    .map_err(|e| AppError::Internal(format!("search a record's earlier versions: {e}")))?;
    if let Some((plaintext, opened_at)) = found {
        budget.give_back(opened_at - last, len);
        return Ok((plaintext, opened_at));
    }
    if tries == below {
        return Err(refused);
    }
    Err(AppError::Validation(format!(
        "{refused}. It may have been sealed at an earlier version: one request tries a limited \
         number of them, and this one got down to version {last}. Open this record on its own \
         with `rooms/keys/open` and `version` {} to go on from there",
        last - 1
    ))
    .into())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use vti_common::config::StoreConfig;
    use vti_common::store::Store;
    use vti_rooms::wire::SealedContent;

    use super::*;

    const ROOM: &str = "did:webvh:room.example";
    const BOB: &str = "did:key:zBob";

    struct Sealed {
        _dir: tempfile::TempDir,
        ks: KeyspaceHandle,
        bob: Member,
        /// Seals into the room Bob has joined.
        alice: SealedRoom,
        /// This test's own: the others run beside it.
        searches: &'static Searches,
    }

    impl Sealed {
        async fn room() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&StoreConfig {
                data_dir: dir.path().to_path_buf(),
            })
            .unwrap()
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
            let ks = store.keyspace(crate::keyspaces::ROOM_GROUPS).unwrap();
            let bob = Member::new(ROOM, BOB).unwrap();
            let pending = mint_key_package(&ks, &bob, 3600, 0).await.unwrap();
            let mut alice = SealedRoom::new(ROOM, RoomGroup::create("did:key:zAlice").unwrap());
            let (added, _) = alice
                .add_member(&B64.decode(&pending.key_package).unwrap())
                .unwrap();
            join(&ks, &bob, &added.welcome.unwrap(), 0).await.unwrap();
            Self {
                _dir: dir,
                ks,
                bob,
                alice,
                searches: Box::leak(Box::new(Searches::new())),
            }
        }

        fn budget(&self, versions: u64, bytes: u64) -> SearchBudget {
            SearchBudget::of(self.searches, BOB, versions, bytes)
        }

        fn request(&self, caller: &str) -> SearchBudget {
            SearchBudget::of(self.searches, caller, MAX_VERSIONS, MAX_BYTES)
        }

        async fn open(
            &self,
            key: &str,
            version: u64,
            s: &SealedContent,
            budget: &SearchBudget,
        ) -> Result<(Vec<u8>, u64), OpenError> {
            open_record_within(
                &self.ks,
                &self.bob,
                key,
                version,
                &s.ciphertext,
                &s.nonce,
                s.epoch,
                Search::Earlier,
                budget,
            )
            .await
        }
    }

    fn left(budget: &SearchBudget) -> u64 {
        budget.left.lock().unwrap().versions
    }

    /// A signed body opens from any distance, and costs the budget nothing.
    #[tokio::test]
    async fn a_body_that_names_its_version_needs_no_search() {
        let r = Sealed::room().await;
        let budget = r.budget(0, 0);
        let text = serde_json::to_vec(&serde_json::json!({
            "roomId": ROOM, "key": "k", "version": 3, "author": BOB, "body": "old",
        }))
        .unwrap();
        let s = r.alice.seal_record("k", 3, &text).unwrap();
        for version in [4, 5_000_000, u64::MAX] {
            assert_eq!(
                r.open("k", version, &s, &budget).await.unwrap(),
                (text.clone(), 3)
            );
        }
        // Served as another record, or as an older one than it is, it opens nowhere.
        assert!(r.open("other", u64::MAX, &s, &budget).await.is_err());
        assert!(r.open("k", 2, &s, &budget).await.is_err());
    }

    /// The version is a caller's or a host's word. A body that opens nowhere must not hold
    /// the service: not for long, and not its one worker thread while it is looked for.
    #[tokio::test]
    async fn a_body_that_opens_nowhere_is_given_up_on_and_blocks_nobody() {
        let r = Sealed::room().await;
        for (size, version) in [(16, 4_000_000), (48 * 1024, 200_000), (16, u64::MAX)] {
            let s = r.alice.seal_record("k", 1, &vec![7; size]).unwrap();
            let budget = r.request(BOB);
            let started = Instant::now();
            // On this runtime's only thread: how long nothing else could run.
            let mut longest = Duration::ZERO;
            let others = async {
                loop {
                    let at = Instant::now();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    longest = longest.max(at.elapsed());
                }
            };
            tokio::select! {
                biased;
                never = others => never,
                opened = r.open("another key", version, &s, &budget) => assert!(opened.is_err()),
            }
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "{:?}",
                started.elapsed()
            );
            assert!(longest < Duration::from_millis(500), "{longest:?}");
        }
    }

    /// No body is out of reach for good: the refusal names where the next request goes on.
    #[tokio::test]
    async fn a_body_further_back_than_one_request_searches_opens_with_the_next() {
        let r = Sealed::room().await;
        let s = r.alice.seal_record("k", 5_000, b"old").unwrap();
        let budget = || r.budget(100, MAX_BYTES);
        assert_eq!(
            r.open("k", 5_100, &s, &budget()).await.unwrap(),
            (b"old".to_vec(), 5_000),
            "the furthest it reaches"
        );
        let refused = r.open("k", 5_101, &s, &budget()).await.unwrap_err();
        assert!(refused.to_string().contains("`version` 5000"), "{refused}");
        assert_eq!(
            r.open("k", 5_000, &s, &budget()).await.unwrap(),
            (b"old".to_vec(), 5_000)
        );
        // Every version was tried: there is nothing to go on with.
        let refused = r.open("k", 50, &s, &budget()).await.unwrap_err();
        assert!(!refused.to_string().contains("`version`"), "{refused}");
    }

    /// The budget is the request's: what one record spends, the next does not have.
    #[tokio::test]
    async fn the_records_of_one_request_share_its_budget() {
        let r = Sealed::room().await;
        let s = r.alice.seal_record("k", 5, b"text").unwrap();
        let budget = r.budget(100, MAX_BYTES);
        r.open("k", 15, &s, &budget).await.unwrap();
        assert_eq!(left(&budget), 90, "only what was tried");
        r.open("other", 61, &s, &budget).await.unwrap_err();
        assert_eq!(left(&budget), 30);
        r.open("other", 61, &s, &budget).await.unwrap_err();
        assert_eq!(left(&budget), 0);
        let refused = r.open("k", 15, &s, &budget).await.unwrap_err();
        assert!(refused.to_string().contains("`version` 14"), "{refused}");
        // The version given is always tried.
        r.open("k", 5, &s, &budget).await.unwrap();

        let by_size = r.budget(100, 200);
        assert_eq!(by_size.take(1_000, 50), 4);
        assert_eq!(by_size.take(1_000, 50), 0);
    }

    /// A caller's requests do not pile up behind its own searches: a few wait, for a few
    /// seconds, and the rest are told at once to come back. So do everybody's together.
    #[tokio::test(start_paused = true)]
    async fn searches_that_cannot_run_soon_are_told_to_come_back() {
        let r = Sealed::room().await;
        let s = r.alice.seal_record("k", 5, b"text").unwrap();
        let held = r.searches.turn(BOB, ROOM).await.unwrap();
        let started = tokio::time::Instant::now();
        let open = async |who: &str| {
            let refused = r.open("k", 9, &s, &r.request(who)).await;
            (refused.unwrap_err().to_string(), started.elapsed())
        };
        let all = async {
            let mine = async { tokio::join!(open(BOB), open(BOB), open(BOB)) };
            let (mine, others) = tokio::join!(
                mine,
                futures_util::future::join_all((0..20).map(async |n| {
                    // After the caller's own have taken their places.
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    open(&format!("did:key:zOther{n}")).await
                }))
            );
            let mut all = vec![mine.0, mine.1, mine.2];
            all.extend(others);
            all
        };
        let all = tokio::time::timeout(Duration::from_secs(10), all)
            .await
            .expect("nobody waits for long");
        assert!(all.iter().all(|(why, _)| why.contains("try again")));
        let waited = |of: &[(String, Duration)]| {
            of.iter()
                .filter(|(_, t)| *t > Duration::from_secs(1))
                .count()
        };
        assert_eq!(waited(&all[..3]), 2, "one runs, two wait");
        assert_eq!(waited(&all), 15, "sixteen places in all");
        drop(held);
        assert_eq!(r.open("k", 9, &s, &r.request(BOB)).await.unwrap().1, 5);
    }

    /// One caller has one search at a time, and one room has; an open that needs none waits
    /// for nobody, and a request that ends leaves the queue.
    #[tokio::test]
    async fn a_search_waits_for_its_caller_and_its_room_only() {
        let r = Sealed::room().await;
        let s = r.alice.seal_record("k", 5, b"text").unwrap();
        let soon = Duration::from_millis(200);

        let [one, other] = [BOB, "did:key:zSlow"].map(SearchBudget::for_request);
        assert!(
            std::ptr::eq(one.searches, other.searches),
            "requests to the service share its limits"
        );

        let held = r.searches.turn("did:key:zSlow", ROOM).await.unwrap();
        let mine = r.request(BOB);
        assert!(
            tokio::time::timeout(soon, r.open("k", 9, &s, &mine))
                .await
                .is_err(),
            "the room is taken"
        );
        r.open("k", 5, &s, &mine).await.unwrap();
        assert!(
            tokio::time::timeout(soon, r.searches.turn("did:key:zSlow", "did:webvh:other"))
                .await
                .is_err(),
            "the caller has one"
        );
        // Neither that caller nor that room.
        tokio::time::timeout(soon, r.searches.turn(BOB, "did:webvh:other"))
            .await
            .expect("nobody else waits")
            .unwrap();
        drop(held);
        assert_eq!(r.open("k", 9, &s, &mine).await.unwrap().1, 5);
    }
}
