//! Forcing a fresh resolution of a DID whose cached document a verification
//! failed against (VTI-KEY-062, VTI-KEY-134).
//!
//! A verifier caches peers' DID documents, and a cached document goes stale
//! the moment its subject rotates. Two things follow, and this module is both:
//!
//! - a proof naming a key the cached document does not list, or failing under
//!   a key it does, is re-checked **once** against a freshly resolved document
//!   before it is refused — so a planned rotation (VTI-KEY-122) is never
//!   mistaken for a forgery;
//! - that refresh is rate-limited per DID, because a failing proof is
//!   something anyone can send, and an unthrottled refresh would let them make
//!   this node fetch someone else's DID document on every request.
//!
//! The cache's own TTL is the other half: it bounds how long a *revoked* key
//! keeps verifying, which no failure-triggered refresh can notice.

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_did_resolver_cache_sdk::{ResolveResponse, errors::DIDCacheError};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, timeout};

/// The least time between two forced re-resolutions of the same DID.
///
/// A forced re-resolution is what lets a verifier follow a rotation it has not
/// yet seen (VTI-KEY-134) — and it is also something an unauthenticated caller
/// can trigger at will, by presenting a proof that fails. Without a floor, every
/// bad proof naming a `did:webvh` would cost the verifier a fetch from that
/// DID's host: a way to aim this node's traffic at someone else's server. Five
/// seconds keeps a genuine rotation invisible (the first failure after it
/// refreshes, and the retry succeeds) while capping what a flood can extract to
/// one fetch per DID per window.
pub const FRESH_RESOLVE_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// How long a verification waits for a document it asks for again. Shorter than
/// a first look-up may take: the verifier has a document already.
const FRESH_RESOLVE_WAIT: Duration = Duration::from_secs(5);

/// How long a fetch that nobody may be waiting for any more goes on: as long
/// as a first look-up may take. Until it ends, whoever needs the document
/// waits for this fetch ([`FRESH_RESOLVE_WAIT`] each) and starts none.
const FRESH_RESOLVE_TIME: Duration = Duration::from_secs(20);

/// Most DIDs tracked for [`FRESH_RESOLVE_MIN_INTERVAL`] at once.
const FRESH_RESOLVE_TRACKED_MAX: usize = 4096;

/// Longest DID a forced refresh will consider: the bound every workspace
/// resolver is built with ([`crate::resolver::MAX_RESOLVABLE_DID_BYTES`]), so
/// a document cached for a post-quantum `did:key` (up to 3,552 characters) can
/// be refreshed. No longer one can be in such a cache; checking here as well
/// keeps an oversized `skid` from even being hashed.
pub const FRESH_RESOLVE_DID_MAX_LEN: usize = crate::resolver::MAX_RESOLVABLE_DID_BYTES;

/// The per-DID refresh floor: when each DID was last force-refreshed.
///
/// Only a DID whose document is in the cache is ever offered to it (see
/// [`refresh_cached`]), so it grows only as fast as documents are
/// cached, not as fast as an attacker can invent identifiers. It is still
/// capped: when full, entries past their window go first, and if every entry is
/// live the oldest is forgotten. A genuine refresh is therefore never refused
/// because the table is full. Forgetting an entry early lets that one DID be
/// refetched sooner, but only after [`FRESH_RESOLVE_TRACKED_MAX`] other cached
/// DIDs were refreshed in the meantime, so a flood still cannot aim more than a
/// trickle of fetches at any one host.
struct RefreshFloor {
    last: Mutex<HashMap<String, LastRefresh>>,
    capacity: usize,
}

/// A DID's last forced refresh.
struct LastRefresh {
    at: Instant,
    outcome: watch::Receiver<Outcome>,
}

impl LastRefresh {
    /// Whether it had been running or done for less than the window at `now`,
    /// or still runs. One whose task is gone does not.
    fn holds(&self, now: Instant) -> bool {
        now.duration_since(self.at) < FRESH_RESOLVE_MIN_INTERVAL
            || (self.outcome.has_changed().is_ok()
                && matches!(*self.outcome.borrow(), Outcome::Running))
    }
}

/// How a forced refresh stands.
#[derive(Clone, Debug)]
enum Outcome {
    Running,
    /// The cache holds what the DID's host now serves, or a later version.
    Current,
    Failed(DIDCacheError),
}

/// What [`RefreshFloor::admit`] answers.
enum Slot {
    /// The DID may be refreshed; whoever does so reports the outcome here.
    Free(watch::Sender<Outcome>),
    /// It was refreshed within the window, or is being refreshed.
    Taken(watch::Receiver<Outcome>),
}

impl RefreshFloor {
    fn new(capacity: usize) -> Self {
        Self {
            last: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    /// Record a refresh of `did` at `now`, unless it had one within
    /// [`FRESH_RESOLVE_MIN_INTERVAL`] or one is running.
    fn admit(&self, did: &str, now: Instant) -> Slot {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(recent) = last.get(did).filter(|l| l.holds(now)) {
            return Slot::Taken(recent.outcome.clone());
        }
        if !last.contains_key(did) && last.len() >= self.capacity {
            last.retain(|_, l| l.holds(now));
            if last.len() >= self.capacity
                && let Some(oldest) = last
                    .iter()
                    .min_by_key(|(_, l)| l.at)
                    .map(|(d, _)| d.clone())
            {
                last.remove(&oldest);
            }
        }
        let (report, outcome) = watch::channel(Outcome::Running);
        last.insert(did.to_string(), LastRefresh { at: now, outcome });
        Slot::Free(report)
    }

    #[cfg(test)]
    fn tracks(&self, did: &str) -> bool {
        self.last
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(did)
    }
}

static LAST_FRESH_RESOLVE: LazyLock<RefreshFloor> =
    LazyLock::new(|| RefreshFloor::new(FRESH_RESOLVE_TRACKED_MAX));

/// Most forced refreshes running at once. Each runs to its end even if the
/// request that caused it is gone, so open requests do not bound them.
const FRESH_RESOLVE_RUNNING_MAX: usize = 256;

static RUNNING: Semaphore = Semaphore::const_new(FRESH_RESOLVE_RUNNING_MAX);

/// The identity `did` names: a `did:scid` without its `?src=` locator, which
/// is not part of the identity (VTI-KEY-160). The cache holds one document per
/// identity, so the refresh floor counts per identity too.
fn identity(did: &str) -> Cow<'_, str> {
    affinidi_did_common::scid::strip_scid_src(did)
}

/// Whether `resolver`'s cache currently holds a document for `did`.
///
/// Only such a DID can be stale, so only such a DID is worth a forced refresh.
/// An uncached one was, or will be, resolved fresh anyway.
fn is_cached(resolver: &DIDCacheClient, did: &str) -> bool {
    did.len() <= FRESH_RESOLVE_DID_MAX_LEN
        && resolver
            .get_cache()
            .contains_key(&DIDCacheClient::hash_did(&identity(did)))
}

/// What [`refresh_cached`] did.
#[derive(Debug)]
#[non_exhaustive]
pub enum Refreshed {
    /// The document was fetched again, for this call or for one that was
    /// already waiting, and the cache holds it.
    Fetched,
    /// It was not fetched, because the cached document is known to be current:
    /// it was fetched within [`FRESH_RESOLVE_MIN_INTERVAL`], or the host
    /// answered with an older version.
    Current,
    /// Nothing was asked: the cache holds no document for the DID (so nothing
    /// is stale), or no source is known for a `did:scid`.
    NotAsked,
    /// Nothing was asked because too many refreshes are running. The cached
    /// document stays, and may be out of date.
    Busy,
    /// The document could not be fetched, now or within
    /// [`FRESH_RESOLVE_MIN_INTERVAL`]. The cached one stays.
    Failed(DIDCacheError),
}

/// Fetch `did`'s document again when `resolver`'s cache holds one, and replace
/// the cached document only with what was found: VTI-KEY-062's means of forcing
/// re-resolution.
///
/// What asks for a refresh is a proof or a message that failed, which anyone
/// can send, so none of this depends on the sender:
///
/// - The cached document stays in use while the fetch runs, and when it fails.
///   Naming a key a peer's document does not list, while its host is down, does
///   not take the document away from everybody else.
/// - The fetch runs in a task of its own. A sender that hangs up does not stop
///   it, which would use up the DID's slot and leave the old document in place.
///   Whoever else needs the refresh meanwhile waits for its result.
/// - For a `did:scid` it goes to the sources already known for the identity,
///   never to a `?src=` in `did`.
///
/// Every clone of a [`DIDCacheClient`] shares one cache, so this refreshes for
/// all of them. In network mode (`resolver_url`) the remote resolver answers
/// from its own cache until that entry expires, so there a refresh follows a
/// rotation only once the remote copy is current.
pub async fn refresh_cached(resolver: &DIDCacheClient, did: &str) -> Refreshed {
    refresh_cached_within(&RUNNING, resolver, did).await
}

/// [`refresh_cached`], with `running` in place of [`RUNNING`].
async fn refresh_cached_within(
    running: &'static Semaphore,
    resolver: &DIDCacheClient,
    did: &str,
) -> Refreshed {
    let did = identity(did);
    let did = did.as_ref();
    if !is_cached(resolver, did)
        || (did.starts_with("did:scid:") && resolver.scid_sources().source(did).is_none())
    {
        return Refreshed::NotAsked;
    }
    let Ok(permit) = running.try_acquire() else {
        return Refreshed::Busy;
    };
    let mut outcome = match LAST_FRESH_RESOLVE.admit(did, Instant::now()) {
        Slot::Taken(outcome) => {
            // Whoever only waits runs nothing.
            drop(permit);
            outcome
        }
        Slot::Free(report) => {
            let outcome = report.subscribe();
            let (resolver, did) = (resolver.clone(), did.to_string());
            tokio::spawn(async move {
                let _permit = permit;
                let fetched = timeout(FRESH_RESOLVE_TIME, resolver.refresh(&did)).await;
                report.send_replace(match fetched {
                    Ok(Ok(_) | Err(DIDCacheError::OlderVersion { .. })) => Outcome::Current,
                    Ok(Err(e)) => Outcome::Failed(e),
                    Err(_) => Outcome::Failed(not_in_time()),
                });
            });
            outcome
        }
    };
    let running = matches!(*outcome.borrow(), Outcome::Running);
    let done = outcome.wait_for(|o| !matches!(o, Outcome::Running));
    let Ok(outcome) = timeout(FRESH_RESOLVE_WAIT, done).await else {
        // The fetch goes on: its document is there for the next.
        return Refreshed::Failed(not_in_time());
    };
    match outcome.map(|o| o.clone()) {
        Ok(Outcome::Failed(e)) => Refreshed::Failed(e),
        Ok(_) if running => Refreshed::Fetched,
        Ok(_) => Refreshed::Current,
        // The task ended without an answer: it panicked.
        Err(_) => Refreshed::Failed(DIDCacheError::DIDError(
            "the DID document could not be fetched again".to_string(),
        )),
    }
}

fn not_in_time() -> DIDCacheError {
    DIDCacheError::DIDError("the DID document could not be fetched again in time".to_string())
}

/// Make sure the next resolution of `did` gives its current document or fails,
/// for a verifier whose verdict must not rest on a stale copy. Returns whether
/// the cached document was replaced or dropped.
///
/// Unlike [`refresh_cached`] this drops the cached document when the current
/// one could not be fetched. So use it only where the check is this node's own
/// to start, not on what a stranger sends.
pub async fn refresh_or_drop(resolver: &DIDCacheClient, did: &str) -> bool {
    match refresh_cached(resolver, did).await {
        Refreshed::Fetched => true,
        Refreshed::Current => false,
        Refreshed::NotAsked | Refreshed::Busy | Refreshed::Failed(_) => {
            resolver.remove(did).await.is_some()
        }
    }
}

/// Fetch `did`'s document again if the cache holds one. Returns whether the
/// cache now holds a document just fetched.
///
/// This once dropped the cached document and left the fetch to the next
/// resolution, hence the name. [`refresh_cached`] says more about what
/// happened.
pub async fn evict_for_fresh_resolve(resolver: &DIDCacheClient, did: &str) -> bool {
    matches!(refresh_cached(resolver, did).await, Refreshed::Fetched)
}

/// Whether `doc` lists the verification method `vm`, absolutely or relatively.
fn lists_vm(doc: &affinidi_did_common::Document, vm: &str) -> bool {
    let relative = vm
        .split_once('#')
        .map(|(_, fragment)| format!("#{fragment}"))
        .unwrap_or_default();
    doc.verification_method
        .iter()
        .any(|m| crate::did_scid::same_reference(m.id.as_str(), vm) || m.id.as_str() == relative)
}

/// Resolve `did` for a proof naming `vm`, re-resolving once — fresh — when the
/// cached document does not list `vm` (VTI-KEY-134).
///
/// The case this exists for is a planned rotation the cache has not seen: the
/// signer publishes a new key and starts using it (VTI-KEY-122), and a verifier
/// holding the older document would refuse a genuine proof as a forgery until
/// its cache entry aged out. A document that was fetched for this call, rather
/// than served from the cache, is not fetched again.
///
/// A fetch that fails, or is not made because too many are running, is an
/// error, and leaves the cached document in place ([`refresh_cached`]).
pub async fn resolve_for_vm(
    resolver: &DIDCacheClient,
    did: &str,
    vm: &str,
) -> Result<ResolveResponse, DIDCacheError> {
    resolve_for_vm_within(&RUNNING, resolver, did, vm).await
}

/// [`resolve_for_vm`], with `running` in place of [`RUNNING`].
async fn resolve_for_vm_within(
    running: &'static Semaphore,
    resolver: &DIDCacheClient,
    did: &str,
    vm: &str,
) -> Result<ResolveResponse, DIDCacheError> {
    let resolved = resolver.resolve(did).await?;
    if !resolved.cache_hit || lists_vm(&resolved.doc, vm) {
        return Ok(resolved);
    }
    match refresh_cached_within(running, resolver, did).await {
        // `Current` too: it may have become so after `resolved` was read.
        Refreshed::Fetched | Refreshed::Current => resolver.resolve(did).await,
        Refreshed::NotAsked => Ok(resolved),
        Refreshed::Busy => Err(DIDCacheError::DIDError(
            "too many DID documents are being fetched again; this one was not".to_string(),
        )),
        // Not "the key is not listed": that is only known of a document that
        // may be out of date.
        Refreshed::Failed(e) => Err(e),
    }
}

/// The DID an authcrypt JWE's protected header names as its sender (`skid`),
/// read **without decrypting or verifying anything**.
///
/// Unauthenticated by construction — it is whatever the sender wrote. Used
/// only to choose which cached document to refresh after an unpack failed; the
/// sender is still proven by the unpack itself (`bind_authcrypt_sender`).
#[cfg(feature = "didcomm")]
pub fn authcrypt_claimed_sender(jwe: &str) -> Option<String> {
    use base64::Engine;
    let envelope: serde_json::Value = serde_json::from_str(jwe).ok()?;
    let protected = envelope.get("protected")?.as_str()?;
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(protected.trim_end_matches('='))
        .ok()?;
    let header: serde_json::Value = serde_json::from_slice(&header).ok()?;
    let skid = header.get("skid")?.as_str()?;
    let did = skid.split('#').next()?;
    did.starts_with("did:").then(|| did.to_string())
}

/// `atm.unpack(body)`, re-resolving the claimed sender once — fresh — when the
/// first attempt fails, then failing closed on the second (VTI-KEY-134).
///
/// An authcrypt message is decrypted with the sender's key-agreement key from
/// its DID document. A sender that rotated that key since this node cached its
/// document sends messages the cached copy cannot open, and without this every
/// one of them fails until the cache entry ages out. `resolver` must be the
/// resolver `atm` resolves through, or the refresh reaches a different cache.
///
/// Only a sender whose document was in the cache before the first attempt is
/// refreshed, and the refresh is rate-limited per DID
/// ([`FRESH_RESOLVE_MIN_INTERVAL`]). A body naming no sender, an uncached
/// sender, or a sender refreshed moments ago gets the first error unchanged,
/// with no second attempt.
///
/// `unpack` itself fetches a sender's document again, but at most once a minute
/// for one DID, and answers [`ATMError::KeyNotAvailable`] in between: a message
/// at the mediator can wait for that, the request handled here cannot. So only
/// that answer leads to a refresh; after any other, the document was current.
///
/// [`ATMError::KeyNotAvailable`]: affinidi_tdk::messaging::errors::ATMError::KeyNotAvailable
#[cfg(feature = "didcomm")]
pub async fn unpack_refreshing_sender(
    atm: &affinidi_tdk::messaging::ATM,
    resolver: Option<&DIDCacheClient>,
    body: &str,
) -> Result<
    (
        affinidi_tdk::didcomm::Message,
        affinidi_tdk::messaging::messages::compat::UnpackMetadata,
    ),
    affinidi_tdk::messaging::errors::ATMError,
> {
    // Decide before the first attempt: only a sender whose document was
    // already cached can have been failed by a stale copy. One the first
    // attempt resolves was fetched fresh, and retrying it would only double
    // the fetches a junk message naming a new DID costs this node.
    let target = resolver.and_then(|r| refresh_target(r, body).map(|did| (r, did)));
    let first = match atm.unpack(body).await {
        Ok(unpacked) => return Ok(unpacked),
        Err(e @ affinidi_tdk::messaging::errors::ATMError::KeyNotAvailable(_)) => e,
        Err(e) => return Err(e),
    };
    let Some((resolver, sender)) = target else {
        return Err(first);
    };
    if !evict_for_fresh_resolve(resolver, &sender).await {
        return Err(first);
    }
    atm.unpack(body).await
}

/// The sender [`unpack_refreshing_sender`] may refresh if `body` fails to
/// unpack: its claimed `skid` DID, and only while `resolver` holds a cached
/// document for it.
#[cfg(feature = "didcomm")]
fn refresh_target(resolver: &DIDCacheClient, body: &str) -> Option<String> {
    authcrypt_claimed_sender(body).filter(|did| is_cached(resolver, did))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "didcomm")]
    #[test]
    fn the_claimed_sender_is_read_from_the_protected_header() {
        use base64::Engine;
        let header = serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": "did:webvh:abc:example.com#key-1" });
        let protected = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).unwrap());
        let jwe = serde_json::json!({ "protected": protected, "ciphertext": "x" }).to_string();
        assert_eq!(
            authcrypt_claimed_sender(&jwe).as_deref(),
            Some("did:webvh:abc:example.com")
        );
        assert_eq!(authcrypt_claimed_sender("not json"), None);
        let anon = serde_json::json!({ "protected": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{\"alg\":\"ECDH-ES+A256KW\"}") }).to_string();
        assert_eq!(
            authcrypt_claimed_sender(&anon),
            None,
            "anoncrypt names no sender"
        );
    }

    /// A resolver whose cache holds a document under each of `dids` — any
    /// document; the floor only cares that one is there to go stale.
    /// The host those DIDs are fetched from answers.
    async fn resolver_caching(dids: &[&str]) -> DIDCacheClient {
        let host = super::scripted_host::ScriptedHost::default();
        host.serve(Some(placeholder_doc().await));
        let mut resolver = host.client().await;
        for did in dids {
            resolver
                .add_did_document(did, placeholder_doc().await)
                .await;
        }
        resolver
    }

    async fn placeholder_doc() -> affinidi_did_common::Document {
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap()
            .resolve("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
            .await
            .unwrap()
            .doc
    }

    fn unique_did(tag: &str) -> String {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("did:web:{tag}-{}-{n}.example", std::process::id())
    }

    /// The refresh floor: a second forced re-resolution of the same DID inside
    /// the window fetches nothing, so a stream of failing proofs costs at most
    /// one fetch per DID per window.
    #[tokio::test]
    async fn a_forced_refresh_is_rate_limited_per_did() {
        let did = unique_did("refresh-floor");
        let other = unique_did("refresh-floor-other");
        let resolver = resolver_caching(&[&did, &other]).await;
        assert!(
            evict_for_fresh_resolve(&resolver, &did).await,
            "first refresh"
        );
        // Failing again at once.
        assert!(
            !evict_for_fresh_resolve(&resolver, &did).await,
            "a second refresh inside the window is refused"
        );
        assert!(
            evict_for_fresh_resolve(&resolver, &other).await,
            "the floor is per DID"
        );
    }

    /// A DID with no cached document has nothing stale to drop: it is not
    /// fetched and takes no slot in the floor, so a genuine refresh of the same
    /// DID once it is cached still goes through.
    #[tokio::test]
    async fn an_uncached_did_takes_no_refresh_slot() {
        let resolver = resolver_caching(&[]).await;
        let did = unique_did("uncached");
        assert!(!evict_for_fresh_resolve(&resolver, &did).await);
        assert!(!LAST_FRESH_RESOLVE.tracks(&did), "no slot taken");

        let resolver = resolver_caching(&[&did]).await;
        assert!(
            evict_for_fresh_resolve(&resolver, &did).await,
            "cached now, so it refreshes"
        );
    }

    /// An over-long DID is refused before it is hashed or tracked.
    #[tokio::test]
    async fn an_over_long_did_is_not_tracked() {
        let did = format!("did:web:{}.example", "a".repeat(FRESH_RESOLVE_DID_MAX_LEN));
        let resolver = resolver_caching(&[&did]).await;
        assert!(!evict_for_fresh_resolve(&resolver, &did).await);
        assert!(!LAST_FRESH_RESOLVE.tracks(&did));
    }

    /// A cached document for a post-quantum-length DID (an ML-DSA-87 `did:key`
    /// is 3,552 characters) is refreshed like any other; the old 1,000-byte
    /// bound left such a document stale for good.
    #[tokio::test]
    async fn a_post_quantum_length_did_refreshes() {
        let did = unique_did(&"q".repeat(3_600));
        assert!(did.len() > 3_552 && did.len() <= FRESH_RESOLVE_DID_MAX_LEN);
        let resolver = resolver_caching(&[&did]).await;
        assert!(evict_for_fresh_resolve(&resolver, &did).await);
    }

    /// A flood of uncached DIDs cannot fill the floor: none of them enters it,
    /// and a cached, rotated DID still refreshes afterwards.
    #[tokio::test]
    async fn uncached_dids_cannot_exhaust_the_floor() {
        let resolver = resolver_caching(&[]).await;
        for _ in 0..(FRESH_RESOLVE_TRACKED_MAX + 100) {
            let junk = unique_did("junk");
            assert!(!evict_for_fresh_resolve(&resolver, &junk).await);
            assert!(!LAST_FRESH_RESOLVE.tracks(&junk));
        }
        let rotated = unique_did("rotated");
        let resolver = resolver_caching(&[&rotated]).await;
        assert!(evict_for_fresh_resolve(&resolver, &rotated).await);
    }

    /// Even a floor full of live entries admits a new DID: expired entries go
    /// first, then the oldest, and the window for the DIDs it keeps holds.
    #[test]
    fn a_full_floor_never_refuses_a_new_did() {
        let admitted =
            |floor: &RefreshFloor, did, at| matches!(floor.admit(did, at), Slot::Free(_));
        let floor = RefreshFloor::new(3);
        let t0 = Instant::now();
        assert!(admitted(&floor, "did:web:a", t0));
        assert!(admitted(&floor, "did:web:b", t0 + Duration::from_millis(1)));
        assert!(admitted(&floor, "did:web:c", t0 + Duration::from_millis(2)));
        // All live: the oldest ("a") is forgotten and the newcomer admitted.
        let t1 = t0 + Duration::from_millis(3);
        assert!(admitted(&floor, "did:web:d", t1));
        assert!(!floor.tracks("did:web:a"));
        assert!(!admitted(&floor, "did:web:b", t1), "b's window still holds");
        assert!(!admitted(&floor, "did:web:d", t1), "d's window still holds");
        // Once windows pass, expired entries are pruned before anything live.
        let t2 = t0 + FRESH_RESOLVE_MIN_INTERVAL + Duration::from_millis(2);
        assert!(admitted(&floor, "did:web:e", t2));
        assert!(floor.tracks("did:web:d"), "d was live, so it was kept");
        assert!(admitted(&floor, "did:web:b", t2), "b's window has passed");
    }

    /// Before the first unpack attempt, only a sender with a cached document
    /// is chosen for a retry; an uncached `skid` gets none.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn only_a_cached_sender_is_a_retry_target() {
        use base64::Engine;
        let jwe_from = |did: &str| {
            let header =
                serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": format!("{did}#key-1") });
            let protected = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&header).unwrap());
            serde_json::json!({ "protected": protected, "ciphertext": "x" }).to_string()
        };
        let cached = unique_did("cached-sender");
        let fresh = unique_did("fresh-sender");
        let resolver = resolver_caching(&[&cached]).await;
        assert_eq!(
            refresh_target(&resolver, &jwe_from(&cached)).as_deref(),
            Some(cached.as_str())
        );
        assert_eq!(refresh_target(&resolver, &jwe_from(&fresh)), None);
    }
}

/// A DID host under a test's control, for a resolver built over it.
#[cfg(test)]
pub(crate) mod scripted_host {
    use affinidi_did_common::{DID, Document};
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, MethodName};
    use affinidi_did_resolver_traits::{AsyncResolver, Resolution, ResolverError};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    /// Answers every resolution with `document`, or fails while there is none,
    /// and records the DID each was asked for. Answers wait for `gate`.
    #[derive(Clone, Default)]
    pub(crate) struct ScriptedHost {
        pub(crate) gate: Arc<tokio::sync::RwLock<()>>,
        /// How long each answer takes beyond that.
        pub(crate) delay: Arc<Mutex<std::time::Duration>>,
        document: Arc<Mutex<Option<Document>>>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl ScriptedHost {
        /// Serve `document` from now on; `None` is a host that is down.
        pub(crate) fn serve(&self, document: Option<Document>) {
            *self.document.lock().unwrap() = document;
        }

        /// The DIDs asked for since the last call.
        pub(crate) fn asked(&self) -> Vec<String> {
            std::mem::take(&mut self.asked.lock().unwrap())
        }

        /// A resolver that asks this host for every did:web and did:scid.
        pub(crate) async fn client(&self) -> DIDCacheClient {
            let config = DIDCacheConfigBuilder::default()
                .with_max_did_size_in_bytes(crate::resolver::MAX_RESOLVABLE_DID_BYTES)
                .build();
            let mut client = DIDCacheClient::new(config).await.unwrap();
            for method in [MethodName::Web, MethodName::Scid] {
                client.set_resolver(method, Box::new(self.clone()));
            }
            client
        }
    }

    impl AsyncResolver for ScriptedHost {
        fn name(&self) -> &str {
            "scripted-host"
        }

        fn resolve<'a>(
            &'a self,
            did: &'a DID,
        ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
            self.asked.lock().unwrap().push(did.to_string());
            let answer = self
                .document
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| ResolverError::ResolutionFailed("the host is down".into()));
            let delay = *self.delay.lock().unwrap();
            Box::pin(async move {
                let _open = self.gate.read().await;
                tokio::time::sleep(delay).await;
                Some(answer)
            })
        }
    }
}

/// A peer's document that changed, or whose host is down, behind a real cache.
#[cfg(test)]
mod changed_document_tests {
    use super::scripted_host::ScriptedHost;
    use super::*;
    use affinidi_did_common::Document;

    /// A document for `did` listing one method, `#<key>`.
    fn document(did: &str, key: &str) -> Document {
        serde_json::from_value(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#{key}"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            }],
        }))
        .unwrap()
    }

    /// A resolver holding `did`'s first document, fetched as `named`; the host
    /// has moved on to one that lists `#key-2` instead of `#key-1`.
    async fn holding_the_old_document(did: &str, named: &str) -> (DIDCacheClient, ScriptedHost) {
        let host = ScriptedHost::default();
        let client = host.client().await;
        host.serve(Some(document(did, "key-1")));
        client.scid_sources().add_source(named);
        client
            .resolve(if did.starts_with("did:scid:") {
                named
            } else {
                did
            })
            .await
            .unwrap();
        host.serve(Some(document(did, "key-2")));
        host.asked();
        (client, host)
    }

    /// A cached document that lists the method is used as it is; one that does
    /// not is fetched again, once, and replaced (VTI-KEY-134).
    #[tokio::test]
    async fn a_cached_document_missing_the_method_is_fetched_again() {
        let did = "did:web:rotated.example";
        let (client, host) = holding_the_old_document(did, did).await;

        let old = format!("{did}#key-1");
        assert!(
            resolve_for_vm(&client, did, &old).await.unwrap().cache_hit,
            "listed: served from the cache"
        );
        assert!(host.asked().is_empty());

        let new = format!("{did}#key-2");
        let resolved = resolve_for_vm(&client, did, &new).await.unwrap();
        assert!(lists_vm(&resolved.doc, &new), "not served stale");
        let cached = client.resolve(did).await.unwrap();
        assert!(cached.cache_hit && lists_vm(&cached.doc, &new));

        // A made-up key within the window costs no fetch.
        host.asked();
        resolve_for_vm(&client, did, &format!("{did}#made-up"))
            .await
            .unwrap();
        assert!(host.asked().is_empty());
    }

    /// A sender that hangs up does not stop the fetch it caused, which would
    /// keep the new key out for the rest of the window; and whoever needs the
    /// new key while the fetch runs waits for it.
    #[tokio::test]
    async fn a_sender_that_hangs_up_does_not_keep_a_new_key_out() {
        let did = "did:web:hung-up.example";
        let (client, host) = holding_the_old_document(did, did).await;
        let slow = host.gate.write().await;
        let made_up = format!("{did}#made-up");
        let hung_up = resolve_for_vm(&client, did, &made_up);
        tokio::time::timeout(Duration::from_millis(50), hung_up)
            .await
            .expect_err("the host has not answered");
        assert_eq!(host.asked(), [did]);

        let new = format!("{did}#key-2");
        let (resolved, ()) = tokio::join!(resolve_for_vm(&client, did, &new), async {
            tokio::task::yield_now().await;
            drop(slow);
        });
        assert!(lists_vm(&resolved.unwrap().doc, &new));
        assert!(host.asked().is_empty(), "one fetch for both");
    }

    /// With no source known, a `did:scid` is not fetched from the one a proof
    /// names, and takes no slot in the floor.
    #[tokio::test]
    async fn a_did_scid_with_no_known_source_is_not_fetched() {
        let did = "did:scid:vh:1:QmNoSource";
        let host = ScriptedHost::default();
        let mut client = host.client().await;
        client.add_did_document(did, document(did, "key-1")).await;
        host.serve(Some(document(did, "key-2")));

        let named = format!("{did}?src=elsewhere.example");
        let resolved = resolve_for_vm(&client, &named, &format!("{named}#key-2"))
            .await
            .unwrap();
        assert!(resolved.cache_hit);
        assert!(host.asked().is_empty());
        assert!(!LAST_FRESH_RESOLVE.tracks(did));
    }

    /// A check that must not rest on a stale copy drops it when the current
    /// one cannot be fetched, also when the refresh that failed was somebody
    /// else's, and keeps one that was just fetched.
    #[tokio::test]
    async fn a_document_that_must_be_current_is_dropped_when_it_cannot_be() {
        let did = "did:web:must-be-current.example";
        let (client, _host) = holding_the_old_document(did, did).await;
        assert!(refresh_or_drop(&client, did).await);
        assert!(!refresh_or_drop(&client, did).await, "fetched just now");
        assert!(client.resolve(did).await.unwrap().cache_hit);

        for (did, provoked) in [
            ("did:web:must-be-current-down.example", false),
            ("did:web:must-be-current-provoked.example", true),
        ] {
            let (client, host) = holding_the_old_document(did, did).await;
            host.serve(None);
            if provoked {
                let failed = refresh_cached(&client, did).await;
                assert!(matches!(failed, Refreshed::Failed(_)), "{failed:?}");
            }
            assert!(refresh_or_drop(&client, did).await);
            assert!(client.resolve(did).await.is_err(), "{did}: nothing stale");
        }
    }

    /// A `did:scid` is one identity however it is named (VTI-KEY-160), so its
    /// new key is found whether the proof names it bare or with `?src=`.
    #[tokio::test]
    async fn a_did_scid_named_with_its_source_follows_a_key_change() {
        for (i, named_with) in ["", "?src=home.example/vta"].into_iter().enumerate() {
            let did = format!("did:scid:vh:1:QmFollows{i}");
            let home = format!("{did}?src=home.example/vta");
            let (client, _host) = holding_the_old_document(&did, &home).await;

            let named = format!("{did}{named_with}");
            let vm = format!("{named}#key-2");
            let resolved = resolve_for_vm(&client, &named, &vm).await.unwrap();
            assert!(lists_vm(&resolved.doc, &vm), "{named}: the new key is seen");
        }
    }

    /// The refresh asks where the cached document is known to come from, never
    /// where the proof says: its `?src=` is the sender's own choice.
    #[tokio::test]
    async fn a_refresh_never_asks_the_source_a_proof_names() {
        let did = "did:scid:vh:1:QmKnownSource";
        let (client, host) =
            holding_the_old_document(did, &format!("{did}?src=home.example/vta")).await;

        let named = format!("{did}?src=elsewhere.example");
        let vm = format!("{named}#key-2");
        let resolved = resolve_for_vm(&client, &named, &vm).await.unwrap();
        assert!(lists_vm(&resolved.doc, &vm));
        assert_eq!(host.asked(), [did], "one fetch, from the known source");
    }

    /// Anyone can name a key a document does not list. While its host is down
    /// that must not take the document away from everybody else.
    #[tokio::test]
    async fn a_refresh_that_fails_leaves_the_cached_document() {
        for did in ["did:web:host-down.example", "did:scid:vh:1:QmHostDown"] {
            let (client, host) =
                holding_the_old_document(did, &format!("{did}?src=home.example/vta")).await;
            host.serve(None);

            resolve_for_vm(&client, did, &format!("{did}#made-up"))
                .await
                .expect_err("the host could not be asked");
            let cached = client.resolve(did).await.expect("still held");
            assert!(cached.cache_hit);
            assert!(lists_vm(&cached.doc, &format!("{did}#key-1")));
        }
    }

    /// While too many refreshes are running, a key the cached document does not
    /// list is not known to be missing. One it lists is found as ever, and the
    /// next check after that asks the host.
    #[tokio::test]
    async fn a_key_is_not_missing_while_too_many_refreshes_run() {
        static ONE: Semaphore = Semaphore::const_new(1);
        let did = "did:web:host-not-asked.example";
        let (client, host) = holding_the_old_document(did, did).await;
        let (old, new) = (format!("{did}#key-1"), format!("{did}#key-2"));

        let running = ONE.try_acquire().unwrap();
        resolve_for_vm_within(&ONE, &client, did, &new)
            .await
            .expect_err("the host was not asked");
        let held = resolve_for_vm_within(&ONE, &client, did, &old).await;
        assert!(held.expect("still held").cache_hit);
        assert!(host.asked().is_empty());

        drop(running);
        let resolved = resolve_for_vm_within(&ONE, &client, did, &new).await;
        assert!(lists_vm(&resolved.expect("asked").doc, &new));
    }

    /// A check waits [`FRESH_RESOLVE_WAIT`] for the answer, and the document
    /// stays. Later ones wait as long for the same fetch, until its own time is
    /// over; the one after that starts a new fetch.
    #[tokio::test(start_paused = true)]
    async fn a_refresh_is_waited_for_so_long() {
        let did = "did:web:host-pending.example";
        let (client, host) = holding_the_old_document(did, did).await;
        let pending = host.gate.write().await;

        let new = format!("{did}#key-2");
        let started = Instant::now();
        while started.elapsed() < FRESH_RESOLVE_TIME {
            let asked = Instant::now();
            resolve_for_vm(&client, did, &new)
                .await
                .expect_err("the host did not answer");
            let waited = asked.elapsed();
            assert!(waited < FRESH_RESOLVE_WAIT + Duration::from_secs(1));
            assert!(client.resolve(did).await.expect("still held").cache_hit);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(host.asked().len(), 1, "one fetch for all of them");

        drop(pending);
        let next = resolve_for_vm(&client, did, &new).await;
        assert!(lists_vm(&next.expect("the host answers").doc, &new));
        assert_eq!(host.asked().len(), 1);
    }

    /// A host slower than [`FRESH_RESOLVE_WAIT`] whose party has just changed
    /// its key: the first message is refused, the same one sent again at once
    /// is not.
    #[tokio::test(start_paused = true)]
    async fn a_message_sent_again_finds_a_slow_hosts_new_key() {
        let did = "did:web:host-slow.example";
        let (client, host) = holding_the_old_document(did, did).await;
        *host.delay.lock().unwrap() = Duration::from_secs(8);
        let new = format!("{did}#key-2");
        resolve_for_vm(&client, did, &new)
            .await
            .expect_err("not in time");
        let again = resolve_for_vm(&client, did, &new).await;
        assert!(lists_vm(&again.expect("sent again").doc, &new));
        assert_eq!(host.asked().len(), 1, "the fetch was shared");
    }

    /// A fetch that began before the party published its new key brings the
    /// document without it. The message after that causes a new fetch.
    #[tokio::test(start_paused = true)]
    async fn a_fetch_older_than_the_new_key_is_not_the_last_word() {
        let did = "did:web:host-publishing.example";
        let (client, host) = holding_the_old_document(did, did).await;
        *host.delay.lock().unwrap() = Duration::from_secs(8);
        let newest = format!("{did}#key-3");
        resolve_for_vm(&client, did, &newest)
            .await
            .expect_err("not in time");
        host.serve(Some(document(did, "key-3")));
        *host.delay.lock().unwrap() = Duration::ZERO;

        let shared = resolve_for_vm(&client, did, &newest).await;
        assert!(!lists_vm(&shared.expect("fetched").doc, &newest));
        let next = resolve_for_vm(&client, did, &newest).await;
        assert!(lists_vm(&next.expect("fetched").doc, &newest));
        assert_eq!(host.asked().len(), 2);
    }

    /// One party's DID document as its host serves it now, and how often it was
    /// read.
    #[cfg(feature = "didcomm")]
    #[derive(Clone, Default)]
    struct Hosted {
        docs: std::sync::Arc<Mutex<HashMap<String, serde_json::Value>>>,
        reads: std::sync::Arc<Mutex<HashMap<String, usize>>>,
    }

    #[cfg(feature = "didcomm")]
    impl affinidi_did_resolver_cache_sdk::Resolver for Hosted {
        fn name(&self) -> &str {
            "hosted"
        }
        fn resolve(
            &self,
            did: &affinidi_did_common::DID,
        ) -> affinidi_did_resolver_cache_sdk::Resolution {
            let did = did.to_string();
            *self.reads.lock().unwrap().entry(did.clone()).or_default() += 1;
            let doc = self.docs.lock().unwrap().get(&did).cloned()?;
            Some(Ok(serde_json::from_value(doc).unwrap()))
        }
    }

    #[cfg(feature = "didcomm")]
    impl Hosted {
        /// Publish a new key-agreement key for `did`; the secret goes to `atm`.
        async fn rotate(&self, did: &str, key: &str, atm: &affinidi_tdk::messaging::ATM) {
            use affinidi_tdk::secrets_resolver::{SecretsResolver as _, secrets::Secret};
            let id = format!("{did}#{key}");
            let secret = Secret::generate_x25519(Some(&id), None).unwrap();
            let doc = serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": id, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": secret.get_public_keymultibase().unwrap(),
                }],
                "keyAgreement": [id],
            });
            self.docs.lock().unwrap().insert(did.to_string(), doc);
            atm.get_tdk().secrets_resolver().insert(secret).await;
        }

        fn reads(&self, did: &str) -> usize {
            self.reads.lock().unwrap().get(did).copied().unwrap_or(0)
        }

        async fn node(&self) -> (DIDCacheClient, affinidi_tdk::messaging::ATM) {
            use affinidi_did_resolver_cache_sdk::{MethodName, config::DIDCacheConfigBuilder};
            use affinidi_tdk::common::{TDKSharedState, config::TDKConfig};
            let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap();
            resolver.set_resolver(MethodName::Webvh, Box::new(self.clone()));
            let config = TDKConfig::builder()
                .with_load_environment(false)
                .with_did_resolver(resolver.clone())
                .build()
                .unwrap();
            let atm = affinidi_tdk::messaging::ATM::new(
                affinidi_tdk::messaging::config::ATMConfig::builder()
                    .build()
                    .unwrap(),
                std::sync::Arc::new(TDKSharedState::new(config).await.unwrap()),
            )
            .await
            .unwrap();
            (resolver, atm)
        }
    }

    /// `body` with a tag that does not check out.
    #[cfg(feature = "didcomm")]
    fn spoilt(body: &str) -> String {
        let mut jwe: serde_json::Value = serde_json::from_str(body).unwrap();
        let tag: String = jwe["tag"].as_str().unwrap().chars().rev().collect();
        jwe["tag"] = tag.into();
        jwe.to_string()
    }

    /// A sender that rotates twice within a minute is read both times, though
    /// `unpack` alone fetches its document only once; and a message that is
    /// simply bad costs one fetch, not two.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_second_rotation_is_followed_and_a_bad_message_fetches_once() {
        use affinidi_tdk::messaging::errors::ATMError;
        let hosted = Hosted::default();
        let (_, sender) = hosted.node().await;
        let (resolver, node) = hosted.node().await;
        let (from, other, to) = (
            "did:webvh:QmRotates:sender.test",
            "did:webvh:QmSteady:sender.test",
            "did:webvh:QmNode:node.test",
        );
        hosted.rotate(to, "k", &node).await;
        let pack = async |from: &str| {
            sender.get_tdk().did_resolver().remove(from).await;
            let message =
                affinidi_tdk::didcomm::Message::build("m", "example/v1", serde_json::json!({}))
                    .from(from.to_string())
                    .to(to.to_string())
                    .finalize();
            let packed = sender.pack_encrypted(&message, to, Some(from), None).await;
            packed.unwrap().0
        };

        for key in ["k0", "k1"] {
            hosted.rotate(from, key, &sender).await;
            let body = pack(from).await;
            node.unpack(&body).await.expect(key);
        }
        hosted.rotate(from, "k2", &sender).await;
        let body = pack(from).await;
        assert!(matches!(
            node.unpack(&body).await,
            Err(ATMError::KeyNotAvailable(_))
        ));
        unpack_refreshing_sender(&node, Some(&resolver), &body)
            .await
            .expect("the second rotation is followed");

        hosted.rotate(other, "k0", &sender).await;
        let body = pack(other).await;
        node.unpack(&body).await.unwrap();
        let before = hosted.reads(other);
        unpack_refreshing_sender(&node, Some(&resolver), &spoilt(&body))
            .await
            .expect_err("a bad message");
        assert_eq!(hosted.reads(other) - before, 1);
    }
}
