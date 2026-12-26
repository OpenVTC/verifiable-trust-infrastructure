//! Per-member publish rate limiting, keyed on a hashed DID.
//!
//! The per-IP governor in front of the unauthenticated routes cannot do this
//! job. It runs before any proof is verified, so it does not know who is
//! calling, and an address is a poor stand-in for a member: one member moving
//! between addresses evades it, while a community behind one NAT is throttled
//! as though it were a single caller.
//!
//! This runs *after* the document's proof is verified, where the caller is
//! known. The two are different controls and both are wanted — the governor
//! bounds how much signature verification an anonymous caller can force, and
//! this bounds what an admitted member can do to the community's graph.
//!
//! ## Why the key is hashed
//!
//! A counter keyed on raw DIDs is a live register of who is active in this
//! community, readable by anything that can see the process. Keying on an HMAC
//! of the DID counts the same member without being that register — the same
//! discipline `vti_common::audit` applies to actors, and for the same reason.
//!
//! ## Why it is in memory
//!
//! A rate limit is about the recent past, and losing it on restart fails open
//! for one window rather than corrupting anything. Persisting it would put a
//! write on the hot path of every publish to defend against an attacker who
//! can already restart the process. The per-IP limiter in front of the same
//! route makes the same trade.
//!
//! The consequence to know: the window is **per process**. Several replicas
//! behind a load balancer each enforce it separately, so the effective limit
//! is the configured one times the replica count. That is a property to size
//! the limit against, not a bug to work around here.

use crate::clock;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tokio::sync::Mutex;

/// How many publications one member may make inside [`WINDOW_SECS`].
///
/// Deliberately generous. This is not a spam filter: it is a bound on what a
/// single admitted member can do to the graph before an operator notices. A
/// member establishing relationships in bulk is doing something ordinary; a
/// member publishing thousands in a minute is not.
pub const MAX_PER_WINDOW: usize = 60;

/// The window [`MAX_PER_WINDOW`] is measured over.
pub const WINDOW_SECS: i64 = 60;

/// The map size below which no sweep runs at all.
const SWEEP_FLOOR: usize = 1024;

/// A sliding window of recent publications, keyed by HMAC of the member's DID.
#[derive(Clone)]
pub struct PublishRateLimiter {
    inner: Arc<Mutex<Windows>>,
    key: Arc<[u8; 32]>,
}

/// The windows, and the size at which the next sweep runs.
///
/// The sweep threshold doubles past what a sweep leaves behind (SEC-4254
/// VTI-B135). A fixed threshold made every call past it scan the whole map
/// under the lock whenever the entries were all still inside the window,
/// which is exactly the state a flood of fresh signer DIDs produces; doubling
/// makes the scan amortised O(1) per call, and memory stays within twice the
/// live window.
#[derive(Default)]
struct Windows {
    hits: HashMap<[u8; 32], Vec<SystemTime>>,
    sweep_at: usize,
    #[cfg(test)]
    sweeps: usize,
}

impl std::ops::Deref for Windows {
    type Target = HashMap<[u8; 32], Vec<SystemTime>>;
    fn deref(&self) -> &Self::Target {
        &self.hits
    }
}

impl std::fmt::Debug for PublishRateLimiter {
    /// Deliberately opaque: the map's keys are member-derived and its shape
    /// leaks how many members are active. Nothing needs to see either.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PublishRateLimiter(..)")
    }
}

impl PublishRateLimiter {
    /// `key` is the HMAC key the DIDs are hashed under. It never leaves this
    /// type, and the limiter is useless without it — two limiters with
    /// different keys count the same member separately, which is why the key
    /// is fixed for the process rather than rotated underneath a live window.
    #[must_use]
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Windows {
                sweep_at: SWEEP_FLOOR,
                ..Windows::default()
            })),
            key: Arc::new(key),
        }
    }

    fn hash(&self, did: &str) -> [u8; 32] {
        let mut mac =
            <Hmac<Sha256>>::new_from_slice(&*self.key).expect("HMAC accepts any key size");
        mac.update(did.as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// Record a publication by `did` if it is within the window's allowance.
    ///
    /// Returns `Err(retry_after_secs)` when the member has already used their
    /// allowance: the whole seconds until the oldest counted publication
    /// leaves the window, never less than 1. In that case nothing is recorded
    /// — a refused request must not extend the window it was refused by, or a
    /// member at the limit could be held there indefinitely by their own
    /// retries.
    pub async fn check_and_record(&self, did: &str, now: SystemTime) -> Result<(), u64> {
        let cutoff = now - clock::seconds(WINDOW_SECS);
        let k = self.hash(did);
        let mut windows = self.inner.lock().await;

        let hits = windows.hits.entry(k).or_default();
        hits.retain(|t| *t > cutoff);
        if hits.len() >= MAX_PER_WINDOW {
            return Err(retry_after_secs(hits, now));
        }
        hits.push(now);

        // Drop members whose window has emptied, so an idle community does not
        // hold one entry per member who has ever published.
        if windows.hits.len() > windows.sweep_at {
            windows
                .hits
                .retain(|_, hits| hits.iter().any(|t| *t > cutoff));
            windows.sweep_at = (windows.hits.len() * 2).max(SWEEP_FLOOR);
            #[cfg(test)]
            {
                windows.sweeps += 1;
            }
        }
        Ok(())
    }
}

/// Seconds until the oldest hit leaves the window, rounded up, at least 1.
///
/// A hit at `t` stops counting once `now >= t + WINDOW_SECS`; rounding down
/// would name a moment at which the retry is still refused.
fn retry_after_secs(hits: &[SystemTime], now: SystemTime) -> u64 {
    let Some(oldest) = hits.iter().min() else {
        return 1;
    };
    let wait_ms = clock::millis_between(*oldest + clock::seconds(WINDOW_SECS), now);
    let secs = u64::try_from(wait_ms).unwrap_or(0).div_ceil(1000);
    secs.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn limiter() -> PublishRateLimiter {
        PublishRateLimiter::new([7u8; 32])
    }

    #[tokio::test]
    async fn allows_up_to_the_limit_then_refuses() {
        let l = limiter();
        let now = SystemTime::now();
        for i in 0..MAX_PER_WINDOW {
            assert!(
                l.check_and_record("did:key:zA", now).await.is_ok(),
                "call {i}"
            );
        }
        assert!(l.check_and_record("did:key:zA", now).await.is_err());
    }

    /// Members are counted separately, which is the whole point of keying on
    /// the DID rather than the address they arrived from.
    #[tokio::test]
    async fn one_member_at_the_limit_does_not_block_another() {
        let l = limiter();
        let now = SystemTime::now();
        for _ in 0..MAX_PER_WINDOW {
            let _ = l.check_and_record("did:key:zA", now).await;
        }
        assert!(l.check_and_record("did:key:zA", now).await.is_err());
        assert!(l.check_and_record("did:key:zB", now).await.is_ok());
    }

    #[tokio::test]
    async fn the_window_slides() {
        let l = limiter();
        let start = SystemTime::now();
        for _ in 0..MAX_PER_WINDOW {
            let _ = l.check_and_record("did:key:zA", start).await;
        }
        assert!(l.check_and_record("did:key:zA", start).await.is_err());
        let later = start + clock::seconds(WINDOW_SECS + 1);
        assert!(l.check_and_record("did:key:zA", later).await.is_ok());
    }

    /// A refused call must not extend the window, or a member who keeps
    /// retrying holds themselves at the limit for as long as they retry.
    #[tokio::test]
    async fn a_refusal_does_not_extend_the_window() {
        let l = limiter();
        let start = SystemTime::now();
        for _ in 0..MAX_PER_WINDOW {
            let _ = l.check_and_record("did:key:zA", start).await;
        }
        // Retry throughout the window; none of these should be recorded.
        for s in 1..WINDOW_SECS {
            assert!(
                l.check_and_record("did:key:zA", start + clock::seconds(s))
                    .await
                    .is_err()
            );
        }
        // One second past the original burst, the allowance is back.
        let after = start + clock::seconds(WINDOW_SECS + 1);
        assert!(l.check_and_record("did:key:zA", after).await.is_ok());
    }

    /// The refusal says how long to wait: until the oldest counted publication
    /// leaves the window, rounded up so the retry it names is not itself
    /// refused, and never 0.
    #[tokio::test]
    async fn a_refusal_names_when_the_allowance_returns() {
        let l = limiter();
        let start = SystemTime::now();
        for _ in 0..MAX_PER_WINDOW {
            let _ = l.check_and_record("did:key:zA", start).await;
        }
        assert_eq!(
            l.check_and_record("did:key:zA", start).await,
            Err(WINDOW_SECS as u64)
        );
        let mid = start + Duration::from_millis(20_500);
        assert_eq!(
            l.check_and_record("did:key:zA", mid).await,
            Err(WINDOW_SECS as u64 - 20)
        );
        let nearly = start + Duration::from_millis(WINDOW_SECS as u64 * 1000 - 500);
        assert_eq!(l.check_and_record("did:key:zA", nearly).await, Err(1));
        // At the named moment the oldest publication has left the window.
        let at_edge = start + clock::seconds(WINDOW_SECS);
        assert!(l.check_and_record("did:key:zA", at_edge).await.is_ok());
    }

    /// SEC-4254 VTI-B135: a flood of distinct signers whose entries are all
    /// still in the window does not make every call rescan the map — sweeps
    /// stay logarithmic in the map size — and emptied windows are still
    /// dropped once a sweep runs.
    #[tokio::test]
    async fn a_flood_of_distinct_signers_does_not_rescan_on_every_call() {
        let l = limiter();
        let now = SystemTime::now();
        for i in 0..20_000 {
            l.check_and_record(&format!("did:key:z{i}"), now)
                .await
                .unwrap();
        }
        let sweeps = l.inner.lock().await.sweeps;
        assert!(sweeps <= 6, "{sweeps} sweeps for 20000 live signers");

        // Past the window, the next sweep drops them all.
        let later = now + clock::seconds(WINDOW_SECS + 1);
        let mut i = 0;
        while l.inner.lock().await.sweeps == sweeps {
            l.check_and_record(&format!("did:key:zNew{i}"), later)
                .await
                .unwrap();
            i += 1;
        }
        assert!(
            l.inner.lock().await.len() <= i,
            "expired windows were dropped"
        );
    }

    /// The stored key is an HMAC, not the DID. Nothing in the map should be
    /// recoverable to a member without the key.
    #[tokio::test]
    async fn keys_are_hashed_not_stored_plain() {
        let l = limiter();
        let _ = l
            .check_and_record("did:key:zAlice", SystemTime::now())
            .await;
        let map = l.inner.lock().await;
        let k = map.keys().next().expect("one entry");
        assert_ne!(&k[..], b"did:key:zAlice".as_slice());
        assert_eq!(k.len(), 32);
    }
}
