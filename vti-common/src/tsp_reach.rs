//! Learn-from-inbound transport reachability.
//!
//! A `did:key` peer — a device, a wallet, an agent — can't advertise a `#tsp`
//! service in a document, and it picks its inbox transport at runtime (the
//! mobile app's DIDComm/TSP toggle), so a node can't discover from the document
//! whether the peer is *currently* reachable over TSP. Instead it **learns from
//! inbound**: TSP `unpack_bytes` yields a cryptographically-proven
//! `sender_vid`, and DIDComm authcrypt a proven sender, so any frame a peer
//! sends is proof that DID was, at that moment, speaking that transport. A
//! node's inbound dispatchers record that here; its push paths
//! (`crate::trust_task_push`, and the VTA's device push) read it. Shared by the
//! VTA and the VTC.
//!
//! # Two readings
//!
//! - **Fresh** ([`TspReachability::fresh`]): the DID sent a TSP frame within
//!   [`TSP_REACH_TTL`]. Every push prefers TSP for it. The window is short on
//!   purpose: a TSP frame sent to a DID no longer listening on TSP is accepted
//!   by the mediator but never unpacked by the device — a silent miss with no
//!   error to fall back on — so a device that toggled back to DIDComm must
//!   decay to the DIDComm path quickly, and a live device re-announces well
//!   within it.
//! - **Last seen** ([`TspReachability::last_seen`]): which transport the DID
//!   last spoke, within [`SIGHTING_HORIZON`]. Only a push that repeats until
//!   answered (an HCP revocation notice to an agent) plans by it, because its
//!   short rounds recover from a stale guess within minutes; a plain push — a
//!   consent request to a phone — keeps planning by freshness alone.
//!
//! # Persistence
//!
//! Sightings survive a restart: [`TspReachability::persist`] writes the
//! changed ones to the node's push-records keyspace (encrypted at rest, runtime
//! delivery state, not backed up) and [`TspReachability::restore`] reads them
//! back at startup. Only the *last-seen* reading is restored: freshness is
//! never inferred from a stored sighting, so a restart still falls back to
//! DIDComm for plain pushes until the device re-announces.
//!
//! The map is bounded ([`MAX_SIGHTINGS`]): every entry needs a frame with a
//! proven sender, but a `did:key` costs nothing to mint, so the oldest are
//! evicted rather than letting any sender grow it without limit.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// How long a DID stays "TSP-reachable" after its last inbound TSP frame.
/// Short on purpose (see the module note): the device re-announces on every
/// inbox (re)connect, so a live device stays fresh, while a device that toggled
/// back to DIDComm decays to the DIDComm path within this window.
const TSP_REACH_TTL: Duration = Duration::from_secs(300);

/// How long a sighting is remembered for [`TspReachability::last_seen`].
pub const SIGHTING_HORIZON: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The most sightings kept; past it the oldest are evicted.
pub const MAX_SIGHTINGS: usize = 10_000;

/// The key prefix sightings are stored under, beside the push records.
const SIGHTING_PREFIX: &str = "reach:";

/// A sighting's stored key: the prefix and a digest of the DID. Keys are not
/// encrypted at rest (prefix scans need them in the clear), so the DID itself
/// rides only in the encrypted value.
fn stored_key(did: &str) -> String {
    use sha2::Digest as _;
    format!(
        "{SIGHTING_PREFIX}{}",
        hex::encode(sha2::Sha256::digest(did.as_bytes()))
    )
}

/// A sighting as stored: the DID with its times.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredSighting {
    did: String,
    #[serde(flatten)]
    sighting: Sighting,
}

/// The transport a peer was last seen sending on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeenOn {
    /// A TSP frame, its sender proven by TSP unpack.
    Tsp,
    /// A DIDComm message, its sender proven by authcrypt.
    Didcomm,
}

/// When a DID was last seen on each transport, epoch milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sighting {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tsp_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    didcomm_ms: Option<u64>,
}

impl Sighting {
    fn latest_ms(&self) -> u64 {
        self.tsp_ms.max(self.didcomm_ms).unwrap_or(0)
    }
}

#[derive(Default)]
struct Inner {
    seen: HashMap<String, Sighting>,
    /// Changed since the last [`TspReachability::persist`].
    dirty: HashSet<String>,
    /// Evicted or expired since the last persist: their stored rows go too.
    gone: HashSet<String>,
    /// Recipients of a push whose TSP attempt is handed off and still
    /// unsettled: a TSP frame from one wakes the push sweep
    /// ([`TspReachability::watched_seen`]). Bounded at [`MAX_SIGHTINGS`].
    watched: HashSet<String>,
}

/// What this node has learned about which transport each peer speaks.
pub struct TspReachability {
    inner: RwLock<Inner>,
    ttl: Duration,
    /// Woken by a TSP frame from a watched recipient.
    wake: tokio::sync::Notify,
}

impl Default for TspReachability {
    fn default() -> Self {
        Self::new()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl TspReachability {
    /// Production constructor — the standard [`TSP_REACH_TTL`] window.
    pub fn new() -> Self {
        Self::with_ttl(TSP_REACH_TTL)
    }

    /// Construct with an explicit TTL. Used by tests to exercise expiry without
    /// waiting out the production window.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
            ttl,
            wake: tokio::sync::Notify::new(),
        }
    }

    /// Note that `did` just sent us a TSP frame — it is reachable over TSP now.
    /// Called with the **proven** `sender_vid` from TSP unpack, so it can't be
    /// spoofed into marking someone else reachable.
    pub fn record(&self, did: &str) {
        self.note(did, SeenOn::Tsp, now_ms());
        let watched = self
            .inner
            .read()
            .is_ok_and(|inner| inner.watched.contains(did));
        if watched {
            self.wake.notify_one();
        }
    }

    /// Watch `did`, the recipient of a TSP attempt just handed off: its next
    /// TSP frame wakes [`Self::watched_seen`]. Ignored once [`MAX_SIGHTINGS`]
    /// are watched.
    pub fn watch(&self, did: &str) {
        if let Ok(mut inner) = self.inner.write()
            && inner.watched.len() < MAX_SIGHTINGS
        {
            inner.watched.insert(did.to_string());
        }
    }

    /// Replace the watched recipients with `dids` (the push sweep's own
    /// count of unsettled TSP attempts), truncated to [`MAX_SIGHTINGS`].
    pub fn set_watched(&self, dids: HashSet<String>) {
        if let Ok(mut inner) = self.inner.write() {
            inner.watched = dids.into_iter().take(MAX_SIGHTINGS).collect();
        }
    }

    /// Whether `did` is watched.
    pub fn is_watched(&self, did: &str) -> bool {
        self.inner
            .read()
            .is_ok_and(|inner| inner.watched.contains(did))
    }

    /// Resolves when a watched recipient sends a TSP frame (one wake for any
    /// number of frames since the last). The push sweep loop waits on it
    /// beside its timer, so a recipient back on TSP is answered at once.
    pub async fn watched_seen(&self) {
        self.wake.notified().await;
    }

    /// Note that `did` just sent us a DIDComm message. Called with the sender
    /// authcrypt **proved**, never a claimed `from`.
    pub fn record_didcomm(&self, did: &str) {
        self.note(did, SeenOn::Didcomm, now_ms());
    }

    fn note(&self, did: &str, on: SeenOn, at_ms: u64) {
        let Ok(mut inner) = self.inner.write() else {
            return;
        };
        let entry = inner.seen.entry(did.to_string()).or_default();
        match on {
            SeenOn::Tsp => entry.tsp_ms = Some(at_ms),
            SeenOn::Didcomm => entry.didcomm_ms = Some(at_ms),
        }
        inner.dirty.insert(did.to_string());
        inner.gone.remove(did);
        if inner.seen.len() > MAX_SIGHTINGS {
            evict_oldest(&mut inner);
        }
    }

    fn sighting(&self, did: &str) -> Option<Sighting> {
        self.inner.read().ok()?.seen.get(did).copied()
    }

    /// Whether `did` sent a TSP frame within the TTL — i.e. push should prefer
    /// TSP for it. A poisoned lock or a missing/stale entry both read as "not
    /// fresh", so the caller safely falls back to DIDComm.
    pub fn fresh(&self, did: &str) -> bool {
        self.sighting(did)
            .and_then(|s| s.tsp_ms)
            .is_some_and(|t| now_ms().saturating_sub(t) < self.ttl.as_millis() as u64)
    }

    /// The transport `did` was last seen sending on, within
    /// [`SIGHTING_HORIZON`]: the more recent of its TSP and DIDComm sightings.
    pub fn last_seen(&self, did: &str) -> Option<SeenOn> {
        let s = self.sighting(did)?;
        let horizon = SIGHTING_HORIZON.as_millis() as u64;
        let now = now_ms();
        let within = |t: Option<u64>| t.filter(|t| now.saturating_sub(*t) < horizon);
        match (within(s.tsp_ms), within(s.didcomm_ms)) {
            (Some(t), Some(d)) if t >= d => Some(SeenOn::Tsp),
            (Some(_), Some(_)) => Some(SeenOn::Didcomm),
            (Some(_), None) => Some(SeenOn::Tsp),
            (None, Some(_)) => Some(SeenOn::Didcomm),
            (None, None) => None,
        }
    }

    /// When `did` was last seen on each transport within
    /// [`SIGHTING_HORIZON`], epoch milliseconds, most recent first: one entry
    /// per transport it was seen on. For a report of where a peer can be
    /// reached (`hcp/management-client/get`'s `reachable`), never for planning.
    pub fn sightings(&self, did: &str) -> Vec<(SeenOn, u64)> {
        let Some(s) = self.sighting(did) else {
            return Vec::new();
        };
        let horizon = SIGHTING_HORIZON.as_millis() as u64;
        let now = now_ms();
        let mut seen: Vec<(SeenOn, u64)> =
            [(SeenOn::Tsp, s.tsp_ms), (SeenOn::Didcomm, s.didcomm_ms)]
                .into_iter()
                .filter_map(|(on, t)| {
                    t.filter(|t| now.saturating_sub(*t) < horizon)
                        .map(|t| (on, t))
                })
                .collect();
        seen.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
        seen
    }

    /// Whether `did` has spoken TSP at all within [`SIGHTING_HORIZON`].
    pub fn ever_tsp(&self, did: &str) -> bool {
        self.sighting(did)
            .and_then(|s| s.tsp_ms)
            .is_some_and(|t| now_ms().saturating_sub(t) < SIGHTING_HORIZON.as_millis() as u64)
    }

    /// Whether `did` sent a TSP frame after `after_ms` (epoch milliseconds):
    /// proof, newer than an attempt queued then, that it is listening on TSP.
    pub fn tsp_seen_after(&self, did: &str, after_ms: u64) -> bool {
        self.sighting(did)
            .and_then(|s| s.tsp_ms)
            .is_some_and(|t| t > after_ms)
    }

    /// Read the stored sightings into memory, dropping any past
    /// [`SIGHTING_HORIZON`]. A sighting recorded since startup wins over the
    /// stored one. Call once at startup with the push-records keyspace.
    pub async fn restore(&self, ks: &KeyspaceHandle) -> Result<usize, AppError> {
        let horizon = SIGHTING_HORIZON.as_millis() as u64;
        let now = now_ms();
        let mut loaded = Vec::new();
        for (_, bytes) in ks
            .prefix_iter_raw(SIGHTING_PREFIX.as_bytes().to_vec())
            .await?
        {
            let Ok(stored) = serde_json::from_slice::<StoredSighting>(&bytes) else {
                continue;
            };
            if now.saturating_sub(stored.sighting.latest_ms()) < horizon {
                loaded.push((stored.did, stored.sighting));
            } else if let Ok(mut inner) = self.inner.write() {
                inner.gone.insert(stored.did);
            }
        }
        let Ok(mut inner) = self.inner.write() else {
            return Ok(0);
        };
        let mut restored = 0;
        for (did, stored) in loaded {
            let entry = inner.seen.entry(did).or_default();
            entry.tsp_ms = entry.tsp_ms.max(stored.tsp_ms);
            entry.didcomm_ms = entry.didcomm_ms.max(stored.didcomm_ms);
            restored += 1;
        }
        if inner.seen.len() > MAX_SIGHTINGS {
            evict_oldest(&mut inner);
        }
        Ok(restored)
    }

    /// Write the sightings changed since the last call, and remove the rows of
    /// those evicted or past [`SIGHTING_HORIZON`]. The push sweep calls it, so
    /// one writer, at most once a pass, however often peers send.
    pub async fn persist(&self, ks: &KeyspaceHandle) -> Result<(), AppError> {
        let horizon = SIGHTING_HORIZON.as_millis() as u64;
        let now = now_ms();
        let (write, gone) = {
            let Ok(mut inner) = self.inner.write() else {
                return Ok(());
            };
            let expired: Vec<String> = inner
                .seen
                .iter()
                .filter(|(_, s)| now.saturating_sub(s.latest_ms()) >= horizon)
                .map(|(did, _)| did.clone())
                .collect();
            for did in expired {
                inner.seen.remove(&did);
                inner.dirty.remove(&did);
                inner.gone.insert(did);
            }
            let dirty = std::mem::take(&mut inner.dirty);
            let write: Vec<(String, Sighting)> = dirty
                .into_iter()
                .filter_map(|did| inner.seen.get(&did).map(|s| (did, *s)))
                .collect();
            (write, std::mem::take(&mut inner.gone))
        };
        // The lock is not held across the store's awaits (R1.3).
        for (did, s) in &write {
            let stored = StoredSighting {
                did: did.clone(),
                sighting: *s,
            };
            if let Err(e) = ks.insert(stored_key(did), &stored).await {
                // Written again on the next pass.
                if let Ok(mut inner) = self.inner.write() {
                    inner.dirty.insert(did.clone());
                }
                return Err(e);
            }
        }
        for did in gone {
            ks.remove(stored_key(&did)).await?;
        }
        Ok(())
    }

    /// Test hook: a sighting at an explicit time.
    #[cfg(test)]
    pub(crate) fn note_at(&self, did: &str, on: SeenOn, at_ms: u64) {
        self.note(did, on, at_ms);
    }
}

/// Drop the oldest tenth of the map, so eviction runs once per many inserts
/// rather than on every one past the bound.
fn evict_oldest(inner: &mut Inner) {
    let excess = inner.seen.len().saturating_sub(MAX_SIGHTINGS) + MAX_SIGHTINGS / 10;
    let mut by_age: Vec<(u64, String)> = inner
        .seen
        .iter()
        .map(|(did, s)| (s.latest_ms(), did.clone()))
        .collect();
    by_age.sort_unstable();
    for (_, did) in by_age.into_iter().take(excess) {
        inner.seen.remove(&did);
        inner.dirty.remove(&did);
        inner.gone.insert(did);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sightings_list_each_transport_most_recent_first() {
        let r = TspReachability::new();
        assert!(r.sightings("did:key:zDevice").is_empty());
        r.note("did:key:zDevice", SeenOn::Tsp, now_ms() - 5_000);
        r.note("did:key:zDevice", SeenOn::Didcomm, now_ms() - 1_000);
        let seen = r.sightings("did:key:zDevice");
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].0, SeenOn::Didcomm);
        assert_eq!(seen[1].0, SeenOn::Tsp);
        assert!(seen[0].1 > seen[1].1);
        // A sighting past the horizon is not reported.
        let old = now_ms() - SIGHTING_HORIZON.as_millis() as u64 - 1;
        r.note("did:key:zOld", SeenOn::Tsp, old);
        assert!(r.sightings("did:key:zOld").is_empty());
    }

    #[test]
    fn records_and_reads_back_fresh() {
        let r = TspReachability::new();
        assert!(!r.fresh("did:key:zDevice"));
        r.record("did:key:zDevice");
        assert!(r.fresh("did:key:zDevice"));
        assert!(!r.fresh("did:key:zOther"));
    }

    #[test]
    fn entry_expires_after_ttl() {
        // Tiny TTL so the record goes stale almost immediately — this is the
        // decay a device toggling back to DIDComm relies on for push to revert.
        let r = TspReachability::with_ttl(Duration::from_millis(20));
        r.record("did:key:zDevice");
        assert!(r.fresh("did:key:zDevice"), "fresh right after record");
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !r.fresh("did:key:zDevice"),
            "must go stale once the TTL elapses so push falls back to DIDComm"
        );
        assert_eq!(
            r.last_seen("did:key:zDevice"),
            Some(SeenOn::Tsp),
            "stale for freshness, still the last transport seen"
        );
    }

    #[test]
    fn record_refreshes_the_window() {
        let r = TspReachability::with_ttl(Duration::from_millis(40));
        r.record("did:key:zDevice");
        std::thread::sleep(Duration::from_millis(25));
        // A re-announce before expiry resets the clock, so the device that keeps
        // announcing stays continuously TSP-reachable.
        r.record("did:key:zDevice");
        std::thread::sleep(Duration::from_millis(25));
        assert!(
            r.fresh("did:key:zDevice"),
            "re-record within the window keeps it fresh past the original expiry"
        );
    }

    #[test]
    fn the_last_transport_seen_is_the_most_recent() {
        let r = TspReachability::new();
        let now = now_ms();
        r.note_at("did:key:zA", SeenOn::Tsp, now - 10_000);
        r.note_at("did:key:zA", SeenOn::Didcomm, now - 5_000);
        assert_eq!(r.last_seen("did:key:zA"), Some(SeenOn::Didcomm));
        assert!(r.ever_tsp("did:key:zA"));
        r.note_at("did:key:zA", SeenOn::Tsp, now);
        assert_eq!(r.last_seen("did:key:zA"), Some(SeenOn::Tsp));
        assert!(r.tsp_seen_after("did:key:zA", now - 1));
        assert!(!r.tsp_seen_after("did:key:zA", now));
        assert_eq!(r.last_seen("did:key:zNobody"), None);
    }

    #[test]
    fn a_sighting_past_the_horizon_is_forgotten() {
        let r = TspReachability::new();
        let old = now_ms() - SIGHTING_HORIZON.as_millis() as u64 - 1;
        r.note_at("did:key:zOld", SeenOn::Tsp, old);
        assert_eq!(r.last_seen("did:key:zOld"), None);
        assert!(!r.ever_tsp("did:key:zOld"));
    }

    #[test]
    fn the_map_is_bounded() {
        let r = TspReachability::new();
        let now = now_ms();
        for i in 0..=MAX_SIGHTINGS {
            r.note_at(
                &format!("did:key:z{i}"),
                SeenOn::Tsp,
                now - 1_000_000 + i as u64,
            );
        }
        let len = r.inner.read().unwrap().seen.len();
        assert!(len <= MAX_SIGHTINGS, "{len}");
        assert_eq!(r.last_seen("did:key:z0"), None, "the oldest is evicted");
        assert_eq!(
            r.last_seen(&format!("did:key:z{MAX_SIGHTINGS}")),
            Some(SeenOn::Tsp),
            "the newest is kept"
        );
    }

    async fn keyspace() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store =
            crate::store::test_fixture::open_with_keyspaces(dir.path(), &["pushes"]).unwrap();
        let ks = store.keyspace("pushes").unwrap();
        (dir, ks)
    }

    /// A restart keeps which transport a peer last spoke, but never its
    /// freshness: a plain push still waits for the device to re-announce.
    #[tokio::test]
    async fn a_sighting_survives_a_restart_but_freshness_does_not() {
        let (_dir, ks) = keyspace().await;
        let before = TspReachability::new();
        before.record("did:key:zAgent");
        before.note_at("did:key:zPhone", SeenOn::Didcomm, now_ms());
        before.persist(&ks).await.unwrap();

        let after = TspReachability::with_ttl(Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(after.restore(&ks).await.unwrap(), 2);
        assert_eq!(after.last_seen("did:key:zAgent"), Some(SeenOn::Tsp));
        assert_eq!(after.last_seen("did:key:zPhone"), Some(SeenOn::Didcomm));
        assert!(!after.fresh("did:key:zAgent"));
    }

    /// An expired sighting's stored row is removed by the next persist.
    #[tokio::test]
    async fn an_expired_sighting_is_removed_from_the_store() {
        let (_dir, ks) = keyspace().await;
        let r = TspReachability::new();
        r.note_at("did:key:zGone", SeenOn::Tsp, now_ms());
        r.persist(&ks).await.unwrap();
        r.note_at(
            "did:key:zGone",
            SeenOn::Tsp,
            now_ms() - SIGHTING_HORIZON.as_millis() as u64 - 1,
        );
        r.persist(&ks).await.unwrap();
        let fresh = TspReachability::new();
        assert_eq!(fresh.restore(&ks).await.unwrap(), 0);
    }
}
