//! A short memory of senders found to have standing for a delivery receipt
//! (VTI-TRN-061), so a party whose standing comes from a credential or a
//! relationship — not an access control entry — is not charged to the shared
//! bound of senders without standing on every receipt it asks for.
//!
//! Without it, any sender could keep that bound empty by asking for receipts,
//! and a party with standing of that kind (a community pushing to a member's
//! VTA, which holds the community's membership credential but no entry for
//! it) would get receipts only while the bound had room.
//!
//! Only a positive answer is remembered, for [`TTL`], so a stranger cannot fill
//! it; it holds at most [`CAPACITY`] parties and remembers no more once full
//! until entries lapse. A standing that ends is honoured for at most [`TTL`]
//! after: a receipt is a courtesy, and that is the cost of not reading the
//! credential store for every one.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a found standing is remembered.
pub const TTL: Duration = Duration::from_secs(60);

/// The most parties remembered at once.
pub const CAPACITY: usize = 4096;

/// Parties recently found to have receipt standing.
#[derive(Debug, Default)]
pub struct StandingCache {
    found: Mutex<HashMap<String, Instant>>,
}

impl StandingCache {
    /// An empty memory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `party` was found to have standing within [`TTL`].
    pub fn holds(&self, party: &str) -> bool {
        self.holds_at(party, Instant::now())
    }

    /// Remember that `party` has standing, now.
    pub fn remember(&self, party: &str) {
        self.remember_at(party, Instant::now());
    }

    fn holds_at(&self, party: &str, now: Instant) -> bool {
        let found = self.found.lock().unwrap_or_else(|p| p.into_inner());
        found
            .get(party)
            .is_some_and(|at| now.saturating_duration_since(*at) < TTL)
    }

    fn remember_at(&self, party: &str, now: Instant) {
        let mut found = self.found.lock().unwrap_or_else(|p| p.into_inner());
        if found.len() >= CAPACITY && !found.contains_key(party) {
            found.retain(|_, at| now.saturating_duration_since(*at) < TTL);
            if found.len() >= CAPACITY {
                return;
            }
        }
        found.insert(party.to_string(), now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_found_standing_is_remembered_for_the_ttl_only() {
        let cache = StandingCache::new();
        let t0 = Instant::now();
        assert!(!cache.holds_at("did:key:zA", t0));
        cache.remember_at("did:key:zA", t0);
        assert!(cache.holds_at("did:key:zA", t0 + TTL / 2));
        assert!(!cache.holds_at("did:key:zA", t0 + TTL));
        assert!(!cache.holds_at("did:key:zB", t0));
    }

    #[test]
    fn a_full_memory_makes_room_only_from_lapsed_entries() {
        let cache = StandingCache::new();
        let t0 = Instant::now();
        for i in 0..CAPACITY {
            cache.remember_at(&format!("did:key:z{i}"), t0);
        }
        cache.remember_at("did:key:zNew", t0);
        assert!(!cache.holds_at("did:key:zNew", t0), "full: not remembered");
        cache.remember_at("did:key:zNew", t0 + TTL);
        assert!(
            cache.holds_at("did:key:zNew", t0 + TTL),
            "lapsed entries make room"
        );
    }
}
