//! The local member list (note §2).
//!
//! It answers `known` (no I/O) and `standing`, and nothing else: `decide`
//! always asks the VTC. A snapshot is replaced only by a complete walk, ages
//! out after `max_age`, and holds the DID and role of each member only.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use super::continuity::continuity_id;
use super::source::Member;

/// What is kept about a member (note §2: nothing else).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedMember {
    /// The role string on the wire.
    pub role: String,
    /// The continuity id the member's join time and slot give (note §5); a
    /// rotation keeps it. Not a secret, but not logged either.
    pub continuity: String,
}

struct Snapshot {
    /// Of the last *complete* refresh.
    loaded_at: Instant,
    /// By DID, normalised with `vta_sdk::did_scid::identity`.
    members: HashMap<String, CachedMember>,
}

/// The snapshot, behind a lock whose every write replaces the whole value.
pub struct MemberCache {
    max_age: Duration,
    snapshot: RwLock<Option<Snapshot>>,
}

impl std::fmt::Debug for MemberCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberCache")
            .field("max_age", &self.max_age)
            .field("members", &self.len())
            .finish()
    }
}

/// The DID with no fragment and no `did:scid` source, the way every lookup is
/// keyed.
pub fn normalise(did: &str) -> String {
    vta_sdk::did_scid::identity(did)
}

/// What the cache knows about a DID at a moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// No snapshot, or one older than `max_age`: the cache cannot say.
    Stale,
    /// A fresh snapshot lists the DID with this role.
    Listed(String),
    /// A fresh snapshot does not list the DID.
    Absent,
}

impl MemberCache {
    /// An empty cache: nothing is known until the first complete refresh.
    pub fn new(max_age: Duration) -> Self {
        Self {
            max_age,
            snapshot: RwLock::new(None),
        }
    }

    /// Replace the snapshot with a complete walk. Members whose DID is empty
    /// are dropped; a DID listed twice keeps its last row. Returns how many
    /// members it holds and how many it listed before (zero at the start).
    pub fn replace(&self, members: &[Member], now: Instant) -> (usize, usize) {
        let map: HashMap<String, CachedMember> = members
            .iter()
            .filter(|m| !m.did.is_empty())
            .map(|m| {
                (
                    normalise(&m.did),
                    CachedMember {
                        role: m.role.clone(),
                        continuity: continuity_id(
                            m.joined_at,
                            m.status_list_index,
                            &normalise(&m.did),
                        ),
                    },
                )
            })
            .collect();
        let after = map.len();
        let mut guard = self.snapshot.write().unwrap_or_else(|p| p.into_inner());
        let before = guard.as_ref().map_or(0, |s| s.members.len());
        *guard = Some(Snapshot {
            loaded_at: now,
            members: map,
        });
        (after, before)
    }

    /// Look a DID up, as of `now`. No I/O.
    pub fn lookup_at(&self, did: &str, now: Instant) -> Lookup {
        let guard = self.snapshot.read().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(s) if now.saturating_duration_since(s.loaded_at) <= self.max_age => s
                .members
                .get(&normalise(did))
                .map_or(Lookup::Absent, |m| Lookup::Listed(m.role.clone())),
            _ => Lookup::Stale,
        }
    }

    /// The continuity id the snapshot holds for `did`, if it lists it.
    pub fn continuity_of(&self, did: &str) -> Option<String> {
        let guard = self.snapshot.read().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()?
            .members
            .get(&normalise(did))
            .map(|m| m.continuity.clone())
    }

    /// [`Self::lookup_at`] now.
    pub fn lookup(&self, did: &str) -> Lookup {
        self.lookup_at(did, Instant::now())
    }

    /// Whether a snapshot exists and is within `max_age` as of `now`.
    pub fn is_fresh_at(&self, now: Instant) -> bool {
        let guard = self.snapshot.read().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .is_some_and(|s| now.saturating_duration_since(s.loaded_at) <= self.max_age)
    }

    /// Members in the snapshot (zero before the first refresh).
    pub fn len(&self) -> usize {
        let guard = self.snapshot.read().unwrap_or_else(|p| p.into_inner());
        guard.as_ref().map_or(0, |s| s.members.len())
    }

    /// Whether the snapshot lists nobody (or does not exist).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// How old the snapshot is as of `now`, or `None` before the first refresh.
    pub fn age_at(&self, now: Instant) -> Option<Duration> {
        let guard = self.snapshot.read().unwrap_or_else(|p| p.into_inner());
        guard
            .as_ref()
            .map(|s| now.saturating_duration_since(s.loaded_at))
    }
}
