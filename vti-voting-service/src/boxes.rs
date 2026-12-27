//! The service's elections, one lock each (#2604).
//!
//! A [`BallotBox`] is a synchronous state machine over every election it holds, and it makes
//! what it accepts durable — an `fsync` — before it answers. Held as one box under one lock,
//! every task of every community queued behind each cast's `fsync`. Here each election is a
//! box of its own under a lock of its own: a cast holds only its election, so casts in
//! different elections are made durable side by side, and nothing in one community waits on
//! another's.
//!
//! What does not change: within one election, a task runs under that election's lock from
//! start to answer, so nothing reads state the journal does not yet hold — an acknowledged
//! cast is on disk, and a head never covers an entry a crash could lose.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use serde_json::Value;
use vti_voting::service::{BallotBox, Failure, Journal, Load, RESTORE_EARLIER_FORMAT};

use crate::journal::{Loaded, Unreadable, dir_name};

/// One election's box.
pub type Shard = Arc<Mutex<BallotBox>>;

pub struct Boxes {
    did: String,
    journal: Arc<dyn Journal>,
    elections: RwLock<HashMap<(String, String), Shard>>,
    /// The elections the journal holds but this service could not rebuild, by
    /// [`dir_name`]: the one name known for an election whose registration does not parse.
    /// Every task naming one is refused, its registration above all, which would otherwise
    /// start a second board in the first one's files.
    unreadable: HashSet<String>,
    /// Serialises registrations, so a community's quota is read and spent by one at a time.
    registering: Mutex<()>,
}

impl std::fmt::Debug for Boxes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Boxes")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

fn unavailable() -> Failure {
    Failure {
        local: "internalError",
        standard: true,
        reason: "ballot box unavailable".into(),
    }
}

/// An election that is held but cannot be served. Never `electionUnknown`: its community would
/// take that as leave to register it again. Retryable, as it is served again once its journal is
/// repaired and the service restarted.
fn unreadable() -> Failure {
    Failure {
        local: "unavailable",
        standard: true,
        reason: "this election's record could not be read when the ballot box started; its \
                 operator has to repair it"
            .into(),
    }
}

impl Boxes {
    /// A service holding nothing, that keeps nothing across a restart.
    #[must_use]
    pub fn new(did: &str) -> Self {
        Self {
            did: did.to_string(),
            journal: Arc::new(vti_voting::service::NoJournal),
            elections: RwLock::new(HashMap::new()),
            unreadable: HashSet::new(),
            registering: Mutex::new(()),
        }
    }

    /// Rebuild every election `loaded` holds, each into a box of its own. One that cannot be
    /// rebuilt is logged and refused to every task, and the others are served.
    ///
    /// # Errors
    /// [`RESTORE_EARLIER_FORMAT`] alone, which is about the journal and not one election: the
    /// operator decides what becomes of it.
    pub fn restore(did: &str, journal: Arc<dyn Journal>, loaded: Loaded) -> Result<Self, Failure> {
        let mut elections = HashMap::new();
        let mut unreadable = HashSet::new();
        for Unreadable { dir, why } in loaded.unreadable {
            tracing::error!(
                journal = dir,
                "an election cannot be read and is not served; the others are: {why}"
            );
            unreadable.insert(dir);
        }
        for r in loaded.elections {
            let Some(stored) = &r.election else {
                continue;
            };
            let key = (
                stored.manifest["community"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                stored.manifest["electionId"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            );
            let bb = match BallotBox::restore(did, Arc::clone(&journal), vec![r]) {
                Ok(bb) => bb,
                Err(f) if f.local == RESTORE_EARLIER_FORMAT => return Err(f),
                Err(f) => {
                    let dir = dir_name(&key.0, &key.1);
                    tracing::error!(
                        journal = dir,
                        "an election cannot be rebuilt and is not served; the others are: {}",
                        f.reason
                    );
                    unreadable.insert(dir);
                    continue;
                }
            };
            for why in bb.uncertifiable() {
                tracing::error!("{why}; its community must cancel it or run it again");
            }
            elections.insert(key, Arc::new(Mutex::new(bb)));
        }
        Ok(Self {
            did: did.to_string(),
            journal,
            elections: RwLock::new(elections),
            unreadable,
            registering: Mutex::new(()),
        })
    }

    /// The box holding `community`'s election `election_id`, if it is registered here.
    #[must_use]
    pub fn get(&self, community: &str, election_id: &str) -> Option<Shard> {
        self.elections
            .read()
            .ok()?
            .get(&(community.to_string(), election_id.to_string()))
            .cloned()
    }

    /// The box for a task naming `community`'s election `election_id`: its own, or — for one
    /// not held here — an empty box, which answers exactly as the one box did for an election
    /// it did not hold (`electionUnknown`, after the payload's own checks).
    ///
    /// # Errors
    /// `unavailable` for an election held here that could not be read.
    pub fn for_task(&self, community: &str, election_id: &str) -> Result<Shard, Failure> {
        self.readable(community, election_id)?;
        Ok(self.get(community, election_id).unwrap_or_else(|| {
            Arc::new(Mutex::new(BallotBox::with_journal(
                &self.did,
                Arc::clone(&self.journal),
            )))
        }))
    }

    /// Refuse an election the journal holds and this service could not rebuild.
    fn readable(&self, community: &str, election_id: &str) -> Result<(), Failure> {
        if self.unreadable.contains(&dir_name(community, election_id)) {
            return Err(unreadable());
        }
        Ok(())
    }

    /// What `community` has here that a registration quota bounds, over all its boxes.
    fn load(&self, community: &str) -> Result<Load, Failure> {
        let shards: Vec<Shard> = self
            .elections
            .read()
            .map_err(|_| unavailable())?
            .iter()
            .filter(|((c, _), _)| c == community)
            .map(|(_, s)| Arc::clone(s))
            .collect();
        let mut n = Load::default();
        for s in shards {
            n += s.lock().map_err(|_| unavailable())?.load(community);
        }
        Ok(n)
    }

    /// `voting/election/register`, under the registration lock: `refused` is asked first with
    /// whether the election is already held and what else the community has here unfinished,
    /// and a new election is held here only once its box accepted it. Blocking: the
    /// registration is journalled.
    ///
    /// # Errors
    /// What `refused` answers, or what the box does.
    pub fn register(
        &self,
        community: &str,
        election_id: &str,
        refused: impl FnOnce(bool, Load) -> Option<Failure>,
        register: impl FnOnce(&mut BallotBox) -> Result<Value, Failure>,
    ) -> Result<Value, Failure> {
        let _registering = self.registering.lock().map_err(|_| unavailable())?;
        let held = self.get(community, election_id);
        let load = match &held {
            Some(_) => Load::default(),
            None => self.load(community)?,
        };
        if let Some(f) = refused(held.is_some(), load) {
            return Err(f);
        }
        self.readable(community, election_id)?;
        if let Some(shard) = held {
            let mut bb = shard.lock().map_err(|_| unavailable())?;
            return register(&mut bb);
        }
        let mut bb = BallotBox::with_journal(&self.did, Arc::clone(&self.journal));
        let answer = register(&mut bb)?;
        // Held only if the box now holds it under the key a later task names it by.
        if bb.holds(community, election_id) {
            self.elections.write().map_err(|_| unavailable())?.insert(
                (community.to_string(), election_id.to_string()),
                Arc::new(Mutex::new(bb)),
            );
        }
        Ok(answer)
    }
}
