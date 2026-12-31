//! Nothing acts on an election while a backup is restored (VTI-VOT-022, VTI-VOT-066).
//!
//! A restore clears the elections and the tickets issued for them and writes the backup's. Until
//! every restored election has been marked ([`Elections::close_issuance_after_restore`]), one looks
//! as if no ticket had been issued since the backup was taken, and until the members are back a
//! roll looks empty. So for as long as a restore runs, and after one that failed or was abandoned
//! until another completes, the community issues no ticket, counts none, registers, closes and
//! cancels no election and certifies no result.
//!
//! A restore waits for what is already running and lets nothing new start. An act never waits for
//! a restore: it is refused, and the sweeper's pass stops. What a failed restore leaves behind also
//! keeps the service from starting again (`backup::import_in_progress`), so a restart opens
//! nothing.
//!
//! An act of several steps takes one guard before the first and hands it on ([`Acting`]): taken
//! again halfway it could be refused, and leave the act half done.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use tokio::sync::{MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::Elections;
use crate::error::AppError;

/// Said to whoever asks for something a restore stands in the way of.
const RESTORING: &str = "this community is being restored from a backup, so nothing about an \
                         election is changed and no ticket is issued. If this does not end, the \
                         import has to be completed on the community's host with `vtc admin \
                         import-backup`";

/// Said once a completed restore brought other keys than the running service signs with.
const RESTART: &str = "this community was restored from a backup that holds other keys than the \
                       service is running with, so nothing about an election is changed and no \
                       ticket is issued until the service is restarted";

#[derive(Default)]
pub(super) struct Gate {
    /// Shared by everything that acts on an election, held alone by a restore.
    acts: RwLock<()>,
    /// Restores waiting for the acts under way, or running.
    restoring: AtomicUsize,
    /// A restore began and none has completed since.
    unresolved: AtomicBool,
    /// How many restores have begun. Raised before a restore replaces anything.
    begun: AtomicU64,
    /// A restore brought other keys than this process signs with. Never cleared: only a restart
    /// loads them.
    other_keys: AtomicBool,
}

/// Held for as long as an act on elections runs: no restore begins meanwhile. What an act is made
/// of takes it by reference, so that nothing runs without it.
#[must_use]
pub struct Acting<'a> {
    _acts: RwLockReadGuard<'a, ()>,
}

/// Held through a rotation: neither a ticket is issued nor a restore begun.
#[must_use]
pub struct Rotating<'a> {
    pub(super) _acting: Acting<'a>,
    pub(super) _issuing: MutexGuard<'a, ()>,
}

/// Counts a restore as waiting or running until it is dropped, however it ends.
struct Restoring<'a>(&'a Gate);

impl Drop for Restoring<'_> {
    fn drop(&mut self) {
        self.0.restoring.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Held by a restore from before it clears anything. Dropped before [`Self::completed`], elections
/// stay refused until another restore completes.
#[must_use]
pub struct Restore<'a> {
    elections: &'a Elections,
    _restoring: Restoring<'a>,
    _acts: RwLockWriteGuard<'a, ()>,
    _issuing: MutexGuard<'a, ()>,
    /// Whether an earlier restore had left elections refused.
    unresolved_before: bool,
}

impl Restore<'_> {
    /// Nothing was replaced and no restore is marked as begun: once this is dropped, elections are
    /// as they were before it.
    pub fn nothing_replaced(&self) {
        self.elections
            .gate
            .unresolved
            .store(self.unresolved_before, Ordering::SeqCst);
    }

    /// The backup holds other keys than this process signs with. Say so before they are stored:
    /// elections are then refused until a restart, even once the restore completes, since a
    /// restored election would be registered under the wrong voting key.
    pub fn other_keys(&self) {
        self.elections.gate.other_keys.store(true, Ordering::SeqCst);
    }

    /// Every restored election is marked and the restore will not be taken up again: elections are
    /// acted on again once this is dropped, or after a restart where it brought
    /// [other keys](Self::other_keys).
    pub fn completed(&self) {
        self.elections
            .gate
            .unresolved
            .store(false, Ordering::SeqCst);
    }

    /// The elections, for [`Elections::close_issuance_after_restore`] alone.
    pub(super) fn elections(&self) -> &Elections {
        self.elections
    }
}

impl Elections {
    /// Whether nothing may act on an election now: a restore waits or runs, the last one did not
    /// complete, or one brought keys that only a restart loads.
    #[must_use]
    pub fn restore_pending(&self) -> bool {
        self.restore_unfinished() || self.gate.other_keys.load(Ordering::SeqCst)
    }

    /// Whether a restore waits or runs, or the last one did not complete: what is stored may be
    /// part of the old community and part of the restored one.
    #[must_use]
    pub fn restore_unfinished(&self) -> bool {
        self.gate.restoring.load(Ordering::SeqCst) > 0
            || self.gate.unresolved.load(Ordering::SeqCst)
    }

    /// How many restores have begun since this service started, for work that must not wait for a
    /// restore nor hold one up: where this is another number afterwards, one began meanwhile.
    #[must_use]
    pub fn restores(&self) -> u64 {
        self.gate.begun.load(Ordering::SeqCst)
    }

    /// What whoever is refused is told.
    fn refused(&self) -> AppError {
        let unfinished = self.restore_unfinished();
        AppError::Conflict(if unfinished { RESTORING } else { RESTART }.into())
    }

    /// Begin an act on elections, holding what is returned until it is done. Never waits.
    ///
    /// # Errors
    /// [`AppError::Conflict`] while a restore is pending.
    pub fn acting(&self) -> Result<Acting<'_>, AppError> {
        // Never a wait: an act inside another would wait for a restore that waits for it.
        let acts = self.gate.acts.try_read().map_err(|_| self.refused())?;
        // Looked at once the guard is held, so no restore has begun and ended in between.
        if self.restore_pending() {
            return Err(self.refused());
        }
        Ok(Acting { _acts: acts })
    }

    /// Begin a restore: refuse every new act, wait for those under way, and hold elections until
    /// what is returned is dropped.
    pub async fn restore(&self) -> Restore<'_> {
        self.gate.restoring.fetch_add(1, Ordering::SeqCst);
        let restoring = Restoring(&self.gate);
        let acts = self.gate.acts.write().await;
        let issuing = self.issue_lock.lock().await;
        let unresolved_before = self.gate.unresolved.swap(true, Ordering::SeqCst);
        self.gate.begun.fetch_add(1, Ordering::SeqCst);
        Restore {
            elections: self,
            _restoring: restoring,
            _acts: acts,
            _issuing: issuing,
            unresolved_before,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn elections() -> (tempfile::TempDir, Elections) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let ks = store.keyspace("elections").unwrap();
        (dir, Elections::new(ks, None))
    }

    #[tokio::test]
    async fn a_restore_waits_for_what_runs_and_lets_nothing_new_start() {
        let (_dir, e) = elections();
        let running = e.acting().unwrap();
        let mut restore = Box::pin(e.restore());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut restore)
                .await
                .is_err()
        );
        assert!(e.acting().is_err(), "one waits");
        drop(running);
        let restore = restore.await;
        assert!(e.acting().is_err(), "it runs");
        restore.completed();
        assert!(e.acting().is_err(), "it has not ended");
        drop(restore);
        drop(e.acting().unwrap());
    }

    #[tokio::test]
    async fn a_restore_that_did_not_complete_leaves_elections_refused_until_one_does() {
        let (_dir, e) = elections();
        drop(e.restore().await);
        assert!(e.acting().is_err());
        assert!(e.carry_tickets("did:a", "did:b").await.is_err());
        e.restore().await.completed();
        drop(e.acting().unwrap());
    }

    /// The marker of an import could not be written: nothing was cleared.
    #[tokio::test]
    async fn a_restore_that_replaced_nothing_leaves_elections_as_they_were() {
        let (_dir, e) = elections();
        e.restore().await.nothing_replaced();
        drop(e.acting().unwrap());

        // One before it did not complete, and still has not.
        drop(e.restore().await);
        e.restore().await.nothing_replaced();
        assert!(e.acting().is_err());
    }

    #[tokio::test]
    async fn after_a_restore_with_other_keys_elections_wait_for_a_restart() {
        let (_dir, e) = elections();
        let restore = e.restore().await;
        restore.other_keys();
        restore.completed();
        drop(restore);
        let said = e.acting().err().unwrap().to_string();
        assert!(said.contains("until the service is restarted"), "{said}");
        // Nor does another restore in the same process load them.
        e.restore().await.completed();
        assert!(e.acting().is_err());
    }

    #[tokio::test]
    async fn a_restore_given_up_while_it_waited_changed_nothing() {
        let (_dir, e) = elections();
        let running = e.acting().unwrap();
        let waited = tokio::time::timeout(Duration::from_millis(20), e.restore()).await;
        assert!(waited.is_err());
        drop(running);
        drop(e.acting().unwrap());
    }
}
