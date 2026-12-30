//! What the conditional entry writes of [`super::storage`] share: how often a
//! lost race is tried again, the per-DID lock, and why a creation is refused.

use std::fmt;

use vti_common::error::AppError;

/// Why [`super::create_acl_entry_if_absent`] wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateRefused {
    /// `entry.did` already has an entry.
    Exists,
    /// The granter's own row is no longer the one its authority was checked
    /// against.
    GranterChanged,
}

/// How many times [`super::modify_acl_entry`] reads, changes and conditionally writes
/// an entry before it gives up with [`AppError::Conflict`].
pub const ACL_ENTRY_WRITE_ATTEMPTS: usize = 8;

/// How long a privilege-reducing write keeps retrying a lost race before it
/// gives up ([`AclWriteRetry::privilege_reducing`]).
pub const PRIVILEGE_REDUCING_WRITE_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// How long an ACL read-modify-write keeps re-reading and re-applying after
/// losing a race, before it fails closed with [`AppError::Conflict`].
#[derive(Debug, Clone, Copy)]
pub struct AclWriteRetry {
    started: std::time::Instant,
    attempts: usize,
    budget: Option<std::time::Duration>,
}

impl AclWriteRetry {
    /// [`ACL_ENTRY_WRITE_ATTEMPTS`] attempts.
    pub fn attempts() -> Self {
        Self {
            started: std::time::Instant::now(),
            attempts: 0,
            budget: None,
        }
    }

    /// For a write that takes authority away (a disable, a wipe, a narrowing,
    /// a revoke): at least [`ACL_ENTRY_WRITE_ATTEMPTS`] attempts, and further
    /// ones until [`PRIVILEGE_REDUCING_WRITE_BUDGET`] has passed, so a stream
    /// of other writes to the entry cannot hold it off.
    pub fn privilege_reducing() -> Self {
        Self {
            budget: Some(PRIVILEGE_REDUCING_WRITE_BUDGET),
            ..Self::attempts()
        }
    }

    /// Count an attempt; whether there may be another after it.
    pub fn another(&mut self) -> bool {
        self.attempts += 1;
        self.attempts < ACL_ENTRY_WRITE_ATTEMPTS
            || self.budget.is_some_and(|b| self.started.elapsed() < b)
    }

    /// The refusal once no attempt is left: nothing was written.
    pub fn exhausted(&self, did: &str) -> AppError {
        AppError::Conflict(format!(
            "the ACL entry for {did} kept changing while it was being updated; nothing was \
             written — re-read it and retry"
        ))
    }
}

/// One in-process lock per DID, so read-modify-writes of an entry made by this
/// process take turns instead of racing each other. Writers in another process
/// (an offline CLI, a second node on a shared store) are not held by it; the
/// compare-and-set every write still makes is what keeps them from losing one
/// another's changes.
static ACL_ENTRY_LOCKS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>,
> = std::sync::LazyLock::new(Default::default);

/// Held while a read-modify-write of one DID's entry runs. See
/// [`lock_acl_entry`].
pub struct AclEntryLock {
    _guard: tokio::sync::OwnedMutexGuard<()>,
}

impl fmt::Debug for AclEntryLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AclEntryLock")
    }
}

/// Take this process's lock on `did`'s entry, for a read-modify-write that
/// cannot go through [`super::modify_acl_entry`] (one that awaits between its read
/// and its write). Never take it while holding it already for the same DID:
/// it is not re-entrant.
pub async fn lock_acl_entry(did: &str) -> AclEntryLock {
    let mutex = {
        let mut locks = ACL_ENTRY_LOCKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match locks.get(did).and_then(std::sync::Weak::upgrade) {
            Some(m) => m,
            None => {
                if locks.len() >= 1024 {
                    locks.retain(|_, w| w.strong_count() > 0);
                }
                let m = std::sync::Arc::new(tokio::sync::Mutex::new(()));
                locks.insert(did.to_string(), std::sync::Arc::downgrade(&m));
                m
            }
        }
    };
    AclEntryLock {
        _guard: mutex.lock_owned().await,
    }
}
