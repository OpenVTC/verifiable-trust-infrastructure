//! Community elections (`vtc/elections/*`, VTI-VOT-001 – 100): the community as **registrar**.
//!
//! The community decides who may vote and issues each of them a ticket, blind; the ballot box
//! the manifest names (a `vti-voting-service`, never this process) admits the casts, keeps the
//! board and counts. The community never sees a ballot, and the ballot box never learns who
//! holds a ticket (VTI-VOT-001, VTI-VOT-002). What this module keeps is the registrar's half:
//! the manifest as registered, where the election stands with its ballot box, who took a ticket
//! (never the ticket), the board heads it read, and the certification.
//!
//! # Talking to the ballot box
//!
//! Over TSP, then DIDComm, signed as this community (VTI-VOT-005) — [`link::BallotBoxLink`],
//! on the VTC's one messaging socket. Remote first: an election is `registered` only once the
//! ballot box said so, closed only once it closed, and a registration that has not been answered
//! is delivered again by [`sweeper`], the one retry owner.
//!
//! # What needs the `voting` feature
//!
//! The PCS registrar key, ticket issuance, manifest checking and certification use `vti-voting`,
//! which brings the arkworks stack, so they and the tasks are built only with `voting`. The
//! records ([`store`]) and the link are always built: the action list pins a parked binding
//! election to its record, whatever the build.

pub mod link;
pub mod store;

#[cfg(feature = "voting")]
pub mod ops;
// Built in every build: community events verify a partner member's presentation the same way
// (VTI-EVT-132), and it needs nothing of the voting stack.
pub mod presentation;
#[cfg(feature = "voting")]
pub mod roll;
#[cfg(feature = "voting")]
pub mod sweeper;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::store::KeyspaceHandle;

/// `[voting]` in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VotingConfig {
    /// The voting services this community will register an election with (VTI-VOT-082). Host
    /// configuration: a change is a config edit and a restart, never a task.
    #[serde(default)]
    pub trusted_ballot_boxes: Vec<TrustedBallotBox>,
}

impl VotingConfig {
    pub fn is_empty(&self) -> bool {
        self.trusted_ballot_boxes.is_empty()
    }

    /// The trusted ballot box `did`, compared verbatim.
    #[must_use]
    pub fn trusted(&self, did: &str) -> Option<&TrustedBallotBox> {
        self.trusted_ballot_boxes.iter().find(|b| b.did == did)
    }
}

/// One trusted voting service, with what members are told about it (`Disclosure`, VTI-VOT-090).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedBallotBox {
    /// Its DID, as a manifest names it in `ballotBox`.
    pub did: String,
    /// Who operates it, as the community names them.
    pub operator: String,
    /// Whether whoever operates this VTC also operates it. Members are told, because the
    /// separation between registrar and ballot box is what keeps a ballot unlinkable.
    pub same_operator: bool,
}

/// The registrar's state: its records and the link to ballot boxes. The trusted ballot boxes
/// are read from the live configuration (`AppConfig::voting`) on every use.
pub struct Elections {
    ks: KeyspaceHandle,
    link: Option<Arc<dyn link::BallotBoxChannel>>,
    #[cfg(feature = "voting")]
    registrar: tokio::sync::OnceCell<Arc<vti_voting::registrar::Registrar>>,
    /// Ticket issuance for one election is one critical section (tickets/issue item 8), and a
    /// rotation carrying a member's tickets to a new DID is inside it too. An early close stops
    /// issuance inside it, so no ticket is being issued once the close is sent.
    issue_lock: tokio::sync::Mutex<()>,
    /// Held for the whole of a restore: one at a time.
    restore_lock: tokio::sync::Mutex<()>,
    /// How many restores have begun, so that work which waited for a ballot box can tell that
    /// one began meanwhile. Changed inside `issue_lock` only.
    restores: AtomicU64,
}

impl std::fmt::Debug for Elections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Elections")
            .field("link", &self.link.is_some())
            .finish_non_exhaustive()
    }
}

impl Elections {
    /// The registrar over `ks`, reaching ballot boxes through `link` (`None` when this VTC
    /// cannot sign or resolve: every create is then left `pendingRegistration` until it can).
    pub fn new(ks: KeyspaceHandle, link: Option<Arc<dyn link::BallotBoxChannel>>) -> Self {
        Self {
            ks,
            link,
            #[cfg(feature = "voting")]
            registrar: tokio::sync::OnceCell::new(),
            issue_lock: tokio::sync::Mutex::new(()),
            restore_lock: tokio::sync::Mutex::new(()),
            restores: AtomicU64::new(0),
        }
    }

    /// The records.
    pub fn ks(&self) -> &KeyspaceHandle {
        &self.ks
    }

    /// The link to ballot boxes, when there is one.
    pub fn link(&self) -> Option<&Arc<dyn link::BallotBoxChannel>> {
        self.link.as_ref()
    }

    /// The guard a restore holds from its start to its end, or `None` while another holds it.
    pub fn lock_restore(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.restore_lock.try_lock().ok()
    }

    /// Held by a restore while it records that it runs, so that it begins between two tickets
    /// and between two creations.
    pub async fn restore_begins(&self) -> tokio::sync::MutexGuard<'_, ()> {
        let guard = self.issue_lock.lock().await;
        self.restores.fetch_add(1, Ordering::SeqCst);
        guard
    }

    /// How many restores have begun since this service started.
    pub fn restores(&self) -> u64 {
        self.restores.load(Ordering::SeqCst)
    }

    /// After a restore, close ticket issuance for good on every election that could have issued
    /// a ticket since the backup was taken: one whose registration has opened and whose voting
    /// has not closed, by a clock up to [`RESTORE_CLOCK_MARGIN`] off. One the backup holds as
    /// refused by its ballot box may have been registered since, and is closed too. The ticket
    /// records of that gap are not in the backup, so their holders would be issued a second
    /// ticket and could cast twice (VTI-VOT-022). An election whose registration has not opened
    /// issued nothing in the gap and stays as it was. Runs whether or not this build serves
    /// elections: a later one that does must not issue either. Durable when it returns. Returns
    /// the elections closed.
    ///
    /// # Errors
    /// A store failure; the elections closed before it stay closed.
    pub async fn close_issuance_after_restore(
        &self,
        now: SystemTime,
    ) -> Result<Vec<String>, crate::error::AppError> {
        let _guard = self.issue_lock.lock().await;
        let mut closed = Vec::new();
        for rec in store::all(&self.ks).await? {
            let issuing = matches!(
                rec.standing,
                store::Standing::PendingRegistration
                    | store::Standing::RegistrationRefused
                    | store::Standing::Registered
            ) && !rec.issuance_stopped
                && rec.issuance_closed_by_restore.is_none()
                && may_have_opened(&rec, now)
                && now < rec.voting_closes + RESTORE_CLOCK_MARGIN;
            if issuing {
                store::update(&self.ks, &rec.election_id, |cur| {
                    cur.issuance_closed_by_restore = Some(now);
                })
                .await?;
                closed.push(rec.election_id);
            }
        }
        self.ks.persist().await?;
        Ok(closed)
    }

    /// Before a rotation from `from` to `to` commits, carry every ticket `from` holds to `to`
    /// (VTI-VOT-022: one ticket per party per election, whatever key the party signs with).
    /// Without it a member could take a ticket, rotate, and take another under the new DID.
    ///
    /// Hold the returned guard until the rotation has committed or failed: no ticket is issued
    /// to `from` in between. A rotation that then fails leaves `to` holding tickets it has no
    /// standing to use, which costs nothing.
    ///
    /// # Errors
    /// A store failure; the caller then does not rotate.
    pub async fn carry_tickets(
        &self,
        from: &str,
        to: &str,
    ) -> Result<tokio::sync::MutexGuard<'_, ()>, crate::error::AppError> {
        let guard = self.hold_issuance().await;
        self.carry_tickets_held(&guard, from, to).await?;
        Ok(guard)
    }

    /// Hold ticket issuance. A move of an entry takes this before
    /// `crate::acl::ops::hold_for_move`, never after: an issuance in progress may take long, and
    /// nothing else should wait for it.
    pub(crate) async fn hold_issuance(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.issue_lock.lock().await
    }

    /// [`Self::carry_tickets`] under the guard [`Self::hold_issuance`] gave: so that a move first
    /// decides that it may happen, and copies nothing when it may not.
    ///
    /// # Errors
    /// A store failure; the caller then does not rotate.
    pub(crate) async fn carry_tickets_held(
        &self,
        _held: &tokio::sync::MutexGuard<'_, ()>,
        from: &str,
        to: &str,
    ) -> Result<(), crate::error::AppError> {
        store::carry_tickets(&self.ks, from, to).await.map(|_| ())
    }
}

/// How far this host's clock is allowed to be from the one a ticket was issued by: a restore is
/// often into another host, and one a little behind must not take registration for unopened.
const RESTORE_CLOCK_MARGIN: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Whether a ticket may have been issued for `rec` before `now` by a clock ahead of this one.
pub(crate) fn may_have_opened(rec: &store::ElectionRecord, now: SystemTime) -> bool {
    now + RESTORE_CLOCK_MARGIN >= rec.registration_opens
}
