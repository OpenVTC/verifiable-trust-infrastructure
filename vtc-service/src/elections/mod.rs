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

#[cfg(feature = "voting")]
pub mod crowd;
pub mod gate;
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
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::store::KeyspaceHandle;

/// `[voting]` in `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VotingConfig {
    /// The voting services this community will register an election with (VTI-VOT-082). Host
    /// configuration: a change is a config edit and a restart, never a task.
    #[serde(default)]
    pub trusted_ballot_boxes: Vec<TrustedBallotBox>,
    /// The crowd floor of every election created under `vtc/elections/create/0.6` that is not a
    /// small group vote: the least number of parties that must be eligible, and of tickets that
    /// must be issued, for anything of it ever to be disclosed (VTI-CRD-053, VTI-VOT-066). At
    /// least 10; a lower one is refused when the configuration is read.
    #[serde(
        default = "default_crowd_floor",
        deserialize_with = "crowd_floor_in_range"
    )]
    pub crowd_floor: u64,
}

/// The least crowd floor a deployment may state, and the default (VTI-CRD-053).
pub const DEFAULT_CROWD_FLOOR: u64 = 10;
/// The highest `voting/election/register/0.5` carries.
const HIGHEST_CROWD_FLOOR: u64 = 1_000_000;

fn default_crowd_floor() -> u64 {
    DEFAULT_CROWD_FLOOR
}

fn crowd_floor_in_range<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let floor = u64::deserialize(d)?;
    if (DEFAULT_CROWD_FLOOR..=HIGHEST_CROWD_FLOOR).contains(&floor) {
        return Ok(floor);
    }
    Err(serde::de::Error::custom(format!(
        "[voting] crowd_floor is {floor}; it is {DEFAULT_CROWD_FLOOR} to {HIGHEST_CROWD_FLOOR} \
         (VTI-CRD-053). A vote among fewer people is created as a small group vote, not by \
         lowering the floor"
    )))
}

impl Default for VotingConfig {
    fn default() -> Self {
        Self {
            trusted_ballot_boxes: Vec::new(),
            crowd_floor: DEFAULT_CROWD_FLOOR,
        }
    }
}

impl VotingConfig {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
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
    /// Closed while a backup is restored.
    gate: gate::Gate,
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
            gate: gate::Gate::default(),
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

    /// After a restore, close ticket issuance for good on every election that could have issued
    /// a ticket since the backup was taken: one whose registration has opened and whose voting
    /// had not closed when it was taken, by a clock up to [`RESTORE_CLOCK_MARGIN`] off. The ticket
    /// records of that gap are not in the backup, so their holders would be issued a second ticket
    /// and could cast twice (VTI-VOT-022). An election whose registration has not opened issued
    /// nothing in the gap and stays as it was.
    /// Neither did one the backup holds as closed or counted. The restored count of the others may
    /// be too low, so it is not stated to the ballot box until a manager agrees to it
    /// ([`store::BoxTrouble::CountAfterRestore`]). An election the backup holds as refused by its
    /// ballot box may have been registered in the gap too, and is closed like the others. Runs
    /// whether or not this build serves elections: a later one that does must not issue either.
    /// Durable when it returns. Returns the elections closed.
    ///
    /// # Errors
    /// A store failure; the elections closed before it stay closed.
    pub async fn close_issuance_after_restore(
        restore: &gate::Restore<'_>,
        now: SystemTime,
    ) -> Result<Vec<String>, crate::error::AppError> {
        let ks = &restore.elections().ks;
        let mut closed = Vec::new();
        for rec in store::all(ks).await? {
            let issuing = matches!(
                rec.standing,
                store::Standing::PendingRegistration
                    | store::Standing::RegistrationRefused
                    | store::Standing::Registered
            ) && !rec.issuance_stopped
                && rec.issuance_closed_by_restore.is_none()
                && may_have_opened(&rec, now)
                // Closed since the backup: nothing more is issued, but its count is still to come.
                && (now < rec.voting_closes + RESTORE_CLOCK_MARGIN
                    || (rec.crowd_floor().is_some() && rec.ticket_count.is_none()));
            if issuing {
                // Exact from here on, since no ticket is issued after this: it is what the manager
                // is shown.
                let issued = store::tickets_issued(ks, &rec).await?;
                store::update(ks, &rec.election_id, |cur| {
                    cur.issuance_closed_by_restore = Some(now);
                    cur.tickets_issued = issued;
                })
                .await?;
                closed.push(rec.election_id);
            }
        }
        ks.persist().await?;
        Ok(closed)
    }

    /// Before a rotation from `from` to `to` commits, carry every ticket `from` holds to `to`
    /// (VTI-VOT-022: one ticket per party per election, whatever key the party signs with).
    /// Without it a member could take a ticket, rotate, and take another under the new DID.
    ///
    /// Hold the returned guard until the rotation has committed or failed: no ticket is issued
    /// to `from` in between, and no backup restored. A rotation that then fails leaves `to` holding
    /// tickets it has no standing to use, which costs nothing.
    ///
    /// # Errors
    /// A store failure, or a restore is pending; the caller then does not rotate.
    pub async fn carry_tickets(
        &self,
        from: &str,
        to: &str,
    ) -> Result<gate::Rotating<'_>, crate::error::AppError> {
        let guard = self.hold_issuance().await?;
        self.carry_tickets_held(&guard, from, to).await?;
        Ok(guard)
    }

    /// Hold ticket issuance. A move of an entry takes this before
    /// `crate::acl::ops::hold_for_move`, never after: an issuance in progress may take long, and
    /// nothing else should wait for it.
    ///
    /// # Errors
    /// A restore is pending; the caller then does not move the entry.
    pub(crate) async fn hold_issuance(&self) -> Result<gate::Rotating<'_>, crate::error::AppError> {
        Ok(self.hold_issuance_in(self.acting()?).await)
    }

    /// [`Self::hold_issuance`] for a move that is already an act: one that spends a challenge first
    /// takes [`Self::acting`] before it does, and is then not refused for a
    /// restore afterwards.
    pub(crate) async fn hold_issuance_in<'a>(
        &'a self,
        acting: gate::Acting<'a>,
    ) -> gate::Rotating<'a> {
        gate::Rotating {
            _acting: acting,
            _issuing: self.issue_lock.lock().await,
        }
    }

    /// [`Self::carry_tickets`] under the guard [`Self::hold_issuance`] gave: so that a move first
    /// decides that it may happen, and copies nothing when it may not.
    ///
    /// # Errors
    /// A store failure; the caller then does not rotate.
    pub(crate) async fn carry_tickets_held(
        &self,
        _held: &gate::Rotating<'_>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vti_crd_053_a_crowd_floor_below_ten_is_refused_when_the_configuration_is_read() {
        let read = |t: &str| toml::from_str::<VotingConfig>(t);
        assert_eq!(read("").unwrap().crowd_floor, 10);
        assert!(read("").unwrap().is_empty());
        assert_eq!(read("crowd_floor = 25").unwrap().crowd_floor, 25);
        assert!(!read("crowd_floor = 25").unwrap().is_empty());
        for bad in [0, 2, 9, 1_000_001] {
            let why = read(&format!("crowd_floor = {bad}")).unwrap_err();
            assert!(why.to_string().contains("VTI-CRD-053"), "{why}");
        }
    }
}
