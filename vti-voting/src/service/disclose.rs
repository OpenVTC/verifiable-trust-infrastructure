//! When anything of an election is disclosed, and the one step that does it (CONVENTIONS §10.2,
//! §10.3).
//!
//! Under `voting/election/register/0.5` nothing is until voting has closed, the community has
//! stated a count of tickets of at least the crowd floor, and the text threshold is met where it
//! applies. [`ElectionRecord::disclose`] alone reveals a cast, starts a decryption or computes a
//! result. Everything that might make it possible calls it: the close, the ticket count, a
//! trustee's partials, and [`ElectionRecord::advance`], so that the first request after a failed
//! write or a restart finishes what was cut short before it is answered.
//!
//! # Deletion
//!
//! Once an election's outcome is on its board, durably — cancelled, withheld for good, or
//! tallied — the casts and nonces kept for it are deleted from memory and from the journal. A
//! crash before the deletion is mended at restore. What is deleted is what this ballot box holds:
//! it does not reach a backup or a snapshot of its disk, or blocks a drive has not reused.
//! While the ticket count has not come they are kept.

use vti_specs::voting::election::ticket_count::v0_1 as ticket_count;

use super::*;
use crate::disclosure::{
    Crowd, TicketCountError, Voting, Withheld, may_disclose, read_ticket_count,
};

impl From<TicketCountError> for Failure {
    fn from(e: TicketCountError) -> Self {
        let reason = e.to_string();
        match e {
            TicketCountError::Unproven | TicketCountError::NotTheCommunity => Self::denied(),
            TicketCountError::ManifestMismatch => Self::task("manifestMismatch", reason),
            _ => Self::malformed(reason),
        }
    }
}

/// As `voting/trustees/authorize` and `voting/trustees/decrypt` name it, once voting has closed.
impl From<Withheld> for Failure {
    fn from(w: Withheld) -> Self {
        let local = match w {
            Withheld::BelowTextThreshold { .. } => "belowTextThreshold",
            _ => "belowCrowdFloor",
        };
        Self::task(local, w.to_string())
    }
}

impl ElectionRecord {
    /// Whether anything of this election may be disclosed, by what its board holds.
    pub(super) fn disclosable(&self) -> Result<(), Withheld> {
        let crowd = Crowd {
            voting: match self.state {
                State::Cancelled => Voting::Cancelled,
                State::Closed | State::Tallied => Voting::Closed,
                _ => Voting::NotClosed,
            },
            tickets_issued: self.ticket_count.as_ref().map(|(n, _)| *n),
            distinct_tags: self.ballots() as u64,
        };
        may_disclose(&self.rules, &self.manifest, &crowd)
    }

    /// Whether the election was cancelled or nothing of it is ever to be disclosed.
    pub(super) fn withheld_for_good(&self) -> bool {
        self.disclosable().is_err_and(Withheld::is_final)
    }

    /// Whether voting has closed and only the community's ticket count can move the election on.
    pub(super) fn awaits_ticket_count(&self) -> bool {
        matches!(self.disclosable(), Err(Withheld::NoTicketCount))
    }

    /// Whether the election's outcome is on its board: nothing kept for it is needed any more.
    pub(super) fn is_settled(&self) -> bool {
        self.result.is_some() || self.withheld_for_good()
    }

    /// Disclose what may be disclosed, as far as it can go now: the casts of an open election and
    /// its result, or the decryption of an encrypted one and, once its trustees have finished,
    /// its result. Nothing where nothing may be. Then delete what is no longer needed.
    ///
    /// Safe to call at any time and any number of times: each part starts from what the board
    /// already holds.
    pub(super) fn disclose(&mut self, now: SystemTime) -> Result<(), Failure> {
        if self.result.is_none() && self.disclosable().is_ok() {
            if self.ceremony.is_some() {
                self.start_decryption();
                self.finish_if_decrypted(now)?;
            } else {
                self.reveal()?;
                self.tally_open(now)?;
            }
        }
        self.forget_secrets()
    }

    /// Delete the casts and nonces kept for a settled election.
    pub(super) fn forget_secrets(&mut self) -> Result<(), Failure> {
        if !self.commits_casts() || self.committed.forgotten || !self.is_settled() {
            return Ok(());
        }
        self.journal
            .forget_secrets(&self.community, self.id())
            .map_err(journal_failure)?;
        self.exact.clear();
        self.committed.forget();
        Ok(())
    }

    /// Refuse a replayed entry that has no place on the board of an election registered under 0.5
    /// (CONVENTIONS §10.2). This box never appends one, so what follows it cannot be trusted
    /// either, and above all nothing is disclosed from it.
    pub(super) fn check_replayed(&self, kind: &str, leaf: u64) -> Result<(), Failure> {
        if self.rules.is_earlier() {
            return Ok(());
        }
        let open = self.ceremony.is_none();
        let why = match kind {
            _ if self.result.is_some() || self.state == State::Cancelled => {
                "it follows the election's last entry"
            }
            // A cancellation deletes what a closed election still needs.
            "cancelled" | "closed" | "closedEarly" if self.closing.is_some() => {
                "voting had already closed"
            }
            "cast" => "a cast in the clear",
            "encryptedCast" if open => "an encrypted cast in an open election",
            "committedCast" | "revealedCast" if !open => {
                "a committed cast in an encrypted election"
            }
            "committedCast" | "encryptedCast" if self.state != State::Voting => {
                "a cast outside the voting window"
            }
            "ticketCount" if self.closing.is_none() || self.ticket_count.is_some() => {
                "a ticket count before the close, or a second one"
            }
            "revealedCast"
            | "decryptionAuthorized"
            | "partials"
            | "unsealed"
            | "spoiled"
            | "result"
                if self.disclosable().is_err() =>
            {
                "it discloses an election that may not be disclosed"
            }
            "result" if !self.committed.all_revealed() => "a result before every cast is revealed",
            k if k != "revealedCast" && self.committed.half_revealed() => {
                "it is not the next cast revealed"
            }
            _ => return Ok(()),
        };
        Err(journal_failure(format!("entry {leaf} ({kind}): {why}")))
    }

    /// A replayed `ticketCount` entry. The box verified its proof when the request arrived.
    pub(super) fn replay_ticket_count(&mut self, entry: &Value, leaf: u64) -> Result<(), Failure> {
        let request = &entry["request"];
        let signer = request["issuer"].as_str().unwrap_or_default();
        let n = read_ticket_count(request, self.verifier.election(), signer)
            .map_err(|e| journal_failure(format!("entry {leaf} (ticketCount): {e}")))?;
        self.ticket_count = Some((n, request.clone()));
        self.start_decryption();
        Ok(())
    }
}

impl BallotBox {
    /// `voting/election/ticket-count` (VTI-VOT-066): the community states how many tickets it
    /// issued. `request` is its whole document as received, which goes on the board, and `signer`
    /// the party proven to have signed it. What may then be disclosed is, before this answers.
    ///
    /// The count is recorded whatever it is, one below the ballots on the board included: it is
    /// the community's word, which certification and any auditor hold against the issuance record.
    ///
    /// # Errors
    /// `permissionDenied`, `electionUnknown`, `manifestMismatch`, `countNotTaken` for an election
    /// registered before 0.5, `notOpen` unless voting has closed, `alreadyCounted` where the board
    /// holds another number.
    pub fn ticket_count(
        &mut self,
        signer: &str,
        request: &Value,
        now: SystemTime,
    ) -> Result<Value, Failure> {
        let p: ticket_count::Payload = parse_payload(&request["payload"])?;
        // First, so that nobody but the community learns whether an election exists.
        if signer != p.community.as_str() {
            return Err(Failure::denied());
        }
        let e = self.election(p.community.as_str(), p.election_id.as_str(), now)?;
        let stated = read_ticket_count(request, e.verifier.election(), signer)?;
        if e.rules.is_earlier() {
            return Err(Failure::task(
                "countNotTaken",
                "this election was registered before voting/election/register/0.5, which has no \
                 crowd floor",
            ));
        }
        if e.closing.is_none() {
            return Err(Failure::task(
                "notOpen",
                "voting has not closed, or the election was cancelled",
            ));
        }
        match &e.ticket_count {
            Some((held, _)) if *held == stated => {}
            Some(_) => {
                return Err(Failure::task(
                    "alreadyCounted",
                    "the board holds another count for this election",
                ));
            }
            None => {
                e.append(&json!({ "kind": "ticketCount", "request": request }))?;
                e.ticket_count = Some((stated, request.clone()));
                e.disclose(now)?;
            }
        }
        respond::<ticket_count::Response>(json!({ "election": e.summary_v0_5(now) }))
    }
}
