//! Publication in hourly batches (VTI-VOT-054, CONVENTIONS §10.4): what a reader is told of an
//! election registered under `voting/election/register/0.5` until its voting closes.
//!
//! No timer runs. The first thing to touch the election in a UTC hour — a read or a step that
//! appends — fixes the board as it then stands as that hour's batch, before it appends or answers
//! ([`ElectionRecord::advance`]). Nothing was appended since the hour began, so the batch is the
//! board as it stood at the hour whenever it is taken, and a reader polling across the hour learns
//! only that an entry came within the one before.
//!
//! The batch is journalled before it is used. After a restart the box therefore neither publishes
//! twice in an hour nor answers with less than a head it has given.

use serde::{Deserialize, Serialize};

use super::*;

/// The last batch published: the board's first `size` entries, in the hour numbered `hour`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    /// Whole hours of UTC since the Unix epoch.
    pub hour: u64,
    pub size: u64,
}

/// The [`Batch::hour`] `at` falls in.
fn hour(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 3600)
}

/// The batch a journal holds for a board of `entries` entries, as one to go on from.
///
/// # Errors
/// Where the batch and the board cannot both be whole. The box can then no longer tell what it
/// has shown, so the election is not served at all: guessing low would take back a head it signed,
/// and guessing high would show entries early.
pub(super) fn journalled(batch: Option<Batch>, entries: usize) -> Result<Batch, Failure> {
    match batch {
        // The registration was cut short: it was never answered, and nothing was appended.
        None if entries == 0 => Ok(Batch::default()),
        None => Err(journal_failure(
            "its published size is missing beside its board".into(),
        )),
        Some(b) if b.size > entries as u64 => Err(journal_failure(format!(
            "it published {} entries and its board holds {entries}",
            b.size
        ))),
        Some(b) => Ok(b),
    }
}

impl ElectionRecord {
    /// Whether readers see the last batch rather than the board as it stands. The closing entry,
    /// and a cancellation, publish the board.
    fn in_batches(&self) -> bool {
        !self.rules.is_earlier() && self.state < State::Closed
    }

    /// The size of the board as any answer may show it. Only a cast's own receipt may name a
    /// larger one.
    pub(super) fn published_size(&self) -> usize {
        if self.in_batches() {
            usize::try_from(self.batch.size).unwrap_or(0)
        } else {
            self.board.len()
        }
    }

    /// How many ballots the board of [`Self::published_size`] counts.
    pub(super) fn published_ballots(&self) -> usize {
        if self.in_batches() {
            self.batch_ballots
        } else {
            self.ballots()
        }
    }

    fn ballots(&self) -> usize {
        self.counted.len() + self.encrypted.len()
    }

    /// Refuse a tree size not yet published, in one form whether or not the board has reached it.
    pub(super) fn require_published(&self, size: u64) -> Result<(), Failure> {
        if self.in_batches() && size > self.batch.size {
            return Err(Failure::task("outOfRange", "beyond the published board"));
        }
        Ok(())
    }

    /// Publish the board as it stands, if `at` is in a later hour than the last batch. A clock
    /// that went back publishes nothing until it has passed that hour again.
    pub(super) fn publish_batch(&mut self, at: SystemTime) -> Result<(), Failure> {
        let hour = hour(at);
        if !self.in_batches() || hour <= self.batch.hour {
            return Ok(());
        }
        let batch = Batch {
            hour,
            size: self.board.len() as u64,
        };
        self.journal
            .batch(&self.community, self.id(), batch)
            .map_err(journal_failure)?;
        self.resume_batch(batch);
        Ok(())
    }

    /// Take `batch` as the last one published, the board being exactly the entries it covers.
    pub(super) fn resume_batch(&mut self, batch: Batch) {
        self.batch = batch;
        self.batch_ballots = self.ballots();
    }
}

#[cfg(test)]
mod tests {
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;

    const COMMUNITY: &str = "did:web:community.example";
    const BOX: &str = "did:web:box.example";

    fn t(s: &str) -> SystemTime {
        affinidi_time::parse_rfc3339(s).unwrap()
    }

    #[test]
    fn an_hour_begins_on_the_hour_of_utc() {
        let h = |s| hour(t(s));
        assert_eq!(h("2026-11-02T09:59:59.999Z") + 1, h("2026-11-02T10:00:00Z"));
        assert_eq!(h("2026-11-02T10:59:59Z"), h("2026-11-02T10:00:00Z"));
        // Of UTC, whatever half hour a clock reads elsewhere.
        assert_eq!(h("2026-11-02T15:30:00+05:30"), h("2026-11-02T10:00:00Z"));
        assert_eq!(hour(SystemTime::UNIX_EPOCH), 0);
    }

    /// VTI-VOT-054: the count of ballots is the published board's. No cast is taken under 0.5 yet,
    /// so the ballots here are put on the record as taking one would.
    #[test]
    fn the_count_of_ballots_moves_with_the_batch() {
        let manifest = json!({
            "electionId": "e1", "community": COMMUNITY,
            "questions": [{ "key": "q", "type": "text", "maxLength": 9, "optional": true }],
            "secrecy": "open", "roll": { "rule": "members" },
            "registrationOpensAt": "2026-11-01T00:00:00Z",
            "votingOpensAt": "2026-11-03T00:00:00Z",
            "votingClosesAt": "2026-11-07T00:00:00Z",
            "revote": "replace", "board": { "visibility": "public", "auditors": [] },
            "ballotBox": BOX, "binding": false, "allowEarlyClose": false,
            "resultsBeforeClose": false, "textReleaseThreshold": 10
        });
        let digest = rules::manifest_digest(&manifest).unwrap();
        let election = Election::new(COMMUNITY, ElectionId::new("e1").unwrap(), digest).unwrap();
        let reg = crate::registrar::Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(1))
            .unwrap();
        let payload = json!({
            "community": COMMUNITY,
            "manifest": manifest,
            "manifestDigest": digest_multibase(&digest),
            "parameters": {
                "suite": "ps-ddh-bls12381",
                "votingKey": reg.public_text(&election).unwrap(),
            },
            "crowdFloor": 10,
        });
        let mut bb = BallotBox::new(BOX);
        bb.register_at(
            ElectionVersion::V0_5,
            COMMUNITY,
            &payload,
            t("2026-11-02T00:00:00Z"),
        )
        .unwrap();
        let mut told = |now: &str, vote: Option<&str>| {
            let e = bb.election(COMMUNITY, "e1", t(now)).unwrap();
            if let Some(tag) = vote {
                let leaf = e
                    .append(&json!({ "kind": "committedCast", "tag": tag }))
                    .unwrap();
                let admitted = Admitted {
                    leaf,
                    ballot_digest: [0; 32],
                    receipt_token: String::new(),
                };
                let ballot = json!({
                    "electionId": "e1", "manifestDigest": digest_multibase(&digest),
                    "answers": [{ "question": "q", "abstain": true }],
                });
                e.counted
                    .insert(tag.into(), (admitted, parse(&ballot).unwrap()));
            }
            let s = e.summary(t(now));
            (
                s["ballotsAdmitted"].as_u64().unwrap(),
                s["head"]["treeSize"].as_u64().unwrap(),
            )
        };
        assert_eq!(told("2026-11-04T10:00:00Z", None), (0, 1));
        assert_eq!(told("2026-11-04T10:20:00Z", Some("a")), (0, 1));
        assert_eq!(told("2026-11-04T10:30:00Z", Some("b")), (0, 1));
        assert_eq!(told("2026-11-04T11:00:00Z", None), (2, 3));
        // A revote is one ballot, and one more entry an hour on.
        assert_eq!(told("2026-11-04T11:10:00Z", Some("a")), (2, 3));
        assert_eq!(told("2026-11-04T11:20:00Z", Some("c")), (2, 3));
        assert_eq!(told("2026-11-07T00:00:00Z", None), (3, 6));
    }
}
