//! The casts an open election registered under `voting/election/register/0.5` keeps back
//! (VTI-VOT-061), in the files of a real journal: there while they are needed, and off the disk
//! once nothing of the election is to be revealed. The ballot box is driven directly, by a clock of
//! the test's own; `crowd_floor.rs` runs such an election over HTTP.

use std::{path::PathBuf, sync::Arc, time::SystemTime};

use serde_json::{Value, json};
use uuid::Uuid;
use vti_voting::{
    election::{Election, ElectionId},
    rand::{SeedableRng, rngs::StdRng},
    registrar::Registrar,
    rules::{digest_multibase, manifest_digest},
    service::{BallotBox, Caller, ElectionVersion, TaskVersion},
    voter::Voter,
};
use vti_voting_service::{boxes::Boxes, journal::FileJournal};

const COMMUNITY: &str = "did:web:community.example";
const BOX: &str = "did:web:box.example";
const DURING: &str = "2026-11-04T12:00:00Z";
const AFTER: &str = "2026-11-08T12:00:00Z";

fn t(s: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

/// A journal's directory with one election and two casts in it, removed when the test ends.
struct Dir {
    root: PathBuf,
    digest: [u8; 32],
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Dir {
    fn new() -> Self {
        let manifest = json!({
            "electionId": "agm",
            "community": COMMUNITY,
            "questions": [{ "key": "chair", "type": "choice",
                "options": [{ "key": "ana" }, { "key": "bo" }],
                "minSelections": 1, "maxSelections": 1, "optional": false }],
            "secrecy": "open",
            "roll": { "rule": "members" },
            "registrationOpensAt": "2026-11-01T00:00:00Z",
            "votingOpensAt": "2026-11-03T00:00:00Z",
            "votingClosesAt": "2026-11-07T00:00:00Z",
            "revote": "replace",
            "board": { "visibility": "public", "auditors": [] },
            "ballotBox": BOX,
            "binding": false,
            "allowEarlyClose": false,
            "resultsBeforeClose": false,
            "textReleaseThreshold": 10
        });
        let digest = manifest_digest(&manifest).unwrap();
        let election = Election::new(COMMUNITY, ElectionId::new("agm").unwrap(), digest).unwrap();
        let mut r = StdRng::seed_from_u64(1);
        let reg = Registrar::generate(COMMUNITY, &mut r).unwrap();
        let root = std::env::temp_dir().join(format!("vti-voting-secrets-{}", Uuid::new_v4()));
        let dir = Self { root, digest };
        let mut bb = BallotBox::with_journal(BOX, Arc::new(FileJournal::open(&dir.root).unwrap()));
        let registration = json!({
            "community": COMMUNITY,
            "manifest": manifest,
            "manifestDigest": digest_multibase(&digest),
            "parameters": {
                "suite": "ps-ddh-bls12381",
                "votingKey": reg.public_text(&election).unwrap(),
            },
            "crowdFloor": 10,
        });
        let now = t("2026-11-02T00:00:00Z");
        bb.register_at(ElectionVersion::V0_5, COMMUNITY, &registration, now)
            .unwrap();
        let params = reg.params(&election);
        for _ in 0..2 {
            let voter = Voter::generate(&params, &mut r).unwrap();
            let (req, state) = voter.ticket_request(&params, &election, &mut r).unwrap();
            let id = voter.id(&params).unwrap();
            let pre = reg.issue_ticket(&election, &id, &req, &mut r).unwrap();
            let ticket = voter
                .accept_ticket(&params, &election, &pre, state)
                .unwrap();
            let ballot = json!({
                "electionId": "agm",
                "manifestDigest": digest_multibase(&digest),
                "answers": [{ "question": "chair", "choice": ["ana"] }],
            });
            let cast = voter.cast_wire(&params, &ticket, &ballot, &mut r).unwrap();
            let p = json!({ "community": COMMUNITY, "electionId": "agm", "cast": cast });
            bb.cast_at(TaskVersion::V0_5, &p, None, t(DURING)).unwrap();
        }
        dir
    }

    /// The service's boxes, as a restart builds them.
    fn restart(&self) -> Boxes {
        let journal = Arc::new(FileJournal::open(&self.root).unwrap());
        let loaded = journal.load().unwrap();
        Boxes::restore(BOX, journal, loaded).unwrap()
    }

    /// Every byte of every file, as text.
    fn on_disk(&self) -> String {
        let election = std::fs::read_dir(&self.root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        std::fs::read_dir(election.path())
            .unwrap()
            .map(|f| {
                let bytes = std::fs::read(f.unwrap().path()).unwrap();
                String::from_utf8_lossy(&bytes).into_owned()
            })
            .collect()
    }

    fn secrets(&self) -> PathBuf {
        let election = std::fs::read_dir(&self.root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        election.path().join("secrets.log")
    }

    fn count(&self, tickets: u64) -> Value {
        json!({
            "id": "urn:uuid:1",
            "type": "https://trusttasks.org/spec/voting/election/ticket-count/0.1",
            "issuer": COMMUNITY,
            "recipient": BOX,
            "payload": {
                "community": COMMUNITY,
                "electionId": "agm",
                "manifestDigest": digest_multibase(&self.digest),
                "ticketsIssued": tickets,
            },
        })
    }
}

#[test]
fn vot_061_casts_never_revealed_are_off_the_disk_and_revealed_ones_kept_once() {
    let sel = json!({ "community": COMMUNITY, "electionId": "agm" });
    for tickets in [None, Some(9), Some(10)] {
        let dir = Dir::new();
        let kept = std::fs::read_to_string(dir.secrets()).unwrap();
        let nonces: Vec<String> = kept
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l.split_once(' ')?.1).ok())
            .map(|v| v["nonce"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(nonces.len(), 2);
        assert!(dir.on_disk().contains("\"ballot\""));

        let shard = dir.restart().get(COMMUNITY, "agm").expect("served");
        let mut bb = shard.try_lock().expect("nobody else holds it");
        match tickets {
            None => {
                let mut p = sel.clone();
                p["reason"] = json!("Withdrawn.");
                bb.cancel(COMMUNITY, &p, t(DURING)).unwrap();
            }
            Some(n) => {
                // Closed and not counted yet, they are all there still.
                bb.board_head(Caller::Anonymous, &sel, t(AFTER)).unwrap();
                assert_eq!(std::fs::read_to_string(dir.secrets()).unwrap(), kept);
                bb.ticket_count(COMMUNITY, &dir.count(n), t(AFTER)).unwrap();
            }
        }
        assert!(!dir.secrets().exists(), "{tickets:?}");
        let disk = dir.on_disk();
        for nonce in &nonces {
            let times = disk.matches(nonce.as_str()).count();
            assert_eq!(times, usize::from(tickets == Some(10)), "{tickets:?}");
        }
        assert_eq!(disk.contains("\"ballot\""), tickets == Some(10));
        drop(bb);
        assert!(dir.restart().get(COMMUNITY, "agm").is_some());
    }
}

/// What is left of a damaged file is kept for whoever has to mend it, and the election is neither
/// served nor started again.
#[test]
fn vot_061_an_election_whose_secrets_file_is_damaged_is_not_served_nor_changed() {
    let dir = Dir::new();
    let whole = std::fs::read(dir.secrets()).unwrap();
    for left in [None, Some(0), Some(whole.len() / 2), Some(whole.len() - 3)] {
        match left {
            None => std::fs::remove_file(dir.secrets()).unwrap(),
            Some(n) => std::fs::write(dir.secrets(), &whole[..n]).unwrap(),
        }
        let boxes = dir.restart();
        assert!(boxes.get(COMMUNITY, "agm").is_none(), "{left:?}");
        assert!(boxes.for_task(COMMUNITY, "agm").is_err(), "{left:?}");
        let now = std::fs::read(dir.secrets()).ok().map(|b| b.len());
        assert_eq!(now, left);
    }
    std::fs::write(dir.secrets(), &whole).unwrap();
    assert!(dir.restart().get(COMMUNITY, "agm").is_some());
}
