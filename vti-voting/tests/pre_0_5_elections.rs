//! Elections registered before `voting/election/register/0.5` keep their digest, their stored
//! registration and their board, byte for byte. `fixtures/pre_0_5_election.json` was written by
//! the code as it stood before the rules of 0.5 were added.

use std::{sync::Arc, time::SystemTime};

use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use vti_voting::{
    election::{Election, ElectionId},
    registrar::Registrar,
    rules::{digest_multibase, manifest_digest},
    service::{BallotBox, Caller, MemoryJournal, Restored, StoredElection},
    voter::Voter,
};

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";

fn t(s: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(s).expect("an instant")
}

fn manifest() -> Value {
    json!({
        "electionId": "agm-2027",
        "community": COMMUNITY,
        "title": "Annual general meeting 2027 — Zoë's",
        "description": "Two questions.",
        "questions": [
            { "key": "budget", "type": "choice", "text": "Approve the 2027 budget?",
              "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
              "minSelections": 1, "maxSelections": 1, "optional": false },
            { "key": "improve", "type": "text", "text": "What next?", "maxLength": 200,
              "optional": true }
        ],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": "2026-11-01T00:00:00Z",
        "votingOpensAt": "2026-11-03T00:00:00Z",
        "votingClosesAt": "2026-11-07T18:00:00Z",
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": BOX,
        "binding": false,
        "allowEarlyClose": false,
        "resultsBeforeClose": true,
        "textReleaseThreshold": 1
    })
}

/// Register the manifest, run the election to its result, and say what the journal then holds.
fn run() -> Value {
    let manifest = manifest();
    let digest = manifest_digest(&manifest).unwrap();
    let election = Election::new(COMMUNITY, ElectionId::new("agm-2027").unwrap(), digest).unwrap();
    let reg = Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(1)).unwrap();
    let journal = Arc::new(MemoryJournal::default());
    let mut bb = BallotBox::with_journal(BOX, journal.clone());
    let payload = json!({
        "community": COMMUNITY,
        "manifest": manifest,
        "manifestDigest": digest_multibase(&digest),
        "parameters": {
            "suite": "ps-ddh-bls12381",
            "votingKey": reg.public_text(&election).unwrap(),
        },
    });
    bb.register(COMMUNITY, &payload, t("2026-10-30T00:00:00Z"))
        .unwrap();
    // One voter, who votes and then votes otherwise.
    let params = reg.params(&election);
    let mut r = StdRng::seed_from_u64(2);
    let voter = Voter::generate(&params, &mut r).unwrap();
    let (req, state) = voter.ticket_request(&params, &election, &mut r).unwrap();
    let pre = reg
        .issue_ticket(&election, &voter.id(&params).unwrap(), &req, &mut r)
        .unwrap();
    let ticket = voter
        .accept_ticket(&params, &election, &pre, state)
        .unwrap();
    for choice in ["yes", "no"] {
        let ballot = json!({
            "electionId": "agm-2027",
            "manifestDigest": digest_multibase(&digest),
            "answers": [
                { "question": "budget", "choice": [choice] },
                { "question": "improve", "text": "Longer hours" },
            ],
        });
        let cast = voter.cast_wire(&params, &ticket, &ballot, &mut r).unwrap();
        let payload = json!({ "community": COMMUNITY, "electionId": "agm-2027", "cast": cast });
        bb.cast(&payload, t("2026-11-04T00:00:00Z")).unwrap();
    }
    let show = json!({ "community": COMMUNITY, "electionId": "agm-2027" });
    let shown = bb
        .show(Caller::Anonymous, &show, t("2026-11-08T00:00:00Z"))
        .unwrap();
    assert_eq!(shown["election"]["state"], "tallied");
    held(&journal, &digest)
}

fn held(journal: &MemoryJournal, digest: &[u8; 32]) -> Value {
    let [r]: [Restored; 1] = journal.contents().try_into().unwrap();
    let entries: Vec<String> = r
        .entries
        .into_iter()
        .map(|e| String::from_utf8(e).unwrap())
        .collect();
    json!({
        "manifestDigest": digest_multibase(digest),
        "registration": serde_json::to_string(&r.election.unwrap()).unwrap(),
        "entries": entries,
    })
}

#[test]
fn vot_066_an_election_registered_before_0_5_is_unchanged() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/pre_0_5_election.json"
    );
    if std::env::var_os("WRITE_FIXTURE").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&run()).unwrap() + "\n").unwrap();
    }
    let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(run(), fixture);

    // And what was stored then is read back as it was written, and still runs.
    let stored = fixture["registration"].as_str().unwrap();
    let election: StoredElection = serde_json::from_str(stored).unwrap();
    assert_eq!(serde_json::to_string(&election).unwrap(), stored);
    let entries = fixture["entries"].as_array().unwrap();
    let restored = Restored {
        election: Some(election),
        entries: entries
            .iter()
            .map(|e| e.as_str().unwrap().as_bytes().to_vec())
            .collect(),
        ..Restored::default()
    };
    let mut bb =
        BallotBox::restore(BOX, Arc::new(MemoryJournal::default()), vec![restored]).unwrap();
    let show = json!({ "community": COMMUNITY, "electionId": "agm-2027" });
    let shown = bb
        .show(Caller::Anonymous, &show, t("2026-11-09T00:00:00Z"))
        .unwrap();
    assert_eq!(shown["election"]["state"], "tallied");
    assert_eq!(
        shown["election"]["manifestDigest"],
        fixture["manifestDigest"]
    );
    assert_eq!(shown["election"]["head"]["treeSize"], entries.len());
}
