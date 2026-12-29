//! The auditor over a real board: an election run through the ballot box, then its board
//! re-verified from the published key alone — and every kind of tampering caught.

use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use std::time::SystemTime;
use vti_voting::{
    audit::{AuditFailure, Evidence, HeadRef, audit},
    board::Board,
    election::{Election, ElectionId},
    registrar::Registrar,
    rule_set::RuleSet,
    rules::{digest_multibase, manifest_digest},
    service::{BallotBox, Caller},
    voter::Voter,
};

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";

fn t(s: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

fn manifest(revote: &str) -> Value {
    json!({
        "electionId": "agm-2027",
        "community": COMMUNITY,
        "questions": [{ "key": "budget", "type": "choice",
            "options": [{ "key": "yes" }, { "key": "no" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": "2026-11-01T00:00:00Z",
        "votingOpensAt": "2026-11-03T00:00:00Z",
        "votingClosesAt": "2026-11-07T18:00:00Z",
        "revote": revote,
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": BOX,
        "binding": false,
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    })
}

/// A closed election: three voters, one of whom changed their vote. Returns everything a
/// certification reads, and a checkpoint taken while voting was open.
struct Run {
    reg: Registrar,
    manifest: Value,
    entries: Vec<Value>,
    head: HeadRef,
    checkpoint: HeadRef,
    result: Value,
}

fn run(revote: &str) -> Run {
    let ballots = [
        (10u64, vec!["yes", "no"]),
        (20, vec!["yes"]),
        (30, vec!["no"]),
    ]
    .map(|(seed, choices)| {
        let answers = choices
            .into_iter()
            .filter(|c| !(revote == "refuse" && *c == "no" && seed == 10))
            .map(|c| json!([{ "question": "budget", "choice": [c] }]))
            .collect();
        (seed, answers)
    });
    run_with(manifest(revote), &ballots)
}

/// [`run`], of any manifest: each voter's seed, and the answers of each ballot they cast.
fn run_with(manifest: Value, ballots: &[(u64, Vec<Value>)]) -> Run {
    let reg = Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(1)).unwrap();
    let digest = manifest_digest(&manifest).unwrap();
    let mut bb = BallotBox::new(BOX);
    let sel = json!({ "community": COMMUNITY, "electionId": "agm-2027" });
    bb.register(
        COMMUNITY,
        &json!({
            "community": COMMUNITY,
            "manifest": manifest,
            "manifestDigest": digest_multibase(&digest),
            "parameters": { "suite": "ps-ddh-bls12381", "votingKey": reg.public_text(&Election::new(COMMUNITY, ElectionId::new("agm-2027").unwrap(), digest).unwrap()).unwrap() },
        }),
        t("2026-10-30T00:00:00Z"),
    )
    .unwrap();
    let election = Election::new(COMMUNITY, ElectionId::new("agm-2027").unwrap(), digest).unwrap();
    let params = reg.params(&election);
    let ballot = |answers: &Value| {
        json!({
            "electionId": "agm-2027",
            "manifestDigest": digest_multibase(&digest),
            "answers": answers,
        })
    };
    let now = t("2026-11-04T00:00:00Z");
    let mut checkpoint = None;
    for (seed, cast_in_turn) in ballots {
        let mut r = StdRng::seed_from_u64(*seed);
        let v = Voter::generate(&params, &mut r).unwrap();
        let (req, st) = v.ticket_request(&params, &election, &mut r).unwrap();
        let pre = reg
            .issue_ticket(&election, &v.id(&params).unwrap(), &req, &mut r)
            .unwrap();
        let ticket = v.accept_ticket(&params, &election, &pre, st).unwrap();
        for answers in cast_in_turn {
            let cast = v
                .cast_wire(&params, &ticket, &ballot(answers), &mut r)
                .unwrap();
            bb.cast(
                &json!({ "community": COMMUNITY, "electionId": "agm-2027", "cast": cast }),
                now,
            )
            .unwrap();
        }
        if checkpoint.is_none() {
            let head = bb.board_head(Caller::Anonymous, &sel, now).unwrap();
            checkpoint = Some(HeadRef::from_wire(&head["head"]).unwrap());
        }
    }
    let after = t("2026-11-08T00:00:00Z");
    let result = bb.result(Caller::Anonymous, &sel, after).unwrap()["result"].clone();
    let head = bb.board_head(Caller::Anonymous, &sel, after).unwrap()["head"].clone();
    let read = bb
        .board_read(
            Caller::Anonymous,
            &json!({ "community": COMMUNITY, "electionId": "agm-2027", "from": 0, "limit": 100 }),
            after,
        )
        .unwrap();
    let entries = read["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["entry"].clone())
        .collect();
    Run {
        reg,
        manifest,
        entries,
        head: HeadRef::from_wire(&head).unwrap(),
        checkpoint: checkpoint.unwrap(),
        result,
    }
}

fn check(r: &Run, entries: &[Value], result: &Value, tickets: u64) -> Result<u64, AuditFailure> {
    let params = r.reg.params(&election_of(r));
    audit(Evidence {
        rules: RuleSet::Earlier,
        manifest: &r.manifest,
        params: &params,
        entries,
        head: r.head,
        checkpoints: &[r.checkpoint],
        result: Some(result),
        tickets_issued: Some(tickets),
        proven: &Default::default(),
    })
    .map(|v| v.ballots_counted)
}

#[test]
fn an_honest_board_verifies_from_the_published_key_alone() {
    let r = run("replace");
    assert_eq!(check(&r, &r.entries, &r.result, 3), Ok(3));
    assert_eq!(
        r.result["questions"][0]["choice"],
        json!({ "yes": 1, "no": 2 })
    );
}

#[test]
fn every_kind_of_tampering_is_caught() {
    let r = run("replace");

    // An entry rewritten: the board no longer hashes to its head.
    let mut rewritten = r.entries.clone();
    let i = rewritten.iter().position(|e| e["kind"] == "cast").unwrap();
    rewritten[i]["cast"]["ballot"]["answers"][0]["choice"] = json!(["no"]);
    assert_eq!(
        check(&r, &rewritten, &r.result, 3),
        Err(AuditFailure::RootMismatch)
    );

    // A checkpoint the board does not extend: the ballot box rewrote history after it.
    let params = r.reg.params(&election_of(&r));
    let forged = HeadRef {
        tree_size: r.checkpoint.tree_size,
        root: [7u8; 32],
    };
    assert_eq!(
        audit(Evidence {
            rules: RuleSet::Earlier,
            manifest: &r.manifest,
            params: &params,
            entries: &r.entries,
            head: r.head,
            checkpoints: &[forged],
            result: Some(&r.result),
            tickets_issued: Some(3),
            proven: &Default::default(),
        })
        .unwrap_err(),
        AuditFailure::CheckpointInconsistent {
            tree_size: r.checkpoint.tree_size
        }
    );

    // A published result other than the board's.
    let mut inflated = r.result.clone();
    inflated["questions"][0]["choice"]["yes"] = json!(2);
    assert!(matches!(
        check(&r, &r.entries, &inflated, 3),
        Err(AuditFailure::ResultMismatch(_))
    ));

    // More ballots than the community issued tickets for.
    assert_eq!(
        check(&r, &r.entries, &r.result, 2),
        Err(AuditFailure::CountExceedsTickets {
            counted: 3,
            issued: 2
        })
    );

    // Another community's key: no cast verifies.
    let other = Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(99)).unwrap();
    let other_params = other.params(&election_of(&r));
    assert!(matches!(
        audit(Evidence {
            rules: RuleSet::Earlier,
            manifest: &r.manifest,
            params: &other_params,
            entries: &r.entries,
            head: r.head,
            checkpoints: &[],
            result: Some(&r.result),
            tickets_issued: Some(3),
            proven: &Default::default(),
        }),
        Err(AuditFailure::CastInvalid { .. })
    ));
}

#[test]
fn a_refuse_board_verifies_too() {
    let r = run("refuse");
    assert_eq!(check(&r, &r.entries, &r.result, 3), Ok(3));
}

/// VTI-VOT-065: a result lists the written answers in the order their ballots are on the board,
/// so that an auditor recomputes the very result the ballot box published.
#[test]
fn vot_065_written_answers_are_in_board_order_and_certify() {
    let mut m = manifest("replace");
    m["questions"] = json!([{ "key": "why", "type": "text", "maxLength": 40, "optional": false }]);
    let says = |text: String| json!([{ "question": "why", "text": text }]);
    let mut ballots: Vec<_> = (0..12u64)
        .map(|i| (100 + i, vec![says(format!("answer {i}"))]))
        .collect();
    // The first voter changes their answer at once: it stands where the later cast does.
    ballots[0].1.push(says("changed".into()));
    let r = run_with(m, &ballots);
    let said: Vec<String> = std::iter::once("changed".to_string())
        .chain((1..12).map(|i| format!("answer {i}")))
        .collect();
    assert_eq!(r.result["questions"][0]["text"], json!(said));
    assert_eq!(check(&r, &r.entries, &r.result, 12), Ok(12));
}

/// `voting/election/cancel` item 5: a cancelled election never has a result. A ballot box that
/// records one, and signs the board with it, is not certified.
#[test]
fn vot_071_a_result_on_a_cancelled_board_does_not_certify() {
    let mut r = run("replace");
    let root = |entries: &[Value], size: usize| {
        let mut b = Board::new();
        for e in entries {
            b.append(&serde_json_canonicalizer::to_vec(e).unwrap());
        }
        b.root(size).unwrap()
    };
    let closed = r.entries.iter().position(|e| e["kind"] == "closed");
    r.entries[closed.unwrap()]["kind"] = json!("cancelled");
    let last = r.entries.len() - 1;
    r.entries[last]["result"]["head"]["rootHash"] =
        json!(digest_multibase(&root(&r.entries, last)));
    r.head.root = root(&r.entries, last + 1);
    assert_eq!(
        check(&r, &r.entries, &r.entries[last]["result"], 3),
        Err(AuditFailure::OrderInvalid {
            index: last as u64,
            reason: "a result after the election was cancelled".into()
        })
    );
}

/// The election a run registered.
fn election_of(r: &Run) -> Election {
    Election::new(
        COMMUNITY,
        ElectionId::new("agm-2027").unwrap(),
        manifest_digest(&r.manifest).unwrap(),
    )
    .unwrap()
}
