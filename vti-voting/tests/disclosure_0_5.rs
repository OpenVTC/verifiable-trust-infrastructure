//! Open elections registered under `voting/election/register/0.5`, from their casts to their
//! results: committed to until close (VTI-VOT-061), and revealed and counted only where the
//! community's ticket count allows it (VTI-VOT-065 – 067, CONVENTIONS §10).

use std::{sync::Arc, time::SystemTime};

use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use vti_specs::voting::election::ticket_count::v0_1 as ticket_count;
use vti_voting::{
    board::Board,
    commitment::check_reveal,
    election::{Election, ElectionId},
    registrar::Registrar,
    rule_set::project,
    rules::{digest_multibase, manifest_digest},
    service::{
        BallotBox, Caller, CastSecret, ElectionVersion, Failure, NoJournal, Restored,
        TaskVersion::{self, Earlier, V0_5},
    },
    voter::Voter,
};

mod flaky;

use flaky::Flaky;

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";
const ID: &str = "agm-2027";
const DURING: &str = "2026-11-04T12:20:00Z";
const AFTER: &str = "2026-11-08T00:00:00Z";
const ANYONE: Caller<'static> = Caller::Anonymous;

fn t(s: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

fn choice() -> Value {
    json!({
        "electionId": ID,
        "community": COMMUNITY,
        "title": "Annual general meeting",
        "questions": [
            { "key": "budget", "type": "choice", "text": "Approve the budget?",
              "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
              "minSelections": 1, "maxSelections": 1, "optional": false }
        ],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": "2026-11-01T00:00:00Z",
        "votingOpensAt": "2026-11-03T09:30:00Z",
        "votingClosesAt": "2026-11-07T18:20:00Z",
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": BOX,
        "binding": false,
        "allowEarlyClose": true,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    })
}

fn with_text() -> Value {
    let mut m = choice();
    m["questions"].as_array_mut().unwrap().push(json!({
        "key": "why", "type": "text", "text": "Why?", "maxLength": 200, "optional": true
    }));
    m
}

fn sel() -> Value {
    json!({ "community": COMMUNITY, "electionId": ID })
}

fn select(extra: Value) -> Value {
    let mut v = sel();
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    v
}

struct Setup {
    digest: [u8; 32],
    reg: Registrar,
    journal: Arc<Flaky>,
    bb: BallotBox,
}

impl Setup {
    fn new(manifest: Value, floor: u64) -> Self {
        Self::registered(ElectionVersion::V0_5, manifest, floor)
    }

    fn registered(version: ElectionVersion, manifest: Value, floor: u64) -> Self {
        let digest = match version {
            ElectionVersion::V0_5 => manifest_digest(&project(&manifest).unwrap()).unwrap(),
            _ => manifest_digest(&manifest).unwrap(),
        };
        let journal = Arc::new(Flaky::default());
        let mut s = Self {
            digest,
            reg: Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(1)).unwrap(),
            journal: journal.clone(),
            bb: BallotBox::with_journal(BOX, journal),
        };
        let mut p = json!({
            "community": COMMUNITY,
            "manifest": manifest,
            "manifestDigest": digest_multibase(&digest),
            "parameters": {
                "suite": "ps-ddh-bls12381",
                "votingKey": s.reg.public_text(&s.election()).unwrap(),
            },
        });
        if version == ElectionVersion::V0_5 {
            p["crowdFloor"] = json!(floor);
        }
        s.bb.register_at(version, COMMUNITY, &p, t("2026-11-02T08:10:00Z"))
            .unwrap();
        s
    }

    fn election(&self) -> Election {
        Election::new(COMMUNITY, ElectionId::new(ID).unwrap(), self.digest).unwrap()
    }

    /// Voter `n`'s cast for `pick`, with `why` where the election asks. The same voter's tag is
    /// the same each time, and no two casts are the same bytes.
    fn vote(&self, n: u64, pick: &str, why: Option<&str>) -> Value {
        let (params, e) = (self.reg.params(&self.election()), self.election());
        let mut r = StdRng::seed_from_u64(100 + n);
        let voter = Voter::generate(&params, &mut r).unwrap();
        let (req, state) = voter.ticket_request(&params, &e, &mut r).unwrap();
        let id = voter.id(&params).unwrap();
        let pre = self.reg.issue_ticket(&e, &id, &req, &mut r).unwrap();
        let ticket = voter.accept_ticket(&params, &e, &pre, state).unwrap();
        let mut answers = vec![json!({ "question": "budget", "choice": [pick] })];
        answers.extend(why.map(|w| json!({ "question": "why", "text": w })));
        let ballot = json!({
            "electionId": ID,
            "manifestDigest": digest_multibase(&self.digest),
            "answers": answers,
        });
        let cast = voter
            .cast_wire(&params, &ticket, &ballot, &mut rand::rngs::OsRng)
            .unwrap();
        select(json!({ "cast": cast }))
    }

    fn cast(&mut self, p: &Value, now: &str) -> Result<Value, Failure> {
        self.bb.cast_at(V0_5, p, None, t(now))
    }

    /// Voters `0..n` each vote yes.
    fn yes(&mut self, n: u64) {
        for i in 0..n {
            let p = self.vote(i, "yes", None);
            self.cast(&p, DURING).unwrap();
        }
    }

    fn close(&mut self) -> Result<Value, Failure> {
        self.bb
            .close_at(V0_5, COMMUNITY, &sel(), t("2026-11-05T00:00:00Z"))
    }

    fn cancel(&mut self) -> Result<Value, Failure> {
        let p = select(json!({ "reason": "Withdrawn." }));
        self.bb.cancel(COMMUNITY, &p, t("2026-11-05T00:00:00Z"))
    }

    fn count_request(&self, tickets: u64) -> Value {
        json!({
            "id": "urn:uuid:5a1f",
            "type": <ticket_count::Payload as trust_tasks_rs::Payload>::TYPE_URI.to_string(),
            "issuer": COMMUNITY,
            "recipient": BOX,
            "payload": select(json!({
                "manifestDigest": digest_multibase(&self.digest),
                "ticketsIssued": tickets,
            })),
            "proof": { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022" },
        })
    }

    fn count(&mut self, tickets: u64) -> Result<Value, Failure> {
        let request = self.count_request(tickets);
        self.bb.ticket_count(COMMUNITY, &request, t(AFTER))
    }

    fn restored(&self) -> Restored {
        self.journal.contents().remove(0)
    }

    fn restart(&mut self) {
        self.bb = BallotBox::restore(BOX, self.journal.clone(), self.journal.contents()).unwrap();
    }

    /// The board as it is on disk.
    fn entries(&self) -> Vec<Value> {
        let r = self.restored();
        r.entries
            .iter()
            .map(|e| serde_json::from_slice(e).unwrap())
            .collect()
    }

    fn kinds(&self) -> Vec<String> {
        let kind = |e: &Value| e["kind"].as_str().unwrap().to_string();
        self.entries().iter().map(kind).collect()
    }

    fn secrets(&self) -> Vec<(u64, CastSecret)> {
        self.restored().secrets
    }

    fn result(&mut self) -> Result<Value, Failure> {
        let a = self.bb.result(ANYONE, &sel(), t(AFTER))?;
        Ok(a["result"].clone())
    }

    fn show(&mut self, now: &str) -> Value {
        self.bb
            .show_at(ElectionVersion::V0_5, ANYONE, &sel(), t(now))
            .unwrap()["election"]
            .clone()
    }

    fn read(&mut self, version: TaskVersion, now: &str) -> Result<Value, Failure> {
        let q = select(json!({ "from": 0, "limit": 100 }));
        self.bb.board_read_at(version, ANYONE, &q, t(now))
    }

    fn proof(&mut self, leaf: &Value, size: u64, token: &str, now: &str) -> Result<Value, Failure> {
        let q = select(json!({ "leafIndex": leaf, "treeSize": size, "receiptToken": token }));
        self.bb.board_inclusion(ANYONE, &q, t(now))
    }

    /// Withheld for good: nothing disclosed, nothing kept, and a restart changes neither.
    fn assert_withheld(&mut self, why: &str) {
        for _ in 0..2 {
            let f = self.result().unwrap_err();
            assert_eq!(f.local, "notTallied");
            assert!(f.reason.contains(why), "{}", f.reason);
            assert_eq!(self.show(AFTER)["state"], "closed");
            assert_eq!(self.kinds().last().unwrap(), "ticketCount");
            assert!(self.secrets().is_empty());
            self.restart();
        }
    }
}

fn yes_no(result: &Value) -> [u64; 2] {
    let counts = &result["questions"][0]["choice"];
    ["yes", "no"].map(|k| counts[k].as_u64().unwrap())
}

/// Every revealed cast opens the committed one in its place, and the result's head is the board
/// just before the result, its last entry (CONVENTIONS §10.2).
fn assert_disclosed(entries: &[Value]) {
    let kind = |k: &str| -> Vec<usize> {
        (0..entries.len())
            .filter(|i| entries[*i]["kind"] == k)
            .collect()
    };
    let (committed, revealed) = (kind("committedCast"), kind("revealedCast"));
    assert_eq!(committed.len(), revealed.len());
    let count = kind("ticketCount")[0];
    assert!(
        kind("closed")
            .iter()
            .chain(&kind("closedEarly"))
            .all(|c| *c < count)
    );
    for (i, (c, r)) in committed.iter().zip(&revealed).enumerate() {
        assert_eq!(*r, count + 1 + i, "contiguous, after the count");
        check_reveal(*c as u64, &entries[*c], &entries[*r]).unwrap();
    }
    let last = entries.len() - 1;
    assert_eq!(kind("result"), [last]);
    let mut b = Board::new();
    for e in &entries[..last] {
        b.append(&serde_json_canonicalizer::to_vec(e).unwrap());
    }
    let head = &entries[last]["result"]["head"];
    assert_eq!(head["treeSize"], last);
    assert_eq!(head["rootHash"], digest_multibase(&b.root(last).unwrap()));
}

// From the casts to the result

#[test]
fn vot_061_066_an_open_election_is_committed_then_counted_then_revealed_at_the_floor() {
    let mut s = Setup::new(choice(), 10);
    let mut votes: Vec<Value> = (0..3).map(|n| s.vote(n, "yes", None)).collect();
    votes.push(s.vote(3, "no", None));
    for (i, p) in votes.iter().enumerate() {
        let a = s.cast(p, DURING).unwrap();
        assert_eq!(
            (&a["outcome"], &a["leafIndex"]),
            (&json!("counted"), &json!(i + 1))
        );
        // VTI-VOT-061: the receipt carries the entry, and the entry the tag and commitment alone.
        assert_eq!(a["entry"], s.entries()[i + 1]);
        assert_eq!(a["entry"].as_object().unwrap().len(), 3);
        assert_eq!(a["entry"]["tag"], p["cast"]["tag"]);
        assert_eq!(a["head"]["treeSize"], i + 2);
        // Its secret was written first, and not beside the board.
        assert_eq!(s.secrets().len(), i + 1);
    }
    let board = serde_json::to_string(&s.entries()).unwrap();
    assert!(!board.contains("ballot") && !board.contains("nonce"));

    let closed = s.close().unwrap()["election"].clone();
    assert_eq!(
        (&closed["state"], &closed["crowdFloor"]),
        (&json!("closed"), &json!(10))
    );
    assert!(closed.get("ticketsIssued").is_none());
    s.restart();
    let f = s.result().unwrap_err();
    assert_eq!(f.local, "notTallied");
    assert!(f.reason.contains("has not stated"), "{}", f.reason);
    assert_eq!(s.kinds().last().unwrap(), "closedEarly");

    let counted = s.count(10).unwrap()["election"].clone();
    assert_eq!(
        (&counted["state"], &counted["ticketsIssued"]),
        (&json!("tallied"), &json!(10))
    );
    let entries = s.entries();
    assert_eq!(counted["head"]["treeSize"], entries.len());
    assert_disclosed(&entries);
    assert_eq!(entries[6]["request"], s.count_request(10));
    let result = s.result().unwrap();
    assert_eq!(
        (yes_no(&result), &result["ballotsCounted"]),
        ([3, 1], &json!(4))
    );
    // Public now, so not kept twice; and nothing changes with a restart or a repeat.
    assert!(s.secrets().is_empty());
    s.restart();
    assert_eq!(s.result().unwrap(), result);
    assert_eq!(s.count(10).unwrap()["election"]["state"], "tallied");
    assert_eq!(s.entries(), entries);
}

#[test]
fn vot_066_one_ticket_below_the_floor_nothing_is_ever_revealed() {
    let mut s = Setup::new(choice(), 10);
    s.yes(3);
    s.close().unwrap();
    // Kept until the count comes, however long.
    s.restart();
    assert_eq!(s.secrets().len(), 3);
    let a = s.count(9).unwrap();
    assert_eq!(a["election"]["state"], "closed");
    assert_eq!(a["election"]["ticketsIssued"], 9);
    s.assert_withheld("below the crowd floor");
    // The first count stands: a better one does not open the election after all.
    assert_eq!(s.count(9).unwrap()["election"]["state"], "closed");
    assert_eq!(s.count(10).unwrap_err().local, "alreadyCounted");
    s.assert_withheld("below the crowd floor");
    assert_eq!(s.show(AFTER)["ballotsAdmitted"], 3);
}

#[test]
fn vot_067_a_small_group_vote_is_revealed_at_its_own_floor() {
    let mut m = choice();
    m["smallGroup"] = json!(true);
    let mut s = Setup::new(m.clone(), 2);
    s.yes(1);
    s.close().unwrap();
    s.count(1).unwrap();
    s.assert_withheld("below the crowd floor of 2");
    let mut s = Setup::new(m, 2);
    s.yes(1);
    s.close().unwrap();
    s.count(2).unwrap();
    assert_eq!(yes_no(&s.result().unwrap()), [1, 0]);
}

/// The threshold is of distinct tags, whatever the number of tickets.
#[test]
fn vot_065_text_is_revealed_at_the_threshold_and_not_one_ballot_below_it() {
    for voters in [9, 10] {
        let mut s = Setup::new(with_text(), 10);
        for n in 0..voters {
            let p = s.vote(n, "yes", Some(&format!("reason {n}")));
            s.cast(&p, DURING).unwrap();
        }
        // A revote adds an entry and no tag.
        let p = s.vote(0, "no", Some("reason 0, on reflection"));
        assert_eq!(s.cast(&p, DURING).unwrap()["outcome"], "replaced");
        s.close().unwrap();
        s.count(500).unwrap();
        if voters == 9 {
            s.assert_withheld("below the text release threshold");
            continue;
        }
        assert_disclosed(&s.entries());
        let result = s.result().unwrap();
        // In board order, where voter 0's counted ballot is the last.
        let texts = result["questions"][1]["text"].as_array().unwrap();
        let mut want: Vec<String> = (1..10).map(|n| format!("reason {n}")).collect();
        want.push("reason 0, on reflection".into());
        assert_eq!(texts, &want);
    }
}

#[test]
fn vot_066_an_election_without_casts_is_tallied_once_counted() {
    let mut s = Setup::new(choice(), 10);
    s.close().unwrap();
    assert_eq!(s.kinds(), ["opened", "closedEarly"]);
    s.count(10).unwrap();
    assert_eq!(
        s.kinds(),
        ["opened", "closedEarly", "ticketCount", "result"]
    );
    assert_eq!(yes_no(&s.result().unwrap()), [0, 0]);
    // Below the floor it is withheld like any other.
    let mut s = Setup::new(choice(), 10);
    s.close().unwrap();
    s.count(0).unwrap();
    s.assert_withheld("below the crowd floor");
}

#[test]
fn vot_043_a_replaced_cast_is_revealed_and_not_counted() {
    let mut s = Setup::new(choice(), 10);
    let first = s.vote(0, "yes", None);
    let kept = s.cast(&first, DURING).unwrap();
    let other = s.vote(1, "yes", None);
    s.cast(&other, DURING).unwrap();
    let second = s.vote(0, "no", None);
    let a = s.cast(&second, DURING).unwrap();
    assert_eq!(a["outcome"], "replaced");
    // Its head covers the `replaced` entry too.
    assert_eq!(
        (&a["leafIndex"], &a["head"]["treeSize"]),
        (&json!(3), &json!(5))
    );
    // The same ballot attested anew changes nothing, and is answered with the entry it has.
    let again = s.vote(0, "no", None);
    let b = s.cast(&again, DURING).unwrap();
    assert_eq!(b["outcome"], "alreadyCounted");
    assert_eq!(b["entry"], a["entry"]);
    // Before disclosure the board says that a tag voted again, and not how.
    assert_eq!(
        s.kinds(),
        [
            "opened",
            "committedCast",
            "committedCast",
            "committedCast",
            "replaced"
        ]
    );
    s.restart();
    // Sent again after a restart, each is the receipt it was.
    for (p, was) in [(&first, &kept), (&second, &a)] {
        let r = s.cast(p, DURING).unwrap();
        for k in ["leafIndex", "entry", "entryHash", "receiptToken"] {
            assert_eq!(r[k], was[k], "{k}");
        }
    }
    s.close().unwrap();
    s.count(10).unwrap();
    assert_disclosed(&s.entries());
    let result = s.result().unwrap();
    assert_eq!(
        (yes_no(&result), &result["ballotsCounted"]),
        ([1, 1], &json!(2))
    );
}

#[test]
fn vot_061_a_cancelled_election_reveals_nothing_and_keeps_nothing() {
    let mut s = Setup::new(choice(), 10);
    s.yes(2);
    assert_eq!(s.cancel().unwrap()["election"]["state"], "cancelled");
    for _ in 0..2 {
        assert_eq!(s.kinds().last().unwrap(), "cancelled");
        assert!(s.secrets().is_empty());
        assert_eq!(s.result().unwrap_err().local, "notTallied");
        assert_eq!(s.count(10).unwrap_err().local, "notOpen");
        s.restart();
    }
}

// Crashes and failing writes

type Act<'a> = (&'a dyn Fn(&mut Setup) -> Result<Value, Failure>, &'a str);

/// Run `acts` with the process dying after each number of durable writes in turn, restarting it
/// and sending the interrupted request again. Every run has to end as one never interrupted.
fn crash_everywhere(
    acts: &dyn Fn(&Setup) -> Vec<Value>,
    end: &[Act<'_>],
    check: &dyn Fn(&mut Setup),
) {
    for writes in 0.. {
        let mut s = Setup::new(choice(), 10);
        let votes = acts(&s);
        s.journal.die_after(Some(writes));
        let mut died = false;
        let mut revive = |s: &mut Setup, f: Failure| {
            assert!(s.journal.died() && !died, "{f:?}");
            assert_eq!(f.local, "internalError");
            died = true;
            // Nothing is on the board that the ticket count did not allow.
            let kinds = s.kinds();
            let at = |k: &str| kinds.iter().position(|x| x == k);
            if let Some(revealed) = at("revealedCast").or(at("result")) {
                assert!(at("ticketCount").unwrap() < revealed);
            }
            s.journal.die_after(None);
            s.restart();
            // Where the outcome was on the board, starting again finished the deletion.
            let last = s.entries().pop();
            let settled = |e: &Value| {
                e["kind"] == "cancelled"
                    || e["kind"] == "result"
                    || e["request"]["payload"]["ticketsIssued"] == 9
            };
            if last.as_ref().is_some_and(settled) {
                assert!(s.secrets().is_empty());
            }
        };
        for p in &votes {
            if let Err(f) = s.cast(p, DURING) {
                revive(&mut s, f);
                s.cast(p, DURING).unwrap();
            }
        }
        for (act, repeated) in end {
            if let Err(f) = act(&mut s) {
                revive(&mut s, f);
                if let Err(f) = act(&mut s) {
                    assert_eq!(&f.local, repeated, "{f:?}");
                }
            }
        }
        s.journal.die_after(None);
        check(&mut s);
        s.restart();
        check(&mut s);
        if !died {
            assert!(writes > 10, "only {writes} writes");
            return;
        }
    }
}

fn three_votes(s: &Setup) -> Vec<Value> {
    vec![
        s.vote(0, "yes", None),
        s.vote(1, "yes", None),
        s.vote(0, "no", None),
    ]
}

const CLOSE: Act<'static> = (&|s| s.close(), "notOpen");

#[test]
fn a_crash_at_any_write_still_ends_in_every_cast_revealed_and_counted_once() {
    crash_everywhere(&three_votes, &[CLOSE, (&|s| s.count(10), "")], &|s| {
        assert_eq!(yes_no(&s.result().unwrap()), [1, 1]);
        assert_eq!(
            s.kinds(),
            [
                "opened",
                "committedCast",
                "committedCast",
                "committedCast",
                "replaced",
                "closedEarly",
                "ticketCount",
                "revealedCast",
                "revealedCast",
                "revealedCast",
                "result"
            ]
        );
        assert_disclosed(&s.entries());
        assert!(s.secrets().is_empty());
    });
}

#[test]
fn a_crash_at_any_write_still_ends_withheld_with_nothing_kept() {
    crash_everywhere(&three_votes, &[CLOSE, (&|s| s.count(9), "")], &|s| {
        s.assert_withheld("below the crowd floor");
    });
}

#[test]
fn a_crash_at_any_write_still_ends_cancelled_with_nothing_kept() {
    crash_everywhere(&three_votes, &[(&|s| s.cancel(), "notOpen")], &|s| {
        assert_eq!(s.kinds().last().unwrap(), "cancelled");
        assert!(s.secrets().is_empty());
        assert_eq!(s.result().unwrap_err().local, "notTallied");
    });
}

/// The same without a restart: whatever write fails, the next request takes it up from there.
#[test]
fn a_write_that_fails_is_taken_up_by_the_next_request() {
    for kind in ["secret", "committedCast"] {
        let mut s = Setup::new(choice(), 10);
        let p = s.vote(0, "yes", None);
        s.journal.refuse(Some(kind));
        assert_eq!(s.cast(&p, DURING).unwrap_err().local, "internalError");
        assert_eq!(s.kinds(), ["opened"], "{kind}");
        s.journal.refuse(None);
        assert_eq!(s.cast(&p, DURING).unwrap()["outcome"], "counted");
        // The first attempt may have left a secret for the same leaf; the right one is found.
        s.restart();
        s.close().unwrap();
        s.count(10).unwrap();
        assert_eq!(yes_no(&s.result().unwrap()), [1, 0]);
    }
    for (kind, tickets) in [
        ("revealedCast", 10),
        ("result", 10),
        ("forget", 10),
        ("forget", 9),
    ] {
        let mut s = Setup::new(choice(), 10);
        s.yes(2);
        s.close().unwrap();
        s.journal.refuse(Some(kind));
        assert_eq!(s.count(tickets).unwrap_err().local, "internalError");
        assert_eq!(s.result().unwrap_err().local, "internalError", "{kind}");
        assert_eq!(s.secrets().len(), 2, "{kind}");
        s.journal.refuse(None);
        if tickets == 9 {
            s.assert_withheld("below the crowd floor");
        } else {
            assert_eq!(yes_no(&s.result().unwrap()), [2, 0]);
            assert_disclosed(&s.entries());
            assert!(s.secrets().is_empty());
        }
    }
    // A count that was not kept was not taken.
    let mut s = Setup::new(choice(), 10);
    s.close().unwrap();
    s.journal.refuse(Some("ticketCount"));
    assert_eq!(s.count(9).unwrap_err().local, "internalError");
    s.journal.refuse(None);
    assert_eq!(s.count(10).unwrap()["election"]["state"], "tallied");
}

// Secrets lost or wrong

#[test]
fn vot_061_an_election_whose_secrets_are_lost_or_swapped_is_not_served() {
    let mut s = Setup::new(choice(), 10);
    s.yes(3);
    let refused = |r: Restored| {
        let f = BallotBox::restore(BOX, Arc::new(NoJournal), vec![r]).unwrap_err();
        assert!(f.reason.contains(ID), "{}", f.reason);
        for word in ["ballot", "yes", "nonce", "z"] {
            let told = f.reason.replace("never", "");
            assert!(!told.contains(&format!("\"{word}")), "{told}");
        }
        f.reason
    };
    for closed in [false, true] {
        if closed {
            s.close().unwrap();
        }
        let whole = s.restored();
        for lost in 0..3 {
            let mut r = whole.clone();
            r.secrets.remove(lost);
            let why = refused(r);
            assert!(
                why.contains(&format!("entry {} is missing", lost + 1)),
                "{why}"
            );
        }
        let mut r = whole.clone();
        let (a, b) = (r.secrets[0].1.clone(), r.secrets[1].1.clone());
        (r.secrets[0].1, r.secrets[1].1) = (b, a);
        assert!(refused(r).contains("does not open its commitment"));
        // One changed in place: the same cast under another nonce.
        let mut r = whole.clone();
        let nonce = |s: &CastSecret| -> Value {
            serde_json::from_slice::<Value>(&s.to_bytes().unwrap()).unwrap()["nonce"].clone()
        };
        let mut v: Value = serde_json::from_slice(&r.secrets[0].1.to_bytes().unwrap()).unwrap();
        v["nonce"] = nonce(&r.secrets[1].1);
        r.secrets[0].1 = CastSecret::from_bytes(v.to_string().as_bytes()).unwrap();
        assert!(refused(r).contains("does not open its commitment"));
        // One more than the board needs is of a cast that never reached it.
        let mut r = whole.clone();
        r.secrets.insert(0, (1, whole.secrets[2].1.clone()));
        r.secrets.push((9, whole.secrets[2].1.clone()));
        assert!(BallotBox::restore(BOX, Arc::new(NoJournal), vec![r]).is_ok());
    }
    // Half revealed, only those still hidden are needed.
    s.journal.refuse(Some("result"));
    s.count(10).unwrap_err();
    let mut r = s.restored();
    r.entries.pop();
    r.secrets.drain(..2);
    assert!(BallotBox::restore(BOX, Arc::new(NoJournal), vec![r.clone()]).is_ok());
    r.secrets.clear();
    refused(r);
}

#[test]
fn nothing_of_a_secret_is_in_what_is_logged() {
    let mut s = Setup::new(choice(), 10);
    s.yes(1);
    let r = s.restored();
    let v: Value = serde_json::from_slice(&r.secrets[0].1.to_bytes().unwrap()).unwrap();
    assert_eq!(v["cast"]["ballot"]["answers"][0]["choice"], json!(["yes"]));
    let said = format!("{:?} {:?} {:?}", r.secrets, r.clone(), s.journal.contents());
    assert!(said.contains("redacted"));
    assert!(!said.contains(v["nonce"].as_str().unwrap()));
    assert!(!said.contains("ballot\""));
    assert!(CastSecret::from_bytes(b"{\"nonce\":\"z1\",\"cast\":{}}").is_none());
}

// Boards that disclose what they may not

#[test]
fn a_board_out_of_order_is_not_restored() {
    let mut s = Setup::new(choice(), 10);
    s.yes(2);
    let voting = s.restored();
    s.close().unwrap();
    s.count(10).unwrap();
    let done = s.restored();
    // opened, 2 committed, closedEarly, ticketCount, 2 revealed, result.
    let entry = |i: usize| done.entries[i].clone();
    let below = |i: usize| {
        let mut e: Value = serde_json::from_slice(&entry(i)).unwrap();
        e["request"]["payload"]["ticketsIssued"] = json!(9);
        serde_json::to_vec(&e).unwrap()
    };
    let other = |e: Value| serde_json::to_vec(&e).unwrap();
    let vote = s.vote(5, "yes", None);
    for (what, entries, why) in [
        (
            "revealed while voting",
            vec![entry(5)],
            "may not be disclosed",
        ),
        ("counted while voting", vec![entry(4)], "before the close"),
        (
            "revealed without a count",
            vec![entry(3), entry(5)],
            "may not be disclosed",
        ),
        (
            "a result without a count",
            vec![entry(3), entry(7)],
            "may not be disclosed",
        ),
        (
            "revealed below the floor",
            vec![entry(3), below(4), entry(5)],
            "may not be disclosed",
        ),
        (
            "counted twice",
            vec![entry(3), entry(4), entry(4)],
            "a second one",
        ),
        (
            "revealed out of order",
            vec![entry(3), entry(4), entry(6)],
            "names another entry",
        ),
        (
            "revealed twice",
            vec![entry(3), entry(4), entry(5), entry(5)],
            "names another entry",
        ),
        (
            "a result too early",
            vec![entry(3), entry(4), entry(5), entry(7)],
            "every cast is",
        ),
        (
            "something between",
            vec![
                entry(3),
                entry(4),
                entry(5),
                other(json!({ "kind": "electionKey" })),
            ],
            "not the next cast",
        ),
        (
            "cast after the close",
            vec![entry(3), entry(1)],
            "outside the voting window",
        ),
        (
            "cast in the clear",
            vec![other(json!({ "kind": "cast", "cast": vote["cast"] }))],
            "in the clear",
        ),
        (
            "encrypted",
            vec![other(json!({ "kind": "encryptedCast", "cast": {} }))],
            "in an open election",
        ),
        (
            "cancelled after the close",
            vec![entry(3), other(json!({ "kind": "cancelled" }))],
            "already closed",
        ),
        (
            "after the result",
            vec![entry(3), entry(4), entry(5), entry(6), entry(7), entry(7)],
            "last entry",
        ),
        (
            "a later kind",
            vec![other(json!({ "kind": "novel" }))],
            "novel",
        ),
    ] {
        let mut r = voting.clone();
        r.entries.extend(entries);
        r.batch = done.batch;
        r.batch.as_mut().unwrap().size = 1;
        let f = BallotBox::restore(BOX, Arc::new(NoJournal), vec![r]).unwrap_err();
        assert!(f.reason.contains(why), "{what}: {}", f.reason);
    }
}

// The ticket count

#[test]
fn vot_066_no_ticket_count_is_taken_before_the_close() {
    let mut s = Setup::new(choice(), 10);
    s.yes(1);
    let p = s.count_request(10);
    for now in ["2026-11-02T09:00:00Z", DURING, "2026-11-07T18:19:59Z"] {
        let f = s.bb.ticket_count(COMMUNITY, &p, t(now)).unwrap_err();
        assert_eq!(f.local, "notOpen");
    }
    assert_eq!(s.kinds(), ["opened", "committedCast"]);
    // At the close itself it is, the close being entered first.
    let a = s.bb.ticket_count(COMMUNITY, &p, t("2026-11-07T18:20:00Z"));
    assert_eq!(a.unwrap()["election"]["state"], "tallied");
    assert_disclosed(&s.entries());
}

#[test]
fn vot_066_only_the_communitys_own_count_for_this_election_is_taken() {
    let mut s = Setup::new(choice(), 10);
    s.yes(1);
    s.close().unwrap();
    let good = s.count_request(10);
    let entries = s.entries();
    let mallory = "did:web:mallory.example";
    let mut refused = |signer: &str, change: &dyn Fn(&mut Value)| {
        let mut p = good.clone();
        change(&mut p);
        let f = s.bb.ticket_count(signer, &p, t(AFTER)).unwrap_err();
        f.local
    };
    // Proven to be by somebody else, whatever it says of itself.
    assert_eq!(refused(mallory, &|_| {}), "permissionDenied");
    assert_eq!(
        refused(mallory, &|p| p["issuer"] = json!(mallory)),
        "permissionDenied"
    );
    assert_eq!(
        refused(COMMUNITY, &|p| p["issuer"] = json!(mallory)),
        "permissionDenied"
    );
    // Before whether there is such an election is said.
    let elsewhere = |p: &mut Value| p["payload"]["electionId"] = json!("another");
    assert_eq!(refused(mallory, &elsewhere), "permissionDenied");
    assert_eq!(refused(COMMUNITY, &elsewhere), "electionUnknown");
    let digest = digest_multibase(&[7; 32]);
    let other = |p: &mut Value| p["payload"]["manifestDigest"] = json!(digest);
    assert_eq!(refused(COMMUNITY, &other), "manifestMismatch");
    let task =
        |p: &mut Value| p["type"] = json!("https://trusttasks.org/spec/voting/election/close/0.2");
    assert_eq!(refused(COMMUNITY, &task), "malformedRequest");
    let negative = |p: &mut Value| p["payload"]["ticketsIssued"] = json!(-1);
    assert_eq!(refused(COMMUNITY, &negative), "malformedRequest");
    assert_eq!(s.entries(), entries);

    // An election from before there was a floor takes none, open or closed.
    let mut old = Setup::registered(ElectionVersion::V0_4, choice(), 0);
    assert_eq!(old.count(10).unwrap_err().local, "countNotTaken");
}

// Receipts and the hour

/// VTI-VOT-054, CONVENTIONS §10.4: a receipt says how large the board was when it was given, and
/// goes on saying that, whatever has been cast since.
#[test]
fn vot_054_a_receipt_says_no_more_when_asked_for_again() {
    let mut s = Setup::new(choice(), 10);
    let first = s.vote(0, "yes", None);
    let a = s.cast(&first, "2026-11-04T12:20:00Z").unwrap();
    let later = s.vote(1, "no", None);
    s.cast(&later, "2026-11-04T12:21:00Z").unwrap();
    for _ in 0..2 {
        let b = s.cast(&first, "2026-11-04T12:22:00Z").unwrap();
        assert_eq!(b["head"]["treeSize"], a["head"]["treeSize"]);
        assert_eq!(b["head"]["rootHash"], a["head"]["rootHash"]);
        assert_eq!(b["entry"], a["entry"]);
        s.restart();
    }
    // The same ballot attested anew says as little.
    let again = s.vote(0, "yes", None);
    let b = s.cast(&again, "2026-11-04T12:23:00Z").unwrap();
    assert_eq!(
        (&b["outcome"], &b["head"]["treeSize"]),
        (&json!("alreadyCounted"), &json!(2))
    );
}

#[test]
fn vot_054_a_receipts_holder_proves_its_cast_at_its_own_size_and_learns_no_other() {
    for visibility in ["public", "private"] {
        let mut m = choice();
        m["board"]["visibility"] = json!(visibility);
        let mut s = Setup::new(m, 10);
        let receipts: Vec<Value> = (0..3)
            .map(|n| {
                let p = s.vote(n, "yes", None);
                s.cast(&p, DURING).unwrap()
            })
            .collect();
        let (mine, token) = (&receipts[1], receipts[1]["receiptToken"].as_str().unwrap());
        assert_eq!(mine["head"]["treeSize"], 3);
        for _ in 0..2 {
            let leaf = &mine["leafIndex"];
            s.proof(leaf, 3, token, DURING).unwrap();
            // Reached or not, any other size is refused in the same words.
            let refusals = [2, 4, 5, 900].map(|n| s.proof(leaf, n, token, DURING).unwrap_err());
            assert!(
                refusals
                    .iter()
                    .all(|f| *f == refusals[0] || f.local == "outOfRange")
            );
            assert_eq!(refusals[1], refusals[3]);
            assert_eq!(refusals[2].local, "outOfRange");
            // Another's leaf at a size the holder knows, and a token of nobody's.
            assert!(s.proof(&json!(1), 3, token, DURING).is_err());
            assert!(s.proof(leaf, 3, "zNobody", DURING).is_err());
            s.restart();
        }
        // Still so once nothing else of the cast is kept.
        s.cancel().unwrap();
        s.restart();
        s.proof(&mine["leafIndex"], 3, token, AFTER).unwrap();
    }
}

#[test]
fn vot_054_the_count_of_ballots_moves_with_the_hour() {
    let mut s = Setup::new(choice(), 10);
    let mut told = |now: &str, vote: Option<(u64, &str)>| {
        let now = format!("2026-11-04T{now}Z");
        if let Some((n, pick)) = vote {
            let p = s.vote(n, pick, None);
            s.cast(&p, &now).unwrap();
        }
        let e = s.show(&now);
        (
            e["ballotsAdmitted"].as_u64().unwrap(),
            e["head"]["treeSize"].as_u64().unwrap(),
        )
    };
    assert_eq!(told("10:00:00", None), (0, 1));
    assert_eq!(told("10:20:00", Some((0, "yes"))), (0, 1));
    assert_eq!(told("10:30:00", Some((1, "yes"))), (0, 1));
    assert_eq!(told("11:00:00", None), (2, 3));
    // A revote is one ballot, and two more entries an hour on.
    assert_eq!(told("11:10:00", Some((0, "no"))), (2, 3));
    assert_eq!(told("11:20:00", Some((2, "yes"))), (2, 3));
    assert_eq!(told("12:00:00", None), (3, 6));
    // The close publishes everything (CONVENTIONS §10.4).
    s.cast(&s.vote(3, "yes", None), "2026-11-04T12:10:00Z")
        .unwrap();
    s.close().unwrap();
    assert_eq!(s.show(AFTER)["ballotsAdmitted"], 4);
}

// Older versions of the tasks

/// CONVENTIONS §10: whichever version names it, the election runs under its own rules.
#[test]
fn an_older_task_on_a_0_5_election_commits_and_discloses_no_sooner() {
    let mut s = Setup::new(choice(), 10);
    let p = s.vote(0, "yes", None);
    let a = s.bb.cast(&p, t(DURING)).unwrap();
    assert_eq!(a["outcome"], "counted");
    assert!(a.get("entry").is_none());
    assert_eq!(s.kinds(), ["opened", "committedCast"]);
    // The costly check outside the ballot box, as the service runs it.
    let p = s.vote(1, "no", None);
    let check = s.bb.cast_check(&p, t(DURING)).unwrap().unwrap();
    let verified = check.run().unwrap();
    s.bb.cast_verified(&p, &verified, t(DURING)).unwrap();

    let closed =
        s.bb.close(COMMUNITY, &sel(), t("2026-11-05T00:00:00Z"))
            .unwrap();
    assert_eq!(closed["election"]["state"], "closed");
    assert!(closed["election"].get("crowdFloor").is_none());
    let f = s.read(Earlier, AFTER).unwrap_err();
    assert_eq!((f.local, f.standard), ("unsupportedVersion", true));
    assert!(f.reason.contains("voting/board/read/0.3"));
    let q = select(json!({ "from": 0, "limit": 1 }));
    s.bb.board_read(ANYONE, &q, t(AFTER)).unwrap();
    let read = s.read(V0_5, AFTER).unwrap();
    assert_eq!(read["entries"].as_array().unwrap().len(), 4);
    s.count(10).unwrap();
    assert_eq!(
        s.read(V0_5, AFTER).unwrap()["entries"]
            .as_array()
            .unwrap()
            .len(),
        8
    );

    // And a newer task on an older election adds nothing to it.
    let mut old = Setup::registered(ElectionVersion::V0_4, choice(), 0);
    let p = old.vote(0, "yes", None);
    let a = old.cast(&p, DURING).unwrap();
    assert!(a.get("entry").is_none());
    assert_eq!(old.kinds(), ["opened", "cast"]);
    let closed = old.close().unwrap();
    assert_eq!(closed["election"]["state"], "tallied");
    assert!(closed["election"].get("crowdFloor").is_none());
    assert!(old.secrets().is_empty());
}

/// An election withheld for good is finished. One whose count may still come is not, and is counted
/// apart from those still to be run.
#[test]
fn an_election_awaiting_its_count_is_counted_apart_and_a_withheld_one_not_at_all() {
    let load = |s: &Setup| {
        let l = s.bb.load(COMMUNITY);
        (l.unfinished, l.awaiting_count)
    };
    let mut s = Setup::new(choice(), 10);
    assert_eq!(load(&s), (1, 0));
    s.close().unwrap();
    assert_eq!(load(&s), (0, 1));
    s.restart();
    assert_eq!(load(&s), (0, 1));
    s.count(9).unwrap();
    assert_eq!(load(&s), (0, 0));
    s.restart();
    assert_eq!(load(&s), (0, 0));
}
