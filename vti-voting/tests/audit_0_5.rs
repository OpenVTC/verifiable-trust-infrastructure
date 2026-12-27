//! The audit of open elections registered under `voting/election/register/0.5`: boards a real
//! ballot box kept, at each of their ends, and the same boards as a dishonest one would sign them,
//! with every head and the result's own made to fit, so that what fails is the rule that was broken
//! (CONVENTIONS §3.9, §10; VTI-VOT-061, 065 – 067, 070 – 072). The encrypted levels are in
//! `encrypted_elections.rs`.

use std::time::SystemTime;

use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use vti_specs::voting::election::ticket_count::v0_1 as ticket_count;
use vti_voting::{
    audit::{AuditFailure, Evidence, HeadRef, Outcome, Verified, audit, outcome},
    board::Board,
    commitment::{Nonce, commit},
    disclosure::Withheld,
    election::{Election, ElectionId},
    registrar::Registrar,
    rule_set::{CrowdRules, RuleSet, project},
    rules::{digest_multibase, manifest_digest},
    scheme::VotingParams,
    service::{
        BallotBox, Caller, ElectionVersion,
        TaskVersion::{self, V0_5},
    },
    steps::ProvenRequests,
    voter::Voter,
};

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";
const ID: &str = "agm-2027";
const DURING: &str = "2026-11-04T12:20:00Z";
const AFTER: &str = "2026-11-08T00:00:00Z";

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
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    })
}

fn with_text(threshold: u64) -> Value {
    let mut m = choice();
    m["textReleaseThreshold"] = json!(threshold);
    m["questions"].as_array_mut().unwrap().push(json!({
        "key": "why", "type": "text", "text": "Why?", "maxLength": 200, "optional": true
    }));
    m
}

fn small_group() -> Value {
    let mut m = choice();
    m["smallGroup"] = json!(true);
    m
}

fn select(extra: Value) -> Value {
    let mut v = json!({ "community": COMMUNITY, "electionId": ID });
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    v
}

/// A future that is ready at once, without a runtime.
fn ready<F: Future>(f: F) -> F::Output {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(f).as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => unreachable!("every verifier here is ready at once"),
    }
}

/// The community, its voters, and an honest ballot box.
struct Setup {
    manifest: Value,
    floor: u64,
    digest: [u8; 32],
    reg: Registrar,
    bb: BallotBox,
}

impl Setup {
    fn new(manifest: Value, floor: u64) -> Self {
        let digest = manifest_digest(&project(&manifest).unwrap()).unwrap();
        let mut s = Self {
            manifest,
            floor,
            digest,
            reg: Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(1)).unwrap(),
            bb: BallotBox::new(BOX),
        };
        let p = json!({
            "community": COMMUNITY,
            "manifest": s.manifest,
            "manifestDigest": digest_multibase(&digest),
            "parameters": {
                "suite": "ps-ddh-bls12381",
                "votingKey": s.reg.public_text(&s.election()).unwrap(),
            },
            "crowdFloor": floor,
        });
        s.bb.register_at(
            ElectionVersion::V0_5,
            COMMUNITY,
            &p,
            t("2026-11-02T08:10:00Z"),
        )
        .unwrap();
        s
    }

    fn election(&self) -> Election {
        Election::new(COMMUNITY, ElectionId::new(ID).unwrap(), self.digest).unwrap()
    }

    /// Voter `n`'s cast: the same tag each time, and never the same bytes.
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
        voter
            .cast_wire(&params, &ticket, &ballot, &mut rand::rngs::OsRng)
            .map(|c| serde_json::to_value(c).unwrap())
            .unwrap()
    }

    fn cast(&mut self, n: u64, pick: &str, why: Option<&str>) {
        let p = select(json!({ "cast": self.vote(n, pick, why) }));
        self.bb.cast_at(V0_5, &p, None, t(DURING)).unwrap();
    }

    /// The community's signed count, whatever it says.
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

    fn count(&mut self, tickets: u64) {
        let request = self.count_request(tickets);
        self.bb.ticket_count(COMMUNITY, &request, t(AFTER)).unwrap();
    }

    /// What an auditor reads at `now`, with `tickets` as the community's issuance record has it.
    fn read(&mut self, now: &str, tickets: u64) -> Case {
        let who = Caller::Anonymous;
        let page = select(json!({ "from": 0, "limit": 1000 }));
        let read = self
            .bb
            .board_read_at(TaskVersion::V0_5, who, &page, t(now))
            .unwrap();
        let entries: Vec<Value> = read["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["entry"].clone())
            .collect();
        let head = self.bb.board_head(who, &select(json!({})), t(now)).unwrap();
        let result = self.bb.result(who, &select(json!({})), t(now)).ok();
        let signed = entries
            .iter()
            .filter(|e| e["kind"] == "ticketCount")
            .map(|e| (e["request"].clone(), COMMUNITY.to_string()))
            .collect();
        Case {
            manifest: self.manifest.clone(),
            rules: RuleSet::V0_5(CrowdRules::registered(&self.manifest, self.floor).unwrap()),
            params: self.reg.params(&self.election()),
            entries,
            head: HeadRef::from_wire(&head["head"]).unwrap(),
            checkpoints: Vec::new(),
            result: result.map(|r| r["result"].clone()),
            tickets: Some(tickets),
            signed,
        }
    }
}

/// Everything an audit takes. `signed` is every document whose proof verifies, and as whose.
#[derive(Clone)]
struct Case {
    manifest: Value,
    rules: RuleSet,
    params: VotingParams,
    entries: Vec<Value>,
    head: HeadRef,
    checkpoints: Vec<HeadRef>,
    result: Option<Value>,
    tickets: Option<u64>,
    signed: Vec<(Value, String)>,
}

impl Case {
    fn with<T>(&self, f: impl FnOnce(Evidence<'_>) -> T) -> T {
        let proven = ready(ProvenRequests::prove(&self.entries, |r: Value| {
            let signer = self.signed.iter().find(|(d, _)| *d == r);
            std::future::ready(signer.map(|(_, who)| who.clone()))
        }));
        f(Evidence {
            rules: self.rules,
            manifest: &self.manifest,
            params: &self.params,
            entries: &self.entries,
            head: self.head,
            checkpoints: &self.checkpoints,
            result: self.result.as_ref(),
            tickets_issued: self.tickets,
            proven: &proven,
        })
    }

    fn outcome(&self) -> Result<Outcome, AuditFailure> {
        self.with(outcome)
    }

    fn at(&self, kind: &str) -> usize {
        self.all(kind)[0]
    }

    fn all(&self, kind: &str) -> Vec<usize> {
        (0..self.entries.len())
            .filter(|i| self.entries[*i]["kind"] == kind)
            .collect()
    }

    fn root(&self, size: usize) -> [u8; 32] {
        let mut b = Board::new();
        for e in &self.entries {
            b.append(&serde_json_canonicalizer::to_vec(e).unwrap());
        }
        b.root(size).unwrap()
    }

    /// Sign the board as it now is: the result's head, and the board's own.
    fn sign(&mut self) {
        if let Some(last) = self.entries.iter().rposition(|e| e["kind"] == "result") {
            let root = digest_multibase(&self.root(last));
            let head = &mut self.entries[last]["result"]["head"];
            head["treeSize"] = json!(last);
            head["rootHash"] = json!(root);
            self.result = Some(self.entries[last]["result"].clone());
        }
        self.head = HeadRef {
            tree_size: self.entries.len() as u64,
            root: self.root(self.entries.len()),
        };
    }

    /// The board a dishonest ballot box makes of this one by `f`, and signs.
    fn forged(&self, f: impl FnOnce(&mut Self)) -> Self {
        let mut c = self.clone();
        f(&mut c);
        c.sign();
        c
    }

    /// The failure of the board `f` makes of this one.
    #[track_caller]
    fn fails(&self, f: impl FnOnce(&mut Self)) -> AuditFailure {
        let c = self.forged(f);
        let why = c.outcome().unwrap_err();
        // Whoever certifies is told the same.
        assert_eq!(c.with(audit).unwrap_err(), why);
        why
    }

    /// Move every index the board names at or after `from` by `by`.
    fn renumber(&mut self, from: usize, by: i64) {
        for e in &mut self.entries {
            for member in ["leafIndex", "replaces", "by"] {
                if let Some(i) = e.get(member).and_then(Value::as_i64)
                    && i >= from as i64
                {
                    e[member] = json!(i + by);
                }
            }
        }
    }

    /// Put `entry` at `at`, so that nothing else on the board gives it away.
    fn slip_in(&mut self, at: usize, entry: Value) {
        self.renumber(at, 1);
        self.entries.insert(at, entry);
    }

    /// Take the entry at `at` out as carefully.
    fn take_out(&mut self, at: usize) {
        self.entries.remove(at);
        self.renumber(at + 1, -1);
    }

    /// Commit to `cast` at `leaf`, and reveal it: what a box that made it up would do.
    fn substitute(&mut self, leaf: usize, cast: Value) {
        let nonce = Nonce::generate();
        self.entries[leaf]["commitment"] = json!(commit(&cast, &nonce).unwrap());
        let reveal = self
            .entries
            .iter_mut()
            .find(|e| e["kind"] == "revealedCast" && e["leafIndex"] == leaf)
            .unwrap();
        reveal["cast"] = cast;
        reveal["nonce"] = json!(nonce.to_text());
    }
}

/// Four voters, the first of whom changed their mind, and ten tickets.
/// `opened, C1 C2 C3 C4 replaced, C6, closed, ticketCount, R1 R2 R3 R4 R6, result`.
fn tallied() -> (Setup, Case) {
    let mut s = Setup::new(choice(), 10);
    for n in 0..3 {
        s.cast(n, "yes", None);
    }
    s.cast(0, "no", None);
    s.cast(3, "no", None);
    s.count(10);
    let c = s.read(AFTER, 10);
    assert_eq!(c.all("committedCast"), [1, 2, 3, 4, 6]);
    assert_eq!(c.entries.len(), 15);
    (s, c)
}

/// A board on which ten voters gave their reasons.
fn tallied_with_text(threshold: u64, voters: u64) -> (Setup, Case) {
    let mut s = Setup::new(with_text(threshold), 10);
    for n in 0..voters {
        s.cast(n, "yes", Some(&format!("reason {n}")));
    }
    s.count(20);
    let c = s.read(AFTER, 20);
    (s, c)
}

macro_rules! assert_failure {
    ($got:expr, $pat:pat, $why:expr) => {{
        let got = $got;
        assert!(matches!(got, $pat), "{got:?}");
        assert!(got.to_string().contains($why), "{got}");
    }};
}

use AuditFailure as F;

// Honest boards, at each of their ends

#[test]
fn vot_070_an_honest_result_is_recomputed_from_the_board() {
    let (_, mut c) = tallied();
    let want = Verified {
        ballots_counted: 4,
        questions: json!([{ "question": "budget", "choice": { "yes": 2, "no": 2 },
                            "abstained": 0 }]),
    };
    assert_eq!(c.outcome().unwrap(), Outcome::Tallied(want.clone()));
    assert_eq!(c.with(audit).unwrap(), want);
    // From the projection alone, which has the same digest.
    c.manifest = project(&c.manifest).unwrap();
    assert_eq!(c.with(audit).unwrap(), want);
    // Resigning what is unchanged changes nothing: what follows fails for what it changed.
    assert_eq!(c.forged(|_| {}).with(audit).unwrap(), want);
}

#[test]
fn vot_070_written_answers_are_compared_in_board_order() {
    let (_, c) = tallied_with_text(10, 11);
    let Outcome::Tallied(v) = c.outcome().unwrap() else {
        panic!("not tallied")
    };
    let texts = v.questions[1]["text"].as_array().unwrap();
    assert_eq!(texts.len(), 11);
    assert_eq!(
        (&texts[0], &texts[10]),
        (&json!("reason 0"), &json!("reason 10"))
    );
}

#[test]
fn vot_066_067_every_other_honest_end_is_told_apart_and_none_is_certified() {
    let boards: [(&str, Value, u64, &dyn Fn(&mut Setup), Outcome); 6] = [
        (
            DURING,
            choice(),
            10,
            &|s| s.cast(0, "yes", None),
            Outcome::NotClosed,
        ),
        (
            AFTER,
            choice(),
            10,
            &|s| s.cast(0, "yes", None),
            Outcome::AwaitingCount,
        ),
        (
            AFTER,
            choice(),
            10,
            &|s| {
                s.cast(0, "yes", None);
                s.count(9);
            },
            Outcome::WithheldForGood(Withheld::BelowCrowdFloor {
                issued: 9,
                floor: 10,
            }),
        ),
        (
            AFTER,
            small_group(),
            2,
            &|s| {
                s.cast(0, "yes", None);
                s.count(1);
            },
            Outcome::WithheldForGood(Withheld::BelowCrowdFloor {
                issued: 1,
                floor: 2,
            }),
        ),
        (
            AFTER,
            with_text(3),
            10,
            &|s| {
                s.cast(0, "yes", Some("because"));
                s.cast(0, "no", Some("on reflection"));
                s.cast(1, "yes", None::<&str>.or(Some("why not")));
                s.count(20);
            },
            Outcome::WithheldForGood(Withheld::BelowTextThreshold {
                tags: 2,
                threshold: 3,
            }),
        ),
        (
            AFTER,
            choice(),
            10,
            &|s| {
                s.cast(0, "yes", None);
                let p = select(json!({ "reason": "Withdrawn." }));
                s.bb.cancel(COMMUNITY, &p, t(DURING)).unwrap();
            },
            Outcome::Cancelled,
        ),
    ];
    for (now, manifest, floor, play, want) in boards {
        let mut s = Setup::new(manifest, floor);
        play(&mut s);
        let issued = match want {
            Outcome::WithheldForGood(Withheld::BelowCrowdFloor { issued, .. }) => issued,
            _ => 20,
        };
        let c = s.read(now, issued);
        assert!(c.result.is_none());
        assert_eq!(c.outcome().unwrap(), want);
        assert!(matches!(c.with(audit), Err(F::NotTallied(_))), "{want:?}");
        // Nor is it where the box publishes a result beside it.
        let mut claimed = c.clone();
        claimed.result = Some(json!({ "ballotsCounted": 1 }));
        assert_failure!(
            claimed.outcome().unwrap_err(),
            F::ResultMismatch(_),
            "does not record"
        );
    }
    // Small groups are counted at two, and an election nobody voted in at its floor.
    for (manifest, floor, voters) in [(small_group(), 2, 1), (choice(), 10, 0)] {
        let mut s = Setup::new(manifest, floor);
        (0..voters).for_each(|n| s.cast(n, "yes", None));
        s.count(floor);
        let v = s.read(AFTER, floor).with(audit).unwrap();
        assert_eq!(v.ballots_counted, voters);
    }
}

// The board as such

#[test]
fn vot_071_the_board_is_the_heads_and_extends_every_checkpoint() {
    let (_, c) = tallied();
    let mut other = c.clone();
    other.entries[1]["tag"] = c.entries[2]["tag"].clone();
    assert_eq!(other.outcome().unwrap_err(), F::RootMismatch);
    other.entries.truncate(9);
    assert_eq!(other.outcome().unwrap_err(), F::RootMismatch);

    let mut watched = c.clone();
    watched.checkpoints = vec![HeadRef {
        tree_size: 5,
        root: c.root(5),
    }];
    watched.with(audit).unwrap();
    // A cast and all that is said of it gone, and the board signed again: what is left holds.
    let without = |c: &mut Case| {
        c.entries.remove(13);
        c.entries.remove(6);
        let result = &mut c.entries.last_mut().unwrap()["result"];
        result["ballotsCounted"] = json!(3);
        result["questions"][0]["choice"]["no"] = json!(1);
    };
    assert_eq!(c.forged(without).with(audit).unwrap().ballots_counted, 3);
    // Only a head somebody kept from before says otherwise.
    watched.checkpoints.push(HeadRef {
        tree_size: 7,
        root: c.root(7),
    });
    assert_eq!(
        watched.fails(without),
        F::CheckpointInconsistent { tree_size: 7 }
    );
}

#[test]
fn an_entry_of_a_kind_or_shape_no_such_board_holds_is_refused() {
    let (s, c) = tallied();
    let why = c.fails(|c| c.entries.insert(1, json!({ "kind": "novel" })));
    assert_failure!(why, F::OrderInvalid { index: 1, .. }, "\"novel\"");
    let why = c.fails(|c| {
        c.entries
            .insert(1, json!({ "kind": "dealing", "dealing": {} }))
    });
    assert_failure!(why, F::OrderInvalid { index: 1, .. }, "\"dealing\"");
    let clear = json!({ "kind": "cast", "cast": s.vote(9, "yes", None) });
    let why = c.fails(|c| c.entries.insert(1, clear));
    assert_failure!(why, F::OrderInvalid { index: 1, .. }, "in the clear");
    let step = json!({ "kind": "trusteeStep", "request": {} });
    let why = c.fails(|c| c.entries.insert(0, step));
    assert_failure!(why, F::OrderInvalid { index: 0, .. }, "encrypted levels");
    let spoiled = json!({ "kind": "spoiled", "leafIndex": 1 });
    let why = c.fails(|c| c.entries.insert(9, spoiled));
    assert_failure!(why, F::OrderInvalid { index: 9, .. }, "never sealed");

    // A member that says while voting is open what the commitment keeps back.
    let told = |c: &mut Case| c.entries[1]["choice"] = json!("yes");
    assert_failure!(c.fails(told), F::Unreadable(_), "entry 1 does not read");
    // One kind's members under another's name, and what is wrong deeper down, unquoted.
    let hidden = |c: &mut Case| c.entries[0]["leafIndex"] = json!(1);
    assert_failure!(c.fails(hidden), F::Unreadable(_), "entry 0 does not read");
    let deep = |c: &mut Case| c.entries[9]["cast"]["ballot"]["answers"][0]["voter"] = json!("ann");
    let why = c.fails(deep);
    assert!(!why.to_string().contains("voter"));
    assert_failure!(why, F::Unreadable(_), "entry 9 does not read");
}

#[test]
fn vot_071_the_lifecycle_is_in_order() {
    let (_, c) = tallied();
    let moved = |from: usize, to: usize| {
        c.fails(|c| {
            let e = c.entries.remove(from);
            c.entries.insert(to, e);
        })
    };
    let copied =
        |from: usize, to: usize| c.fails(|c| c.entries.insert(to, c.entries[from].clone()));
    let (closed, count) = (c.at("closed"), c.at("ticketCount"));
    assert_failure!(
        moved(0, 1),
        F::OrderInvalid { index: 0, .. },
        "voting window"
    );
    assert_failure!(
        copied(0, 1),
        F::OrderInvalid { index: 1, .. },
        "opened twice"
    );
    assert_failure!(
        moved(6, 7),
        F::OrderInvalid { index: 7, .. },
        "voting window"
    );
    assert_failure!(
        copied(closed, 8),
        F::OrderInvalid { index: 8, .. },
        "or twice"
    );
    assert_failure!(
        moved(closed, count),
        F::TicketCountInvalid { .. },
        "before voting closed"
    );
    assert_failure!(
        copied(14, 15),
        F::OrderInvalid { index: 15, .. },
        "election's last"
    );
    assert_failure!(
        copied(9, 15),
        F::OrderInvalid { index: 15, .. },
        "election's last"
    );
    assert_failure!(
        copied(0, 9),
        F::OrderInvalid { index: 9, .. },
        "after it ended"
    );

    let time = |i: usize, at: &str| c.fails(|c| c.entries[i]["occurredAt"] = json!(at));
    let early = time(0, "2026-11-03T09:29:59Z");
    assert_failure!(early, F::OrderInvalid { index: 0, .. }, "votingOpensAt");
    let early = time(closed, "2026-11-07T18:19:59Z");
    assert_failure!(early, F::OrderInvalid { .. }, "votingClosesAt");
    let why = c.fails(|c| c.entries[closed]["kind"] = json!("closedEarly"));
    assert_failure!(why, F::OrderInvalid { .. }, "allows no early close");

    // A cancelled election has no result, whatever its casts were.
    let cancelled = |c: &mut Case| c.entries[closed]["kind"] = json!("cancelled");
    assert_failure!(
        c.fails(cancelled),
        F::OrderInvalid { .. },
        "election's last"
    );
    let after = json!({ "kind": "cancelled", "occurredAt": AFTER });
    let why = c.fails(|c| c.entries.insert(8, after));
    assert_failure!(why, F::OrderInvalid { .. }, "after voting closed");
}

// Reveals

#[test]
fn vot_061_every_committed_cast_is_revealed_once_and_in_order() {
    let (_, c) = tallied();
    // R1 R2 R3 R4 R6 are entries 9 to 13.
    for (gone, leaf) in [(9, 1), (11, 3), (12, 4), (13, 6)] {
        let why = c.fails(|c| {
            c.entries.remove(gone);
        });
        assert_eq!(why, F::CommitmentUnrevealed { index: leaf });
    }
    let none = c.fails(|c| {
        c.entries.drain(9..14);
    });
    assert_eq!(none, F::CommitmentUnrevealed { index: 1 });
    // Stopped halfway, or before the first, with no result: not a board that is waiting.
    for (left, leaf) in [(9, 1), (11, 3)] {
        let why = c.fails(|c| {
            c.entries.truncate(left);
            c.result = None;
        });
        assert_eq!(why, F::CommitmentUnrevealed { index: leaf });
    }
    let why = c.fails(|c| c.entries.swap(10, 11));
    assert_failure!(why, F::OrderInvalid { index: 10, .. }, "board order");
    for (from, to) in [(9, 10), (9, 14), (13, 14)] {
        let why = c.fails(|c| c.entries.insert(to, c.entries[from].clone()));
        assert_failure!(why, F::OrderInvalid { .. }, "next committed cast");
    }
    let why = c.fails(|c| c.entries[13]["leafIndex"] = json!(5));
    assert_eq!(why, F::CommitmentUnrevealed { index: 6 });
    // An entry in between: none may stand there.
    let why = c.fails(|c| c.entries.swap(13, 14));
    assert_failure!(why, F::OrderInvalid { index: 13, .. }, "before every cast");
}

#[test]
fn vot_061_each_reveal_opens_its_commitment() {
    let (s, c) = tallied();
    let mismatch = |f: &dyn Fn(&mut Case), why: &str| {
        let got = c.fails(f);
        assert_failure!(got, F::CommitmentMismatch { index: 2, .. }, why);
    };
    mismatch(
        &|c| c.entries[10]["nonce"] = json!(Nonce::generate().to_text()),
        "commitment",
    );
    mismatch(
        &|c| c.entries[10]["nonce"] = c.entries[11]["nonce"].clone(),
        "commitment",
    );
    let long = multibase::encode(multibase::Base::Base58Btc, [7; 33]);
    mismatch(&|c| c.entries[10]["nonce"] = json!(long), "32 bytes");
    // Another vote of the same voter's, as genuine as the first.
    let changed = s.vote(1, "no", None);
    mismatch(&|c| c.entries[10]["cast"] = changed.clone(), "commitment");
    // Another voter's cast in its place, commitment and all.
    let other = s.vote(9, "no", None);
    mismatch(&|c| c.substitute(2, other.clone()), "tag");
    mismatch(
        &|c| c.entries[2]["commitment"] = c.entries[3]["commitment"].clone(),
        "commitment",
    );
}

/// A ballot box can commit to anything. What it reveals has to have been admissible.
#[test]
fn vot_071_a_revealed_cast_is_admitted_again() {
    let (s, c) = tallied();
    let made = |change: &dyn Fn(&mut Value)| {
        c.fails(|c| {
            let mut cast = c.entries[10]["cast"].clone();
            change(&mut cast);
            c.substitute(2, cast);
        })
    };
    // The vote changed under the voter's attestation, before it was ever committed to.
    let why = made(&|c| c["ballot"]["answers"][0]["choice"] = json!(["no"]));
    assert_failure!(why, F::CastInvalid { index: 2, .. }, "does not verify");
    let other = s.vote(9, "yes", None);
    let why = made(&|c| c["attestation"] = other["attestation"].clone());
    assert_failure!(why, F::CastInvalid { index: 2, .. }, "tag is not");
    let why = made(&|c| c["ballot"]["answers"][0]["choice"] = json!(["maybe"]));
    assert_failure!(why, F::CastInvalid { index: 2, .. }, "unknown");
    let why = made(&|c| c["ballot"]["electionId"] = json!("another"));
    assert_failure!(why, F::CastInvalid { index: 2, .. }, "another election");

    // Tickets of nobody's: a cast under a key that is not the community's.
    let mut stuffed = Setup::new(choice(), 10);
    stuffed.reg = Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(2)).unwrap();
    let cast = stuffed.vote(1, "yes", None);
    let why = c.fails(|c| {
        c.entries[2]["tag"] = cast["tag"].clone();
        c.substitute(2, cast.clone());
    });
    assert_failure!(why, F::CastInvalid { index: 2, .. }, "does not verify");
}

#[test]
fn vot_041_one_ballot_is_counted_under_each_tag() {
    let (s, c) = tallied();
    let why = c.fails(|c| c.take_out(5));
    assert_failure!(why, F::ReplacementInvalid { index: 4, .. }, "not followed");
    for (member, value) in [
        ("replaces", json!(2)),
        ("by", json!(3)),
        ("tag", c.entries[2]["tag"].clone()),
    ] {
        let why = c.fails(|c| c.entries[5][member] = value);
        assert_failure!(why, F::ReplacementInvalid { index: 5, .. }, "other casts");
    }
    // Another cast between the two.
    let why = c.fails(|c| {
        c.entries.swap(5, 6);
        c.entries[13]["leafIndex"] = json!(5);
    });
    assert_failure!(why, F::ReplacementInvalid { index: 4, .. }, "not followed");
    let why = c.fails(|c| c.slip_in(6, c.entries[5].clone()));
    assert_failure!(
        why,
        F::ReplacementInvalid { index: 6, .. },
        "no cast is waiting"
    );
    // A vote made to vanish: the box says voter 1's was replaced by voter 2's.
    let why = c.fails(|c| {
        let gone =
            json!({ "kind": "replaced", "tag": c.entries[2]["tag"], "replaces": 2, "by": 3 });
        c.slip_in(4, gone);
    });
    assert_failure!(
        why,
        F::ReplacementInvalid { index: 4, .. },
        "no cast is waiting"
    );
    // Nothing changed, once both are seen: only then can anyone tell.
    let same = s.vote(0, "yes", None);
    let why = c.fails(|c| c.substitute(4, same));
    assert_failure!(
        why,
        F::ReplacementInvalid { index: 4, .. },
        "another ballot"
    );

    // Where no revote is allowed, on a board that reveals nothing too.
    let mut m = choice();
    m["revote"] = json!("refuse");
    let mut s = Setup::new(m, 10);
    s.cast(0, "yes", None);
    s.cast(1, "yes", None);
    let c = s.read(AFTER, 10);
    assert_eq!(c.outcome().unwrap(), Outcome::AwaitingCount);
    let why = c.fails(|c| c.entries[2]["tag"] = c.entries[1]["tag"].clone());
    assert_eq!(why, F::TagRepeated { index: 2 });
}

// The ticket count, the floor and the text threshold

#[test]
fn vot_066_the_count_is_the_communitys_own_and_there_is_one() {
    let (s, c) = tallied();
    let count = c.at("ticketCount");
    let invalid = |f: &dyn Fn(&mut Case), why: &str| {
        let got = c.fails(f);
        assert_failure!(got, F::TicketCountInvalid { index: Some(8), .. }, why);
    };
    // Raised by the ballot box, its proof gone with it; and one nobody signed.
    invalid(
        &|c| c.entries[count]["request"]["payload"]["ticketsIssued"] = json!(11),
        "vouched",
    );
    invalid(&|c| c.signed.clear(), "vouched");
    // Signed, and by somebody else: under its own name, and under the community's.
    let mallory = "did:web:mallory.example";
    let signed = |c: &mut Case, request: Value, who: &str| {
        c.signed = vec![(request.clone(), who.to_string())];
        c.entries[count]["request"] = request;
    };
    let mut theirs = s.count_request(10);
    invalid(&|c| signed(c, theirs.clone(), mallory), "not its issuer's");
    theirs["issuer"] = json!(mallory);
    invalid(&|c| signed(c, theirs.clone(), mallory), "not signed by");
    // The community's own, of something else.
    let other = |change: &dyn Fn(&mut Value), why: &str| {
        let mut r = s.count_request(10);
        change(&mut r);
        invalid(&|c| signed(c, r.clone(), COMMUNITY), why);
    };
    other(
        &|r| r["payload"]["electionId"] = json!("agm-2026"),
        "another election",
    );
    let digest = digest_multibase(&[7; 32]);
    other(
        &|r| r["payload"]["manifestDigest"] = json!(digest),
        "another manifest",
    );
    let close = "https://trusttasks.org/spec/voting/election/close/0.2";
    other(
        &|r| r["type"] = json!(close),
        "not a voting/election/ticket-count",
    );
    // One more.
    let got = c.fails(|c| c.entries.insert(9, c.entries[8].clone()));
    assert_failure!(got, F::TicketCountInvalid { index: Some(9), .. }, "second");
    // Taken before the close.
    let got = c.fails(|c| c.entries.swap(7, 8));
    assert_failure!(
        got,
        F::TicketCountInvalid { index: Some(7), .. },
        "before voting closed"
    );
}

#[test]
fn vot_065_066_nothing_is_disclosed_that_may_not_be() {
    let (s, c) = tallied();
    // Without a count, whatever is disclosed, and wherever it stops.
    for left in [14, 13, 9] {
        let why = c.fails(|c| {
            c.entries.remove(8);
            c.entries.truncate(left);
        });
        assert_failure!(
            why,
            F::TicketCountInvalid { index: None, .. },
            "at 8 may not"
        );
    }
    let only_result = c.fails(|c| {
        c.entries.drain(8..14);
    });
    assert_failure!(
        only_result,
        F::TicketCountInvalid { index: None, .. },
        "the result entry at 8"
    );
    // Before the close.
    let why = c.fails(|c| {
        let e = c.entries.remove(9);
        c.entries.insert(6, e);
    });
    assert_failure!(why, F::OrderInvalid { index: 6, .. }, "has not closed");
    // After a count below the floor, the community's own.
    let low = s.count_request(9);
    let mut below = c.forged(|c| {
        c.signed = vec![(low.clone(), COMMUNITY.into())];
        c.entries[8]["request"] = low;
        c.tickets = Some(9);
    });
    for left in [15, 14, 10] {
        let why = below.fails(|c| c.entries.truncate(left));
        assert_failure!(
            why,
            F::TicketCountInvalid { index: Some(8), .. },
            "9 tickets issued, below the crowd floor of 10"
        );
    }
    // The same board having kept it all back is an honest one.
    below.entries.truncate(9);
    below.result = None;
    assert!(matches!(
        below.forged(|_| {}).outcome(),
        Ok(Outcome::WithheldForGood(_))
    ));

    // Written answers under fewer tags than the threshold.
    let (_, c) = tallied_with_text(3, 3);
    c.with(audit).unwrap();
    let mut c = c;
    c.manifest["textReleaseThreshold"] = json!(4);
    // The digest is over the threshold too, so every cast would be refused; the disclosure is
    // refused first, and the reason is that.
    let digest = manifest_digest(&project(&c.manifest).unwrap()).unwrap();
    let why = c.fails(|c| {
        let count = c.at("ticketCount");
        let r = &mut c.entries[count]["request"];
        r["payload"]["manifestDigest"] = json!(digest_multibase(&digest));
        c.signed = vec![(r.clone(), COMMUNITY.into())];
    });
    assert_eq!(
        why,
        F::TextThresholdUnmet {
            index: 6,
            tags: 3,
            threshold: 4
        }
    );
}

/// The floor is not on the board: it is the one the auditor brings.
#[test]
fn vot_066_the_floor_is_the_one_registered_whatever_the_board_disclosed() {
    let (_, mut c) = tallied();
    c.rules = RuleSet::V0_5(CrowdRules::registered(&c.manifest, 11).unwrap());
    assert_failure!(
        c.outcome().unwrap_err(),
        F::TicketCountInvalid { index: Some(8), .. },
        "crowd floor of 11"
    );
    // A small group vote's floor does not fit another election's manifest, nor the reverse.
    c.rules = RuleSet::V0_5(CrowdRules::registered(&small_group(), 2).unwrap());
    assert!(matches!(c.outcome(), Err(F::Unreadable(_))));
    let mut s = Setup::new(small_group(), 2);
    s.cast(0, "yes", None);
    s.count(2);
    let mut c = s.read(AFTER, 2);
    c.with(audit).unwrap();
    c.rules = RuleSet::V0_5(CrowdRules::registered(&choice(), 10).unwrap());
    assert!(matches!(c.outcome(), Err(F::Unreadable(_))));
    // Nor is one read off a manifest that is not the community's.
    let (_, mut c) = tallied();
    c.manifest["community"] = json!("did:web:elsewhere.example");
    assert_failure!(
        c.outcome().unwrap_err(),
        F::Unreadable(_),
        "another community's"
    );
}

#[test]
fn vot_072_the_count_is_held_to_the_issuance_record_and_to_the_board() {
    let (_, mut c) = tallied();
    for issued in [9, 11] {
        c.tickets = Some(issued);
        assert_failure!(
            c.outcome().unwrap_err(),
            F::TicketCountInvalid { index: Some(8), .. },
            &format!("record holds {issued}")
        );
    }
    // Without the record the board is audited and not certified.
    c.tickets = None;
    assert!(matches!(c.outcome(), Ok(Outcome::Tallied(_))));
    assert_failure!(
        c.with(audit).unwrap_err(),
        F::Unreadable(_),
        "own record of the tickets"
    );
    // A count its own board refutes, whether or not it opens the election: four tags, and as
    // many tickets as that or one fewer.
    let mut m = small_group();
    m["revote"] = json!("replace");
    let mut small = Setup::new(m, 2);
    (0..4).for_each(|n| small.cast(n, "yes", None));
    small.count(3);
    let c = small.read(AFTER, 3);
    let refuted = F::CountExceedsTickets {
        counted: 4,
        issued: 3,
    };
    assert_eq!(c.with(audit).unwrap_err(), refuted);
    let mut withheld = Setup::new(choice(), 10);
    (0..4).for_each(|n| withheld.cast(n, "yes", None));
    withheld.count(3);
    assert_eq!(withheld.read(AFTER, 3).outcome().unwrap_err(), refuted);
    let mut enough = Setup::new(choice(), 10);
    (0..4).for_each(|n| enough.cast(n, "yes", None));
    enough.count(4);
    assert!(enough.read(AFTER, 4).outcome().is_ok());
}

// The result

#[test]
fn vot_070_071_the_result_is_the_boards() {
    let (_, c) = tallied();
    let mismatch = |f: &dyn Fn(&mut Value), why: &str| {
        let got = c.fails(|c| f(&mut c.entries[14]["result"]));
        assert_failure!(got, F::ResultMismatch(_), why);
    };
    mismatch(
        &|r| r["ballotsCounted"] = json!(5),
        "it counts 5, the board 4",
    );
    mismatch(
        &|r| r["questions"][0]["choice"]["yes"] = json!(3),
        "totals differ",
    );
    mismatch(&|r| r["electionId"] = json!("another"), "another election");
    mismatch(
        &|r| r["head"]["electionId"] = json!("another"),
        "another election",
    );
    let digest = digest_multibase(&[7; 32]);
    mismatch(&|r| r["manifestDigest"] = json!(digest), "another manifest");
    let why = c.fails(|c| {
        c.entries.pop();
        c.result = None;
    });
    assert_failure!(why, F::ResultMismatch(_), "records no result");

    // A head that is a genuine one, and not the last before the result: `sign` would mend it.
    for size in [8, 9, 13, 15] {
        let mut c = c.clone();
        let root = digest_multibase(&c.root(size));
        c.entries[14]["result"]["head"]["treeSize"] = json!(size);
        c.entries[14]["result"]["head"]["rootHash"] = json!(root);
        c.result = Some(c.entries[14]["result"].clone());
        c.head.root = c.root(15);
        assert_failure!(
            c.outcome().unwrap_err(),
            F::ResultMismatch(_),
            "not the board the result"
        );
    }
    let mut wrong = c.clone();
    wrong.entries[14]["result"]["head"]["rootHash"] = json!(digest_multibase(&[7; 32]));
    wrong.result = Some(wrong.entries[14]["result"].clone());
    wrong.head.root = wrong.root(15);
    assert_failure!(
        wrong.outcome().unwrap_err(),
        F::ResultMismatch(_),
        "not the board the result"
    );

    // What is published is what the board records.
    let mut told = c.clone();
    told.result.as_mut().unwrap()["note"] = json!("provisional");
    assert_failure!(
        told.outcome().unwrap_err(),
        F::ResultMismatch(_),
        "not the result the board records"
    );
    told.result = None;
    assert_failure!(
        told.outcome().unwrap_err(),
        F::ResultMismatch(_),
        "published none"
    );
    // Written answers: every one, and in board order.
    let (_, c) = tallied_with_text(10, 10);
    let why = c.fails(|c| {
        let last = c.entries.len() - 1;
        let texts = &mut c.entries[last]["result"]["questions"][1]["text"];
        texts.as_array_mut().unwrap().swap(0, 1);
    });
    assert_failure!(why, F::ResultMismatch(_), "totals differ");
}

// Which rules

/// A caller that takes the election for one registered earlier is told so: read by those rules its
/// committed casts and its ticket count would be passed over.
#[test]
fn an_election_is_never_audited_by_the_rules_of_another_version() {
    let mut s = Setup::new(small_group(), 2);
    s.cast(0, "yes", None);
    s.count(2);
    let mut c = s.read(AFTER, 2);
    c.rules = RuleSet::Earlier;
    // Its manifest is not one an earlier version admits.
    assert!(matches!(c.outcome(), Err(F::Unreadable(_))));
    // One that is, texts or none, voted in or not, counted or not.
    let mut bare = choice();
    bare.as_object_mut().unwrap().remove("title");
    bare["questions"][0].as_object_mut().unwrap().remove("text");
    for o in bare["questions"][0]["options"].as_array_mut().unwrap() {
        o.as_object_mut().unwrap().remove("label");
    }
    for manifest in [choice(), bare] {
        for voters in [0, 2] {
            let mut s = Setup::new(manifest.clone(), 10);
            (0..voters).for_each(|n| s.cast(n, "yes", None));
            s.count(10);
            let mut c = s.read(AFTER, 10);
            c.with(audit).unwrap();
            c.rules = RuleSet::Earlier;
            assert_failure!(
                c.with(audit).unwrap_err(),
                F::Unreadable(_),
                "registered under voting/election/register/0.5"
            );
        }
    }
}
