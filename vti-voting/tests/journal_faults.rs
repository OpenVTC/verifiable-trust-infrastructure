//! What a crash or a failed write leaves in the journal, and what a restart makes of it: a
//! replacing cast is journalled with its `replaced` entry or not at all, a board that ends
//! without that entry is completed on restore, and no board entry is passed over unread.

use std::{sync::Arc, time::SystemTime};

use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use vti_voting::{
    audit::{AuditFailure, Evidence, HeadRef, audit},
    election::{Election, ElectionId},
    registrar::Registrar,
    rule_set::RuleSet,
    rules::{digest_multibase, manifest_digest},
    service::{BallotBox, Caller, Journal, MemoryJournal, Restored},
    voter::{Ticket, Voter},
};

mod flaky;

use flaky::Flaky;

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";
const ID: &str = "agm-2027";
const BEFORE: &str = "2026-10-30T00:00:00Z";
const DURING: &str = "2026-11-04T00:00:00Z";
const AFTER: &str = "2026-11-08T00:00:00Z";

fn t(s: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

struct Setup {
    reg: Registrar,
    manifest: Value,
    digest: [u8; 32],
    journal: Arc<Flaky>,
    bb: BallotBox,
}

fn setup() -> Setup {
    let reg = Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(1)).unwrap();
    let manifest = json!({
        "electionId": ID,
        "community": COMMUNITY,
        "questions": [{ "key": "budget", "type": "choice",
            "options": [{ "key": "yes" }, { "key": "no" }],
            "minSelections": 1, "maxSelections": 1, "optional": false }],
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
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    });
    let digest = manifest_digest(&manifest).unwrap();
    let journal = Arc::new(Flaky::default());
    let mut s = Setup {
        reg,
        manifest,
        digest,
        journal: journal.clone(),
        bb: BallotBox::with_journal(BOX, journal),
    };
    let registration = s.registration();
    s.bb.register(COMMUNITY, &registration, t(BEFORE)).unwrap();
    s
}

impl Setup {
    fn election(&self) -> Election {
        Election::new(COMMUNITY, ElectionId::new(ID).unwrap(), self.digest).unwrap()
    }

    fn registration(&self) -> Value {
        json!({
            "community": COMMUNITY,
            "manifest": self.manifest,
            "manifestDigest": digest_multibase(&self.digest),
            "parameters": {
                "suite": "ps-ddh-bls12381",
                "votingKey": self.reg.public_text(&self.election()).unwrap(),
            },
        })
    }

    fn voter(&self, seed: u64) -> (Voter, Ticket) {
        let e = self.election();
        let params = self.reg.params(&e);
        let mut r = StdRng::seed_from_u64(seed);
        let v = Voter::generate(&params, &mut r).unwrap();
        let (req, st) = v.ticket_request(&params, &e, &mut r).unwrap();
        let pre = self
            .reg
            .issue_ticket(&e, &v.id(&params).unwrap(), &req, &mut r)
            .unwrap();
        let ticket = v.accept_ticket(&params, &e, &pre, st).unwrap();
        (v, ticket)
    }

    fn cast(&self, (v, ticket): &(Voter, Ticket), choice: &str, seed: u64) -> Value {
        let ballot = json!({
            "electionId": ID,
            "manifestDigest": digest_multibase(&self.digest),
            "answers": [{ "question": "budget", "choice": [choice] }],
        });
        let cast = v
            .cast_wire(
                &self.reg.params(&self.election()),
                ticket,
                &ballot,
                &mut StdRng::seed_from_u64(seed),
            )
            .unwrap();
        json!({ "community": COMMUNITY, "electionId": ID, "cast": cast })
    }

    fn journalled(&self) -> Restored {
        self.journal.contents().remove(0)
    }

    /// Certify `bb`'s board after the close, as the community would.
    fn certify(&self, bb: &mut BallotBox) -> Result<u64, AuditFailure> {
        let result = bb.result(Caller::Anonymous, &sel(), t(AFTER)).unwrap();
        let head = bb.board_head(Caller::Anonymous, &sel(), t(AFTER)).unwrap();
        audit(Evidence {
            rules: RuleSet::Earlier,
            manifest: &self.manifest,
            params: &self.reg.params(&self.election()),
            entries: &entries(bb, AFTER),
            head: HeadRef::from_wire(&head["head"]).unwrap(),
            checkpoints: &[],
            result: Some(&result["result"]),
            tickets_issued: Some(10),
            proven: &Default::default(),
        })
        .map(|v| v.ballots_counted)
    }
}

fn sel() -> Value {
    json!({ "community": COMMUNITY, "electionId": ID })
}

fn entries(bb: &mut BallotBox, now: &str) -> Vec<Value> {
    let mut q = sel();
    q["from"] = json!(0);
    q["limit"] = json!(100);
    bb.board_read(Caller::Anonymous, &q, t(now)).unwrap()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["entry"].clone())
        .collect()
}

fn kinds(entries: &[Value]) -> Vec<&str> {
    entries
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect()
}

/// A journal holding `r`, as a restart finds it on disk.
fn journal_of(r: &Restored) -> Arc<MemoryJournal> {
    let j = Arc::new(MemoryJournal::default());
    j.election(COMMUNITY, ID, r.election.as_ref().unwrap())
        .unwrap();
    for (i, e) in r.entries.iter().enumerate() {
        j.entry(COMMUNITY, ID, i as u64, e).unwrap();
    }
    for (leaf, token) in &r.receipts {
        j.receipt(COMMUNITY, ID, *leaf, token).unwrap();
    }
    j
}

fn restart(r: &Restored) -> (BallotBox, Arc<MemoryJournal>) {
    let j = journal_of(r);
    let bb = BallotBox::restore(BOX, j.clone(), j.contents()).unwrap();
    (bb, j)
}

/// VTI-VOT-041: a crash between a replacing cast and its `replaced` entry. The restart completes
/// the board before anything else reaches it, and the election certifies.
#[test]
fn a_board_ending_in_a_replacing_cast_is_completed_on_restore() {
    let mut s = setup();
    let voter = s.voter(10);
    s.bb.cast(&s.cast(&voter, "yes", 11), t(DURING)).unwrap();
    let second = s.cast(&voter, "no", 12);
    let receipt = s.bb.cast(&second, t(DURING)).unwrap();
    assert_eq!(receipt["outcome"], "replaced");
    let whole = s.journalled();
    let mut torn = whole.clone();
    torn.entries.pop();

    let (mut bb, journal) = restart(&torn);
    // Exactly the entry the crash lost, on the board and in the journal.
    assert!(journal.contents()[0].entries == whole.entries);
    assert!(bb.uncertifiable().is_empty());
    let again = bb.cast(&second, t(DURING)).unwrap();
    assert_eq!(again["outcome"], "alreadyCounted");
    assert_eq!(again["receiptToken"], receipt["receiptToken"]);
    let other = s.voter(20);
    bb.cast(&s.cast(&other, "yes", 21), t(DURING)).unwrap();
    // A second restart has nothing to repair.
    let (mut bb, _) = restart(&journal.contents()[0]);
    assert_eq!(s.certify(&mut bb), Ok(2));
}

/// A crash after voting closed on the clock: the repair precedes the `closed` entry the restart
/// appends.
#[test]
fn a_repair_precedes_the_close_the_clock_calls_for() {
    let mut s = setup();
    let voter = s.voter(10);
    s.bb.cast(&s.cast(&voter, "yes", 11), t(DURING)).unwrap();
    s.bb.cast(&s.cast(&voter, "no", 12), t(DURING)).unwrap();
    let mut torn = s.journalled();
    torn.entries.pop();
    let (mut bb, _) = restart(&torn);
    assert_eq!(s.certify(&mut bb), Ok(1));
    assert_eq!(
        kinds(&entries(&mut bb, AFTER)),
        ["opened", "cast", "cast", "replaced", "closed", "result"]
    );
}

/// A revote whose write fails leaves nothing, in memory or in the journal, and casts after it go
/// on a board that certifies.
#[test]
fn a_revote_whose_write_fails_leaves_nothing_behind() {
    let mut s = setup();
    let voter = s.voter(10);
    s.bb.cast(&s.cast(&voter, "yes", 11), t(DURING)).unwrap();
    let head =
        s.bb.board_head(Caller::Anonymous, &sel(), t(DURING))
            .unwrap();
    let second = s.cast(&voter, "no", 12);

    s.journal.refuse(Some("replaced"));
    assert_eq!(
        s.bb.cast(&second, t(DURING)).unwrap_err().local,
        "internalError"
    );
    assert_eq!(
        s.bb.board_head(Caller::Anonymous, &sel(), t(DURING))
            .unwrap(),
        head
    );
    assert_eq!(s.journalled().entries.len(), 2);

    s.journal.refuse(None);
    let other = s.voter(20);
    s.bb.cast(&s.cast(&other, "yes", 21), t(DURING)).unwrap();
    assert_eq!(
        s.bb.cast(&second, t(DURING)).unwrap()["outcome"],
        "replaced"
    );
    let (mut bb, _) = restart(&s.journalled());
    assert_eq!(s.certify(&mut bb), Ok(2));
}

/// A board where something already follows the unreplaced cast (a release before the two were one
/// write went on after a failed one) cannot be mended by appending: it is served unchanged and
/// named, and the audit refuses it.
#[test]
fn a_board_that_went_on_past_an_unreplaced_cast_is_named_not_rewritten() {
    let mut s = setup();
    let (voter, other) = (s.voter(10), s.voter(20));
    s.bb.cast(&s.cast(&voter, "yes", 11), t(DURING)).unwrap();
    s.bb.cast(&s.cast(&voter, "no", 12), t(DURING)).unwrap();
    s.bb.cast(&s.cast(&other, "yes", 21), t(DURING)).unwrap();
    assert!(s.bb.uncertifiable().is_empty());
    let mut broken = s.journalled();
    broken.entries.remove(3);

    let (mut bb, journal) = restart(&broken);
    assert!(journal.contents()[0].entries == broken.entries);
    let named = bb.uncertifiable();
    assert_eq!(named.len(), 1);
    assert!(
        named[0].contains(ID) && named[0].contains("entry 2"),
        "{named:?}"
    );
    assert!(matches!(
        s.certify(&mut bb),
        Err(AuditFailure::ReplacementInvalid { index: 2, .. })
    ));
}

/// A kind this build does not know is refused by name, never passed over: what it records would
/// otherwise be missing from the state rebuilt here.
#[test]
fn an_unknown_entry_kind_stops_the_restore() {
    let mut s = setup();
    let voter = s.voter(10);
    s.bb.cast(&s.cast(&voter, "yes", 11), t(DURING)).unwrap();
    for (entry, named) in [
        (
            json!({ "kind": "committedCast", "tag": "z1" }),
            "committedCast",
        ),
        (json!({ "leafIndex": 1 }), "no kind"),
    ] {
        let mut r = s.journalled();
        r.entries.push(serde_json::to_vec(&entry).unwrap());
        let j = journal_of(&r);
        let Err(f) = BallotBox::restore(BOX, j.clone(), j.contents()) else {
            panic!("a board with an unknown entry restored");
        };
        assert!(f.reason.contains(named), "{}", f.reason);
        assert!(f.reason.contains("entry 2"), "{}", f.reason);
        assert!(f.reason.contains(ID), "{}", f.reason);
    }
}

/// `voting/election/register` consumer item 5: a new election whose voting has already closed is
/// refused `invalidManifest` and not journalled; a repeat of one registered in time, and a
/// restart, are not.
#[test]
fn a_new_election_already_past_its_close_is_refused() {
    let mut s = setup();
    let registration = s.registration();
    for now in ["2026-11-07T18:00:00Z", AFTER] {
        let journal = Arc::new(MemoryJournal::default());
        let mut fresh = BallotBox::with_journal(BOX, journal.clone());
        let f = fresh
            .register(COMMUNITY, &registration, t(now))
            .unwrap_err();
        assert_eq!((f.local, f.standard), ("invalidManifest", false));
        assert!(!fresh.holds(COMMUNITY, ID));
        assert!(journal.contents().is_empty());
    }
    let repeat = s.bb.register(COMMUNITY, &registration, t(AFTER)).unwrap();
    assert_eq!(repeat["election"]["state"], "tallied");
    let (mut bb, _) = restart(&s.journalled());
    let repeat = bb.register(COMMUNITY, &registration, t(AFTER)).unwrap();
    assert_eq!(repeat["election"]["state"], "tallied");
}
