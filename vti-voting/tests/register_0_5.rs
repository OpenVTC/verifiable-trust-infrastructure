//! Elections registered under `voting/election/register/0.5` in the ballot box: registered,
//! restored, shown, and published once an hour (VTI-VOT-054, CONVENTIONS §10.4). What the box does
//! not run for them yet, it refuses.
//!
//! A sealed election's trustees enrol before voting opens, each putting one entry on the board:
//! that is what these tests hide in an hour.

use std::{sync::Arc, time::SystemTime};

use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use vti_specs::voting::trustees::enrol::v0_1 as enrol;
use vti_voting::{
    election::{Election, ElectionId},
    registrar::Registrar,
    rule_set::project,
    rules::{digest_multibase, manifest_digest},
    service::{BallotBox, Batch, Caller, ElectionVersion, Failure, NoJournal, Restored},
    trustees::TransportSecret,
    voter::Voter,
    wire,
};

mod flaky;

use flaky::Flaky;

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";
const TRUSTEES: [&str; 3] = [
    "did:webvh:QmT1:t1.example",
    "did:webvh:QmT2:t2.example",
    "did:webvh:QmT3:t3.example",
];
const ID: &str = "agm-2027";
const V: ElectionVersion = ElectionVersion::V0_5;

fn t(s: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(s).unwrap()
}

/// `time` on 2 November, before voting opens.
fn at(time: &str) -> SystemTime {
    t(&format!("2026-11-02T{time}Z"))
}

fn set(mut m: Value, changes: &[(&str, Value)]) -> Value {
    for (k, v) in changes {
        m[*k] = v.clone();
    }
    m
}

fn open() -> Value {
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

fn sealed() -> Value {
    set(
        open(),
        &[
            ("secrecy", json!("sealed")),
            ("trustees", json!({ "dids": TRUSTEES, "threshold": 2 })),
        ],
    )
}

/// `manifest` without its texts or their digests: both a manifest and its own projection.
fn textless(manifest: &Value) -> Value {
    let mut m = manifest.clone();
    m.as_object_mut().unwrap().remove("title");
    m["questions"][0].as_object_mut().unwrap().remove("text");
    m["questions"][0]["options"] = json!([{ "key": "yes" }, { "key": "no" }]);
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
    manifest: Value,
    digest: [u8; 32],
    reg: Registrar,
    floor: u64,
    journal: Arc<Flaky>,
    bb: BallotBox,
}

impl Setup {
    fn unregistered(manifest: Value, floor: u64) -> Self {
        let digest = manifest_digest(&project(&manifest).unwrap()).unwrap();
        let journal = Arc::new(Flaky::default());
        Self {
            manifest,
            digest,
            reg: Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(1)).unwrap(),
            floor,
            journal: journal.clone(),
            bb: BallotBox::with_journal(BOX, journal),
        }
    }

    /// Registered at 08:10 on 2 November.
    fn new(manifest: Value) -> Self {
        let mut s = Self::unregistered(manifest, 10);
        s.register(at("08:10:00")).unwrap();
        s
    }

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
            "crowdFloor": self.floor,
        })
    }

    fn register(&mut self, now: SystemTime) -> Result<Value, Failure> {
        let p = self.registration();
        self.bb.register_at(V, COMMUNITY, &p, now)
    }

    /// Trustee `j`'s enrolment: one board entry.
    fn enrol(&mut self, j: u32, now: SystemTime) -> Result<Value, Failure> {
        let tk = TransportSecret::generate(j, &mut StdRng::seed_from_u64(j.into())).publish(
            &self.election().trustee_context(),
            &mut StdRng::seed_from_u64(j.into()),
        );
        let did = TRUSTEES[j as usize - 1];
        let request = json!({
            "id": format!("urn:uuid:{j}"),
            "type": <enrol::Payload as trust_tasks_rs::Payload>::TYPE_URI.to_string(),
            "issuer": did,
            "recipient": BOX,
            "payload": select(json!({ "transportKey": wire::transport_key_value(&tk) })),
        });
        self.bb.trustees_enrol(did, &request, now)
    }

    fn restart(&mut self) {
        self.bb = BallotBox::restore(BOX, self.journal.clone(), self.journal.contents()).unwrap();
    }

    fn show(&mut self, now: SystemTime) -> Value {
        self.bb.show_at(V, Caller::Anonymous, &sel(), now).unwrap()
    }

    /// The size of the board as `voting/board/head` gives it.
    fn size(&mut self, now: SystemTime) -> u64 {
        self.bb.board_head(Caller::Anonymous, &sel(), now).unwrap()["head"]["treeSize"]
            .as_u64()
            .unwrap()
    }

    fn kinds(&mut self, now: SystemTime) -> Vec<String> {
        let q = select(json!({ "from": 0, "limit": 100 }));
        self.bb.board_read(Caller::Anonymous, &q, now).unwrap()["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["entry"]["kind"].as_str().unwrap().to_string())
            .collect()
    }

    /// Everything a reader can be told of the board, by every task that says anything of it and
    /// for every size it could ask about, with the times of signing left out.
    fn seen(&mut self, now: SystemTime) -> Value {
        let who = Caller::Did(COMMUNITY);
        let bb = &mut self.bb;
        let mut seen = vec![
            bb.show_at(V, who, &sel(), now),
            bb.board_head(who, &sel(), now),
            bb.board_read(who, &select(json!({ "from": 0, "limit": 100 })), now),
            bb.result(who, &sel(), now),
        ];
        for size in 1..8u64 {
            seen.push(bb.board_read(
                who,
                &select(json!({ "from": 0, "limit": 100, "treeSize": size })),
                now,
            ));
            seen.push(bb.board_read(who, &select(json!({ "from": size, "limit": 1 })), now));
            for index in 0..size {
                let q = json!({ "leafIndex": index, "treeSize": size });
                seen.push(bb.board_inclusion(who, &select(q), now));
                let q = json!({ "firstSize": index + 1, "secondSize": size });
                seen.push(bb.board_consistency(who, &select(q), now));
            }
        }
        seen.push(self.register(now));
        let mut seen = Value::Array(
            seen.into_iter()
                .map(|r| r.unwrap_or_else(|f| json!({ "refused": f.local, "why": f.reason })))
                .collect(),
        );
        unsign(&mut seen);
        seen
    }
}

fn unsign(v: &mut Value) {
    match v {
        Value::Object(o) => {
            // The entries' own requests carry none.
            o.remove("issuedAt");
            o.values_mut().for_each(unsign);
        }
        Value::Array(a) => a.iter_mut().for_each(unsign),
        _ => {}
    }
}

// Registration

#[test]
fn vot_012_a_manifest_or_its_projection_is_registered_and_shown_as_registered() {
    let (whole, projection) = (open(), project(&open()).unwrap());
    for (first, second, member, other) in [
        (&whole, &projection, "manifest", "manifestProjection"),
        (&projection, &whole, "manifestProjection", "manifest"),
    ] {
        let mut s = Setup::unregistered(first.clone(), 10);
        let a = s.register(at("08:10:00")).unwrap();
        let e = &a["election"];
        assert_eq!(e["crowdFloor"], 10);
        assert_eq!(e["state"], "registration");
        assert_eq!(e["head"]["treeSize"], 0);
        assert_eq!(e["manifestDigest"], digest_multibase(&s.digest));
        // Item 6: the same election in its other form is a repeat, and changes nothing kept.
        s.manifest = second.clone();
        assert_eq!(s.register(at("08:10:00")).unwrap(), a);
        for _ in 0..2 {
            let shown = s.show(at("08:20:00"));
            assert_eq!(&shown[member], first);
            assert!(shown.get(other).is_none());
            assert_eq!(shown["election"]["crowdFloor"], 10);
            s.restart();
        }
    }
    // One without texts is both, and goes out as a manifest, byte for byte.
    let bare = set(textless(&open()), &[("smallGroup", json!(false))]);
    let mut s = Setup::new(bare.clone());
    assert_eq!(s.show(at("08:20:00"))["manifest"], bare);
}

#[test]
fn a_registration_is_refused_as_the_specification_orders() {
    let s = Setup::unregistered(open(), 10);
    let refusal = |signer: &str, p: &Value| {
        let mut bb = BallotBox::new(BOX);
        bb.register_at(V, signer, p, at("08:00:00"))
            .unwrap_err()
            .local
    };
    let good = s.registration();
    assert_eq!(refusal("did:web:other.example", &good), "permissionDenied");
    let mut p = good.clone();
    p.as_object_mut().unwrap().remove("crowdFloor");
    assert_eq!(refusal(COMMUNITY, &p), "malformedRequest");
    // The digest register/0.4 would have taken, over the whole manifest.
    let whole = digest_multibase(&manifest_digest(&open()).unwrap());
    let p = set(good.clone(), &[("manifestDigest", json!(whole))]);
    assert_eq!(refusal(COMMUNITY, &p), "manifestMismatch");
    for changes in [
        &[("resultsBeforeClose", json!(true))][..],
        &[("ballotBox", json!("did:web:another.example"))],
        &[("smallGroup", json!(true))],
        &[("votingClosesAt", json!("2026-11-02T08:00:00Z"))],
    ] {
        let p = Setup::unregistered(set(open(), changes), 10).registration();
        assert_eq!(refusal(COMMUNITY, &p), "invalidManifest", "{changes:?}");
    }
    let p = set(good, &[("crowdFloor", json!(9))]);
    assert_eq!(refusal(COMMUNITY, &p), "invalidManifest");
}

#[test]
fn vot_013_another_floor_key_or_manifest_is_already_registered() {
    let mut s = Setup::new(open());
    let mut refused = |p: Value| {
        s.bb.register_at(V, COMMUNITY, &p, at("08:20:00"))
            .unwrap_err()
            .local
    };
    let mut other = Setup::unregistered(open(), 11);
    assert_eq!(refused(other.registration()), "alreadyRegistered");
    other.floor = 10;
    other.reg = Registrar::generate(COMMUNITY, &mut StdRng::seed_from_u64(9)).unwrap();
    assert_eq!(refused(other.registration()), "alreadyRegistered");
    let retitled = Setup::unregistered(set(open(), &[("title", json!("Other"))]), 10);
    assert_eq!(refused(retitled.registration()), "alreadyRegistered");
}

#[test]
fn vot_067_a_small_group_vote_is_registered_and_restored_with_its_floor() {
    let m = set(open(), &[("smallGroup", json!(true))]);
    let mut s = Setup::unregistered(m.clone(), 10);
    assert_eq!(
        s.register(at("08:10:00")).unwrap_err().local,
        "invalidManifest"
    );
    s.floor = 2;
    s.register(at("08:10:00")).unwrap();
    s.restart();
    let shown = s.show(at("08:20:00"));
    assert_eq!(shown["election"]["crowdFloor"], 2);
    assert_eq!(shown["manifest"], m);
    // Nothing of it is disclosed either.
    let after = t("2026-11-08T00:00:00Z");
    assert_eq!(s.show(after)["election"]["state"], "closed");
    assert_eq!(s.kinds(after), ["opened", "closed"]);
}

// Older versions of the tasks

/// CONVENTIONS §10: an election runs under the rules it was registered under, whichever version
/// of a task names it.
#[test]
fn an_older_register_or_show_naming_a_0_5_election_is_refused() {
    const OLDER: [ElectionVersion; 3] = [
        ElectionVersion::V0_2,
        ElectionVersion::V0_3,
        ElectionVersion::V0_4,
    ];
    let private = json!({ "visibility": "private", "auditors": [] });
    // Without texts, the digest is the same under either rule.
    let mut s = Setup::new(set(textless(&open()), &[("board", private)]));
    let now = at("08:20:00");
    let mut p = s.registration();
    p.as_object_mut().unwrap().remove("crowdFloor");
    for v in OLDER {
        let f = s.bb.register_at(v, COMMUNITY, &p, now).unwrap_err();
        assert_eq!(f.local, "alreadyRegistered", "{v:?}");
        let f =
            s.bb.show_at(v, Caller::Did(COMMUNITY), &sel(), now)
                .unwrap_err();
        assert_eq!((f.local, f.standard), ("unsupportedVersion", true));
        assert!(f.reason.contains("voting/election/show/0.5"));
        // Whoever may not read the board is not told that it exists, whatever its version.
        for stranger in [Caller::Anonymous, Caller::Did("did:web:x.example")] {
            let f = s.bb.show_at(v, stranger, &sel(), now).unwrap_err();
            assert_eq!(f.local, "electionUnknown");
        }
    }

    // And the other way about: 0.5 does not take over an election registered before it.
    let mut old = BallotBox::new(BOX);
    old.register(COMMUNITY, &p, now).unwrap();
    let f = old
        .register_at(V, COMMUNITY, &s.registration(), now)
        .unwrap_err();
    assert_eq!(f.local, "alreadyRegistered");
    let shown = old.show_at(V, Caller::Did(COMMUNITY), &sel(), now).unwrap();
    assert_eq!(shown["manifest"], s.manifest);
    assert!(shown["election"].get("crowdFloor").is_none());
}

#[test]
fn show_0_5_does_not_answer_a_manifest_it_cannot_carry() {
    let auditors: Vec<String> = (0..65).map(|i| format!("did:web:a{i}.example")).collect();
    let m = set(
        textless(&open()),
        &[(
            "board",
            json!({ "visibility": "public", "auditors": auditors }),
        )],
    );
    let s = Setup::unregistered(m, 10);
    let mut p = s.registration();
    p.as_object_mut().unwrap().remove("crowdFloor");
    let mut bb = BallotBox::new(BOX);
    let now = at("08:20:00");
    bb.register(COMMUNITY, &p, now).unwrap();
    bb.show(Caller::Anonymous, &sel(), now).unwrap();
    let f = bb.show_at(V, Caller::Anonymous, &sel(), now).unwrap_err();
    assert_eq!(f.local, "unsupportedVersion");
}

/// An election registered before 0.5 is published as it grows, as it was.
#[test]
fn vot_054_an_earlier_election_is_not_published_in_batches() {
    let mut s = Setup::unregistered(textless(&sealed()), 10);
    let mut p = s.registration();
    p.as_object_mut().unwrap().remove("crowdFloor");
    s.bb.register(COMMUNITY, &p, at("09:10:00")).unwrap();
    let a = s.enrol(1, at("09:20:00")).unwrap();
    assert_eq!(a["election"]["head"]["treeSize"], 1);
    assert_eq!(s.size(at("09:20:00")), 1);
    assert!(s.journal.contents()[0].batch.is_none());
}

// Hourly batches

#[test]
fn vot_054_nothing_a_reader_is_told_changes_within_an_hour() {
    let mut s = Setup::new(sealed());
    let before = s.seen(at("09:00:00"));
    // The step's own answer says no more, nor does a repeat of it.
    for _ in 0..2 {
        let a = s.enrol(1, at("09:20:00")).unwrap();
        assert_eq!(a["election"]["head"]["treeSize"], 0);
        assert_eq!(a["election"]["ballotsAdmitted"], 0);
    }
    s.enrol(2, at("09:40:00")).unwrap();
    assert_eq!(s.seen(at("09:40:00")), before);
    assert_eq!(s.seen(at("09:59:59")), before);
    let after = s.seen(at("10:00:00"));
    assert_ne!(after, before);
    assert_eq!(s.size(at("10:00:00")), 2);
    let a = s.enrol(1, at("10:00:01")).unwrap();
    assert_eq!(a["election"]["head"]["treeSize"], 2);
}

#[test]
fn vot_054_an_entry_belongs_to_the_hour_it_was_admitted_in() {
    let mut s = Setup::new(sealed());
    s.enrol(1, t("2026-11-02T09:59:59.999Z")).unwrap();
    assert_eq!(s.size(t("2026-11-02T09:59:59.999Z")), 0);
    // The first request of the hour is itself a step: its entry is not in the hour's batch.
    let a = s.enrol(2, at("10:00:00")).unwrap();
    assert_eq!(a["election"]["head"]["treeSize"], 1);
    assert_eq!(s.size(at("10:59:59")), 1);
    assert_eq!(s.size(at("11:00:00")), 2);
}

/// What the hour's batch holds does not depend on who asked, or when.
#[test]
fn vot_054_polling_cannot_time_an_entry() {
    let (mut polled, mut quiet) = (Setup::new(sealed()), Setup::new(sealed()));
    for minute in 0..60 {
        let now = at(&format!("09:{minute:02}:30"));
        assert_eq!(polled.size(now), 0);
        if minute == 17 {
            polled.enrol(1, now).unwrap();
            quiet.enrol(1, now).unwrap();
        }
        assert_eq!(polled.size(now), 0);
    }
    // One is asked at once in the next hour, the other only late in it, after another entry.
    assert_eq!(polled.size(at("10:00:00")), 1);
    for s in [&mut polled, &mut quiet] {
        s.enrol(2, at("10:30:00")).unwrap();
    }
    assert_eq!(quiet.seen(at("10:45:00")), polled.seen(at("10:45:00")));
    assert_eq!(quiet.size(at("10:45:00")), 1);
}

/// A size beyond the published one is refused in the same words whether the board has it or not.
#[test]
fn vot_054_a_size_not_published_is_out_of_range_in_one_form() {
    let mut s = Setup::new(sealed());
    // One published, two not.
    s.enrol(1, at("09:20:00")).unwrap();
    s.enrol(2, at("10:20:00")).unwrap();
    s.enrol(3, at("10:20:00")).unwrap();
    let now = at("10:30:00");
    let who = Caller::Did(COMMUNITY);
    let mut refusals = Vec::new();
    for size in [2, 3, 4, 1000] {
        let q = |v: Value| select(v);
        let bb = &mut s.bb;
        refusals.push([
            bb.board_read(
                who,
                &q(json!({ "from": 0, "limit": 1, "treeSize": size })),
                now,
            )
            .unwrap_err(),
            bb.board_read(who, &q(json!({ "from": size, "limit": 1 })), now)
                .unwrap_err(),
            bb.board_inclusion(who, &q(json!({ "leafIndex": 0, "treeSize": size })), now)
                .unwrap_err(),
            bb.board_consistency(who, &q(json!({ "firstSize": 1, "secondSize": size })), now)
                .unwrap_err(),
        ]);
    }
    assert!(refusals.iter().flatten().all(|f| f.local == "outOfRange"));
    assert!(refusals.windows(2).all(|w| w[0] == w[1]), "{refusals:?}");
}

#[test]
fn vot_054_a_restart_shows_no_more_and_takes_nothing_back() {
    let mut s = Setup::new(sealed());
    s.enrol(1, at("09:20:00")).unwrap();
    s.restart();
    assert_eq!(s.size(at("09:30:00")), 0);
    s.restart();
    assert_eq!(s.size(at("10:00:00")), 1);
    s.enrol(2, at("10:10:00")).unwrap();
    let seen = s.seen(at("10:20:00"));
    s.restart();
    assert_eq!(s.seen(at("10:21:00")), seen);
    assert_eq!(s.size(at("10:59:59")), 1);
    // Stopped across the hour: the next batch is what it would have been.
    s.restart();
    s.enrol(3, at("12:10:00")).unwrap();
    assert_eq!(s.size(at("12:20:00")), 2);
}

#[test]
fn vot_054_a_clock_set_back_publishes_nothing_until_it_catches_up() {
    let mut s = Setup::new(sealed());
    s.enrol(1, at("09:20:00")).unwrap();
    assert_eq!(s.size(at("10:00:00")), 1);
    s.enrol(2, at("08:30:00")).unwrap();
    s.restart();
    for now in ["08:40:00", "09:00:00", "09:30:00", "10:00:00", "10:59:59"] {
        assert_eq!(s.size(at(now)), 1, "{now}");
    }
    assert_eq!(s.size(at("11:00:00")), 2);
}

/// The batch is on disk before anything is answered from it or appended after it.
#[test]
fn vot_054_a_batch_that_cannot_be_kept_is_not_published() {
    let mut s = Setup::new(sealed());
    s.enrol(1, at("09:20:00")).unwrap();
    s.journal.refuse(Some("batch"));
    let head = s.bb.board_head(Caller::Anonymous, &sel(), at("10:05:00"));
    assert_eq!(head.unwrap_err().local, "internalError");
    assert_eq!(
        s.enrol(2, at("10:06:00")).unwrap_err().local,
        "internalError"
    );
    assert_eq!(s.journal.contents()[0].entries.len(), 1);
    s.journal.refuse(None);
    s.enrol(2, at("10:07:00")).unwrap();
    assert_eq!(s.size(at("10:08:00")), 1);
}

/// Where the record of what was published is gone, or claims entries the board does not have,
/// the box cannot tell what it has shown: it serves nothing of the election.
#[test]
fn vot_054_an_election_whose_batch_is_lost_is_not_served() {
    let mut s = Setup::new(sealed());
    // Cut short between the registration and its first batch: nothing was answered.
    let mut r = s.journal.contents().remove(0);
    r.batch = None;
    let restore = |r: Restored| BallotBox::restore(BOX, Arc::new(NoJournal), vec![r]);
    assert!(restore(r).is_ok());

    s.enrol(1, at("09:20:00")).unwrap();
    assert_eq!(s.size(at("10:00:00")), 1);
    let whole = s.journal.contents().remove(0);
    let batch = whole.batch.unwrap();
    assert_eq!(batch.size, 1);
    for lost in [None, Some(Batch { size: 2, ..batch })] {
        let mut r = whole.clone();
        r.batch = lost;
        let f = restore(r).unwrap_err();
        assert!(f.reason.contains(ID) && f.reason.contains("published"));
    }
    let mut r = whole.clone();
    r.entries.clear();
    assert!(restore(r).is_err());
    assert!(restore(whole).is_ok());
}

/// The lifecycle's own entries fall in the hour they are due, however late the box is asked.
#[test]
fn vot_054_the_opening_is_published_with_the_next_hour() {
    for asked in [&["09:30:00", "09:59:59"][..], &[]] {
        let mut s = Setup::new(open());
        for now in asked {
            let shown = s.show(t(&format!("2026-11-03T{now}Z")));
            assert_eq!(shown["election"]["state"], "voting");
            assert_eq!(shown["election"]["head"]["treeSize"], 0);
        }
        assert_eq!(s.kinds(t("2026-11-03T10:40:00Z")), ["opened"]);
    }
    // Registered after voting opened: the board's first head is empty.
    let mut s = Setup::unregistered(open(), 10);
    let a = s.register(t("2026-11-04T12:10:00Z")).unwrap();
    assert_eq!(a["election"]["state"], "voting");
    assert_eq!(a["election"]["head"]["treeSize"], 0);
    assert_eq!(s.size(t("2026-11-04T12:59:59Z")), 0);
    assert_eq!(s.size(t("2026-11-04T13:00:00Z")), 1);
}

// Closing

#[test]
fn vot_054_the_close_and_a_cancellation_publish_the_board() {
    let on_time = |s: &mut Setup| s.show(t("2026-11-07T18:20:00Z"))["election"].clone();
    let early = |s: &mut Setup| {
        s.bb.close(COMMUNITY, &sel(), t("2026-11-04T12:20:00Z"))
            .unwrap()["election"]
            .clone()
    };
    let cancel = |s: &mut Setup| {
        s.bb.cancel(
            COMMUNITY,
            &select(json!({ "reason": "Withdrawn." })),
            t("2026-11-04T12:20:00Z"),
        )
        .unwrap()["election"]
            .clone()
    };
    type Act<'a> = &'a dyn Fn(&mut Setup) -> Value;
    for (act, state, kind) in [
        (&on_time as Act, "closed", "closed"),
        (&early, "closed", "closedEarly"),
        (&cancel, "cancelled", "cancelled"),
    ] {
        for m in [open(), sealed()] {
            let mut s = Setup::new(m);
            let e = act(&mut s);
            assert_eq!(e["state"], state);
            assert_eq!(e["head"]["treeSize"], 2);
            let after = t("2026-11-08T00:00:00Z");
            for _ in 0..2 {
                assert_eq!(s.kinds(after), ["opened", kind]);
                assert_eq!(s.show(after)["election"]["state"], state);
                let f = s.bb.result(Caller::Anonymous, &sel(), after).unwrap_err();
                assert_eq!(f.local, "notTallied");
                // A restart finishes a close cut short, but never tallies this one.
                s.restart();
            }
        }
    }
}

// What is not run yet

#[test]
fn a_cast_is_refused_and_leaves_nothing() {
    let mut s = Setup::new(open());
    let params = s.reg.params(&s.election());
    let mut r = StdRng::seed_from_u64(2);
    let voter = Voter::generate(&params, &mut r).unwrap();
    let (req, state) = voter
        .ticket_request(&params, &s.election(), &mut r)
        .unwrap();
    let id = voter.id(&params).unwrap();
    let pre = s
        .reg
        .issue_ticket(&s.election(), &id, &req, &mut r)
        .unwrap();
    let ticket = voter
        .accept_ticket(&params, &s.election(), &pre, state)
        .unwrap();
    let ballot = json!({
        "electionId": ID,
        "manifestDigest": digest_multibase(&s.digest),
        "answers": [{ "question": "budget", "choice": ["yes"] }],
    });
    let cast = voter.cast_wire(&params, &ticket, &ballot, &mut r).unwrap();
    let p = select(json!({ "cast": cast }));
    let now = t("2026-11-04T12:20:00Z");
    let checked = s.bb.cast_check(&p, now).map(|_| ());
    for f in [checked, s.bb.cast(&p, now).map(|_| ())] {
        let f = f.unwrap_err();
        assert_eq!((f.local, f.standard), ("unavailable", true));
        assert!(f.reason.contains("register/0.5"));
    }
    let kept = s.journal.contents().remove(0);
    assert_eq!(kept.entries.len(), 1);
    assert!(kept.receipts.is_empty());
    let f = s.bb.cast(&p, t("2026-11-08T00:00:00Z")).unwrap_err();
    assert_eq!(f.local, "notOpen");
}

/// A board a later release wrote casts or a result on is not served in part, nor under the
/// earlier rules.
#[test]
fn entries_this_release_does_not_run_are_refused_on_restore() {
    let mut s = Setup::new(open());
    assert_eq!(s.size(t("2026-11-03T10:40:00Z")), 1);
    for entry in [
        json!({ "kind": "committedCast", "tag": "z2", "commitment": "zQm" }),
        json!({ "kind": "cast", "cast": {} }),
        json!({ "kind": "encryptedCast", "cast": {} }),
        json!({ "kind": "ticketCount", "request": {} }),
        json!({ "kind": "decryptionAuthorized", "request": {} }),
        json!({ "kind": "result", "result": {} }),
    ] {
        let mut r = s.journal.contents().remove(0);
        r.entries.push(serde_json::to_vec(&entry).unwrap());
        let f = BallotBox::restore(BOX, Arc::new(NoJournal), vec![r]).unwrap_err();
        assert!(f.reason.contains("does not run"), "{}", f.reason);
    }
}
