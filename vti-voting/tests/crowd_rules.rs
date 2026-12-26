//! The rules of `voting/election/register/0.5`: the projection and its digest, the crowd floor
//! and small group votes, commit and reveal, and when an election may be disclosed. Nothing
//! serves them yet; these hold the library to the specification.

use std::sync::Arc;

use serde_json::{Value, json};
use vti_voting::{
    commitment::{Nonce, RevealError, check_reveal, commit},
    disclosure::{
        Crowd, TicketCountError, Voting, Withheld, count_covers_ballots, may_disclose,
        read_ticket_count,
    },
    election::{Election, ElectionId},
    rule_set::{
        CrowdRules, MAX_CROWD_FLOOR, RuleSet, check_registration, election_digest, project,
        read_manifest,
    },
    rules::{RuleError, digest_from_multibase, digest_multibase, manifest_digest},
    service::{BallotBox, MemoryJournal, Restored, StoredElection},
};

const COMMUNITY: &str = "did:webvh:QmCommunity:vtc.example.org";
const BOX: &str = "did:webvh:QmVote:vote.example.net";
/// The `manifestDigest` of the example in `voting/election/register/0.5`.
const DIGEST: &str = "zQmdS4rW5KVeTDJRrQjLqKJXbPwm5hB1UmmyKMeN5E1Jjhm";

/// The projection `voting/election/register/0.5`'s example registers, verbatim.
fn projection() -> Value {
    json!({
        "electionId": "board-2026",
        "community": COMMUNITY,
        "titleDigest": "zQmWDPKTjgwhykNFEjyf3f4DfmUCCWypfmYzXuQcqx3sJXZ",
        "questions": [{
            "key": "board",
            "type": "choice",
            "textDigest": "zQmfWJUb79PdevoaiS8wrsCtndkpcsihicPZ81Q8xBHyvN9",
            "options": [
                { "key": "ana", "labelDigest": "zQmdKiYtQaTX1ndWqT4DEhrtrerSj4BaqdW6f3S1D7ESeuK" },
                { "key": "ben", "labelDigest": "zQmNYZqQdZB2jfY27QW93PvfnbFy7iAwctNz6fHhqupkmxf" },
                { "key": "cai", "labelDigest": "zQmeHd2gqwvyDL64jkwA8QZep8HKhriKKW4e5Ca6tfbTnqG" }
            ],
            "minSelections": 0,
            "maxSelections": 2,
            "optional": false
        }],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": "2026-11-02T09:00:00Z",
        "votingOpensAt": "2026-11-09T09:00:00Z",
        "votingClosesAt": "2026-11-16T09:00:00Z",
        "revote": "replace",
        "board": { "visibility": "private", "auditors": ["did:web:audit.example"] },
        "ballotBox": BOX,
        "binding": true,
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    })
}

/// The manifest that example says its projection was made from.
fn manifest() -> Value {
    let mut m = projection();
    let o = m.as_object_mut().unwrap();
    o.remove("titleDigest");
    o.insert("title".into(), json!("Board election 2026"));
    let q = m["questions"][0].as_object_mut().unwrap();
    q.remove("textDigest");
    q.insert("text".into(), json!("Elect up to two board members"));
    q.insert(
        "options".into(),
        json!([
            { "key": "ana", "label": "Ana" },
            { "key": "ben", "label": "Ben" },
            { "key": "cai", "label": "Cai" }
        ]),
    );
    m
}

fn with(mut m: Value, changes: &[(&str, Value)]) -> Value {
    for (k, v) in changes {
        m[*k] = v.clone();
    }
    m
}

fn asking_text(m: Value) -> Value {
    let mut m = m;
    m["questions"].as_array_mut().unwrap().push(
        json!({ "key": "why", "type": "text", "text": "Why?", "maxLength": 200, "optional": true }),
    );
    m
}

fn small(m: Value) -> Value {
    with(m, &[("smallGroup", json!(true))])
}

fn v0_5(m: &Value, floor: u64) -> RuleSet {
    RuleSet::V0_5(CrowdRules::registered(m, floor).unwrap())
}

fn invalid<T>(r: Result<T, RuleError>) -> bool {
    matches!(r, Err(RuleError::InvalidManifest(_)))
}

// The projection and its digest

#[test]
fn vot_012_the_specifications_example_projects_and_digests_as_it_says() {
    let (m, p) = (manifest(), projection());
    assert_eq!(project(&m).unwrap(), p);
    assert_eq!(
        project(&p).unwrap(),
        p,
        "a projection's projection is itself"
    );
    let rules = v0_5(&m, 10);
    for v in [&m, &p] {
        assert_eq!(
            digest_multibase(&election_digest(&rules, v).unwrap()),
            DIGEST
        );
    }
}

#[test]
fn vot_011_an_earlier_election_keeps_the_whole_manifests_digest() {
    let m = manifest();
    let whole = manifest_digest(&m).unwrap();
    assert_eq!(election_digest(&RuleSet::Earlier, &m).unwrap(), whole);
    assert_ne!(digest_multibase(&whole), DIGEST);
    // Without texts the two rules agree.
    let mut bare = projection();
    bare.as_object_mut().unwrap().remove("titleDigest");
    bare["questions"][0] = json!({
        "key": "board", "type": "choice", "options": [{ "key": "a" }, { "key": "b" }],
        "minSelections": 0, "maxSelections": 1, "optional": false
    });
    assert_eq!(
        election_digest(&v0_5(&bare, 10), &bare),
        election_digest(&RuleSet::Earlier, &bare)
    );
}

#[test]
fn vot_012_a_projection_is_of_the_manifest_as_received() {
    // Not normalized or trimmed, and no member dropped, known here or not.
    let digest = |m: &Value| manifest_digest(&project(m).unwrap()).unwrap();
    let title = |t: &str| with(manifest(), &[("title", json!(t))]);
    assert_ne!(digest(&title("Zo\u{eb}")), digest(&title("Zoe\u{308}")));
    assert_ne!(digest(&title("x")), digest(&title("x ")));
    let more = with(manifest(), &[("later", json!({ "text": "kept" }))]);
    assert_eq!(project(&more).unwrap()["later"], json!({ "text": "kept" }));
    let described = project(&with(manifest(), &[("description", json!(""))])).unwrap();
    // SHA-256 of nothing: an empty text is a text.
    assert_eq!(
        described["descriptionDigest"],
        "zQmdfTbBqBPQ7VNxZEYEj14VmRuZBkqFbiwReogJgS1zR1n"
    );
    assert!(described.get("description").is_none());
}

#[test]
fn vot_012_what_cannot_be_projected_is_refused() {
    let mut label = projection();
    label["questions"][0]["options"][0]["label"] = json!("Ana");
    // The same hash, in hex: a second encoding would give the manifest a second digest.
    let raw = digest_from_multibase(DIGEST).unwrap();
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    for m in [
        with(projection(), &[("title", json!("Board election 2026"))]),
        label,
        with(manifest(), &[("title", json!(7))]),
        with(manifest(), &[("title", Value::Null)]),
        with(
            projection(),
            &[("titleDigest", json!(format!("f1220{hex}")))],
        ),
        with(
            projection(),
            &[("titleDigest", json!("Board election 2026"))],
        ),
        with(manifest(), &[("questions", json!("none"))]),
        with(manifest(), &[("questions", json!([1]))]),
        json!([]),
    ] {
        assert!(invalid(project(&m)), "{m}");
    }
}

// The floors and small group votes

#[test]
fn vot_066_the_crowd_floor_is_10_or_more_and_2_only_for_a_small_group() {
    let small_m = small(manifest());
    for (floor, plain, group) in [
        (0, false, false),
        (1, false, false),
        (2, false, true),
        (3, false, false),
        (9, false, false),
        (10, true, false),
        (11, true, false),
        (MAX_CROWD_FLOOR, true, false),
        (MAX_CROWD_FLOOR + 1, false, false),
    ] {
        for (m, admitted) in [(manifest(), plain), (small_m.clone(), group)] {
            let r = check_registration(&m, floor, Some(BOX));
            assert_eq!(r.is_ok(), admitted, "floor {floor}: {r:?}");
            assert!(admitted || invalid(r));
        }
    }
    let says_no = with(manifest(), &[("smallGroup", json!(false))]);
    assert!(check_registration(&says_no, 10, None).is_ok());
    assert!(invalid(check_registration(&says_no, 2, None)));
    let unclear = with(manifest(), &[("smallGroup", json!("yes"))]);
    assert!(invalid(check_registration(&unclear, 2, None)));
    assert!(invalid(check_registration(&unclear, 10, None)));
}

#[test]
fn vot_066_a_deployment_never_goes_below_10_and_never_names_a_small_groups_floor() {
    let floor = |m: &Value, own| CrowdRules::for_deployment(m, own).map(CrowdRules::crowd_floor);
    assert_eq!(floor(&manifest(), 2), Ok(10));
    assert_eq!(floor(&manifest(), 10), Ok(10));
    assert_eq!(floor(&manifest(), 25), Ok(25));
    assert_eq!(floor(&small(manifest()), 25), Ok(2));
    assert!(floor(&manifest(), MAX_CROWD_FLOOR + 1).is_err());
}

#[test]
fn vot_066_a_registration_is_read_whole_or_as_its_projection() {
    for m in [manifest(), projection(), small(projection())] {
        let floor = if m.get("smallGroup").is_some() { 2 } else { 10 };
        let (rules, typed) = check_registration(&m, floor, Some(BOX)).unwrap();
        assert_eq!(rules.small_group(), floor == 2);
        assert_eq!(typed.election_id.as_str(), "board-2026");
        assert_eq!(typed.questions.len(), 1);
        // The rules before 0.5 know neither a projection nor a small group vote.
        let earlier = read_manifest(&RuleSet::Earlier, &m);
        assert_eq!(earlier.is_ok(), m == manifest());
    }
    // Half of one and half of the other is neither.
    let mixed = with(
        projection(),
        &[("questions", manifest()["questions"].clone())],
    );
    assert!(invalid(check_registration(&mixed, 10, None)));
    let unknown = with(manifest(), &[("later", json!(1))]);
    assert!(invalid(check_registration(&unknown, 10, None)));
}

#[test]
fn vot_066_the_manifests_other_rules_still_hold() {
    let results = with(manifest(), &[("resultsBeforeClose", json!(true))]);
    assert!(invalid(check_registration(&results, 10, None)));
    let credential = with(
        results,
        &[(
            "roll",
            json!({ "rule": "credential", "memberOf": COMMUNITY }),
        )],
    );
    assert!(invalid(check_registration(&credential, 10, None)));
    let elsewhere = with(manifest(), &[("ballotBox", json!("did:web:other.example"))]);
    assert!(invalid(check_registration(&elsewhere, 10, Some(BOX))));
    let sealed = with(manifest(), &[("secrecy", json!("sealed"))]);
    assert!(invalid(check_registration(&sealed, 10, None)));
}

#[test]
fn vot_065_a_small_groups_text_threshold_is_at_least_2_where_it_asks_text() {
    let threshold = |m: Value, n: u64| with(m, &[("textReleaseThreshold", json!(n))]);
    let text = asking_text(manifest());
    for (m, floor, admitted) in [
        (threshold(small(text.clone()), 1), 2, false),
        (threshold(small(text.clone()), 2), 2, true),
        (threshold(small(manifest()), 1), 2, true),
        // Any other election may go as low as 1; its members are told.
        (threshold(text.clone(), 1), 10, true),
        (threshold(text, 0), 10, false),
    ] {
        assert_eq!(check_registration(&m, floor, None).is_ok(), admitted, "{m}");
    }
}

// Stored rules

fn stored(rules: RuleSet, manifest: Value) -> StoredElection {
    StoredElection {
        manifest,
        parameters: json!({ "suite": "ps-ddh-bls12381" }),
        rules,
    }
}

#[test]
fn a_stored_0_5_registration_round_trips_and_an_older_build_cannot_read_it() {
    /// `StoredElection` as releases before the rule sets had it.
    #[derive(Debug, serde::Deserialize)]
    #[allow(dead_code)]
    struct Before {
        manifest: Value,
        parameters: Value,
    }
    let e = stored(v0_5(&projection(), 10), projection());
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(
        v,
        json!({
            "rules": { "register": "0.5", "crowdFloor": 10, "smallGroup": false },
            "registration": { "manifest": projection(), "parameters": e.parameters },
        })
    );
    assert_eq!(
        serde_json::from_value::<StoredElection>(v.clone()).unwrap(),
        e
    );
    assert!(serde_json::from_value::<Before>(v).is_err());

    let earlier = serde_json::to_value(stored(RuleSet::Earlier, manifest())).unwrap();
    assert!(earlier.get("rules").is_none());
    assert!(serde_json::from_value::<Before>(earlier).is_ok());
}

#[test]
fn stored_rules_that_are_unknown_or_do_not_fit_are_refused() {
    let whole = serde_json::to_value(stored(v0_5(&manifest(), 10), manifest())).unwrap();
    let rules = |r: Value| with(whole.clone(), &[("rules", r)]);
    let mut both = whole.clone();
    both["manifest"] = manifest();
    both["parameters"] = json!({});
    let mut old_with_rules = serde_json::to_value(stored(RuleSet::Earlier, manifest())).unwrap();
    old_with_rules["rules"] = whole["rules"].clone();
    let mut no_rules = whole.clone();
    no_rules.as_object_mut().unwrap().remove("rules");
    for (why, v) in [
        (
            "a later rule set",
            rules(json!({ "register": "0.6", "crowdFloor": 10, "smallGroup": false })),
        ),
        (
            "no version",
            rules(json!({ "crowdFloor": 10, "smallGroup": false })),
        ),
        (
            "an unknown member",
            rules(json!({ "register": "0.5", "crowdFloor": 10, "smallGroup": false, "more": 1 })),
        ),
        (
            "no floor",
            rules(json!({ "register": "0.5", "smallGroup": false })),
        ),
        (
            "a floor of 9",
            rules(json!({ "register": "0.5", "crowdFloor": 9, "smallGroup": false })),
        ),
        (
            "a small group's floor of 10",
            rules(json!({ "register": "0.5", "crowdFloor": 10, "smallGroup": true })),
        ),
        (
            "another manifest's rules",
            rules(json!({ "register": "0.5", "crowdFloor": 2, "smallGroup": true })),
        ),
        ("null rules", rules(Value::Null)),
        ("both forms", both),
        ("rules beside the old form", old_with_rules),
        ("a registration without rules", no_rules),
    ] {
        assert!(
            serde_json::from_value::<StoredElection>(v).is_err(),
            "{why}"
        );
    }
    assert!(serde_json::to_value(RuleSet::Earlier).is_err());
}

/// Nothing runs an election under these rules yet, so a ballot box refuses to restore one rather
/// than running it under the earlier.
#[test]
fn a_ballot_box_does_not_restore_an_election_under_rules_it_does_not_run() {
    let restored = Restored {
        election: Some(stored(v0_5(&manifest(), 10), manifest())),
        ..Restored::default()
    };
    let journal = Arc::new(MemoryJournal::default());
    let err = BallotBox::restore(BOX, journal, vec![restored]).unwrap_err();
    assert!(err.reason.contains("board-2026"), "{}", err.reason);
    assert!(err.reason.contains("does not run"), "{}", err.reason);
}

// Commit and reveal

/// The cast in `voting/ballot/cast/0.2`'s example.
fn cast() -> Value {
    json!({
        "ballot": {
            "electionId": "board-2026",
            "manifestDigest": "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR",
            "answers": [
                { "question": "board", "choice": ["ana", "cai"] },
                { "question": "motion-7", "abstain": true }
            ]
        },
        "tag": "z2JsW8kNqT5vYbRx4mPcHdFgE7uA3zKwQ9",
        "attestation": "z5HmVq3dKs9wPzRt8YbN4cJxF2gTaE6uQ7kWnB1vMhSp3rLyCo"
    })
}

/// The nonce `00 01 … 1f`.
const NONCE: &str = "z1thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE";
/// The commitment to [`cast`] with [`NONCE`]. The specification has no worked example; this was
/// computed from CONVENTIONS §10.2 by a separate implementation (Python's hashlib).
const COMMITMENT: &str = "zQmfYu6ox9SbPqksKtQdxJXZQ9jDKfMxgdnmJu1R4uTT9xA";

#[test]
fn vot_061_a_commitment_is_the_conventions_formula() {
    let nonce = Nonce::from_text(NONCE).unwrap();
    assert_eq!(nonce.to_text(), NONCE);
    assert_eq!(commit(&cast(), &nonce).unwrap(), COMMITMENT);
}

#[test]
fn vot_061_a_nonce_is_fresh_and_never_printed() {
    let (a, b) = (Nonce::generate(), Nonce::generate());
    assert_ne!(a.to_text(), b.to_text());
    assert_ne!(commit(&cast(), &a), commit(&cast(), &b));
    assert_eq!(format!("{a:?}"), "Nonce(<redacted>)");
}

#[test]
fn vot_061_a_reveal_opens_only_the_entry_it_names() {
    let committed = json!({
        "kind": "committedCast", "tag": cast()["tag"], "commitment": COMMITMENT,
    });
    let revealed = json!({
        "kind": "revealedCast", "leafIndex": 4, "cast": cast(), "nonce": NONCE,
    });
    assert_eq!(check_reveal(4, &committed, &revealed), Ok(()));

    let other_ballot = {
        let mut c = cast();
        c["ballot"]["answers"][0]["choice"] = json!(["ben"]);
        c
    };
    let other_tag = with(cast(), &[("tag", json!("z2JsW8"))]);
    // 16 bytes: the 128 bits VTI-VOT-061 asks for, but not the 32 bytes of CONVENTIONS §10.2.
    let short = "zUDLX9gWCF9wgpW3b9QCaYT".to_string();
    let hex = format!(
        "f{}",
        (0..32u8).map(|b| format!("{b:02x}")).collect::<String>()
    );
    let r = |k: &str, v: Value| check_reveal(4, &committed, &with(revealed.clone(), &[(k, v)]));
    let c = |k: &str, v: Value| check_reveal(4, &with(committed.clone(), &[(k, v)]), &revealed);
    assert_eq!(
        check_reveal(5, &committed, &revealed),
        Err(RevealError::OtherEntry)
    );
    assert_eq!(r("leafIndex", Value::Null), Err(RevealError::OtherEntry));
    assert_eq!(r("kind", json!("cast")), Err(RevealError::NotARevealedCast));
    assert_eq!(
        r("cast", other_ballot),
        Err(RevealError::CommitmentMismatch)
    );
    assert_eq!(r("cast", other_tag), Err(RevealError::TagMismatch));
    assert_eq!(r("cast", Value::Null), Err(RevealError::TagMismatch));
    for bad in [json!(short), json!(hex), json!(""), Value::Null] {
        assert_eq!(r("nonce", bad), Err(RevealError::NonceInvalid));
    }
    assert_eq!(
        r("nonce", json!(Nonce::generate().to_text())),
        Err(RevealError::CommitmentMismatch)
    );
    assert_eq!(c("kind", json!("cast")), Err(RevealError::NotCommitted));
    assert_eq!(c("tag", Value::Null), Err(RevealError::TagMismatch));
    assert_eq!(
        c("commitment", json!(DIGEST)),
        Err(RevealError::CommitmentMismatch)
    );
}

// The ticket count

fn election() -> Election {
    Election::new(
        COMMUNITY,
        ElectionId::new("network-poll-2026").unwrap(),
        digest_from_multibase(DIGEST).unwrap(),
    )
    .unwrap()
}

/// The request in `voting/election/ticket-count/0.1`'s example, but for its proof.
fn count_request() -> Value {
    json!({
        "id": "urn:uuid:5a0e2c11-0000-4000-8000-00000000d001",
        "type": "https://trusttasks.org/spec/voting/election/ticket-count/0.1#request",
        "issuer": COMMUNITY,
        "recipient": BOX,
        "issuedAt": "2026-11-16T09:05:00Z",
        "payload": {
            "community": COMMUNITY,
            "electionId": "network-poll-2026",
            "manifestDigest": DIGEST,
            "ticketsIssued": 42
        }
    })
}

#[test]
fn vot_066_a_ticket_count_is_the_communitys_for_this_election() {
    let read = |r: &Value| read_ticket_count(r, &election(), COMMUNITY);
    assert_eq!(read(&count_request()), Ok(42));
    let bare = "https://trusttasks.org/spec/voting/election/ticket-count/0.1";
    assert_eq!(
        read(&with(count_request(), &[("type", json!(bare))])),
        Ok(42)
    );

    let payload = |k: &str, v: Value| {
        let mut r = count_request();
        r["payload"][k] = v;
        read(&r)
    };
    assert_eq!(payload("ticketsIssued", json!(0)), Ok(0));
    for (k, v, why) in [
        ("community", json!(BOX), TicketCountError::OtherElection),
        (
            "electionId",
            json!("another"),
            TicketCountError::OtherElection,
        ),
        (
            "manifestDigest",
            json!(digest_multibase(&[7; 32])),
            TicketCountError::ManifestMismatch,
        ),
    ] {
        assert_eq!(payload(k, v), Err(why), "{k}");
    }
    for bad in [Value::Null, json!(-1), json!("42"), json!(4.5)] {
        assert!(matches!(
            payload("ticketsIssued", bad),
            Err(TicketCountError::Malformed(_))
        ));
    }
    for ty in [
        "https://trusttasks.org/spec/voting/election/ticket-count/0.1#response",
        "https://trusttasks.org/spec/voting/election/ticket-count/0.2",
        "https://trusttasks.org/spec/voting/election/close/0.1",
    ] {
        assert_eq!(
            read(&with(count_request(), &[("type", json!(ty))])),
            Err(TicketCountError::NotACount)
        );
    }
    assert_eq!(
        read_ticket_count(&count_request(), &election(), BOX),
        Err(TicketCountError::Unproven)
    );
    assert_eq!(
        read_ticket_count(
            &with(count_request(), &[("issuer", json!(BOX))]),
            &election(),
            BOX
        ),
        Err(TicketCountError::NotTheCommunity)
    );
}

#[test]
fn vot_072_a_count_covers_one_tag_per_ticket() {
    assert!(count_covers_ballots(10, 10));
    assert!(count_covers_ballots(0, 0));
    assert!(!count_covers_ballots(10, 11));
}

// Whether an election may be disclosed

fn closed(tickets_issued: Option<u64>, distinct_tags: u64) -> Crowd {
    Crowd {
        voting: Voting::Closed,
        tickets_issued,
        distinct_tags,
    }
}

fn decide(m: &Value, floor: u64, crowd: Crowd) -> Result<(), Withheld> {
    let (rules, typed) = check_registration(m, floor, None).unwrap();
    may_disclose(&RuleSet::V0_5(rules), &typed, &crowd)
}

#[test]
fn vot_066_nothing_is_disclosed_below_the_floor() {
    let m = manifest();
    for (tickets, floor) in [(0, 10), (1, 10), (2, 10), (9, 10), (24, 25)] {
        let r = decide(&m, floor, closed(Some(tickets), tickets));
        assert_eq!(
            r,
            Err(Withheld::BelowCrowdFloor {
                issued: tickets,
                floor
            })
        );
        assert!(r.unwrap_err().is_final());
    }
    assert_eq!(decide(&m, 10, closed(Some(10), 0)), Ok(()));
    assert_eq!(decide(&m, 25, closed(Some(25), 3)), Ok(()));
    // A small group vote's floor is 2.
    let s = small(manifest());
    assert_eq!(
        decide(&s, 2, closed(Some(1), 1)),
        Err(Withheld::BelowCrowdFloor {
            issued: 1,
            floor: 2
        })
    );
    assert_eq!(decide(&s, 2, closed(Some(2), 2)), Ok(()));
}

#[test]
fn vot_066_nothing_is_disclosed_before_close_or_without_a_count_or_once_cancelled() {
    let at = |voting| Crowd {
        voting,
        ..closed(Some(100), 100)
    };
    let open = decide(&manifest(), 10, at(Voting::NotClosed)).unwrap_err();
    assert_eq!((open, open.is_final()), (Withheld::NotClosed, false));
    let cancelled = decide(&manifest(), 10, at(Voting::Cancelled)).unwrap_err();
    assert_eq!(
        (cancelled, cancelled.is_final()),
        (Withheld::Cancelled, true)
    );
    let waiting = decide(&manifest(), 10, closed(None, 100)).unwrap_err();
    assert_eq!(
        (waiting, waiting.is_final()),
        (Withheld::NoTicketCount, false)
    );
}

#[test]
fn vot_065_a_text_question_holds_the_whole_election_to_its_threshold() {
    let threshold = |m: Value, n: u64| with(m, &[("textReleaseThreshold", json!(n))]);
    let text = asking_text(manifest());
    let below = |tags, threshold| Err(Withheld::BelowTextThreshold { tags, threshold });
    for (m, floor, tags, wanted) in [
        (threshold(text.clone(), 10), 10, 9, below(9, 10)),
        (threshold(text.clone(), 10), 10, 10, Ok(())),
        (threshold(text.clone(), 1), 10, 0, below(0, 1)),
        (threshold(text.clone(), 1), 10, 1, Ok(())),
        (threshold(small(text.clone()), 2), 2, 1, below(1, 2)),
        (threshold(small(text.clone()), 2), 2, 2, Ok(())),
        // It applies only where a text question is asked.
        (threshold(manifest(), 10), 10, 1, Ok(())),
    ] {
        assert_eq!(decide(&m, floor, closed(Some(100), tags)), wanted);
    }
    // The floor is reported first (`voting/trustees/decrypt/0.2` item 5).
    assert_eq!(
        decide(&text, 10, closed(Some(9), 1)),
        Err(Withheld::BelowCrowdFloor {
            issued: 9,
            floor: 10
        })
    );
}

#[test]
fn vot_066_an_earlier_election_runs_under_the_rules_it_was_registered_under() {
    let m = asking_text(manifest());
    let typed = read_manifest(&RuleSet::Earlier, &m).unwrap();
    let decide = |c: Crowd| may_disclose(&RuleSet::Earlier, &typed, &c);
    assert_eq!(decide(closed(None, 1)), Ok(()));
    let open = Crowd {
        voting: Voting::NotClosed,
        ..closed(None, 1)
    };
    assert_eq!(decide(open), Err(Withheld::NotClosed));
}
