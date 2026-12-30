//! Elections under a crowd floor: `vtc/elections/create/0.6`, the ticket count the community
//! states after close, `certify/0.2`, and what an upgrade finds (VTI-CRD-053, VTI-VOT-065 – 067,
//! 072).
//!
//! The same community, ballot box and voter as the rest of the elections tests, run at the
//! versions that carry the floor.

use super::*;
use vtc_service::elections::store::{self, ElectionRules, Standing};

const CREATE_ERR_BELOW_CROWD_FLOOR: &str = el::create::v0_6::error_codes::BELOW_CROWD_FLOOR.code;
const CREATE_ERR_SMALL_GROUP_NOT_ALLOWED: &str =
    el::create::v0_6::error_codes::SMALL_GROUP_NOT_ALLOWED.code;
const INVALID_MANIFEST: &str = el::create::v0_6::error_codes::INVALID_MANIFEST.code;
const NOT_TALLIED: &str = el::certify::v0_2::error_codes::NOT_TALLIED.code;
const BOARD_INCONSISTENT: &str = el::certify::v0_2::error_codes::BOARD_INCONSISTENT.code;

fn at(task: &str, version: &str) -> String {
    format!("{SPEC}vtc/elections/{task}/{version}")
}

async fn create_0_6(tv: &TestVtc, chair: &Party, m: Value) -> (StatusCode, Value) {
    call(tv, chair, &at("create", "0.6"), json!({ "manifest": m })).await
}

async fn show_at(tv: &TestVtc, who: &Party, id: &str, version: &str) -> Value {
    let body = json!({ "electionId": id });
    call(tv, who, &at("show", version), body).await.1
}

async fn members(tv: &TestVtc, n: usize) -> Vec<Party> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(member(tv).await);
    }
    out
}

/// A manifest whose voting opens `opens` from now, for an hour, issuing tickets already.
fn ahead(id: &str, opens: std::time::Duration) -> Value {
    let now = SystemTime::now();
    let mut m = manifest(id, false);
    m["votingOpensAt"] = json!(stamp(now + opens));
    m["votingClosesAt"] = json!(stamp(now + opens + clock::hours(1)));
    m
}

/// `reader`'s view of `id`, read at 0.8.
async fn read_0_8(tv: &TestVtc, reader: &Party, id: &str, community: &str) -> Ballot {
    let shown = show_at(tv, reader, id, "0.8").await;
    ballot_of(payload(&shown), id, community)
}

fn cast_0_5(bx: &InProcessBox, community: &str, cast: Value) {
    let now = bx.now();
    let id = cast["electionId"].clone();
    let id = if id.is_null() { json!("agm") } else { id };
    bx.bb
        .lock()
        .unwrap()
        .cast_at(
            TaskVersion::V0_5,
            &json!({ "community": community, "electionId": id, "cast": cast }),
            None,
            now,
        )
        .expect("the ballot box admits the cast");
}

/// The election `agm` of a community that signs, with `voters` members, `tickets` of whom took a
/// ticket and voted for alice; voting has closed at the ballot box.
async fn voted(
    bx: &Arc<InProcessBox>,
    voters: usize,
    tickets: usize,
) -> (TestVtc, String, Party, Vec<Party>) {
    voted_with(bx, voters, tickets, |_, _| {}).await
}

/// [`voted`], with a manifest changed for its voters before it is created.
async fn voted_with(
    bx: &Arc<InProcessBox>,
    voters: usize,
    tickets: usize,
    change: impl FnOnce(&mut Value, &[Party]),
) -> (TestVtc, String, Party, Vec<Party>) {
    let (tv, cdid) = keyed_community(bx.clone()).await;
    let chair = admin(&tv).await;
    let parties = members(&tv, voters).await;
    // Fifteen voters or more: a community that asks for fifteen, not ten.
    if voters >= 15 {
        tv.state.config.write().await.voting.crowd_floor = 15;
    }
    let mut m = manifest("agm", false);
    m["community"] = json!(cdid);
    change(&mut m, &parties);
    let (status, doc) = create_0_6(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["state"], "registered");
    let shown = show_at(&tv, &parties[0], "agm", "0.9").await;
    let b = ballot_of(payload(&shown), "agm", &cdid);
    for p in &parties[..tickets] {
        let (voter, ticket) = take_ticket(&tv, p, &b).await;
        cast_0_5(bx, &cdid, cast_for(&b, &voter, &ticket, "alice"));
    }
    bx.ahead.store(2 * 3600, Ordering::SeqCst);
    (tv, cdid, chair, parties)
}

async fn pass(tv: &TestVtc, at: SystemTime) {
    vtc_service::elections::sweeper::pass(&tv.state, at)
        .await
        .unwrap();
}

/// A restore that completes at `at` with the elections as they stand: which it marked.
async fn restored(tv: &TestVtc, at: SystemTime) -> Vec<String> {
    let restore = tv.state.elections.restore().await;
    let marked = vtc_service::elections::Elections::close_issuance_after_restore(&restore, at)
        .await
        .unwrap();
    restore.completed();
    marked
}

fn certify_agm() -> Value {
    json!({ "electionId": "agm", "auditAttestations": [] })
}

/// The whole of it: registered with its floor under the rules kept with it, committed to until
/// close, counted once from the issuance record, disclosed only then, and certified at 0.2 alone.
#[tokio::test]
async fn vti_vot_072_the_ticket_count_is_stated_after_close_and_only_then_is_it_certified() {
    let bx = InProcessBox::new();
    let (tv, _, chair, parties) = voted(&bx, 11, 10).await;
    assert_eq!(*bx.registered_at.lock().unwrap(), ["0.5"]);
    assert_eq!(
        record(&tv, "agm").await.rules,
        Some(ElectionRules::V0_5 {
            crowd_floor: 10,
            small_group: false,
            projection: false,
        })
    );

    // Closed, and nothing disclosed: the community has not said how many tickets it issued.
    let (_, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
    assert_eq!(tt_error_code(&doc), NOT_TALLIED, "{doc}");
    assert!(bx.counts.lock().unwrap().is_empty());

    pass(&tv, SystemTime::now() + clock::hours(2)).await;
    let counts = bx.counts.lock().unwrap().clone();
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0]["payload"]["ticketsIssued"], 10);
    let rec = record(&tv, "agm").await;
    assert!(rec.final_checkpoint, "a head of the closed board is kept");
    let count = rec.ticket_count.as_ref().unwrap();
    assert!(count.accepted_at.is_some());
    assert!(!rec.withheld);

    // Stated once: no later pass sends it again, and no ticket is issued beside it.
    pass(&tv, SystemTime::now() + clock::hours(3)).await;
    assert_eq!(bx.counts.lock().unwrap().len(), 1);
    // Even were the election's own clock to run back, the number stands.
    backdate(&tv, "agm", |r| {
        r.voting_closes = SystemTime::now() + clock::hours(4);
        r.standing = Standing::Registered;
    })
    .await;
    let b = read_0_8(
        &tv,
        &parties[10],
        "agm",
        rec.manifest["community"].as_str().unwrap(),
    )
    .await;
    refused_a_ticket(&tv, &parties[10], &b).await;

    // 0.1 has no word for what such a board can be refused for.
    let (_, doc) = call(&tv, &chair, &at("certify", "0.1"), certify_agm()).await;
    assert_eq!(tt_error_code(&doc), "unsupportedVersion", "{doc}");
    assert!(doc.to_string().contains("vtc/elections/certify/0.2"));

    let (status, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["result"]["ballotsCounted"], 10);
    assert!(payload(&doc).get("smallGroup").is_none());

    // The box was asked in no older version, for anything.
    for older in [
        "voting/election/register/0.4",
        "voting/election/show/0.4",
        "voting/board/head/0.1",
        "voting/board/read/0.2",
        "voting/result/show/0.1",
    ] {
        assert_eq!(bx.asked_for(older), 0, "{older}");
    }
}

/// VTI-VOT-066: fewer tickets than the floor, and nothing is ever disclosed: the count is still
/// stated, exactly.
#[tokio::test]
async fn vti_vot_066_too_few_tickets_and_nothing_is_ever_certified() {
    let bx = InProcessBox::new();
    let (tv, _, chair, _) = voted(&bx, 10, 9).await;
    pass(&tv, SystemTime::now() + clock::hours(2)).await;
    assert_eq!(bx.counts.lock().unwrap()[0]["payload"]["ticketsIssued"], 9);
    assert!(record(&tv, "agm").await.withheld);
    let (_, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
    assert_eq!(tt_error_code(&doc), NOT_TALLIED, "{doc}");
}

/// The answer to the count is lost: the very same request goes again while the ballot box would
/// take it, then a new one with the same number — never another, whatever the record says by then.
#[tokio::test]
async fn vti_vot_072_a_lost_answer_is_made_good_with_the_same_number() {
    let bx = InProcessBox::new();
    let (tv, _, _, _) = voted(&bx, 10, 10).await;
    let closed = SystemTime::now() + clock::hours(2);

    // Not reached at all: the number is fixed and signed, and kept, before anything is sent.
    pass(&tv, closed).await;
    let _ = std::mem::take(&mut *bx.counts.lock().unwrap());
    backdate(&tv, "agm", |r| {
        let c = r.ticket_count.as_mut().unwrap();
        c.accepted_at = None;
        c.next_at = closed;
        // As a record that had gone wrong since would count.
        r.tickets_issued = 3;
    })
    .await;
    bx.lose_count_answer.store(true, Ordering::SeqCst);
    pass(&tv, closed).await;
    pass(&tv, closed + clock::minutes(3)).await;
    pass(&tv, closed + clock::hours(3)).await;
    bx.lose_count_answer.store(false, Ordering::SeqCst);
    pass(&tv, closed + clock::hours(12)).await;

    let counts = bx.counts.lock().unwrap().clone();
    assert_eq!(counts.len(), 4, "{counts:?}");
    assert_eq!(counts[0], counts[1], "the same request, exactly");
    assert_ne!(counts[1]["id"], counts[2]["id"], "then one signed again");
    for c in &counts {
        assert_eq!(c["payload"]["ticketsIssued"], 10);
    }
    assert!(
        record(&tv, "agm")
            .await
            .ticket_count
            .unwrap()
            .accepted_at
            .is_some()
    );
}

/// A ballot box that will not take the count: a manager is asked, and approving sends the same
/// number again.
#[tokio::test]
async fn a_refused_count_goes_to_a_manager_who_can_only_have_it_sent_again() {
    let bx = InProcessBox::new();
    let (tv, cdid, chair, _) = voted(&bx, 10, 10).await;
    // Another count got there first: what a community restored from a backup would find.
    let digest = record(&tv, "agm").await.manifest_digest;
    let other = bx
        .sign(
            BOX,
            &format!("{SPEC}voting/election/ticket-count/0.1"),
            &json!({
                "community": cdid, "electionId": "agm",
                "manifestDigest": digest, "ticketsIssued": 12,
            }),
        )
        .await
        .unwrap();
    bx.send_signed(BOX, &other).await.unwrap();

    pass(&tv, SystemTime::now() + clock::hours(2)).await;
    let refusal = record(&tv, "agm")
        .await
        .ticket_count
        .unwrap()
        .refusal
        .unwrap();
    assert_eq!(refusal.code, "voting/election/ticket-count:alreadyCounted");
    // Not sent again by itself.
    let sent = bx.counts.lock().unwrap().len();
    sweep(&tv, SystemTime::now() + clock::hours(9)).await;
    assert_eq!(bx.counts.lock().unwrap().len(), sent);

    let items = box_items(&tv, &chair, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    let text = items[0].to_string();
    assert!(text.contains("can never be certified"), "{text}");
    let id = action_id(&items[0]).await;
    // The decision runs on the wall clock, by which voting is over too.
    backdate(&tv, "agm", |r| r.voting_closes = SystemTime::now()).await;
    crate::common::second_party::decide(&tv, &chair, &id, "approve").await;
    let counts = bx.counts.lock().unwrap().clone();
    assert_eq!(counts.len(), sent + 1);
    assert_eq!(counts.last().unwrap()["payload"]["ticketsIssued"], 10);
    assert_eq!(
        box_items(&tv, &chair, "waitingForMe").await.len(),
        1,
        "still open"
    );
}

/// Restored from a backup taken while it issued tickets, the community may hold too few of them. A
/// count is stated for good, so it is held until a manager agrees to the number they are shown.
#[tokio::test]
async fn vti_vot_072_a_count_restored_from_a_backup_waits_for_a_manager() {
    for closed_since in [false, true] {
        let bx = InProcessBox::new();
        let (tv, _, chair, _) = voted(&bx, 11, 10).await;
        // The import runs on the wall clock: during the vote, or once it is over.
        let imported = SystemTime::now()
            + if closed_since {
                clock::hours(2)
            } else {
                std::time::Duration::ZERO
            };
        // As a running count left behind by an interrupted write.
        backdate(&tv, "agm", |r| r.tickets_issued = 3).await;
        assert_eq!(restored(&tv, imported).await, ["agm"]);

        let after = SystemTime::now() + clock::hours(2);
        pass(&tv, after).await;
        // The action list and a decision run on the wall clock, by which voting is over too.
        backdate(&tv, "agm", |r| r.voting_closes = SystemTime::now()).await;
        sweep(&tv, after + clock::hours(1)).await;
        assert!(bx.counts.lock().unwrap().is_empty(), "nothing is stated");
        let rec = record(&tv, "agm").await;
        assert!(rec.final_checkpoint && rec.ticket_count.is_none());
        let (_, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
        assert_eq!(tt_error_code(&doc), NOT_TALLIED, "{doc}");

        let items = box_items(&tv, &chair, "waitingForMe").await;
        assert_eq!(items.len(), 1, "{items:?}");
        let text = items[0].to_string();
        assert!(text.contains("It holds 10"), "{text}");
        assert!(text.contains("states 10, for good"), "{text}");
        let id = action_id(&items[0]).await;
        crate::common::second_party::decide(&tv, &chair, &id, "approve").await;
        let counts = bx.counts.lock().unwrap().clone();
        assert_eq!(counts.len(), 1);
        assert_eq!(counts[0]["payload"]["ticketsIssued"], 10);
        assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());
        let (status, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
}

/// A count fixed before the backup, or a vote it holds as closed, is complete: nobody is asked.
#[tokio::test]
async fn a_count_complete_before_the_backup_is_not_held_after_a_restore() {
    let bx = InProcessBox::new();
    let (tv, _, _, _) = voted(&bx, 10, 10).await;
    let after = SystemTime::now() + clock::hours(2);
    backdate(&tv, "agm", |r| r.standing = Standing::Closed).await;
    assert!(restored(&tv, after).await.is_empty());
    pass(&tv, after).await;
    assert_eq!(bx.counts.lock().unwrap().len(), 1);
    backdate(&tv, "agm", |r| r.standing = Standing::Registered).await;
    assert!(restored(&tv, after).await.is_empty());
}

/// certify/0.2 item 10: a commitment opened to another ballot is named as what it is.
#[tokio::test]
async fn a_revealed_ballot_that_is_not_the_committed_one_is_not_certified() {
    let bx = InProcessBox::new();
    let (tv, _, chair, _) = voted(&bx, 10, 10).await;
    pass(&tv, SystemTime::now() + clock::hours(2)).await;
    // The head answered with the count covers the revealed ballots; without it, the commitments
    // alone show the change.
    backdate(&tv, "agm", |r| {
        r.checkpoints.pop();
    })
    .await;
    bx.set_tamper(Tamper::Reveal);
    let (_, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
    assert_eq!(tt_error_code(&doc), BOARD_INCONSISTENT, "{doc}");
    assert_eq!(payload(&doc)["details"]["fault"], "commitmentMismatch");
    bx.set_tamper(Tamper::None);
    let (status, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// create/0.6 item 8, from both sides of the floor.
#[tokio::test]
async fn vti_vot_066_067_the_eligible_parties_decide_what_may_be_created() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let mut parties = members(&tv, 9).await;

    let (_, doc) = create_0_6(&tv, &chair, manifest("nine", false)).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_BELOW_CROWD_FLOOR, "{doc}");
    assert_eq!(payload(&doc)["details"], json!({ "crowdFloor": 10 }));

    let small = |id: &str| {
        let mut m = manifest(id, false);
        m["smallGroup"] = json!(true);
        m["textReleaseThreshold"] = json!(2);
        m
    };
    // One party alone is no vote; and a party both on the list and a member counts once.
    let mut alone = small("alone");
    alone["roll"] = json!({ "rule": "listed", "listed": [parties[0].did] });
    let (_, doc) = create_0_6(&tv, &chair, alone).await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_SMALL_GROUP_NOT_ALLOWED,
        "{doc}"
    );
    let mut both = manifest("both", false);
    both["roll"] = json!({ "rule": "membersAndListed", "listed": [parties[0].did] });
    let (_, doc) = create_0_6(&tv, &chair, both).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_BELOW_CROWD_FLOOR, "{doc}");

    let mut pair = small("pair");
    pair["roll"] = json!({ "rule": "listed", "listed": [parties[0].did, parties[1].did] });
    let (status, doc) = create_0_6(&tv, &chair, pair).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(record(&tv, "pair").await.crowd_floor(), Some(2));

    // Ten may not ask for less privacy than ten can have.
    parties.push(member(&tv).await);
    let (_, doc) = create_0_6(&tv, &chair, small("ten")).await;
    assert_eq!(
        tt_error_code(&doc),
        CREATE_ERR_SMALL_GROUP_NOT_ALLOWED,
        "{doc}"
    );
    let (status, doc) = create_0_6(&tv, &chair, manifest("ten", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    // Results before close would undo the commitment.
    let mut early = manifest("early", false);
    early["resultsBeforeClose"] = json!(true);
    let (_, doc) = create_0_6(&tv, &chair, early).await;
    assert_eq!(tt_error_code(&doc), INVALID_MANIFEST, "{doc}");

    // The community's own floor, above ten, is what it registers.
    tv.state.config.write().await.voting.crowd_floor = 11;
    let (_, doc) = create_0_6(&tv, &chair, manifest("eleven", false)).await;
    assert_eq!(payload(&doc)["details"], json!({ "crowdFloor": 11 }));
    member(&tv).await;
    let (status, doc) = create_0_6(&tv, &chair, manifest("eleven", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(record(&tv, "eleven").await.crowd_floor(), Some(11));

    // A ballot box that does not know the floor is refused by, never asked for less.
    bx.register_0_2_only.store(true, Ordering::SeqCst);
    bx.registered_at.lock().unwrap().clear();
    let (_, doc) = create_0_6(&tv, &chair, manifest("older-box", false)).await;
    assert_eq!(payload(&doc)["details"]["code"], "unsupportedVersion");
    assert_eq!(*bx.registered_at.lock().unwrap(), ["0.5"]);
    assert!(
        store::get(tv.state.elections.ks(), "older-box")
            .await
            .unwrap()
            .is_none()
    );
}

/// create/0.6 item 8: a small group vote put to another party's members, whom the community cannot
/// count, is created, and the answer says that nobody counted them.
#[tokio::test]
async fn vti_vot_067_a_small_group_vote_nobody_can_count_says_so() {
    let (tv, me) = credential_community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let (party, _) = member_party(&tv).await;
    let small = |id: &str, member_of: &str| {
        let mut m = credential_manifest(id, &me.did, member_of);
        m["smallGroup"] = json!(true);
        m
    };
    let (status, doc) = create_0_6(&tv, &chair, small("outside", &party.did)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let said = &payload(&doc)["ext"]["org.openvtc.elections"];
    assert_eq!(said["eligibleNotCounted"], true, "{doc}");
    assert!(said["message"].as_str().unwrap().contains("cannot count"));

    // Said of a small group vote alone: any other is held to its floor by the tickets issued.
    let m = credential_manifest("ordinary", &me.did, &party.did);
    let (status, doc) = create_0_6(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("ext").is_none(), "{doc}");
    // The community's own members it counts, and refuses: there are too few.
    let (_, doc) = create_0_6(&tv, &chair, small("own", &me.did)).await;
    assert_eq!(tt_error_code(&doc), CREATE_ERR_SMALL_GROUP_NOT_ALLOWED);

    // Whoever proves the party's membership may vote in it, and it is not secret.
    let shown = show_at(&tv, &chair, "outside", "0.9").await;
    assert_eq!(payload(&shown)["disclosure"]["ballotSecrecy"], false);
    let b = ballot_of(payload(&shown), "outside", &me.did);
    for _ in 0..2 {
        let holder = Party::new();
        let vmc = membership_credential(&party, &holder.did, None).await;
        let (status, doc) = claim(&tv, &holder, &b, Some(&vmc)).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
}

/// VTI-VOT-014: a private board's ballot box is given no text, and the digest is the same.
#[tokio::test]
async fn vti_vot_014_a_private_boards_text_stays_with_the_community() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let parties = members(&tv, 10).await;
    let mut m = manifest("private", false);
    m["board"]["visibility"] = json!("private");
    let (status, doc) = create_0_6(&tv, &chair, m.clone()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let held = bx
        .bb
        .lock()
        .unwrap()
        .show_at(
            ElectionVersion::V0_5,
            Caller::Did(TEST_VTC_DID),
            &json!({ "community": TEST_VTC_DID, "electionId": "private" }),
            SystemTime::now(),
        )
        .unwrap();
    assert!(!held.to_string().contains("Who should chair?"), "{held}");
    assert!(!held.to_string().contains("Annual meeting"), "{held}");
    assert_eq!(
        held["election"]["manifestDigest"],
        payload(&doc)["manifestDigest"]
    );
    // Members read the whole of it.
    let shown = show_at(&tv, &parties[0], "private", "0.8").await;
    assert_eq!(payload(&shown)["manifest"], m);
}

/// Item 13: the roll falls short after creation. The managers are told at once; enough may vote
/// again and it goes ahead; too few an hour before opening and it is cancelled.
#[tokio::test]
async fn vti_vot_066_an_election_short_of_its_floor_is_cancelled_an_hour_before_it_opens() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let parties = members(&tv, 10).await;
    let day = clock::hours(24);
    let (status, doc) = create_0_6(&tv, &chair, ahead("agm", day)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let now = SystemTime::now();
    pass(&tv, now).await;
    assert!(record(&tv, "agm").await.below_floor.is_none());

    let leaves = async |p: &Party| {
        vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &p.did)
            .await
            .unwrap();
    };
    leaves(&parties[9]).await;
    // The election pass alone raises it: the action list's own sweep has not run.
    pass(&tv, now).await;
    assert_eq!(record(&tv, "agm").await.below_floor.unwrap().eligible, 9);
    let items = box_items(&tv, &chair, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(items[0].to_string().contains("crowd floor is 10"));
    // Asking to count again does not make them enough.
    let id = action_id(&items[0]).await;
    crate::common::second_party::decide(&tv, &chair, &id, "approve").await;
    assert_eq!(box_items(&tv, &chair, "waitingForMe").await.len(), 1);

    // Someone joins, and the item closes by itself.
    let tenth = member(&tv).await;
    sweep(&tv, now + clock::hours(1)).await;
    assert!(record(&tv, "agm").await.below_floor.is_none());
    assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());

    // And leaves. Not cancelled a moment early, nor a minute late.
    leaves(&tenth).await;
    pass(&tv, now + clock::hours(22)).await;
    assert_eq!(record(&tv, "agm").await.standing, Standing::Registered);
    assert_eq!(bx.asked_for("voting/election/cancel/0.1"), 0);
    // The ballot box is away: asked again each minute, for its last hour is all there is.
    bx.up.store(false, Ordering::SeqCst);
    let last = now + clock::hours(23);
    pass(&tv, last).await;
    let rec = record(&tv, "agm").await;
    assert!(rec.issuance_stopped);
    assert!(rec.pending_end.unwrap().next_at <= last + clock::minutes(1));
    bx.up.store(true, Ordering::SeqCst);
    pass(&tv, last + clock::minutes(1)).await;
    assert_eq!(record(&tv, "agm").await.standing, Standing::Cancelled);
}

/// Never registered and too few: cancelled, not registered.
#[tokio::test]
async fn an_election_short_of_its_floor_is_not_registered_at_the_last_minute() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let parties = members(&tv, 10).await;
    bx.lose_registration.store(true, Ordering::SeqCst);
    let (_, doc) = create_0_6(&tv, &chair, ahead("agm", clock::hours(3))).await;
    assert_eq!(payload(&doc)["state"], "pendingRegistration", "{doc}");
    vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &parties[0].did)
        .await
        .unwrap();
    bx.lose_registration.store(false, Ordering::SeqCst);
    bx.registered_at.lock().unwrap().clear();
    pass(&tv, SystemTime::now() + clock::minutes(125)).await;
    assert_eq!(record(&tv, "agm").await.standing, Standing::Cancelled);
    assert!(bx.registered_at.lock().unwrap().is_empty());
}

/// VTI-VOT-066: an earlier version creates no election for fewer than the floor, and says which
/// one to use. A roll the community cannot count, a board's idea and a motion are as before.
#[tokio::test]
async fn vti_vot_066_an_earlier_create_for_too_few_is_refused_naming_the_newer_one() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    members(&tv, 9).await;
    for v in ["0.3", "0.4", "0.5"] {
        let body = json!({ "manifest": manifest("nine", false) });
        let (_, doc) = call(&tv, &chair, &at("create", v), body).await;
        assert_eq!(tt_error_code(&doc), "unsupportedVersion", "{v}: {doc}");
        for said in ["update the tool", "vtc/elections/create/0.6"] {
            assert!(doc.to_string().contains(said), "{doc}");
        }
    }
    assert!(bx.registered_at.lock().unwrap().is_empty());
    member(&tv).await;
    let body = json!({ "manifest": manifest("ten", false) });
    let (status, doc) = call(&tv, &chair, &at("create", "0.5"), body).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// An election without a floor is never counted, watched or stopped for one.
#[tokio::test]
async fn an_election_created_under_an_earlier_version_keeps_its_rules() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    member(&tv).await;
    let (status, doc) = create(&tv, &chair, ahead("agm", clock::hours(1))).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    pass(&tv, SystemTime::now() + clock::minutes(30)).await;
    let rec = record(&tv, "agm").await;
    assert_eq!(rec.standing, Standing::Registered);
    assert_eq!(rec.rules, Some(ElectionRules::Earlier));
    bx.ahead.store(3 * 3600, Ordering::SeqCst);
    pass(&tv, SystemTime::now() + clock::hours(3)).await;
    assert!(bx.counts.lock().unwrap().is_empty());
    let shown = show_at(&tv, &chair, "agm", "0.8").await;
    assert!(payload(&shown).get("crowdFloor").is_none(), "{shown}");
}

/// As an election recorded by a build before the rules were kept, never heard registered.
async fn from_before(tv: &TestVtc, id: &str) {
    backdate(tv, id, |r| {
        r.rules = None;
        r.standing = Standing::PendingRegistration;
        r.delivery = Some(store::Delivery {
            attempts: 1,
            next_at: SystemTime::now(),
            last_error: None,
        });
    })
    .await;
}

/// The upgrade: the ballot box is asked before anything is sent. One it holds is registered.
#[tokio::test]
async fn an_election_from_before_the_upgrade_that_the_ballot_box_holds_is_registered() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    create(&tv, &chair, ahead("agm", clock::hours(5))).await;
    from_before(&tv, "agm").await;
    bx.registered_at.lock().unwrap().clear();

    // Unanswered: asked again later, and still not delivered.
    bx.up.store(false, Ordering::SeqCst);
    pass(&tv, SystemTime::now()).await;
    let rec = record(&tv, "agm").await;
    assert_eq!(rec.standing, Standing::PendingRegistration);
    assert_eq!(rec.rules, None);
    bx.up.store(true, Ordering::SeqCst);
    pass(&tv, SystemTime::now() + clock::hours(2)).await;
    let rec = record(&tv, "agm").await;
    assert_eq!(rec.standing, Standing::Registered);
    assert_eq!(rec.rules, Some(ElectionRules::Earlier));
    assert!(bx.registered_at.lock().unwrap().is_empty());
}

/// One it does not hold waits for a manager, and is registered as it was created or not at all.
#[tokio::test]
async fn an_election_from_before_the_upgrade_is_registered_only_on_a_managers_word() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    create(&tv, &chair, ahead("agm", clock::hours(5))).await;
    let digest = record(&tv, "agm").await.manifest_digest;
    from_before(&tv, "agm").await;
    lose_journal(&bx);
    bx.registered_at.lock().unwrap().clear();

    sweep(&tv, SystemTime::now()).await;
    sweep(&tv, SystemTime::now() + clock::hours(2)).await;
    assert!(bx.registered_at.lock().unwrap().is_empty(), "nothing sent");
    assert!(record(&tv, "agm").await.held_from_before.is_some());
    let items = box_items(&tv, &chair, "waitingForMe").await;
    assert_eq!(items.len(), 1, "{items:?}");
    assert!(items[0].to_string().contains("older settings"));

    let id = action_id(&items[0]).await;
    let (status, decided) = crate::common::second_party::decide(&tv, &chair, &id, "approve").await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(*bx.registered_at.lock().unwrap(), ["0.4"]);
    let rec = record(&tv, "agm").await;
    assert_eq!(rec.standing, Standing::Registered);
    assert_eq!(rec.rules, Some(ElectionRules::Earlier));
    assert_eq!(rec.manifest_digest, digest);
}

/// show/0.9 item 12: a version that cannot carry the election
/// says which can, to whoever may see it; to anyone else there is no election.
#[tokio::test]
async fn an_older_read_or_claim_is_told_which_version_to_use() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let parties = members(&tv, 10).await;
    create_0_6(&tv, &chair, manifest("agm", false)).await;
    let mut pair = manifest("pair", false);
    pair["smallGroup"] = json!(true);
    pair["roll"] = json!({ "rule": "listed", "listed": [parties[0].did, parties[1].did] });
    let (status, doc) = create_0_6(&tv, &chair, pair).await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    for v in ["0.8", "0.9"] {
        let shown = show_at(&tv, &parties[0], "agm", v).await;
        assert_eq!(payload(&shown)["crowdFloor"], 10, "{shown}");
        assert!(payload(&shown)["disclosure"].get("ballotSecrecy").is_none());
    }
    // Item 11: the member is told what the small group vote is.
    let shown = show_at(&tv, &parties[0], "pair", "0.9").await;
    assert_eq!(payload(&shown)["crowdFloor"], 2, "{shown}");
    assert_eq!(payload(&shown)["manifest"]["smallGroup"], true);
    assert_eq!(payload(&shown)["disclosure"]["ballotSecrecy"], false);

    let stranger = Party::new();
    for (id, versions) in [
        ("agm", &["0.2", "0.3", "0.6", "0.7"][..]),
        ("pair", &["0.2", "0.3", "0.6", "0.7", "0.8"][..]),
    ] {
        for v in versions {
            let doc = show_at(&tv, &parties[0], id, v).await;
            assert_eq!(tt_error_code(&doc), "unsupportedVersion", "{id} {v}");
            assert!(
                doc.to_string().contains("vtc/elections/show/0.9 or later"),
                "{doc}"
            );
            let doc = show_at(&tv, &stranger, id, v).await;
            assert!(
                tt_error_code(&doc).ends_with(":electionUnknown"),
                "{id} {v}: {doc}"
            );
        }
    }
    // A member the roll does not name sees the small group vote no more than a stranger.
    let doc = show_at(&tv, &parties[2], "pair", "0.9").await;
    assert!(tt_error_code(&doc).ends_with(":electionUnknown"), "{doc}");
    let b = read_0_8(&tv, &parties[0], "agm", TEST_VTC_DID).await;
    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (body, _) = ask(&b, &voter, "voter/agm");
    let (_, doc) = call(&tv, &parties[0], &at("tickets/issue", "0.1"), body.clone()).await;
    assert_eq!(tt_error_code(&doc), "unsupportedVersion", "{doc}");
    let (_, doc) = call(&tv, &stranger, &at("tickets/issue", "0.1"), body).await;
    assert!(tt_error_code(&doc).ends_with(":electionUnknown"), "{doc}");
}

/// A sealed election with one ballot and `tickets` tickets, and a written question where `text`,
/// swept once with the answer to the count lost and once with it heard: whether the community
/// authorized its trustees' decryption after each.
async fn sealed(tickets: usize, text: bool) -> (TestVtc, [bool; 2]) {
    let bx = InProcessBox::new();
    let (tv, cdid) = keyed_community(bx.clone()).await;
    let chair = admin(&tv).await;
    let parties: Vec<Party> = (0..3).map(|_| Party::new()).collect();
    let dids: Vec<String> = parties.iter().map(|p| p.did.clone()).collect();
    let voters = members(&tv, 10).await;

    // The box runs behind, so the key is formed before its votingOpensAt.
    bx.ahead.store(-2 * 3600, Ordering::SeqCst);
    let mut m = manifest("sealed", false);
    m["community"] = json!(cdid);
    m["secrecy"] = json!("sealed");
    m["trustees"] = json!({ "dids": dids, "threshold": 2 });
    m["board"]["visibility"] = json!("private");
    if text {
        m["questions"].as_array_mut().unwrap().push(json!({
            "key": "why", "type": "text", "text": "Why?", "maxLength": 200, "optional": true
        }));
    }
    let (status, doc) = create_0_6(&tv, &chair, m.clone()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let b = read_0_8(&tv, &voters[0], "sealed", &cdid).await;
    let ctx = b.election.trustee_context();
    run_ceremony(&bx, &cdid, parties, &ctx, "sealed").await;

    bx.ahead.store(0, Ordering::SeqCst);
    pass(&tv, SystemTime::now()).await;
    let shown = show_at(&tv, &voters[0], "sealed", "0.8").await;
    let ek = vti_voting::wire::election_key(
        &payload(&shown)["electionKey"],
        vti_voting::trustees::Threshold::new(2, 3).unwrap(),
    )
    .expect("the key the trustees formed");
    let mut taken = Vec::new();
    for p in &voters[..tickets] {
        taken.push(take_ticket(&tv, p, &b).await);
    }
    let (voter, ticket) = &taken[0];
    let mut rng = vti_voting::rand::rngs::OsRng;
    let tag = voter.tag_for(&b.params, ticket, &mut rng).unwrap();
    let form = vti_voting::voter::encrypted_form(
        &serde_json::from_value(m).unwrap(),
        &b.election,
        &ek,
        &json!({
            "electionId": "sealed", "manifestDigest": b.digest,
            "answers": [{ "question": "chair", "choice": ["alice"] }],
        }),
        &tag,
        &mut rng,
    )
    .unwrap();
    let cast = voter
        .cast_encrypted_wire(&b.params, ticket, &form, &mut rng)
        .unwrap();
    bx.bb
        .lock()
        .unwrap()
        .cast_encrypted(
            &json!({ "community": cdid, "electionId": "sealed", "cast": cast }),
            SystemTime::now(),
        )
        .expect("the ballot box admits the sealed cast");

    bx.ahead.store(2 * 3600, Ordering::SeqCst);
    // Asked for, and taken: neither happens without the other here.
    let authorized = async || {
        let asked = bx.asked_for("voting/trustees/authorize/0.1") > 0;
        assert_eq!(record(&tv, "sealed").await.decryption_authorized, asked);
        asked
    };
    let closed = SystemTime::now() + clock::hours(2);
    // The ballot box holds the count; the community has not heard that it does.
    bx.lose_count_answer.store(true, Ordering::SeqCst);
    pass(&tv, closed).await;
    let before = authorized().await;
    bx.lose_count_answer.store(false, Ordering::SeqCst);
    pass(&tv, closed + clock::hours(2)).await;
    let after = authorized().await;
    (tv, [before, after])
}

/// create/0.6 item 14: a decryption is authorized once the ballot box is known to hold the
/// count, and never for an election nothing of which may be disclosed.
#[tokio::test]
async fn vti_vot_065_066_a_decryption_is_authorized_only_where_it_may_be_disclosed() {
    let (tv, authorized) = sealed(10, false).await;
    assert_eq!(authorized, [false, true]);
    assert!(!record(&tv, "sealed").await.withheld);

    let (tv, authorized) = sealed(9, false).await;
    assert_eq!(authorized, [false, false], "below the floor");
    assert!(record(&tv, "sealed").await.withheld);

    // Ten tickets, one ballot, and written answers released only from ten.
    let (tv, authorized) = sealed(10, true).await;
    assert_eq!(authorized, [false, false], "below the text threshold");
    assert!(record(&tv, "sealed").await.withheld);
}

/// create/0.6 (VTI-VOT-067): an ordinary election on one of the community's own groups with fewer
/// members than the floor is created, and the requester is told what that means.
#[tokio::test]
async fn vti_vot_067_a_group_with_fewer_members_than_the_floor_is_said_to_be() {
    let (tv, me) = credential_community(InProcessBox::new()).await;
    let chair = admin(&tv).await;
    let alice = member(&tv).await;
    let group = super::group_of_one(&tv, &alice).await;
    let m = credential_manifest("offsite", &me.did, &group.did);
    let (status, doc) = create_0_6(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let said = &payload(&doc)["ext"]["org.openvtc.elections"];
    assert_eq!(
        said["belowCrowdFloor"],
        json!({ "eligible": 1, "crowdFloor": 10 }),
        "{doc}"
    );
    let message = said["message"].as_str().unwrap();
    assert!(
        message.contains("unless at least 10 tickets are issued"),
        "{message}"
    );

    // With enough of them, nothing is said.
    let m = credential_manifest("everyone", &me.did, &me.did);
    members(&tv, 10).await;
    let (status, doc) = create_0_6(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("ext").is_none(), "{doc}");
}

/// VTI-VOT-066: nobody was counted before voting opened, because the community was not running.
/// Until it counts them no ticket is issued, and with too few of them it is cancelled.
#[tokio::test]
async fn vti_vot_066_an_election_is_counted_after_downtime_over_its_opening() {
    for short in [false, true] {
        let bx = InProcessBox::new();
        let tv = community(bx.clone()).await;
        let chair = admin(&tv).await;
        let parties = members(&tv, 10).await;
        let (status, doc) = create_0_6(&tv, &chair, ahead("agm", clock::hours(3))).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        pass(&tv, SystemTime::now()).await;
        assert!(
            !record(&tv, "agm").await.floor_met,
            "too early to count for the last time"
        );
        if short {
            vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &parties[9].did)
                .await
                .unwrap();
        }
        let b = read_0_8(&tv, &parties[0], "agm", TEST_VTC_DID).await;
        // Voting opened while the community was away.
        let opened = SystemTime::now() - clock::minutes(5);
        backdate(&tv, "agm", |r| r.voting_opens = opened).await;
        refused_a_ticket(&tv, &parties[0], &b).await;
        pass(&tv, SystemTime::now()).await;
        let rec = record(&tv, "agm").await;
        if short {
            assert_eq!(rec.standing, Standing::Cancelled);
            continue;
        }
        assert!(rec.floor_met);
        take_ticket(&tv, &parties[0], &b).await;
        // Counted once: whoever leaves during the vote ends nothing.
        vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &parties[9].did)
            .await
            .unwrap();
        pass(&tv, SystemTime::now()).await;
        assert_eq!(record(&tv, "agm").await.standing, Standing::Registered);
    }
}

/// VTI-VOT-066, VTI-VOT-022: voting has opened, and a backup from before then is restored. Its
/// member list says nothing about who could vote when it opened, so fewer than the floor in it
/// cancel nothing: a manager is asked, and the vote goes on whichever way they decide.
#[tokio::test]
async fn vti_vot_066_a_restore_cancels_no_vote_that_has_opened() {
    for decision in ["approve", "deny"] {
        let bx = InProcessBox::new();
        let tv = community(bx.clone()).await;
        let chair = admin(&tv).await;
        let parties = members(&tv, 10).await;
        let (status, doc) = create_0_6(&tv, &chair, ahead("agm", clock::hours(3))).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        assert!(!record(&tv, "agm").await.floor_met);
        // The backup's member list: the tenth joined after it was taken.
        vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &parties[9].did)
            .await
            .unwrap();
        let opened = SystemTime::now() - clock::minutes(5);
        backdate(&tv, "agm", |r| r.voting_opens = opened).await;
        assert_eq!(restored(&tv, SystemTime::now()).await, ["agm"]);

        for _ in 0..2 {
            pass(&tv, SystemTime::now()).await;
        }
        let rec = record(&tv, "agm").await;
        assert_eq!(rec.standing, Standing::Registered);
        assert!(!rec.issuance_stopped && rec.pending_end.is_none());
        assert_eq!(bx.asked_for("voting/election/cancel/0.1"), 0);
        let items = box_items(&tv, &chair, "waitingForMe").await;
        assert_eq!(items.len(), 1, "{items:?}");
        let text = items[0].to_string();
        assert!(
            text.contains("does not cancel a vote that has opened"),
            "{text}"
        );

        let id = action_id(&items[0]).await;
        crate::common::second_party::decide(&tv, &chair, &id, decision).await;
        sweep(&tv, SystemTime::now()).await;
        assert!(box_items(&tv, &chair, "waitingForMe").await.is_empty());
        assert_eq!(record(&tv, "agm").await.standing, Standing::Registered);
        assert_eq!(bx.asked_for("voting/election/cancel/0.1"), 0);
    }
}

/// VTI-VOT-066: a community's own floor above ten holds for the whole election, whatever the
/// setting says by the time the tickets are counted.
#[tokio::test]
async fn vti_vot_066_a_higher_floor_holds_though_the_setting_is_lowered_meanwhile() {
    for (tickets, withheld) in [(14, true), (15, false)] {
        let bx = InProcessBox::new();
        let (tv, _, chair, _) = voted_with(&bx, 15, tickets, |_, _| {}).await;
        assert_eq!(record(&tv, "agm").await.crowd_floor(), Some(15));
        tv.state.config.write().await.voting.crowd_floor = 10;
        pass(&tv, SystemTime::now() + clock::hours(2)).await;
        assert_eq!(record(&tv, "agm").await.withheld, withheld);
        let (_, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
        if withheld {
            assert_eq!(tt_error_code(&doc), NOT_TALLIED, "{doc}");
        } else {
            assert_eq!(payload(&doc)["result"]["ballotsCounted"], 15, "{doc}");
        }
    }
}

/// VTI-VOT-067: a small group vote from its creation to its certificate, which says what it was;
/// and with one ticket nothing of it is disclosed either.
#[tokio::test]
async fn vti_vot_067_a_small_group_vote_is_certified_with_two_tickets_and_not_with_one() {
    for tickets in [1, 2] {
        let bx = InProcessBox::new();
        let (tv, _, chair, _) = voted_with(&bx, 2, tickets, |m, parties| {
            m["smallGroup"] = json!(true);
            m["textReleaseThreshold"] = json!(2);
            m["roll"] = json!({ "rule": "listed", "listed": [parties[0].did, parties[1].did] });
        })
        .await;
        pass(&tv, SystemTime::now() + clock::hours(2)).await;
        assert_eq!(record(&tv, "agm").await.withheld, tickets == 1);
        let (_, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
        if tickets == 1 {
            assert_eq!(tt_error_code(&doc), NOT_TALLIED, "{doc}");
        } else {
            assert_eq!(payload(&doc)["result"]["ballotsCounted"], 2, "{doc}");
            assert_eq!(payload(&doc)["smallGroup"], true, "{doc}");
        }
    }
}

/// VTI-VOT-072: a member who took a ticket and is removed during the vote is still counted.
#[tokio::test]
async fn vti_vot_072_the_ticket_of_a_member_removed_during_the_vote_is_counted() {
    let bx = InProcessBox::new();
    let (tv, _, chair, parties) = voted(&bx, 11, 10).await;
    vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &parties[0].did)
        .await
        .unwrap();
    pass(&tv, SystemTime::now() + clock::hours(2)).await;
    assert_eq!(bx.counts.lock().unwrap()[0]["payload"]["ticketsIssued"], 10);
    let (status, doc) = call(&tv, &chair, &at("certify", "0.2"), certify_agm()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// show/0.9 item 4: how many tickets are issued, and that too few may vote, is for managers.
#[tokio::test]
async fn a_member_is_told_neither_the_ticket_count_nor_that_too_few_may_vote() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    let parties = members(&tv, 10).await;
    let (status, doc) = create_0_6(&tv, &chair, ahead("agm", clock::hours(24))).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let b = read_0_8(&tv, &parties[0], "agm", TEST_VTC_DID).await;
    take_ticket(&tv, &parties[0], &b).await;
    vtc_service::acl::delete_acl_entry(&tv.state.acl_ks, &parties[9].did)
        .await
        .unwrap();
    pass(&tv, SystemTime::now()).await;
    assert!(record(&tv, "agm").await.below_floor.is_some());

    let shown = show_at(&tv, &chair, "agm", "0.9").await;
    assert_eq!(payload(&shown)["ticketsIssued"], 1, "{shown}");
    let mut told = Vec::new();
    for v in ["0.8", "0.9"] {
        told.push(show_at(&tv, &parties[1], "agm", v).await);
    }
    for v in ["0.3", "0.5", "0.6"] {
        let (status, doc) = call(&tv, &parties[1], &at("list", v), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        told.push(doc);
    }
    for doc in told {
        let text = payload(&doc).to_string();
        assert!(text.contains("agm"), "{text}");
        for never in [
            "ticketsIssued",
            "belowCrowdFloor",
            "ttention",
            "ballotBox\":{",
        ] {
            assert!(!text.contains(never), "{never}: {text}");
        }
    }
    let (_, doc) = call(
        &tv,
        &parties[1],
        ACTIONS_LIST,
        json!({ "view": "waitingForMe" }),
    )
    .await;
    assert!(!doc.to_string().contains(KIND_BALLOT_BOX_REVIEW), "{doc}");
}

/// A sweep in which `agm` is cancelled while the ballot box still holds the `task` it was sent.
async fn cancelled_during(bx: &Arc<InProcessBox>, tv: &Arc<TestVtc>, task: &'static str) {
    let hold = Arc::new(tokio::sync::Notify::new());
    *bx.hold.lock().unwrap() = Some((task, hold.clone()));
    let arrived = || {
        let asked = bx.asked.lock().unwrap();
        asked.iter().filter(|t| t.starts_with(task)).count()
    };
    let before = arrived();
    let sweeping = tokio::spawn({
        let tv = tv.clone();
        async move { pass(&tv, SystemTime::now() + clock::hours(1)).await }
    });
    while arrived() == before {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    backdate(tv, "agm", |r| {
        r.standing = Standing::Cancelled;
        r.issuance_stopped = true;
    })
    .await;
    *bx.hold.lock().unwrap() = None;
    hold.notify_one();
    sweeping.await.unwrap();
}

/// An election cancelled while its registration is under way stays cancelled, whatever the ballot
/// box then answers, and the ballot box is told.
#[tokio::test]
async fn a_registration_answered_after_a_cancellation_does_not_undo_it() {
    let bx = InProcessBox::new();
    let tv = Arc::new(community(bx.clone()).await);
    let chair = admin(&tv).await;
    bx.lose_registration.store(true, Ordering::SeqCst);
    let m = ahead("agm", clock::hours(3));
    let (_, doc) = create(&tv, &chair, m).await;
    assert_eq!(payload(&doc)["state"], "pendingRegistration", "{doc}");
    bx.lose_registration.store(false, Ordering::SeqCst);

    cancelled_during(&bx, &tv, "voting/election/register").await;
    assert_eq!(record(&tv, "agm").await.standing, Standing::Cancelled);
    assert_eq!(bx.asked_for("voting/election/cancel/0.1"), 1);
}

/// The same for the question an election from before an upgrade waits on.
#[tokio::test]
async fn an_election_cancelled_while_its_ballot_box_is_asked_stays_cancelled() {
    let bx = InProcessBox::new();
    let tv = Arc::new(community(bx.clone()).await);
    let chair = admin(&tv).await;
    create(&tv, &chair, ahead("agm", clock::hours(5))).await;
    for up in [true, false] {
        backdate(&tv, "agm", |r| r.issuance_stopped = false).await;
        from_before(&tv, "agm").await;
        bx.lose_show.store(!up, Ordering::SeqCst);
        cancelled_during(&bx, &tv, "voting/election/show").await;
        let rec = record(&tv, "agm").await;
        assert_eq!(rec.standing, Standing::Cancelled);
        assert!(rec.held_from_before.is_none());
    }
}

const PW: &str = "election-restore-password";

/// VTI-VOT-022, VTI-VOT-066, VTI-VOT-072: an import that fails after the replay leaves restored
/// elections that nothing acts on, until one completes. Their count is then held.
#[tokio::test]
async fn vti_vot_022_an_import_that_fails_late_issues_and_counts_nothing_until_one_completes() {
    use vtc_service::backup::{export_backup, import_backup, import_in_progress};
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let bx = InProcessBox::new();
    let (tv, cdid, chair, parties) = voted(&bx, 11, 10).await;
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let backup = export_backup(&tv.state, &secrets, PW, false).await.unwrap();
    // The eleventh ticket, issued after the backup.
    let b = read_0_8(&tv, &parties[10], "agm", &cdid).await;
    take_ticket(&tv, &parties[10], &b).await;

    // A config file that cannot be written: its folder does not exist, which nothing finds out
    // before the rows are back.
    tv.state.config.write().await.config_path = tv.data_dir().join("missing/config.toml");
    let failed = import_backup(&tv.state, &secrets, &backup, PW, true).await;
    let said = failed.unwrap_err().to_string();
    assert!(said.contains("vtc admin import-backup"), "{said}");
    assert!(import_in_progress(&tv.state.config_ks).await.unwrap());
    assert!(tv.state.elections.restore_pending());
    // Marked before what failed, so that a crash here would come back marked as well.
    assert!(
        record(&tv, "agm")
            .await
            .issuance_closed_by_restore
            .is_some()
    );

    let voter = Voter::generate(&b.params, &mut vti_voting::rand::rngs::OsRng).unwrap();
    let (body, _) = ask(&b, &voter, "voter/agm");
    let issue = uri("tickets/issue");
    let (status, _) = call(&tv, &parties[10], &issue, body.clone()).await;
    assert_ne!(status, StatusCode::OK);
    let mut m = manifest("another", false);
    m["community"] = json!(cdid);
    let (status, _) = create_0_6(&tv, &chair, m).await;
    assert_ne!(status, StatusCode::OK);
    let after = SystemTime::now() + clock::hours(2);
    pass(&tv, after).await;
    assert!(bx.counts.lock().unwrap().is_empty());
    assert!(!record(&tv, "agm").await.final_checkpoint, "no pass ran");

    // The cause fixed, the same import completes on the running service.
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let done = import_backup(&tv.state, &secrets, &backup, PW, true)
        .await
        .unwrap();
    assert!(
        done.message
            .contains("create it again from the same manifest")
    );
    assert!(!import_in_progress(&tv.state.config_ks).await.unwrap());
    assert!(!tv.state.elections.restore_pending());
    let (_, doc) = call(&tv, &parties[10], &issue, body).await;
    assert_eq!(tt_error_code(&doc), ISSUE_ERR_NOT_OPEN, "{doc}");
    pass(&tv, after).await;
    assert!(bx.counts.lock().unwrap().is_empty(), "held for a manager");
    assert!(record(&tv, "agm").await.ticket_count.is_none());
}

/// An election created after the backup, created again once it is restored: its ballot box says that
/// it holds it, so it is taken back without a second ticket, and a manager can cancel it.
#[tokio::test]
async fn vti_vot_022_an_election_its_ballot_box_holds_is_taken_back_without_tickets() {
    use vtc_service::backup::{export_backup, import_backup};
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let bx = InProcessBox::new();
    let (tv, cdid) = keyed_community(bx.clone()).await;
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let chair = admin(&tv).await;
    let parties = members(&tv, 11).await;
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let backup = export_backup(&tv.state, &secrets, PW, false).await.unwrap();
    let mut m = manifest("agm", false);
    m["community"] = json!(cdid);
    // Its tickets have not opened when it is taken back.
    let mut later = ahead("later", clock::hours(3));
    later["community"] = json!(cdid);
    later["registrationOpensAt"] = json!(stamp(SystemTime::now() + clock::hours(2)));
    for m in [&m, &later] {
        let (status, doc) = create_0_6(&tv, &chair, m.clone()).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        assert!(payload(&doc).get("ext").is_none(), "{doc}");
    }
    let b = read_0_8(&tv, &parties[0], "agm", &cdid).await;
    let (voter, ticket) = take_ticket(&tv, &parties[0], &b).await;
    cast_0_5(&bx, &cdid, cast_for(&b, &voter, &ticket, "alice"));
    import_backup(&tv.state, &secrets, &backup, PW, true)
        .await
        .unwrap();

    // Another election under its identifier is refused, and nothing is recorded.
    let mut other = m.clone();
    other["title"] = json!("Something else");
    let (_, doc) = create_0_6(&tv, &chair, other).await;
    assert_eq!(
        tt_error_code(&doc),
        el::create::v0_6::error_codes::BALLOT_BOX_REFUSED.code,
        "{doc}"
    );
    assert!(
        store::get(tv.state.elections.ks(), "agm")
            .await
            .unwrap()
            .is_none()
    );

    let (status, doc) = create_0_6(&tv, &chair, m.clone()).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let said = &payload(&doc)["ext"]["org.openvtc.elections"];
    assert_eq!(said["alreadyAtBallotBox"], true, "{doc}");
    assert!(said["message"].as_str().unwrap().contains("it issues none"));
    let rec = record(&tv, "agm").await;
    assert_eq!(rec.standing, Standing::Registered);
    assert!(rec.issuance_closed_by_restore.is_some());
    let b = read_0_8(&tv, &parties[0], "agm", &cdid).await;
    refused_a_ticket(&tv, &parties[0], &b).await;
    refused_a_ticket(&tv, &parties[1], &b).await;
    // The way forward: cancelled at both, and created again under another identifier.
    let cancel = json!({ "electionId": "agm", "reason": "restored" });
    let (status, doc) = call(&tv, &chair, &uri("cancel"), cancel).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    m["electionId"] = json!("agm-again");
    let (status, doc) = create_0_6(&tv, &chair, m).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(payload(&doc).get("ext").is_none(), "{doc}");

    // Nothing was issued for the one whose tickets had not opened, so it runs.
    let (status, doc) = create_0_6(&tv, &chair, later).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["ext"]["org.openvtc.elections"]["alreadyAtBallotBox"],
        true
    );
    assert!(
        record(&tv, "later")
            .await
            .issuance_closed_by_restore
            .is_none()
    );
}

/// A ballot box that cannot be asked: nothing is created.
#[tokio::test]
async fn an_election_is_not_created_while_its_ballot_box_cannot_be_asked() {
    let bx = InProcessBox::new();
    let tv = community(bx.clone()).await;
    let chair = admin(&tv).await;
    members(&tv, 10).await;
    bx.up.store(false, Ordering::SeqCst);
    let (status, doc) = create_0_6(&tv, &chair, manifest("agm", false)).await;
    assert_ne!(status, StatusCode::OK);
    assert!(doc.to_string().contains("nothing was created"), "{doc}");
    assert!(
        store::get(tv.state.elections.ks(), "agm")
            .await
            .unwrap()
            .is_none()
    );
    bx.up.store(true, Ordering::SeqCst);
    let (status, doc) = create_0_6(&tv, &chair, manifest("agm", false)).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
}

/// An import abandoned while it runs, as a dropped request abandons it, leaves elections refused.
#[tokio::test]
async fn an_import_abandoned_half_way_leaves_elections_refused() {
    use vtc_service::backup::{export_backup, import_backup, import_in_progress};
    use vtc_service::keys::seed_store::PlaintextSecretStore;
    let bx = InProcessBox::new();
    let (tv, _, _, _) = voted(&bx, 10, 10).await;
    tv.state.config.write().await.config_path = tv.data_dir().join("config.toml");
    let secrets = PlaintextSecretStore::new(tv.data_dir());
    let backup = export_backup(&tv.state, &secrets, PW, false).await.unwrap();
    {
        let mut import = Box::pin(import_backup(&tv.state, &secrets, &backup, PW, true));
        // Polled until it has stamped its marker, then dropped.
        loop {
            let step = std::time::Duration::from_millis(1);
            let ended = tokio::time::timeout(step, &mut import).await.is_ok();
            assert!(!ended, "the import ended before it could be abandoned");
            if import_in_progress(&tv.state.config_ks).await.unwrap() {
                break;
            }
        }
    }
    assert!(tv.state.elections.restore_pending());
    assert!(tv.state.elections.acting().is_err());
    assert!(import_in_progress(&tv.state.config_ks).await.unwrap());
}
