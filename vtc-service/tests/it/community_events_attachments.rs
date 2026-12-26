//! What an event's hosts attach to it (`vtc/events/attachments/*`, VTI-EVT-240 – 245), and a
//! board whose audience is the event (`vtc/boards/*` 0.2, VTI-EVT-250 – 251).
//!
//! Every declared refusal of the attachment tasks is driven here and asserted by its code (the
//! error-code census names these tests). A room bound to an event's roster is followed end to
//! end in `community_rooms.rs`, beside the group bindings it shares a reconciler with.

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_service::acl::VtcRole;
use vtc_service::boards::{Board, BoardAudience};
use vtc_service::clock;
use vtc_service::test_support::TestVtc;
use vti_rooms_dtg::test_support::Party;

use crate::common::signed::{admin, call, party_with_role, payload};

use vti_specs::vtc::events::attachments as a;

const ATT_ADD_ERR_EVENTS_OFF: &str = a::add::v0_1::error_codes::EVENTS_OFF.code;
const ATT_ADD_ERR_EVENT_CANCELLED: &str = a::add::v0_1::error_codes::EVENT_CANCELLED.code;
const ATT_ADD_ERR_ROSTER_NOT_VISIBLE: &str = a::add::v0_1::error_codes::ROSTER_NOT_VISIBLE.code;
const ATT_ADD_ERR_OPT_IN_NOT_ALLOWED: &str = a::add::v0_1::error_codes::OPT_IN_NOT_ALLOWED.code;
const ATT_ADD_ERR_MAYBE_NOT_ADMITTED: &str = a::add::v0_1::error_codes::MAYBE_NOT_ADMITTED.code;
const ATT_ADD_ERR_ROOM_NOT_MANAGED: &str = a::add::v0_1::error_codes::ROOM_NOT_MANAGED.code;
const ATT_ADD_ERR_BOARD_AUDIENCE_MISMATCH: &str =
    a::add::v0_1::error_codes::BOARD_AUDIENCE_MISMATCH.code;
const ATT_ADD_ERR_ELECTION_NOT_FOUND: &str = a::add::v0_1::error_codes::ELECTION_NOT_FOUND.code;
const ATT_ADD_ERR_ALREADY_ATTACHED: &str = a::add::v0_1::error_codes::ALREADY_ATTACHED.code;
const ATT_REMOVE_ERR_ATTACHMENT_NOT_FOUND: &str =
    a::remove::v0_1::error_codes::ATTACHMENT_NOT_FOUND.code;

const SPEC: &str = "https://trusttasks.org/spec/";
const ROOM: &str = "did:webvh:QmNoSuchRoom:rooms.example:none";

fn uri(task: &str) -> String {
    let v = match task {
        "show" | "list" => "0.5",
        "create" | "update" | "publish" | "cancel" => "0.4",
        "registrations/register" | "registrations/withdraw" => "0.3",
        _ => "0.1",
    };
    format!("{SPEC}vtc/events/{task}/{v}")
}

fn board_uri(task: &str, v: &str) -> String {
    format!("{SPEC}vtc/boards/{task}/{v}")
}

fn tt_error_code(doc: &Value) -> &str {
    doc.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn when_in(days: i64) -> Value {
    let start = clock::local_secs(clock::shift_days(SystemTime::now(), days));
    json!({ "start": start.to_string(), "timeZone": "Etc/UTC", "duration": "PT1H" })
}

// ─── fixtures ────────────────────────────────────────────────────────────

async fn community() -> TestVtc {
    let tv = TestVtc::builder()
        .with_signers(true)
        .with_audit(true)
        .build()
        .await;
    vtc_service::policy::default::install_defaults(
        &tv.state.policies_ks,
        &tv.state.active_policies_ks,
    )
    .await
    .unwrap();
    tv
}

async fn member(tv: &TestVtc) -> Party {
    let m = party_with_role(tv, VtcRole::Member, &[]).await;
    vtc_service::members::store_member(
        &tv.state.members_ks,
        &vtc_service::members::Member::fresh(m.did.clone()),
    )
    .await
    .unwrap();
    vtc_service::directory::cards::ensure(
        tv.state.directory.ks(),
        &m.did,
        &vtc_service::directory::model::Settings::default(),
        None,
    )
    .await
    .unwrap();
    m
}

async fn event(tv: &TestVtc, host: &Party, roster: &str, publish: bool) -> String {
    let (status, doc) = call(
        tv,
        host,
        &uri("create"),
        json!({ "title": "Soldering night", "when": when_in(7), "roster": roster }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let id = payload(&doc)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    if publish {
        let (status, doc) = call(tv, host, &uri("publish"), json!({ "eventId": id })).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
    id
}

async fn attach(tv: &TestVtc, host: &Party, body: Value) -> Value {
    call(tv, host, &uri("attachments/add"), body).await.1
}

/// A board stored directly, whose audience is `event_id`, open for proposals now.
async fn event_board(tv: &TestVtc, event_id: &str) -> String {
    let now = SystemTime::now();
    let board = Board {
        board_id: vtc_service::boards::new_board_id(),
        title: "Questions for the speaker".into(),
        description: None,
        status: vtc_service::boards::BoardStatus::Open,
        audience: BoardAudience::Event {
            event_id: event_id.into(),
        },
        proposals: vtc_service::boards::Window {
            opens_at: now - clock::hours(1),
            closes_at: now + clock::days(3),
        },
        voting: vtc_service::boards::Window {
            opens_at: now + clock::days(2),
            closes_at: now + clock::days(4),
        },
        topics: Vec::new(),
        formats: Vec::new(),
        max_ideas_per_member: None,
        selection_rule: None,
        timetable: Vec::new(),
        template: json!({
            "questions": [{ "key": "ask", "type": "choice", "text": "Should the speaker take this?",
                "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
                "minSelections": 1, "maxSelections": 1, "optional": false }],
            "secrecy": "open", "revote": "replace",
            "board": { "visibility": "public", "auditors": [] },
            "ballotBox": "did:example:ballot-box", "allowEarlyClose": true,
            "resultsBeforeClose": false, "textReleaseThreshold": 10
        }),
        created_at: now,
        created_by: "did:key:z6MkBoardCreator".into(),
    };
    vtc_service::boards::put_board(&tv.state.boards_ks, &board)
        .await
        .unwrap();
    board.board_id
}

// ─── attachments ─────────────────────────────────────────────────────────

/// VTI-EVT-240 – 245: each declared refusal of `attachments/add` and `attachments/remove`.
#[tokio::test]
async fn vti_evt_240_attachment_refusals() {
    let tv = community().await;
    let host = admin(&tv).await;
    let hidden = event(&tv, &host, "hidden", true).await;
    let visible = event(&tv, &host, "visible", true).await;

    // VTI-EVT-243: no shared room on a hidden roster.
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": hidden, "kind": "room", "roomId": ROOM }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_ROSTER_NOT_VISIBLE, "{doc}");
    // VTI-EVT-244: an opt-in room only on a hidden roster.
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "optInRoom", "roomId": ROOM, "disclosure": "Those here see each other." }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_OPT_IN_NOT_ALLOWED, "{doc}");
    // VTI-EVT-241: `maybe` admitted only on a visible roster.
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": hidden, "kind": "optInRoom", "roomId": ROOM, "admits": "goingAndMaybe", "disclosure": "Those here see each other." }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_MAYBE_NOT_ADMITTED, "{doc}");
    // VTI-EVT-240: a room the community does not own, or the signer may not manage.
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "room", "roomId": ROOM }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_ROOM_NOT_MANAGED, "{doc}");
    // VTI-EVT-250: a board whose audience is not this event.
    let other = event_board(&tv, &hidden).await;
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "board", "boardId": other }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ATT_ADD_ERR_BOARD_AUDIENCE_MISMATCH,
        "{doc}"
    );
    // VTI-EVT-245: an election that does not exist.
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "election", "electionId": "board.brd_AAAAAAAAAAAAAAAAAAAAAA.ida_AAAAAAAAAAAAAAAAAAAAAA" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_ELECTION_NOT_FOUND, "{doc}");
    // Already attached.
    let mine = event_board(&tv, &visible).await;
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "board", "boardId": mine }),
    )
    .await;
    let id = payload(&doc)["attachment"]["attachmentId"]
        .as_str()
        .unwrap_or_else(|| panic!("{doc}"))
        .to_string();
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "board", "boardId": mine }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_ALREADY_ATTACHED, "{doc}");

    // remove: one that does not exist, and one on an event the caller does not host, alike.
    let stranger = member(&tv).await;
    let (_, doc) = call(
        &tv,
        &stranger,
        &uri("attachments/remove"),
        json!({ "attachmentId": id }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ATT_REMOVE_ERR_ATTACHMENT_NOT_FOUND,
        "{doc}"
    );
    let (status, doc) = call(
        &tv,
        &host,
        &uri("attachments/remove"),
        json!({ "attachmentId": id, "reason": "Moved to the room." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &host,
        &uri("attachments/remove"),
        json!({ "attachmentId": id }),
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        ATT_REMOVE_ERR_ATTACHMENT_NOT_FOUND,
        "{doc}"
    );

    // A cancelled event takes no new attachment.
    let (status, doc) = call(
        &tv,
        &host,
        &uri("cancel"),
        json!({ "eventId": visible, "reason": "Rained off." }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "material", "material": { "name": "Kit list" } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_EVENT_CANCELLED, "{doc}");

    // VTI-EVT-007: events off.
    tv.state.config.write().await.events.enabled = false;
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": hidden, "kind": "material", "material": { "name": "Kit list" } }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_EVENTS_OFF, "{doc}");
}

/// VTI-EVT-241: a room may admit those who said maybe on a visible roster; the request reaches
/// the room's own check.
#[tokio::test]
async fn vti_evt_241_maybe_is_admitted_on_a_visible_roster() {
    let tv = community().await;
    let host = admin(&tv).await;
    let visible = event(&tv, &host, "visible", true).await;
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "room", "roomId": ROOM, "admits": "goingAndMaybe" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), ATT_ADD_ERR_ROOM_NOT_MANAGED, "{doc}");
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": visible, "kind": "material", "material": { "name": "Kit" }, "admits": "going" }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "malformedRequest", "{doc}");
}

/// VTI-EVT-243: a material is answered only to the event's hosts and its registrants going.
#[tokio::test]
async fn vti_evt_243_materials_go_only_to_registrants_going() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let id = event(&tv, &host, "hidden", true).await;
    let doc = attach(
        &tv,
        &host,
        json!({ "eventId": id, "kind": "material", "material": { "name": "Kit list", "url": "https://example.org/kit.pdf" } }),
    )
    .await;
    assert_eq!(payload(&doc)["attachment"]["kind"], "material", "{doc}");
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    let list = |who: Party| {
        let tv = &tv;
        let id = id.clone();
        async move {
            let (status, doc) =
                call(tv, &who, &uri("attachments/list"), json!({ "eventId": id })).await;
            assert_eq!(status, StatusCode::OK, "{doc}");
            payload(&doc)["items"].as_array().unwrap().len()
        }
    };
    assert_eq!(list(host).await, 1, "hosts see it");
    assert_eq!(list(alice).await, 1, "a registrant going sees it");
    assert_eq!(list(bob).await, 0, "anyone else does not");
}

// ─── boards ──────────────────────────────────────────────────────────────

/// VTI-EVT-250: a board whose audience is an event is seen by its registrants going and its
/// hosts — and, under `vtc/boards` 0.1, by nobody, since 0.1 cannot state its audience.
#[tokio::test]
async fn vti_evt_250_an_events_board_is_for_its_registrants_going() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let bob = member(&tv).await;
    let id = event(&tv, &host, "visible", true).await;
    let board = event_board(&tv, &id).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");

    let (status, doc) = call(
        &tv,
        &alice,
        &board_uri("show", "0.2"),
        json!({ "boardId": board }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(payload(&doc)["board"]["audience"]["kind"], "event");
    let (_, doc) = call(
        &tv,
        &bob,
        &board_uri("show", "0.2"),
        json!({ "boardId": board }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "vtc/boards/show:notFound", "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &board_uri("show", "0.1"),
        json!({ "boardId": board }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "vtc/boards/show:notFound", "{doc}");
    let (status, doc) = call(&tv, &alice, &board_uri("list", "0.1"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(
        payload(&doc)["boards"].as_array().unwrap().is_empty(),
        "{doc}"
    );
    let (status, doc) = call(&tv, &alice, &board_uri("list", "0.2"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["boards"].as_array().unwrap().len(),
        1,
        "{doc}"
    );

    // A registrant going proposes; a withdrawal takes them out of the audience.
    let (status, doc) = call(
        &tv,
        &alice,
        &board_uri("ideas/propose", "0.1"),
        json!({ "boardId": board, "title": "Lead-free?", "description": "Which solder should beginners use?" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/withdraw"),
        json!({ "eventId": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let (_, doc) = call(
        &tv,
        &alice,
        &board_uri("show", "0.2"),
        json!({ "boardId": board }),
    )
    .await;
    assert_eq!(tt_error_code(&doc), "vtc/boards/show:notFound", "{doc}");
    // Hosts always see it.
    let (status, _) = call(
        &tv,
        &host,
        &board_uri("show", "0.2"),
        json!({ "boardId": board }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// VTI-EVT-251: on an event whose roster is hidden, ideas are shown without their authors to
/// everyone but the event's hosts and the author.
#[tokio::test]
async fn vti_evt_251_a_hidden_rosters_board_names_no_author() {
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let carol = member(&tv).await;
    let id = event(&tv, &host, "hidden", true).await;
    let board = event_board(&tv, &id).await;
    for who in [&alice, &carol] {
        let (status, doc) = call(
            &tv,
            who,
            &uri("registrations/register"),
            json!({ "eventId": id, "status": "going" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
    }
    let (status, doc) = call(
        &tv,
        &alice,
        &board_uri("ideas/propose", "0.1"),
        json!({ "boardId": board, "title": "Lead-free?", "description": "Which solder should beginners use?" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        payload(&doc)["idea"]["proposer"]["you"],
        true,
        "the author sees their own: {doc}"
    );
    let shown = |who: Party| {
        let tv = &tv;
        let board = board.clone();
        async move {
            let (status, doc) = call(
                tv,
                &who,
                &board_uri("show", "0.2"),
                json!({ "boardId": board }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{doc}");
            payload(&doc)["ideas"][0]["proposer"].clone()
        }
    };
    assert_eq!(
        shown(carol).await,
        json!({}),
        "another registrant sees no author"
    );
    assert!(
        shown(host).await.get("entryId").is_some(),
        "the event's hosts see the author"
    );
}

/// VTI-EVT-250, VTI-BRD-030: an idea on a board whose event's roster is `hidden` or
/// `anonymous` is never put to a vote — its roll would be `listed` and show the registrants —
/// and on a `visible` roster the roll names the registrants going *and* the hosts.
#[cfg(feature = "voting")]
#[tokio::test]
async fn vti_evt_250_a_hidden_rosters_board_accepts_no_idea() {
    use vtc_service::boards::ops::{OpenError, manifest_for, open_election};
    let tv = community().await;
    let host = admin(&tv).await;
    let alice = member(&tv).await;
    let now = SystemTime::now();
    let idea = |board_id: &str| vtc_service::boards::Idea {
        idea_id: "ida_AAAAAAAAAAAAAAAAAAAAAA".into(),
        board_id: board_id.into(),
        state: vtc_service::boards::StoredIdeaState::Proposed,
        title: Some("Talk about solder".into()),
        description: None,
        format: None,
        topic: None,
        proposer: alice.did.clone(),
        proposed_at: now,
        election_id: None,
        accepted_at: None,
        refusal: None,
        decision: None,
    };
    use vtc_service::community_events::{self as ce, Roster};
    for roster in [Roster::Hidden, Roster::Anonymous] {
        // Stored directly: publishing an `anonymous` event needs the class-credential floor,
        // which `community_events_anonymous.rs` covers.
        let id = event(&tv, &host, "hidden", true).await;
        let mut ev = ce::get_event(&tv.state.events_ks, &id)
            .await
            .unwrap()
            .unwrap();
        ev.roster = roster;
        ce::put_event(&tv.state.events_ks, &ev).await.unwrap();
        let board_id = event_board(&tv, &id).await;
        let board = vtc_service::boards::get_board(&tv.state.boards_ks, &board_id)
            .await
            .unwrap()
            .unwrap();
        match open_election(&tv.state, &board, &idea(&board_id), &host.did, now).await {
            Err(OpenError::Refused { code, .. }) => assert_eq!(
                code,
                vtc_service::community_events::attachments::ROSTER_NOT_LISTABLE,
                "{roster:?}"
            ),
            other => panic!("{roster:?}: an idea was put to a vote: {other:?}"),
        }
    }

    let id = event(&tv, &host, "visible", true).await;
    let (status, doc) = call(
        &tv,
        &alice,
        &uri("registrations/register"),
        json!({ "eventId": id, "status": "going" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let board_id = event_board(&tv, &id).await;
    let board = vtc_service::boards::get_board(&tv.state.boards_ks, &board_id)
        .await
        .unwrap()
        .unwrap();
    let m = manifest_for(&tv.state, &board, &idea(&board_id), now)
        .await
        .unwrap();
    assert_eq!(m["roll"]["rule"], "listed");
    let listed: Vec<&str> = m["roll"]["listed"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(listed.contains(&alice.did.as_str()), "{m}");
    assert!(
        listed.contains(&host.did.as_str()),
        "the event's hosts are on the roll: {m}"
    );
}
