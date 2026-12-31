//! Join review and vetting withdrawal review as action-list queue items, and
//! the two listings that filter before they page and count what they filter
//! (`docs/05-design-notes/vtc-action-list.md` §8.2; `vtc/join-requests/list`
//! and `vtc/members/list` `totalEstimate`).
//!
//! Break-glass ratification is held in `git_ns::tests::break_glass_queue`,
//! beside the fixtures that make a break-glass.

use crate::clock;
use serde_json::json;
use std::time::SystemTime;
use uuid::Uuid;
use vti_rooms_dtg::test_support::Party;

use super::queues::{decide_as, item, items_of_kind, join_changed};
use super::summary::{KIND_JOIN_REVIEW, KIND_VETTING_REVIEW};
use super::{Category, ClosedReason, Decided, DecisionError, Status};
use crate::acl::move_tests::move_by;
use crate::acl::{AdminAuthority, AdminRole, VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry};
use crate::join::{JoinRequest, JoinStatus, get_join_request, store_join_request};
use crate::members::{Member, get_member, store_member};
use crate::server::AppState;
use crate::test_support::{TEST_VTC_DID, TestVtc};

const RP_ORIGIN: &str = "https://vtc.example.com";

async fn vtc() -> TestVtc {
    let vtc = TestVtc::builder()
        .vtc_did(TEST_VTC_DID)
        .with_public_url(RP_ORIGIN)
        .with_audit(true)
        .with_signers(true)
        .build()
        .await;
    crate::policy::default::install_defaults(&vtc.state.policies_ks, &vtc.state.active_policies_ks)
        .await
        .unwrap();
    // Approving issues a membership credential, which takes a status slot.
    for purpose in [
        affinidi_status_list::StatusPurpose::Revocation,
        affinidi_status_list::StatusPurpose::Suspension,
    ] {
        crate::status_list::ensure_initial(
            &vtc.state.status_lists_ks,
            purpose.clone(),
            format!("{RP_ORIGIN}/v1/status-lists/{purpose}"),
        )
        .await
        .unwrap();
    }
    vtc
}

async fn seed(state: &AppState, did: &str, admin: AdminAuthority) {
    store_acl_entry(
        &state.acl_ks,
        &VtcAclEntry {
            did: did.into(),
            role: VtcRole::implied_by(admin.admin_role.as_ref()),
            label: None,
            admin,
            delegated_by: None,
            created_at: 0,
            created_by: "test".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        },
    )
    .await
    .unwrap();
    store_member(&state.members_ks, &Member::fresh(did))
        .await
        .unwrap();
}

async fn admin(state: &AppState) -> Party {
    let p = Party::new();
    seed(state, &p.did, AdminAuthority::community_admin()).await;
    p
}

/// A join request referred for review, as `realize_join_verdict` stores it
/// and then tells the action list.
async fn referred(state: &AppState) -> JoinRequest {
    let applicant = Party::new();
    let mut req = JoinRequest::new(applicant.did.clone(), json!({ "vp": "x" }));
    req.status = JoinStatus::Pending;
    store_join_request(&state.join_requests_ks, &req)
        .await
        .unwrap();
    join_changed(state, &req).await;
    req
}

async fn join_item(state: &AppState, req: &JoinRequest) -> super::ActionRecord {
    items_of_kind(state, KIND_JOIN_REVIEW)
        .await
        .into_iter()
        .find(|r| r.payload["requestId"] == json!(req.id.to_string()))
        .expect("a join review for the request")
}

// ─── join review ─────────────────────────────────────────────────────────

#[tokio::test]
async fn a_referred_join_raises_one_queue_item_for_the_join_deciders() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    // A vetting lead holds no vtc.join.decide: not a decider.
    let lead = Party::new();
    seed(
        &vtc.state,
        &lead.did,
        AdminAuthority::for_role(AdminRole::VettingLead),
    )
    .await;
    let req = referred(&vtc.state).await;
    // Told twice, raised once.
    join_changed(&vtc.state, &req).await;

    let items = items_of_kind(&vtc.state, KIND_JOIN_REVIEW).await;
    assert_eq!(items.len(), 1);
    let rec = &items[0];
    assert_eq!(rec.category, Category::Queue);
    assert_eq!(rec.threshold, 1);
    assert_eq!(rec.requester, req.applicant_did);
    let deciders: Vec<&str> = rec.approvers.iter().map(|s| s.did.as_str()).collect();
    assert_eq!(deciders, vec![a.did.as_str()]);
}

/// Single-administrator mode or not, a sole administrator holding
/// `vtc.join.decide` decides a queue item alone: it is a decision, not a
/// consent.
#[tokio::test]
async fn approving_the_join_item_admits_the_applicant() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let req = referred(&vtc.state).await;
    let rec = join_item(&vtc.state, &req).await;

    let out = decide_as(&vtc.state, &a.did, &rec.id, true, None)
        .await
        .unwrap();
    assert!(
        matches!(
            out,
            Decided::Granted {
                completed: true,
                ..
            }
        ),
        "{out:?}"
    );
    let stored = get_join_request(&vtc.state.join_requests_ks, req.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, JoinStatus::Approved);
    assert!(
        get_member(&vtc.state.members_ks, &req.applicant_did)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_acl_entry(&vtc.state.acl_ks, &req.applicant_did)
            .await
            .unwrap()
            .is_some()
    );
    let done = item(&vtc.state, &rec.id).await;
    assert_eq!(done.status, Status::Completed);
    assert_eq!(done.closed_by.as_deref(), Some(a.did.as_str()));
}

#[tokio::test]
async fn rejecting_the_join_item_rejects_with_the_reason() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let req = referred(&vtc.state).await;
    let rec = join_item(&vtc.state, &req).await;

    let out = decide_as(&vtc.state, &a.did, &rec.id, false, Some("incomplete"))
        .await
        .unwrap();
    assert!(matches!(out, Decided::Denied { .. }), "{out:?}");
    let stored = get_join_request(&vtc.state.join_requests_ks, req.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, JoinStatus::Rejected);
    assert_eq!(
        stored.decision.unwrap().reason.as_deref(),
        Some("incomplete")
    );
    let done = item(&vtc.state, &rec.id).await;
    assert_eq!(done.status, Status::Declined);
    assert_eq!(done.closed_reason, Some(ClosedReason::Declined));
}

#[tokio::test]
async fn deciding_on_the_join_requests_page_closes_the_item() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let req = referred(&vtc.state).await;
    let rec = join_item(&vtc.state, &req).await;

    crate::join::ops::decide::decide_inner(
        &vtc.state,
        &a.did,
        "rest",
        req.id,
        crate::join::ops::decide::DecideBody {
            decision: crate::join::ops::decide::Decision::Rejected,
            reason: None,
        },
    )
    .await
    .unwrap();
    let done = item(&vtc.state, &rec.id).await;
    assert_eq!(done.status, Status::Declined);
    assert_eq!(done.closed_by.as_deref(), Some(a.did.as_str()));
    assert!(matches!(
        decide_as(&vtc.state, &a.did, &rec.id, true, None).await,
        Err(DecisionError::NoPending)
    ));
}

#[tokio::test]
async fn a_request_decided_where_no_hook_reaches_closes_at_the_next_read() {
    let vtc = vtc().await;
    admin(&vtc.state).await;
    let req = referred(&vtc.state).await;
    let rec = join_item(&vtc.state, &req).await;
    // Withdrawn by the applicant, written without telling the list.
    let mut gone = req.clone();
    gone.status = JoinStatus::Withdrawn;
    store_join_request(&vtc.state.join_requests_ks, &gone)
        .await
        .unwrap();
    super::refresh_all(&vtc.state).await.unwrap();
    let done = item(&vtc.state, &rec.id).await;
    assert_eq!(done.status, Status::Cancelled);
    assert_eq!(done.closed_reason, Some(ClosedReason::Invalidated));
}

#[tokio::test]
async fn the_sweeper_raises_a_referred_join_whose_item_was_lost() {
    let vtc = vtc().await;
    admin(&vtc.state).await;
    // Stored, and the process died before the item was raised.
    let mut req = JoinRequest::new(Party::new().did, json!({ "vp": "x" }));
    req.status = JoinStatus::Pending;
    store_join_request(&vtc.state.join_requests_ks, &req)
        .await
        .unwrap();
    assert!(items_of_kind(&vtc.state, KIND_JOIN_REVIEW).await.is_empty());
    super::sweep_once(&vtc.state).await.unwrap();
    super::sweep_once(&vtc.state).await.unwrap();
    assert_eq!(items_of_kind(&vtc.state, KIND_JOIN_REVIEW).await.len(), 1);
}

#[tokio::test]
async fn queue_items_never_count_toward_the_action_limits() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    for _ in 0..60 {
        referred(&vtc.state).await;
    }
    // Over the community's 50 open actions in queue items alone, an
    // administrator can still raise an approval.
    super::check_limits(
        &vtc.state,
        crate::acl::admin_consent::Act::GrantUnrestricted,
        &a.did,
        "did:key:zSomeone",
    )
    .await
    .unwrap();
}

// ─── vetting withdrawal review ───────────────────────────────────────────

struct Withdrawal {
    vetter: Party,
    member: Party,
    request: Uuid,
}

/// A member admitted on a vetting statement, whose vetter then withdraws it
/// (`vtc/vetting/revoke-statement`): `needsReview`.
async fn withdrawn(state: &AppState) -> Withdrawal {
    let w = admitted(state).await;
    withdraw_statement(state, &w).await;
    w
}

const STATEMENT: &str = "urn:uuid:9a7b6c5d-4e3f-4a2b-8c1d-0e9f8a7b6c5d";

/// A member admitted on a vetting statement that still stands.
async fn admitted(state: &AppState) -> Withdrawal {
    let vetter = Party::new();
    let member = Party::new();
    seed(state, &vetter.did, AdminAuthority::none()).await;
    seed(state, &member.did, AdminAuthority::none()).await;
    let mut req = JoinRequest::new(member.did.clone(), json!({ "vp": "x" }));
    req.status = JoinStatus::Approved;
    store_join_request(&state.join_requests_ks, &req)
        .await
        .unwrap();
    let facts = crate::vetting::VettingFacts {
        criterion_id: "vetted".into(),
        requirements_digest: "z".into(),
        applicant_digest_matches: true,
        statements: vec![crate::vetting::VettingStatementFact {
            id: Some(STATEMENT.into()),
            issuer: Some(vetter.did.clone()),
            verified: true,
            eligible: true,
            revoked: false,
            method: Some("inPerson".into()),
            declared_relationship: None,
            counted: true,
            failures: Vec::new(),
        }],
        distinct_counted_vetters: 1,
        by_method: Default::default(),
        commitments_consistent: true,
        independence_ok: true,
        invitation_required: false,
        satisfied: true,
        needs: Vec::new(),
    };
    crate::join::store_vetting_facts(&state.join_requests_ks, req.id, &facts, SystemTime::now())
        .await
        .unwrap();
    Withdrawal {
        vetter,
        member,
        request: req.id,
    }
}

/// The vetter of `w` withdraws their statement.
async fn withdraw_statement(state: &AppState, w: &Withdrawal) {
    let body: vta_sdk::protocols::vetting::revoke_statement::v0_1::Payload =
        serde_json::from_value(json!({
            "statementId": STATEMENT,
            "statementDigestMultibase":
                dtg_credentials::digest_multibase_json(&json!({ "statement": 1 })).unwrap(),
            "reason": "mistake",
        }))
        .unwrap();
    crate::vetting::revocation::withdraw(state, &w.vetter.did, &body)
        .await
        .unwrap();
}

/// A member who has moved to a new key since they joined is found by the DID
/// they go by now.
#[tokio::test]
async fn a_withdrawal_reaches_a_member_who_moved_to_a_new_key() {
    let vtc = vtc().await;
    admin(&vtc.state).await;
    let w = admitted(&vtc.state).await;
    let (second, third) = (Party::new(), Party::new());
    move_by(true, &vtc.state, &w.member, &second).await;
    move_by(false, &vtc.state, &second, &third).await;
    withdraw_statement(&vtc.state, &w).await;
    let items = items_of_kind(&vtc.state, KIND_VETTING_REVIEW).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].subject, third.did);
}

/// A review decided for good stays decided when the member moves to a new key.
#[tokio::test]
async fn a_decided_review_is_not_raised_again_under_a_new_key() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let w = withdrawn(&vtc.state).await;
    let rec = items_of_kind(&vtc.state, KIND_VETTING_REVIEW)
        .await
        .remove(0);
    decide_as(&vtc.state, &a.did, &rec.id, true, None)
        .await
        .unwrap();
    move_by(true, &vtc.state, &w.member, &Party::new()).await;
    super::sweep_once(&vtc.state).await.unwrap();
    assert_eq!(
        items_of_kind(&vtc.state, KIND_VETTING_REVIEW).await.len(),
        1
    );
}

#[tokio::test]
async fn a_withdrawal_a_membership_rests_on_raises_a_review_for_vetting_managers() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let w = withdrawn(&vtc.state).await;
    let items = items_of_kind(&vtc.state, KIND_VETTING_REVIEW).await;
    assert_eq!(items.len(), 1);
    let rec = &items[0];
    assert_eq!(rec.category, Category::Queue);
    assert_eq!(rec.subject, w.member.did);
    assert_eq!(rec.payload["issuer"], json!(w.vetter.did));
    assert_eq!(rec.payload["joinRequests"], json!([w.request.to_string()]));
    let deciders: Vec<&str> = rec.approvers.iter().map(|s| s.did.as_str()).collect();
    assert_eq!(deciders, vec![a.did.as_str()], "never the member");
}

#[tokio::test]
async fn keeping_the_member_closes_the_review_for_good() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let w = withdrawn(&vtc.state).await;
    let rec = items_of_kind(&vtc.state, KIND_VETTING_REVIEW)
        .await
        .remove(0);

    let out = decide_as(&vtc.state, &a.did, &rec.id, true, None)
        .await
        .unwrap();
    assert!(matches!(
        out,
        Decided::Granted {
            completed: true,
            ..
        }
    ));
    assert_eq!(item(&vtc.state, &rec.id).await.status, Status::Completed);
    assert!(
        get_acl_entry(&vtc.state.acl_ks, &w.member.did)
            .await
            .unwrap()
            .is_some()
    );
    // The withdrawal still reads `needsReview`; the sweeper never raises it
    // again for this member.
    super::sweep_once(&vtc.state).await.unwrap();
    assert_eq!(
        items_of_kind(&vtc.state, KIND_VETTING_REVIEW).await.len(),
        1
    );
}

#[tokio::test]
async fn starting_removal_removes_the_member_through_admin_remove() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let w = withdrawn(&vtc.state).await;
    let rec = items_of_kind(&vtc.state, KIND_VETTING_REVIEW)
        .await
        .remove(0);

    let out = decide_as(
        &vtc.state,
        &a.did,
        &rec.id,
        false,
        Some("statement withdrawn"),
    )
    .await
    .unwrap();
    assert!(matches!(out, Decided::Denied { .. }), "{out:?}");
    assert!(
        get_acl_entry(&vtc.state.acl_ks, &w.member.did)
            .await
            .unwrap()
            .is_none(),
        "removed"
    );
    let done = item(&vtc.state, &rec.id).await;
    assert_eq!(done.status, Status::Declined);
    assert_eq!(done.closed_by.as_deref(), Some(a.did.as_str()));
}

#[tokio::test]
async fn a_removal_the_decider_may_not_start_leaves_the_review_open() {
    let vtc = vtc().await;
    // A vetting lead manages vetting but not members: they may keep the
    // member, and starting a removal is refused by admin-remove's own rule.
    let lead = Party::new();
    seed(
        &vtc.state,
        &lead.did,
        AdminAuthority::for_role(AdminRole::VettingLead),
    )
    .await;
    let w = withdrawn(&vtc.state).await;
    let rec = items_of_kind(&vtc.state, KIND_VETTING_REVIEW)
        .await
        .remove(0);
    assert!(rec.approvers.iter().any(|s| s.did == lead.did));

    let refused = decide_as(&vtc.state, &lead.did, &rec.id, false, None).await;
    assert!(
        matches!(&refused, Err(DecisionError::Refused(m)) if m.contains("vtc.members.manage")),
        "{refused:?}"
    );
    assert_eq!(item(&vtc.state, &rec.id).await.status, Status::Open);
    assert!(
        get_acl_entry(&vtc.state.acl_ks, &w.member.did)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_member_removed_elsewhere_closes_the_review() {
    let vtc = vtc().await;
    admin(&vtc.state).await;
    let w = withdrawn(&vtc.state).await;
    let rec = items_of_kind(&vtc.state, KIND_VETTING_REVIEW)
        .await
        .remove(0);
    let mut m = get_member(&vtc.state.members_ks, &w.member.did)
        .await
        .unwrap()
        .unwrap();
    m.removed_at = Some(SystemTime::now());
    store_member(&vtc.state.members_ks, &m).await.unwrap();
    super::refresh_all(&vtc.state).await.unwrap();
    assert_eq!(item(&vtc.state, &rec.id).await.status, Status::Cancelled);
}

// ─── filter before paging, and count ─────────────────────────────────────

fn request_with(id: u128, status: JoinStatus) -> JoinRequest {
    let mut r = JoinRequest::new(format!("did:key:zApplicant{id}"), json!({ "vp": "x" }));
    r.id = Uuid::from_u128(id);
    r.status = status;
    r
}

/// The status filter used to run on each page after it was cut, so the first
/// page of `pending` could come back empty while pending requests lay
/// further on. It runs first now: every page is full of matches, the cursor
/// walks only them, and `totalEstimate` counts them.
#[tokio::test]
async fn join_requests_filter_before_paging_and_count_the_matches() {
    use crate::join::ops::read::list_join_requests_inner;
    use vti_specs::vtc::join_requests::list::v0_2 as list;
    let vtc = vtc().await;
    // Ten decided requests sort before the two pending ones.
    for i in 1..=10 {
        store_join_request(
            &vtc.state.join_requests_ks,
            &request_with(i, JoinStatus::Approved),
        )
        .await
        .unwrap();
    }
    for i in [u128::MAX - 1, u128::MAX] {
        store_join_request(
            &vtc.state.join_requests_ks,
            &request_with(i, JoinStatus::Pending),
        )
        .await
        .unwrap();
    }
    let page = |cursor: Option<String>| -> list::Payload {
        serde_json::from_value(serde_json::json!({ "cursor": cursor, "limit": 1 }))
            .expect("a join-requests/list payload")
    };
    let first = list_join_requests_inner(&vtc.state, page(None))
        .await
        .unwrap();
    assert_eq!(
        first.items.len(),
        1,
        "the first page holds a pending request"
    );
    assert_eq!(first.items[0].status, JoinStatus::Pending);
    assert_eq!(first.total_estimate, Some(2));
    let second = list_join_requests_inner(&vtc.state, page(first.next_cursor.clone()))
        .await
        .unwrap();
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].status, JoinStatus::Pending);
    assert_ne!(second.items[0].id, first.items[0].id);
    assert!(
        second.next_cursor.is_none(),
        "no empty page after the last match"
    );

    let approved = list_join_requests_inner(
        &vtc.state,
        serde_json::from_value::<list::Payload>(
            serde_json::json!({ "status": "approved", "limit": 200 }),
        )
        .expect("a join-requests/list payload"),
    )
    .await
    .unwrap();
    assert_eq!(approved.items.len(), 10);
    assert_eq!(approved.total_estimate, Some(10));
}

#[tokio::test]
async fn members_filter_before_paging_and_count_the_matches() {
    use crate::members::ops::read::list_members_inner;
    use vti_specs::vtc::members::list::v0_2 as list;
    let vtc = vtc().await;
    let mut members = Vec::new();
    for _ in 0..3 {
        let p = Party::new();
        seed(&vtc.state, &p.did, AdminAuthority::none()).await;
        members.push(p.did);
    }
    admin(&vtc.state).await;
    // A departed member's tombstone: a row, no ACL entry — never listed.
    let mut gone = Member::fresh("did:key:zDeparted");
    gone.removed_at = Some(SystemTime::now());
    store_member(&vtc.state.members_ks, &gone).await.unwrap();

    let all = list_members_inner(
        &vtc.state,
        serde_json::from_value::<list::Payload>(serde_json::json!({ "limit": 200 }))
            .expect("a members/list payload"),
    )
    .await
    .unwrap();
    assert_eq!(all.items.len(), 4);
    assert_eq!(all.total_estimate, Some(4), "the tombstone is not counted");

    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = list_members_inner(
            &vtc.state,
            serde_json::from_value::<list::Payload>(
                serde_json::json!({ "role": "member", "cursor": cursor.clone(), "limit": 1 }),
            )
            .expect("a members/list payload"),
        )
        .await
        .unwrap();
        assert_eq!(page.total_estimate, Some(3));
        assert_eq!(page.items.len(), 1, "never an empty page");
        seen.push(page.items[0].did.clone());
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    seen.sort();
    members.sort();
    assert_eq!(seen, members);
}

// ─── event reports (VTI-EVT-081) ─────────────────────────────────────────

/// A published event in the community's calendar, starting in a week, and an open report
/// of it, raised on the action list.
async fn reported_event(state: &AppState) -> (String, String) {
    use crate::community_events as ce;
    let now = SystemTime::now();
    let start = clock::local_secs(now + clock::days(7));
    let cal = ce::community_calendar(&state.events_ks).await.unwrap();
    let ev = ce::EventRecord {
        event_id: ce::new_event_id(),
        calendar_id: cal.calendar_id,
        kind: "event".into(),
        status: ce::Lifecycle::Published,
        title: "Soldering night".into(),
        description: None,
        when: ce::When {
            start: start.to_string(),
            time_zone: "Etc/UTC".into(),
            duration: "PT2H".into(),
            show_without_time: None,
        },
        place_summary: None,
        access: None,
        audience: json!({ "scope": "members" }),
        registration: json!({ "mode": "open" }),
        roster: ce::Roster::Hidden,
        show_count: false,
        count_threshold: None,
        listed: true,
        accessibility: None,
        suggested_reminder_minutes: Vec::new(),
        invite: Default::default(),
        members_may_invite: false,
        sequence: 0,
        cancel_reason: None,
        published_at: Some(now),
        cancelled_at: None,
        created_at: now,
        updated_at: now,
        identity: None,
        guests: Default::default(),
        tickets: false,
        counts_attendance: None,
        attendance_badge: None,
        recurrence: None,
        registration_scope: None,
        identified: false,
        related_to: Vec::new(),
        anonymity: None,
        booking: None,
        booking_hosts: Vec::new(),
        created_by: "dir_creator0000000000".into(),
    };
    ce::put_event(&state.events_ks, &ev).await.unwrap();
    for entry in ["dir_reporterA000000000", "dir_reporterB000000000"] {
        let report = ce::Report {
            report_id: ce::new_report_id(),
            event_id: ev.event_id.clone(),
            entry_id: entry.into(),
            reason: "unsafe".into(),
            note: None,
            created_at: now,
            closed: false,
        };
        ce::put_report(&state.events_ks, &report).await.unwrap();
        super::queues::raise_event_report(state, &report, &ev.title)
            .await
            .unwrap();
    }
    (ev.event_id, ev.title)
}

/// VTI-EVT-081: reports reach the holders of `vtc.events.manage` as one queue item per
/// event, never naming the reporter.
#[tokio::test]
async fn vti_evt_081_reports_raise_one_review_per_event() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let (event_id, title) = reported_event(&vtc.state).await;
    let items = items_of_kind(&vtc.state, super::summary::KIND_EVENT_REPORT_REVIEW).await;
    assert_eq!(items.len(), 1, "two reports, one event, one item");
    let rec = &items[0];
    assert_eq!(rec.category, Category::Queue);
    assert_eq!(rec.subject, event_id);
    assert_eq!(rec.payload["title"], json!(title));
    assert!(
        !rec.payload.to_string().contains("dir_reporter"),
        "the reporter is never on the item"
    );
    let deciders: Vec<&str> = rec.approvers.iter().map(|s| s.did.as_str()).collect();
    assert_eq!(deciders, vec![a.did.as_str()]);
}

/// VTI-EVT-081: upholding a report cancels the event and closes every report of it.
#[tokio::test]
async fn vti_evt_081_upholding_a_report_cancels_the_event() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let (event_id, _) = reported_event(&vtc.state).await;
    let rec = items_of_kind(&vtc.state, super::summary::KIND_EVENT_REPORT_REVIEW)
        .await
        .remove(0);
    let out = decide_as(&vtc.state, &a.did, &rec.id, true, Some("unsafe venue"))
        .await
        .unwrap();
    assert!(
        matches!(
            out,
            Decided::Granted {
                completed: true,
                ..
            }
        ),
        "{out:?}"
    );
    let ev = crate::community_events::get_event(&vtc.state.events_ks, &event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.status, crate::community_events::Lifecycle::Cancelled);
    assert_eq!(ev.cancel_reason.as_deref(), Some("unsafe venue"));
    assert_eq!(ev.sequence, 1);
    assert!(
        crate::community_events::reports(&vtc.state.events_ks)
            .await
            .unwrap()
            .iter()
            .all(|r| r.closed)
    );
}

/// VTI-EVT-081: dismissing closes the reports and leaves the event as it was; a later report
/// raises a new item.
#[tokio::test]
async fn vti_evt_081_dismissing_a_report_leaves_the_event() {
    let vtc = vtc().await;
    let a = admin(&vtc.state).await;
    let (event_id, _) = reported_event(&vtc.state).await;
    let rec = items_of_kind(&vtc.state, super::summary::KIND_EVENT_REPORT_REVIEW)
        .await
        .remove(0);
    let out = decide_as(&vtc.state, &a.did, &rec.id, false, None)
        .await
        .unwrap();
    assert!(matches!(out, Decided::Denied { .. }), "{out:?}");
    assert_eq!(item(&vtc.state, &rec.id).await.status, Status::Declined);
    let ev = crate::community_events::get_event(&vtc.state.events_ks, &event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.status, crate::community_events::Lifecycle::Published);
    assert!(
        crate::community_events::reports(&vtc.state.events_ks)
            .await
            .unwrap()
            .iter()
            .all(|r| r.closed)
    );
}

/// A vetter review names the member a vetter or leaves them as they are, by the
/// decider's own authority; a grant made elsewhere closes it.
#[tokio::test]
async fn a_vetter_review_grants_by_hand_or_leaves_the_grant_revoked() {
    use super::summary::KIND_VETTER_REVIEW;
    let vtc = vtc().await;
    let state = &vtc.state;
    let a = admin(state).await;
    let by_hand = async |did: &str| {
        crate::vetting::vetters::live_grant(state, did, std::time::SystemTime::now())
            .await
            .unwrap()
            .is_some_and(|g| !g.auto_granted)
    };
    for approve in [Some(true), Some(false), None] {
        let m = Party::new();
        seed(state, &m.did, AdminAuthority::none()).await;
        let member = get_member(&state.members_ks, &m.did)
            .await
            .unwrap()
            .unwrap();
        super::queues::raise_vetter_review(state, &member, Uuid::new_v4())
            .await
            .unwrap();
        let rec = items_of_kind(state, KIND_VETTER_REVIEW)
            .await
            .into_iter()
            .find(|r| r.subject == m.did)
            .unwrap();
        let deciders: Vec<&str> = rec.approvers.iter().map(|s| s.did.as_str()).collect();
        assert_eq!(deciders, vec![a.did.as_str()], "never the member");
        match approve {
            Some(yes) => {
                decide_as(state, &a.did, &rec.id, yes, None).await.unwrap();
            }
            None => {
                let body = serde_json::from_value(json!({ "memberDid": m.did })).unwrap();
                crate::vetting::vetters::grant(state, &a.did, &body)
                    .await
                    .unwrap();
                super::sweep_once(state).await.unwrap();
            }
        }
        assert_eq!(by_hand(&m.did).await, approve != Some(false));
        let expected = match approve {
            Some(false) => Status::Declined,
            _ => Status::Completed,
        };
        assert_eq!(item(state, &rec.id).await.status, expected);
    }
}

/// Granting is for who manages vetting as a whole, so only they are asked: a
/// manager of one criterion could not answer.
#[tokio::test]
async fn a_manager_of_one_criterion_is_not_asked_about_a_vetter() {
    use super::summary::KIND_VETTER_REVIEW;
    use crate::acl::{CapRef, Capability, CapabilityScope, ResourceQualifier};
    let vtc = vtc().await;
    let state = &vtc.state;
    let a = admin(state).await;
    let lead = Party::new();
    let mut one = AdminAuthority::for_role(AdminRole::VettingLead);
    let criterion = ResourceQualifier::Criterion("vetted".into());
    one.capabilities = CapabilityScope::Listed {
        grants: vec![CapRef::new(Capability::VettingManage, Some(criterion)).into()],
    };
    seed(state, &lead.did, one).await;
    let m = Party::new();
    seed(state, &m.did, AdminAuthority::none()).await;
    let member = get_member(&state.members_ks, &m.did)
        .await
        .unwrap()
        .unwrap();
    super::queues::raise_vetter_review(state, &member, Uuid::new_v4())
        .await
        .unwrap();
    let rec = items_of_kind(state, KIND_VETTER_REVIEW).await.remove(0);
    let deciders: Vec<&str> = rec.approvers.iter().map(|s| s.did.as_str()).collect();
    assert_eq!(deciders, vec![a.did.as_str()]);
}

/// A decided question is not asked again.
#[tokio::test]
async fn a_vetter_review_is_asked_until_it_is_decided() {
    use super::summary::KIND_VETTER_REVIEW;
    let vtc = vtc().await;
    let state = &vtc.state;
    let a = admin(state).await;
    let m = Party::new();
    seed(state, &m.did, AdminAuthority::none()).await;
    let member = get_member(&state.members_ks, &m.did)
        .await
        .unwrap()
        .unwrap();
    let grant = Uuid::new_v4();
    for _ in 0..2 {
        super::queues::raise_vetter_review(state, &member, grant)
            .await
            .unwrap();
        assert_eq!(items_of_kind(state, KIND_VETTER_REVIEW).await.len(), 1);
    }
    let rec = items_of_kind(state, KIND_VETTER_REVIEW).await.remove(0);
    decide_as(state, &a.did, &rec.id, false, None)
        .await
        .unwrap();
    super::queues::raise_vetter_review(state, &member, grant)
        .await
        .unwrap();
    let items = items_of_kind(state, KIND_VETTER_REVIEW).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].status, Status::Declined);
}
