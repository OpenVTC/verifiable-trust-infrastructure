//! **Suspension during a cooling-off**, and **remove now** in
//! single-administrator mode (`docs/05-design-notes/vtc-action-list.md` §8.2,
//! §8.5).
//!
//! - A reduction of another administrator that nobody but the requester and
//!   the subject could consent to waits out a cooling-off (VTI-APV-019). From
//!   the moment it is raised until it lands or is cancelled, the subject is
//!   **suspended**: its entry authorizes nothing — no act, no approval, no
//!   counter-removal — while the row is kept, so a cancellation restores it
//!   exactly. It still sees the action about itself.
//! - The suspension is derived from the open action and persisted beside the
//!   entry in a crash-safe order, so a restart neither loses nor invents one.
//! - In single-administrator mode (VTI-APV-022) the requester may land a
//!   reduction **now** — or land an open cooling-off now — on a typed
//!   confirmation and a gesture bound to the immediate operation
//!   (VTI-APV-015), audited at `Critical`.
//!
//! Every request here is a signed Trust Task through the one spine REST,
//! DIDComm and TSP share.

use axum::http::StatusCode;
use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_audit::{AuditEvent, AuditSeverity};
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry};
use vtc_service::admin_actions::ActionRecord;
use vtc_service::ceremony::authority_reduced_notice::sent_for_test as notices;
use vtc_service::test_support::TestVtc;

use crate::common::second_party::{Gesturer, parked_action, show_action, step_up_request};
use crate::common::signed::{assert_conforms, error_code, post, signed};

const RP_ORIGIN: &str = "https://vtc.example.com";
const GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.2";
const REVOKE: &str = "https://trusttasks.org/spec/acl/revoke/0.2";
const ACL_SHOW: &str = "https://trusttasks.org/spec/acl/show/0.2";
const LIST: &str = "https://trusttasks.org/spec/vtc/admin/actions/list/0.3";
const SHOW_V0_2: &str = "https://trusttasks.org/spec/vtc/admin/actions/show/0.3";
const CANCEL_V0_2: &str = "https://trusttasks.org/spec/vtc/admin/actions/cancel/0.3";
const DECISION_V0_2: &str = "https://trusttasks.org/spec/task-consent/decision/0.2";

struct Fixture {
    vtc: TestVtc,
    gesturer: Gesturer,
}

async fn fixture(single_admin_mode: bool) -> Fixture {
    let vtc = TestVtc::builder()
        .with_public_url(RP_ORIGIN)
        .with_signers(true)
        .with_audit(true)
        .with_install_signer(std::sync::Arc::new(
            vtc_service::install::InstallTokenSigner::from_master_seed(&[0xAB; 64]).unwrap(),
        ))
        .build()
        .await;
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    // Host configuration, as `config.toml` would set it at start.
    vtc.state.config.write().await.acl.single_admin_mode = single_admin_mode;
    Fixture {
        vtc,
        gesturer: Gesturer::new(),
    }
}

/// An unrestricted administrator.
async fn admin(fix: &Fixture) -> Party {
    let party = Party::new();
    store_acl_entry(
        &fix.vtc.state.acl_ks,
        &VtcAclEntry {
            did: party.did.clone(),
            admin: vtc_service::acl::legacy_seed_authority::<&str>(&VtcRole::Admin, &[]),
            delegated_by: None,
            role: VtcRole::Admin,
            label: None,
            created_at: 0,
            created_by: "did:key:vtc-install".into(),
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
    party
}

/// An unrestricted administrator with a passkey to make the gesture.
async fn requester(fix: &mut Fixture) -> Party {
    let party = admin(fix).await;
    fix.gesturer.enrol(&fix.vtc, &party.did).await;
    party
}

async fn entry(fix: &Fixture, did: &str) -> Option<VtcAclEntry> {
    get_acl_entry(&fix.vtc.state.acl_ks, did).await.unwrap()
}

/// Send `doc`, answering a step-up with `by`'s passkey: the reply after.
async fn submit(fix: &mut Fixture, by: &Party, doc: &Value) -> (StatusCode, Value) {
    let (status, reply) = post(&fix.vtc, doc).await;
    if step_up_request(&reply).is_none() {
        return (status, reply);
    }
    fix.gesturer.gesture(&fix.vtc, by, &reply).await;
    post(&fix.vtc, doc).await
}

/// `a` asks to revoke `b`'s entry; it parks for its cooling-off.
async fn cool_off(fix: &mut Fixture, a: &Party, b: &Party) -> String {
    let (status, reply) = submit(
        fix,
        a,
        &signed(
            a,
            REVOKE,
            json!({ "subject": b.did , "revocation": { "kind": "entry" }}),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    assert!(
        reply["payload"]["ext"]["org.openvtc"]["coolingOffUntil"].is_string(),
        "{reply}"
    );
    parked_action(&reply).expect("parked")
}

/// `a`'s revocation of `b`, asking to land now with `confirm`.
async fn revoke_now(a: &Party, b: &Party, confirm: &str, action_id: Option<&str>) -> Value {
    let mut immediate = json!({ "confirm": confirm });
    if let Some(id) = action_id {
        immediate["actionId"] = json!(id);
    }
    signed(
        a,
        REVOKE,
        json!({ "subject": b.did, "revocation": { "kind": "entry" }, "ext": { "org.openvtc": { "immediate": immediate } } }),
    )
    .await
}

async fn record(fix: &Fixture, id: &str) -> ActionRecord {
    fix.vtc
        .state
        .admin_actions_ks
        .get(format!("action:{id}"))
        .await
        .unwrap()
        .expect("the action is stored")
}

async fn put_record(fix: &Fixture, rec: &ActionRecord) {
    fix.vtc
        .state
        .admin_actions_ks
        .insert(format!("action:{}", rec.id), rec)
        .await
        .unwrap();
}

async fn show_v0_2(fix: &Fixture, who: &Party, id: &str) -> Value {
    let (status, reply) = post(
        &fix.vtc,
        &signed(who, SHOW_V0_2, json!({ "actionId": id })).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_conforms(SHOW_V0_2, &reply);
    reply["payload"]["action"].clone()
}

async fn audit_events(fix: &Fixture) -> Vec<AuditEvent> {
    fix.vtc
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<vtc_audit::AuditEnvelope>(&v).ok())
        .map(|e| e.event)
        .collect()
}

/// Every `SingleAdminMode { event: reductionImmediate }` row.
async fn immediate_rows(fix: &Fixture) -> Vec<vtc_audit::SingleAdminModeData> {
    audit_events(fix)
        .await
        .into_iter()
        .filter_map(|e| match e {
            AuditEvent::SingleAdminMode(d) if d.event == "reductionImmediate" => {
                assert_eq!(
                    AuditEvent::SingleAdminMode(d.clone()).severity(),
                    AuditSeverity::Critical
                );
                Some(d)
            }
            _ => None,
        })
        .collect()
}

async fn unopposed_rows(fix: &Fixture) -> usize {
    audit_events(fix)
        .await
        .into_iter()
        .filter(|e| {
            matches!(e, AuditEvent::AuthorityReducedUnopposed(_))
                && e.severity() == AuditSeverity::Critical
        })
        .count()
}

/// A refusal that names the suspension and the action holding it.
fn assert_suspended_refusal(reply: &Value, action_id: &str) {
    assert_eq!(error_code(reply), Some("permissionDenied"), "{reply}");
    let text = reply.to_string();
    assert!(text.contains("suspended pending its removal"), "{reply}");
    assert!(text.contains(action_id), "names the action: {reply}");
}

// ─── suspension (§8.2) ────────────────────────────────────────────────────

/// From the moment the cooling-off is raised the subject's entry authorizes
/// nothing, every privileged verb is refused naming the action and when it
/// lands, the row is kept and shown as suspended — and the subject still
/// sees the action about itself. When it lands, the entry goes and the
/// suspension with it.
#[tokio::test]
async fn cooling_off_suspends_subject_until_it_lands() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let id = cool_off(&mut fix, &a, &b).await;

    let held = entry(&fix, &b.did).await.expect("kept until it lands");
    let s = held.suspension.clone().expect("suspended");
    assert_eq!(s.action_id, id);
    assert_eq!(s.requester, a.did);
    for c in vtc_service::acl::Capability::ALL {
        assert!(!held.can(c, None), "{c:?}");
    }
    // The row is untouched: still the administrator it was.
    assert!(held.is_administrator());
    assert!(
        held.admin
            .can(vtc_service::acl::Capability::RolesAssign, None)
    );

    // A privileged verb: refused, saying why and until when.
    let (status, reply) = post(
        &fix.vtc,
        &signed(
            &b,
            GRANT,
            crate::common::signed::grant_payload(&Party::new().did, "moderator"),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_suspended_refusal(&reply, &id);
    // Reading the ACL is privileged too.
    let (_, reply) = post(
        &fix.vtc,
        &signed(&b, ACL_SHOW, json!({ "subject": a.did })).await,
    )
    .await;
    assert_suspended_refusal(&reply, &id);

    // What it may still do: see the action about itself (VTI-APV-019).
    let (status, listed) = post(&fix.vtc, &signed(&b, LIST, json!({ "view": "all" })).await).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(
        listed["payload"]["ext"]["org.openvtc"]["coolingOffAgainstMe"][0]["actionId"],
        id.as_str()
    );
    let seen = show_v0_2(&fix, &b, &id).await;
    assert_eq!(seen["callerRole"], "subject", "{seen}");
    assert_eq!(
        seen["ext"]["org.openvtc"]["subjectSuspended"]["subject"],
        b.did.as_str(),
        "{seen}"
    );

    // Another administrator reading the ACL sees it marked.
    let (status, shown) = post(
        &fix.vtc,
        &signed(&a, ACL_SHOW, json!({ "subject": b.did })).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_conforms(ACL_SHOW, &shown);
    let marked = &shown["payload"]["entry"]["ext"]["org.openvtc"]["suspended"];
    assert_eq!(marked["actionId"], id.as_str(), "{shown}");
    assert!(marked["landsAt"].is_string(), "{shown}");

    // It lands: the entry and the suspension go together.
    let mut rec = record(&fix, &id).await;
    rec.cooling_off_until = Some(1);
    put_record(&fix, &rec).await;
    vtc_service::admin_actions::sweep_once(&fix.vtc.state)
        .await
        .unwrap();
    assert!(entry(&fix, &b.did).await.is_none(), "landed");
    assert!(
        vtc_service::acl::storage::get_suspension(&fix.vtc.state.acl_ks, &b.did)
            .await
            .unwrap()
            .is_none()
    );
}

/// Cancelling restores the subject exactly: the same row, no suspension, and
/// its authority back.
#[tokio::test]
async fn cancelled_cooling_off_restores_subject() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let before = entry(&fix, &b.did).await.unwrap();
    let id = cool_off(&mut fix, &a, &b).await;
    assert!(entry(&fix, &b.did).await.unwrap().is_suspended());

    let (status, reply) = post(
        &fix.vtc,
        &signed(&a, CANCEL_V0_2, json!({ "actionId": id })).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let after = entry(&fix, &b.did).await.unwrap();
    assert!(after.suspension.is_none(), "{after:?}");
    assert_eq!(after, before, "restored exactly");
    assert!(after.can(vtc_service::acl::Capability::RolesAssign, None));
    // And it acts again.
    let (status, reply) = post(
        &fix.vtc,
        &signed(&b, ACL_SHOW, json!({ "subject": a.did })).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

/// A suspended subject cannot act, cannot approve an action it held a slot
/// on, and cannot answer with a counter-removal — which no longer lands the
/// earlier request: the subject never gets to act at all (§8.2). Its own
/// pending request is invalidated with its authority.
#[tokio::test]
async fn suspended_subject_cannot_act_approve_or_counter_remove() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = requester(&mut fix).await;
    // Before: A asks to make D an administrator, which waits on B; B asks to
    // make E one, which waits on A.
    let d = Party::new();
    let (status, reply) = submit(
        &mut fix,
        &a,
        &signed(
            &a,
            GRANT,
            crate::common::signed::grant_payload(&d.did, "admin"),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    let waits_on_b = parked_action(&reply).unwrap();
    let (status, reply) = submit(
        &mut fix,
        &b,
        &signed(
            &b,
            GRANT,
            crate::common::signed::grant_payload(&Party::new().did, "admin"),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    let bs_own = parked_action(&reply).unwrap();

    let removal = cool_off(&mut fix, &a, &b).await;

    // B approves A's grant with the challenge its slot was issued: refused.
    let rec = record(&fix, &waits_on_b).await;
    let slot = rec.approvers.iter().find(|s| s.did == b.did).unwrap();
    let decision = json!({
        "challenge": slot.challenge,
        "payloadDigest": vti_common::task_consent::wire_digest(&rec.type_uri, &rec.payload, &slot.challenge).unwrap(),
        "decision": "approve",
        "actionId": waits_on_b,
    });
    let (status, reply) = post(&fix.vtc, &signed(&b, DECISION_V0_2, decision).await).await;
    assert!(!status.is_success(), "{reply}");
    assert!(entry(&fix, &d.did).await.is_none(), "nothing granted");
    assert_ne!(
        record(&fix, &waits_on_b).await.status,
        vtc_service::admin_actions::Status::Completed
    );

    // B answers with a counter-removal of A: refused as suspended, and A's
    // removal of B is not hurried — it still waits out its cooling-off.
    let (status, reply) = post(
        &fix.vtc,
        &signed(
            &b,
            REVOKE,
            json!({ "subject": a.did , "revocation": { "kind": "entry" }}),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_suspended_refusal(&reply, &removal);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(entry(&fix, &a.did).await.is_some());
    assert!(entry(&fix, &b.did).await.is_some(), "not hurried");
    let still = record(&fix, &removal).await;
    assert!(still.cooling_off_until.unwrap() > vti_common::auth::session::now_epoch());

    // B's own request is invalidated: its requester authorizes nothing now.
    let (_, shown) = show_action(&fix.vtc, &a, &bs_own).await;
    assert_eq!(shown["payload"]["action"]["status"], "cancelled", "{shown}");
    assert_eq!(
        shown["payload"]["action"]["closedReason"], "invalidated",
        "{shown}"
    );
}

/// The suspension is held in the store, not in memory, in an order that a
/// crash cannot turn into an open cooling-off whose subject still acts — and
/// what start runs (`reconcile_suspensions`) repairs whichever half a crash
/// left: a marker with no open action is lifted, an open action with no
/// marker suspends its subject again.
#[tokio::test]
async fn suspension_survives_restart() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let id = cool_off(&mut fix, &a, &b).await;
    let acl = &fix.vtc.state.acl_ks;

    // Persisted beside the entry: a fresh read, as after a restart, finds it.
    let marker = vtc_service::acl::storage::get_suspension(acl, &b.did)
        .await
        .unwrap()
        .expect("persisted");
    assert_eq!(marker.action_id, id);

    // A crash that lost the marker but kept the open action: start puts the
    // subject back under suspension before anything is served.
    vtc_service::acl::storage::remove_suspension(acl, &b.did)
        .await
        .unwrap();
    assert!(!entry(&fix, &b.did).await.unwrap().is_suspended());
    vtc_service::admin_actions::reconcile_suspensions(&fix.vtc.state)
        .await
        .unwrap();
    assert_eq!(
        entry(&fix, &b.did)
            .await
            .unwrap()
            .suspension
            .unwrap()
            .action_id,
        id
    );

    // A crash between writing a marker and the action that would hold it:
    // a marker with no open action is lifted.
    let c = admin(&fix).await;
    vtc_service::acl::storage::put_suspension(
        acl,
        &c.did,
        &vtc_service::acl::Suspension {
            action_id: "act-never-written".into(),
            lands_at: u64::MAX,
            requester: a.did.clone(),
        },
    )
    .await
    .unwrap();
    assert!(entry(&fix, &c.did).await.unwrap().is_suspended());
    vtc_service::admin_actions::reconcile_suspensions(&fix.vtc.state)
        .await
        .unwrap();
    assert!(!entry(&fix, &c.did).await.unwrap().is_suspended());
    assert!(
        entry(&fix, &b.did).await.unwrap().is_suspended(),
        "B's holds"
    );

    // A crash after the action closed but before its marker was lifted: the
    // marker outlives no open action.
    let mut rec = record(&fix, &id).await;
    rec.status = vtc_service::admin_actions::Status::Cancelled;
    put_record(&fix, &rec).await;
    vtc_service::admin_actions::reconcile_suspensions(&fix.vtc.state)
        .await
        .unwrap();
    assert!(!entry(&fix, &b.did).await.unwrap().is_suspended());
}

/// A suspended entry stops counting toward the attrition guard: with B
/// suspended, A is the only live holder of `vtc.roles.assign`, so ending A
/// is refused as ending the last one — before, B counted and it was not.
/// And a second cooling-off on a subject already suspended is refused rather
/// than raced.
#[tokio::test]
async fn suspension_never_leaves_no_live_unrestricted_entry() {
    use vtc_service::acl::admin_consent::{check_attrition, role_assigners};
    let mut fix = fixture(true).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let now = vti_common::auth::session::now_epoch();
    check_attrition(&fix.vtc.state, &a.did)
        .await
        .expect("two live: either may go");

    let _ = cool_off(&mut fix, &a, &b).await;
    assert_eq!(
        role_assigners(&fix.vtc.state, now).await.unwrap(),
        vec![a.did.clone()],
        "B is suspended: not counted"
    );
    // Only A is live now, and the guard refuses to end A: the suspended
    // entry does not count toward what would remain.
    let refused = check_attrition(&fix.vtc.state, &a.did).await.unwrap_err();
    assert!(
        refused.to_string().contains("last administrator"),
        "{refused}"
    );

    // One cooling-off per subject: another reduction of B waits for that one.
    let (status, reply) = submit(
        &mut fix,
        &a,
        &signed(
            &a,
            REVOKE,
            json!({ "subject": b.did, "revocation": { "kind": "entry" }, "reason": "again" }),
        )
        .await,
    )
    .await;
    assert!(!status.is_success(), "{reply}");
    assert_eq!(reply["payload"]["details"]["reason"], "conflict", "{reply}");
    assert!(reply.to_string().contains("already cooling off"), "{reply}");
}

// ─── remove now, single-administrator mode (§8.5) ──────────────────────────

/// In single-administrator mode, a removal with `ext.org.openvtc.immediate`
/// and the subject's DID typed as confirmation lands at once on a gesture
/// bound to that immediate operation: no cooling-off, no suspension window,
/// a `Critical` `reductionImmediate` row before the write, the unopposed
/// reduction at `Critical`, the subject told, and the history entry marked.
#[tokio::test]
async fn single_admin_remove_now_lands_at_once_with_bound_step_up_and_confirmation() {
    let mut fix = fixture(true).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let doc = revoke_now(&a, &b, &b.did, None).await;

    // The gesture is asked for, bound to this operation.
    let (_, first) = post(&fix.vtc, &doc).await;
    assert!(step_up_request(&first).is_some(), "{first}");
    assert!(
        entry(&fix, &b.did).await.is_some(),
        "nothing without the gesture"
    );

    let (status, reply) = submit(&mut fix, &a, &doc).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(entry(&fix, &b.did).await.is_none(), "landed at once");

    let rows = immediate_rows(&fix).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].requirement.as_deref(), Some("VTI-APV-019"));
    assert_eq!(rows[0].task.as_deref(), Some(REVOKE));
    assert!(rows[0].resource.is_none(), "landed no cooling-off");
    assert_eq!(unopposed_rows(&fix).await, 1);
    let told = notices(&b.did);
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["agreement"], "unopposed");

    // In the history, marked as landed now.
    let (_, listed) = post(
        &fix.vtc,
        &signed(&a, LIST, json!({ "view": "history" })).await,
    )
    .await;
    let landed = listed["payload"]["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["typeUri"] == REVOKE)
        .unwrap_or_else(|| panic!("in the history: {listed}"))
        .clone();
    assert_eq!(landed["status"], "completed");
    assert_eq!(
        landed["ext"]["org.openvtc"]["landedNow"]["by"],
        a.did.as_str(),
        "{landed}"
    );
}

/// Without single-administrator mode, "now" is refused before any gesture,
/// naming the cooling-off and that the mode is set on the host.
#[tokio::test]
async fn remove_now_refused_when_mode_off() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let (status, reply) = post(&fix.vtc, &revoke_now(&a, &b, &b.did, None).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert!(
        step_up_request(&reply).is_none(),
        "no gesture asked: {reply}"
    );
    let text = reply.to_string();
    assert!(text.contains("single-administrator mode"), "{reply}");
    assert!(text.contains("single_admin_mode"), "host-set: {reply}");
    assert!(text.contains("acl.removal_cooling_off"), "{reply}");
    assert!(entry(&fix, &b.did).await.is_some());
    assert!(immediate_rows(&fix).await.is_empty());
    let _ = &mut fix;
}

/// A confirmation that is neither the subject's DID nor the action's id is
/// refused before the gesture: a slip costs nothing.
#[tokio::test]
async fn remove_now_refused_on_wrong_confirmation() {
    let mut fix = fixture(true).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let other = Party::new();
    let (status, reply) = post(&fix.vtc, &revoke_now(&a, &b, &other.did, None).await).await;
    assert!(!status.is_success(), "{reply}");
    assert!(
        step_up_request(&reply).is_none(),
        "no gesture asked: {reply}"
    );
    assert!(
        reply.to_string().contains("confirmation does not match"),
        "{reply}"
    );
    assert!(entry(&fix, &b.did).await.is_some());

    // Malformed: refused, never read as the delayed removal.
    let (status, reply) = post(
        &fix.vtc,
        &signed(
            &a,
            REVOKE,
            json!({ "subject": b.did, "revocation": { "kind": "entry" }, "ext": { "org.openvtc": { "immediate": true } } }),
        )
        .await,
    )
    .await;
    assert!(!status.is_success(), "{reply}");
    assert!(parked_action(&reply).is_none(), "{reply}");
    assert!(entry(&fix, &b.did).await.is_some());
}

/// The gesture is bound to the exact operation (VTI-APV-015): one made for
/// the delayed removal is not spent on the immediate one, and one made for
/// the immediate removal is not spent on the delayed one.
#[tokio::test]
async fn remove_now_gesture_not_spendable_on_delayed_removal_and_vice_versa() {
    let mut fix = fixture(true).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;

    // A gesture for the delayed removal...
    let delayed = signed(
        &a,
        REVOKE,
        json!({ "subject": b.did, "revocation": { "kind": "entry" }, "reason": "one" }),
    )
    .await;
    let (_, asked) = post(&fix.vtc, &delayed).await;
    fix.gesturer.gesture(&fix.vtc, &a, &asked).await;
    // ...does not admit the immediate one.
    let immediate = signed(
        &a,
        REVOKE,
        json!({ "subject": b.did, "revocation": { "kind": "entry" }, "reason": "one",
                "ext": { "org.openvtc": { "immediate": { "confirm": b.did } } } }),
    )
    .await;
    let (_, reply) = post(&fix.vtc, &immediate).await;
    assert!(step_up_request(&reply).is_some(), "asked again: {reply}");
    assert!(entry(&fix, &b.did).await.is_some());

    // A gesture for the immediate removal...
    let immediate = signed(
        &a,
        REVOKE,
        json!({ "subject": b.did, "revocation": { "kind": "entry" }, "reason": "two",
                "ext": { "org.openvtc": { "immediate": { "confirm": b.did } } } }),
    )
    .await;
    let (_, asked) = post(&fix.vtc, &immediate).await;
    fix.gesturer.gesture(&fix.vtc, &a, &asked).await;
    // ...does not admit the delayed one: it asks again rather than parking.
    let delayed = signed(
        &a,
        REVOKE,
        json!({ "subject": b.did, "revocation": { "kind": "entry" }, "reason": "two" }),
    )
    .await;
    let (_, reply) = post(&fix.vtc, &delayed).await;
    assert!(step_up_request(&reply).is_some(), "asked again: {reply}");
    assert!(parked_action(&reply).is_none(), "{reply}");
    assert!(entry(&fix, &b.did).await.is_some());
    assert!(!entry(&fix, &b.did).await.unwrap().is_suspended());
}

/// "Land now" on an open cooling-off: the same operation, sent again with
/// `immediate` naming the action and its id typed as confirmation, lands it
/// now — the action closes `landedAfterCoolingOff`, marked landed now, and
/// the subject's suspension ends with its entry. A different operation
/// cannot borrow the action's id.
#[tokio::test]
async fn land_now_on_open_cooling_off() {
    let mut fix = fixture(true).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let id = cool_off(&mut fix, &a, &b).await;
    assert!(entry(&fix, &b.did).await.unwrap().is_suspended());

    // Not the operation that is cooling off.
    let (status, reply) = post(
        &fix.vtc,
        &signed(
            &a,
            REVOKE,
            json!({ "subject": b.did, "revocation": { "kind": "entry" }, "reason": "different",
                    "ext": { "org.openvtc": { "immediate": { "confirm": id, "actionId": id } } } }),
        )
        .await,
    )
    .await;
    assert!(!status.is_success(), "{reply}");
    assert!(step_up_request(&reply).is_none(), "{reply}");
    assert!(reply.to_string().contains("different operation"), "{reply}");

    let (status, reply) = submit(&mut fix, &a, &revoke_now(&a, &b, &id, Some(&id)).await).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(entry(&fix, &b.did).await.is_none(), "landed now");
    assert!(
        vtc_service::acl::storage::get_suspension(&fix.vtc.state.acl_ks, &b.did)
            .await
            .unwrap()
            .is_none()
    );
    let done = show_v0_2(&fix, &a, &id).await;
    assert_eq!(done["status"], "completed", "{done}");
    assert_eq!(done["closedReason"], "landedAfterCoolingOff", "{done}");
    assert_eq!(
        done["ext"]["org.openvtc"]["landedNow"]["by"],
        a.did.as_str()
    );
    let rows = immediate_rows(&fix).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].resource.as_deref(), Some(id.as_str()), "names it");
    assert_eq!(unopposed_rows(&fix).await, 1);
}

// ─── the git projection during a cooling-off (§8.2) ───────────────────────

const GIT_BIND: &str = "https://trusttasks.org/spec/git-ns/namespace/bind/0.2";
const GIT_GRANT: &str = "https://trusttasks.org/spec/git-ns/right/grant/0.5";
const ADMIN_REMOVE: &str = "https://trusttasks.org/spec/vtc/members/admin-remove/0.1";

/// A removal policy that allows every removal, tombstoning the member.
async fn allow_every_removal(fix: &Fixture) {
    use vtc_service::policy::{Policy, PolicyPurpose, set_active_policy_id, store_policy};
    let src = "package vtc.removal\nimport rego.v1\n\
               default decision := {\"effect\": \"allow\", \"with\": {\"disposition\": \"tombstone\"}}\n";
    let id = uuid::Uuid::new_v4();
    let sha: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(src.as_bytes()).into()
    };
    store_policy(
        &fix.vtc.state.policies_ks,
        &Policy {
            id,
            purpose: PolicyPurpose::Removal,
            rego_source: src.into(),
            sha256: sha,
            activated_at: Some(SystemTime::now()),
            author_did: "did:key:test".into(),
            created_at: SystemTime::now(),
            version: 99,
            name: None,
            description: None,
        },
    )
    .await
    .unwrap();
    set_active_policy_id(
        &fix.vtc.state.active_policies_ks,
        PolicyPurpose::Removal,
        id,
    )
    .await
    .unwrap();
}

/// `a` asks to remove member-administrator `b` from the community; it parks
/// for its cooling-off.
async fn cool_off_member(fix: &mut Fixture, a: &Party, b: &Party) -> String {
    allow_every_removal(fix).await;
    let (status, reply) = submit(
        fix,
        a,
        &signed(a, ADMIN_REMOVE, json!({ "did": b.did })).await,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    parked_action(&reply).expect("parked")
}

/// `a` binds `github.com/acme` (manual mode) and grants `b`
/// `git.commit.sign` on it; one projection pass publishes it. Returns the
/// published record's key.
async fn git_right_for(
    fix: &Fixture,
    a: &Party,
    b: &Party,
    registry: &vtc_service::registry::MockRegistryClient,
) -> String {
    vtc_service::members::store_member(
        &fix.vtc.state.members_ks,
        &vtc_service::members::Member::fresh(&b.did),
    )
    .await
    .unwrap();
    let (status, reply) = post(
        &fix.vtc,
        &signed(
            a,
            GIT_BIND,
            json!({ "forge": "github.com", "owner": "acme", "mode": "manual" }),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, reply) = post(
        &fix.vtc,
        &signed(
            a,
            GIT_GRANT,
            json!({ "subject": b.did, "right": "git.commit.sign", "resource": "github.com/acme" }),
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    project(fix, registry).await;
    let key =
        vtc_service::git_ns::projection::tuple_key(&b.did, "git.commit.sign", "github.com/acme");
    assert!(registry.trust_records().await.contains_key(&key));
    key
}

/// One projection pass against `registry`.
async fn project(
    fix: &Fixture,
    registry: &vtc_service::registry::MockRegistryClient,
) -> vtc_service::git_ns::projection::PassReport {
    vtc_service::git_ns::projection::reconcile(
        &fix.vtc.state,
        registry,
        vtc_service::test_support::TEST_VTC_DID,
        &mut vtc_service::git_ns::projection::Backoff::default(),
    )
    .await
    .unwrap()
}

/// While the cooling-off is open the subject's commit right is not published
/// — the community's commit check stops passing its commits — and the right
/// stays recorded; cancelling publishes it again.
#[tokio::test]
async fn cooling_off_withdraws_the_subjects_git_projection_and_cancel_restores_it() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let registry = vtc_service::registry::MockRegistryClient::new();
    let key = git_right_for(&fix, &a, &b, &registry).await;
    let grants = entry(&fix, &b.did).await.unwrap().resource_grants;

    let id = cool_off_member(&mut fix, &a, &b).await;
    project(&fix, &registry).await;
    assert!(
        !registry.trust_records().await.contains_key(&key),
        "withdrawn"
    );
    assert_eq!(
        entry(&fix, &b.did).await.unwrap().resource_grants,
        grants,
        "the right stays recorded"
    );

    let (status, reply) = post(
        &fix.vtc,
        &signed(&a, CANCEL_V0_2, json!({ "actionId": id })).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let report = project(&fix, &registry).await;
    assert_eq!(report.put, 1, "{report:?}");
    assert!(
        registry.trust_records().await.contains_key(&key),
        "republished"
    );
}

/// When the removal lands the right goes with the entry — and the
/// projection, which already withdrew it, deletes nothing a second time.
#[tokio::test]
async fn landed_cooling_off_leaves_nothing_to_withdraw_twice() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let registry = vtc_service::registry::MockRegistryClient::new();
    let key = git_right_for(&fix, &a, &b, &registry).await;

    let id = cool_off_member(&mut fix, &a, &b).await;
    let withdrawn = project(&fix, &registry).await;
    assert_eq!(withdrawn.deleted, 1, "{withdrawn:?}");

    let mut rec = record(&fix, &id).await;
    rec.cooling_off_until = Some(1);
    put_record(&fix, &rec).await;
    vtc_service::admin_actions::sweep_once(&fix.vtc.state)
        .await
        .unwrap();
    assert!(entry(&fix, &b.did).await.is_none(), "landed");
    let after = project(&fix, &registry).await;
    assert_eq!(
        (after.put, after.deleted, after.failed),
        (0, 0, 0),
        "{after:?}"
    );
    assert!(!registry.trust_records().await.contains_key(&key));
}

/// A suspended subject is no active member, so a cooling-off that suspends them records,
/// as it is raised, the removal they are owed from each room the community owns
/// (`vtc/rooms/community/members/add` item 6; `rooms::departures` drives it).
#[tokio::test]
async fn a_suspension_records_the_removals_owed_from_community_rooms() {
    use vtc_service::rooms::community::{DepartureCause, MemberRecord};
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let room = "did:example:board-room";
    fix.vtc
        .state
        .community_rooms
        .put_member(&MemberRecord {
            room_id: room.into(),
            member: b.did.clone(),
            actions: vec!["read".into()],
            valid_until: "2099-01-01T00:00:00Z".into(),
            state: MemberRecord::ADMITTED.into(),
            offered_at: "2026-01-01T00:00:00Z".into(),
            admitted_at: Some("2026-01-01T00:00:00Z".into()),
            removed_at: None,
            suspended_at: None,
            credentials: None,
            welcome: None,
            admitted_epoch: Some(2),
            renewal: None,
            sources: Vec::new(),
        })
        .await
        .unwrap();
    cool_off(&mut fix, &a, &b).await;
    let owed = fix
        .vtc
        .state
        .community_rooms
        .pending_removals()
        .await
        .unwrap();
    assert_eq!(owed.len(), 1, "{owed:?}");
    assert_eq!(owed[0].room_id, room);
    assert_eq!(owed[0].member, b.did);
    assert_eq!(owed[0].cause, DepartureCause::Suspended);
}

// ─── moving an entry to a new key (§8.2, VTI-CLT-029) ─────────────────────

const SWAP_KEY: &str = "https://trusttasks.org/spec/acl/swap-key/0.1";
const ROTATE_CHALLENGE: &str = "https://trusttasks.org/spec/vtc/members/rotate-challenge/0.1";
const ROTATE: &str = "https://trusttasks.org/spec/vtc/members/rotate/0.1";

fn signing_key(p: &Party) -> ed25519_dalek::SigningKey {
    let (_, bytes) = multibase::decode(&p.secret_multibase).unwrap();
    ed25519_dalek::SigningKey::from_bytes(&bytes[..32].try_into().unwrap())
}

/// `from` moves its own entry to `to` with `acl/swap-key`: the reply.
async fn swap_key(fix: &Fixture, from: &Party, to: &Party) -> Value {
    let proof = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
        &signing_key(to),
        &to.did,
        vtc_service::test_support::TEST_VTC_DID,
        vtc_service::auth::session::now_epoch(),
        300,
        None,
    );
    let body = json!({ "currentSubject": from.did, "newSubject": to.did, "linkProof": proof });
    post(&fix.vtc, &signed(from, SWAP_KEY, body).await).await.1
}

/// `from` moves its own entry to `to` with `vtc/members/rotate`: the reply.
/// This fixture issues no credentials, so what a rotation did is read from the
/// stored entries, never from the reply alone.
async fn rotate(fix: &Fixture, from: &Party, to: &Party) -> Value {
    use ed25519_dalek::Signer as _;
    let (status, reply) = post(&fix.vtc, &signed(from, ROTATE_CHALLENGE, json!({})).await).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let id = reply["payload"]["rotationId"].as_str().unwrap();
    let expires_at = vtc_service::clock::unix_secs(
        affinidi_time::parse_rfc3339(reply["payload"]["expiresAt"].as_str().unwrap()).unwrap(),
    );
    let mut payload = b"vtc-did-rotation/v1\0".to_vec();
    payload.extend_from_slice(
        format!(
            r#"{{"rotationId":"{id}","oldDid":"{}","newDid":"{}","expiresAt":{expires_at}}}"#,
            from.did, to.did
        )
        .as_bytes(),
    );
    let sig = |p: &Party| hex::encode(signing_key(p).sign(&payload).to_bytes());
    let body = json!({
        "rotationId": id,
        "oldDid": from.did,
        "newDid": to.did,
        "oldSignature": sig(from),
        "newSignature": sig(to),
    });
    post(&fix.vtc, &signed(from, ROTATE, body).await).await.1
}

/// `requester` withdraws its action `id`.
async fn cancel(fix: &Fixture, requester: &Party, id: &str) {
    let doc = signed(requester, CANCEL_V0_2, json!({ "actionId": id })).await;
    let (status, reply) = post(&fix.vtc, &doc).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

/// A suspended entry keeps its DID: neither `acl/swap-key` nor
/// `vtc/members/rotate` moves it, and the reduction lands on it.
#[tokio::test]
async fn a_suspended_entry_does_not_move_to_a_new_key() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let id = cool_off(&mut fix, &a, &b).await;
    let new = Party::new();

    assert_suspended_refusal(&swap_key(&fix, &b, &new).await, &id);
    assert!(entry(&fix, &new.did).await.is_none());
    assert_suspended_refusal(&rotate(&fix, &b, &new).await, &id);
    assert!(entry(&fix, &new.did).await.is_none());
    assert!(entry(&fix, &b.did).await.unwrap().is_suspended());

    // Its cooling-off ends: the removal lands on the entry it names.
    let mut rec = record(&fix, &id).await;
    rec.cooling_off_until = Some(1);
    put_record(&fix, &rec).await;
    vtc_service::admin_actions::sweep_once(&fix.vtc.state)
        .await
        .unwrap();
    assert_eq!(
        record(&fix, &id).await.status,
        vtc_service::admin_actions::Status::Completed
    );
    assert!(entry(&fix, &b.did).await.is_none(), "the removal landed");
    assert!(entry(&fix, &new.did).await.is_none());
}

/// Once the reduction is cancelled the entry moves again, by either task.
#[tokio::test]
async fn an_entry_moves_again_once_its_reduction_is_cancelled() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let id = cool_off(&mut fix, &a, &b).await;
    cancel(&fix, &a, &id).await;

    let (second, third) = (Party::new(), Party::new());
    let reply = swap_key(&fix, &b, &second).await;
    assert!(entry(&fix, &b.did).await.is_none(), "{reply}");
    assert!(entry(&fix, &second.did).await.unwrap().is_administrator());
    let reply = rotate(&fix, &second, &third).await;
    assert!(entry(&fix, &second.did).await.is_none(), "{reply}");
    assert!(entry(&fix, &third.did).await.unwrap().is_administrator());
}

/// A reduction waiting for another administrator's consent suspends nobody, but
/// it names its subject: the entry keeps its DID until it is decided, and the
/// refusal does not name an action its subject may not see.
#[tokio::test]
async fn an_entry_with_an_undecided_reduction_does_not_move() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let _c = admin(&fix).await;
    let revoke = signed(
        &a,
        REVOKE,
        json!({ "subject": b.did, "revocation": { "kind": "entry" } }),
    )
    .await;
    let (status, reply) = submit(&mut fix, &a, &revoke).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{reply}");
    let id = parked_action(&reply).expect("parked for consent");
    assert!(!entry(&fix, &b.did).await.unwrap().is_suspended());

    let new = Party::new();
    for reply in [swap_key(&fix, &b, &new).await, rotate(&fix, &b, &new).await] {
        let text = reply.to_string();
        assert!(text.contains("waiting for a decision"), "{reply}");
        assert!(!text.contains(&id), "{reply}");
        assert!(entry(&fix, &new.did).await.is_none());
    }
    assert_eq!(
        record(&fix, &id).await.status,
        vtc_service::admin_actions::Status::Open,
        "the reduction still waits for its decision"
    );

    cancel(&fix, &a, &id).await;
    let reply = swap_key(&fix, &b, &new).await;
    assert!(entry(&fix, &b.did).await.is_none(), "{reply}");
    assert!(entry(&fix, &new.did).await.is_some());
}

/// A move refused after its first checks leaves the member's election tickets
/// where they are: none is copied to the DID the entry did not move to.
#[tokio::test]
async fn a_move_refused_late_copies_no_ticket() {
    use vtc_service::elections::store::{TicketIssued, put_ticket, tickets};
    for by_swap in [true, false] {
        let fix = fixture(false).await;
        let a = admin(&fix).await;
        let b = admin(&fix).await;
        let new = Party::new();
        let elections = &fix.vtc.state.elections;
        let ticket = TicketIssued {
            election_id: "vote-1".into(),
            signer: b.did.clone(),
            issued_at: SystemTime::now(),
            doc_id: "urn:uuid:1".into(),
            doc_digest: "z1".into(),
            pre_credential: None,
        };
        assert!(put_ticket(elections.ks(), &ticket).await.unwrap());
        let held = elections
            .carry_tickets("did:key:zNobody", "did:key:zNobodyElse")
            .await
            .unwrap();
        let mut moving = Box::pin(async {
            if by_swap {
                swap_key(&fix, &b, &new).await
            } else {
                rotate(&fix, &b, &new).await
            }
        });
        let early = tokio::time::timeout(std::time::Duration::from_secs(2), &mut moving).await;
        assert!(early.is_err(), "the move waits for the lock: {early:?}");
        // Suspended after the move's first checks.
        vtc_service::acl::storage::put_suspension(
            &fix.vtc.state.acl_ks,
            &b.did,
            &vtc_service::acl::Suspension {
                action_id: "act-late".into(),
                lands_at: u64::MAX,
                requester: a.did.clone(),
            },
        )
        .await
        .unwrap();
        drop(held);
        assert_suspended_refusal(&moving.await, "act-late");
        assert!(entry(&fix, &new.did).await.is_none());
        let kept = tickets(elections.ks(), "vote-1").await.unwrap();
        assert_eq!(kept.len(), 1, "no copy");
        assert_eq!(kept[0].signer, b.did);
    }
}

/// An entry suspended by its writer's departure (VTI-ACL-075) keeps its DID as
/// well. The refusal comes before anything is written: no rotation is audited
/// and no ticket is copied.
#[tokio::test]
async fn an_entry_suspended_by_a_departure_does_not_move() {
    use vtc_service::acl::lineage::{DepartureSuspension, SuspensionCause};
    use vtc_service::elections::store::{TicketIssued, put_ticket, tickets};
    let fix = fixture(false).await;
    let _a = admin(&fix).await;
    let b = Party::new();
    let mut held = VtcAclEntry::new(
        &b.did,
        VtcRole::Admin,
        vtc_service::acl::AdminAuthority::community_admin(),
        "did:key:zDeparted",
    );
    held.lineage.suspension = Some(DepartureSuspension {
        departed: "did:key:zDeparted".into(),
        departed_entry: None,
        cause: SuspensionCause::Revoked,
        suspended_at: 1,
        withdraw_after: 4_102_444_800,
    });
    store_acl_entry(&fix.vtc.state.acl_ks, &held).await.unwrap();
    let elections = &fix.vtc.state.elections;
    let ticket = TicketIssued {
        election_id: "vote-1".into(),
        signer: b.did.clone(),
        issued_at: SystemTime::now(),
        doc_id: "urn:uuid:1".into(),
        doc_digest: "z1".into(),
        pre_credential: None,
    };
    assert!(put_ticket(elections.ks(), &ticket).await.unwrap());

    let new = Party::new();
    for reply in [swap_key(&fix, &b, &new).await, rotate(&fix, &b, &new).await] {
        assert_eq!(error_code(&reply), Some("permissionDenied"), "{reply}");
        assert!(reply.to_string().contains("VTI-ACL-075"), "{reply}");
    }
    assert!(entry(&fix, &new.did).await.is_none());
    let kept = entry(&fix, &b.did).await.unwrap();
    assert!(kept.lineage.suspension.is_some());
    assert!(
        !audit_events(&fix)
            .await
            .iter()
            .any(|e| matches!(e, AuditEvent::AclKeyRotated(_) | AuditEvent::DidRotated(_))),
        "no rotation is audited"
    );
    assert_eq!(
        tickets(elections.ks(), "vote-1").await.unwrap().len(),
        1,
        "no copy"
    );
}

/// What moves is the entry as it stands when it moves: one reduced while the
/// move was under way arrives reduced.
///
/// The move waits here for the elections' ticket lock, which it takes after its
/// first checks and after the new DID was looked up.
#[tokio::test]
async fn an_entry_reduced_during_the_move_arrives_reduced() {
    for by_swap in [true, false] {
        let fix = fixture(false).await;
        let _a = admin(&fix).await;
        let b = admin(&fix).await;
        let new = Party::new();
        let held = fix
            .vtc
            .state
            .elections
            .carry_tickets("did:key:zNobody", "did:key:zNobodyElse")
            .await
            .unwrap();
        let mut moving = Box::pin(async {
            if by_swap {
                swap_key(&fix, &b, &new).await
            } else {
                rotate(&fix, &b, &new).await
            }
        });
        let early = tokio::time::timeout(std::time::Duration::from_secs(2), &mut moving).await;
        assert!(early.is_err(), "the move waits for the lock: {early:?}");
        let mut reduced = entry(&fix, &b.did).await.unwrap();
        reduced.role = VtcRole::Member;
        reduced.admin = VtcRole::Member.implied_authority();
        store_acl_entry(&fix.vtc.state.acl_ks, &reduced)
            .await
            .unwrap();
        drop(held);
        let reply = moving.await;
        assert!(entry(&fix, &b.did).await.is_none(), "{reply}");
        let after = entry(&fix, &new.did).await.unwrap();
        assert!(!after.is_administrator(), "it arrives as it was reduced");
        assert_eq!(after.role, VtcRole::Member);
    }
}

// ─── how often an entry moves, and requests that name a DID it had ────────

/// When `did`'s entry last moved, newest first.
async fn moved_at(fix: &Fixture, did: &str) -> Option<Vec<u64>> {
    fix.vtc
        .state
        .acl_ks
        .get(format!("moved-at:{did}"))
        .await
        .unwrap()
}

/// An entry moves twice in ten minutes, by either task, and again once ten
/// minutes have passed since the first of the two.
#[tokio::test]
async fn an_entry_moves_at_most_twice_in_ten_minutes() {
    let fix = fixture(false).await;
    let b = admin(&fix).await;
    let (second, third) = (Party::new(), Party::new());
    assert_eq!(moved_at(&fix, &b.did).await, None);
    swap_key(&fix, &b, &second).await;
    rotate(&fix, &second, &third).await;
    let moved = entry(&fix, &third.did).await.expect("moved twice");
    let times = moved_at(&fix, &third.did)
        .await
        .expect("the times go along");
    assert_eq!(times.len(), 2);
    assert_eq!(moved_at(&fix, &b.did).await, None);
    assert_eq!(moved_at(&fix, &second.did).await, None);

    let fourth = Party::new();
    let free = vta_sdk::protocols::auth::epoch_to_rfc3339(times[1] + 600);
    for reply in [
        swap_key(&fix, &third, &fourth).await,
        rotate(&fix, &third, &fourth).await,
    ] {
        assert!(
            reply
                .to_string()
                .contains(&format!("it can move again from {free}")),
            "{reply}"
        );
        assert!(entry(&fix, &fourth.did).await.is_none());
    }
    // The move itself holds the rule too, whoever calls it.
    let mut successor = moved.clone();
    successor.did = fourth.did.clone();
    vtc_service::acl::move_acl_entry(&fix.vtc.state.acl_ks, &third.did, None, &successor)
        .await
        .expect_err("not a third time");
    assert_eq!(moved_at(&fix, &third.did).await, Some(times.clone()));

    // Ten minutes after the first of the two.
    fix.vtc
        .state
        .acl_ks
        .insert(
            format!("moved-at:{}", third.did),
            &vec![times[0], times[0] - 600],
        )
        .await
        .unwrap();
    let reply = swap_key(&fix, &third, &fourth).await;
    assert!(entry(&fix, &fourth.did).await.is_some(), "{reply}");
    let fifth = Party::new();
    swap_key(&fix, &fourth, &fifth).await;
    assert!(entry(&fix, &fifth.did).await.is_none());
}

/// A removal or a change that names a DID the entry had before is refused with
/// the DID it has now, for a caller who may read the entry, and changes nothing.
#[tokio::test]
async fn a_request_for_an_earlier_did_is_told_the_current_one() {
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let (second, third) = (Party::new(), Party::new());
    // Asked for while the entry still had its first DID.
    let revoke = signed(
        &a,
        REVOKE,
        json!({ "subject": b.did, "revocation": { "kind": "entry" } }),
    )
    .await;
    let (_, asked) = post(&fix.vtc, &revoke).await;
    assert!(step_up_request(&asked).is_some(), "{asked}");
    swap_key(&fix, &b, &second).await;
    swap_key(&fix, &second, &third).await;
    let before = entry(&fix, &third.did).await.expect("moved twice");
    fix.gesturer.gesture(&fix.vtc, &a, &asked).await;

    let named = format!("is now {}", third.did);
    let (_, reply) = post(&fix.vtc, &revoke).await;
    assert_eq!(
        error_code(&reply),
        Some("acl/revoke:subjectNotPresent"),
        "{reply}"
    );
    assert!(reply.to_string().contains(&named), "{reply}");

    let requests = [
        ("acl/update/0.2", json!({ "subject": b.did, "label": "x" })),
        (
            "acl/change-role/0.2",
            json!({ "subject": b.did, "fromRole": "community-admin", "toRole": "moderator" }),
        ),
        (
            "acl/revoke/0.2",
            json!({ "subject": second.did, "revocation": { "kind": "act", "act": { "scope": "none" } } }),
        ),
        (
            "vtc/members/role/set/0.1",
            json!({ "subject": b.did, "fromRole": "member", "toRole": "issuer" }),
        ),
        ("vtc/members/admin-remove/0.1", json!({ "did": b.did })),
        ("vtc/members/purge/0.1", json!({ "did": second.did })),
    ];
    for (task, body) in &requests {
        let uri = format!("https://trusttasks.org/spec/{task}");
        let (_, reply) = post(&fix.vtc, &signed(&a, &uri, body.clone()).await).await;
        assert!(reply.to_string().contains(&named), "{task}: {reply}");
        // Someone who may not read the entry is not told its DID.
        let (_, reply) = post(&fix.vtc, &signed(&Party::new(), &uri, body.clone()).await).await;
        assert!(!reply.to_string().contains(&third.did), "{task}: {reply}");
    }
    assert_eq!(entry(&fix, &third.did).await, Some(before));

    // No other entry takes an earlier DID, granted or moved, while this one is
    // there.
    let ks = &fix.vtc.state.acl_ks;
    let mut own = entry(&fix, &a.did).await.unwrap();
    own.did = second.did.clone();
    let refused = store_acl_entry(ks, &own).await.unwrap_err().to_string();
    assert!(refused.contains("can hold no other entry"), "{refused}");
    let other = admin(&fix).await;
    let recorded = audit_events(&fix).await.len();
    swap_key(&fix, &other, &second).await;
    assert!(entry(&fix, &other.did).await.is_some());
    assert!(entry(&fix, &second.did).await.is_none());
    assert_eq!(audit_events(&fix).await.len(), recorded);

    // Nothing about the moves outlives the entries.
    vtc_service::acl::delete_acl_entry(ks, &third.did)
        .await
        .unwrap();
    assert!(ks.prefix_iter_raw("moved-").await.unwrap().is_empty());
    store_acl_entry(ks, &own).await.unwrap();
}

/// An entry goes back to a DID it had, and that is a move like any other.
#[tokio::test]
async fn an_entry_moves_back_and_that_counts() {
    let fix = fixture(false).await;
    let b = admin(&fix).await;
    let second = Party::new();
    swap_key(&fix, &b, &second).await;
    let reply = swap_key(&fix, &second, &b).await;
    assert!(entry(&fix, &b.did).await.is_some(), "{reply}");
    swap_key(&fix, &b, &second).await;
    assert!(entry(&fix, &second.did).await.is_none());
}

/// A backup carries what is kept about the moves; one taken before any was kept
/// restores entries that have never moved.
#[tokio::test]
async fn a_restored_entry_keeps_the_times_it_moved() {
    use vtc_service::backup::{export_backup, import_backup};
    const PW: &str = "backup-test-password";
    let fix = fixture(false).await;
    let state = &fix.vtc.state;
    let dir = fix.vtc.data_dir();
    state.config.write().await.config_path = dir.join("config.toml");
    let secrets = vtc_service::keys::seed_store::PlaintextSecretStore::new(dir);
    vtc_service::keys::seed_store::SecretStore::set(&secrets, b"bundle")
        .await
        .unwrap();
    let b = admin(&fix).await;
    let (second, third, fourth) = (Party::new(), Party::new(), Party::new());
    let before = export_backup(state, &secrets, PW, false).await.unwrap();
    swap_key(&fix, &b, &second).await;
    swap_key(&fix, &second, &third).await;
    let after = export_backup(state, &secrets, PW, false).await.unwrap();

    import_backup(state, &secrets, &before, PW, true)
        .await
        .unwrap();
    assert!(entry(&fix, &b.did).await.is_some());
    assert_eq!(moved_at(&fix, &b.did).await, None);
    let reply = swap_key(&fix, &b, &fourth).await;
    assert!(entry(&fix, &fourth.did).await.is_some(), "{reply}");

    import_backup(state, &secrets, &after, PW, true)
        .await
        .unwrap();
    assert_eq!(moved_at(&fix, &third.did).await.map(|t| t.len()), Some(2));
    let reply = swap_key(&fix, &third, &Party::new()).await;
    assert!(reply.to_string().contains("can move again from"), "{reply}");
    assert!(entry(&fix, &third.did).await.is_some());
}

/// A restore leaves this node's suspensions in place from beginning to end, and
/// takes none from the backup: they belong to the action list, which no backup
/// carries.
#[tokio::test]
async fn a_restore_keeps_this_nodes_suspensions_and_no_others() {
    use vtc_service::backup::{export_backup, import_backup};
    const PW: &str = "backup-test-password";
    let mut fix = fixture(false).await;
    let a = requester(&mut fix).await;
    let b = admin(&fix).await;
    let dir = fix.vtc.data_dir().to_path_buf();
    fix.vtc.state.config.write().await.config_path = dir.join("config.toml");
    let secrets = vtc_service::keys::seed_store::PlaintextSecretStore::new(&dir);
    vtc_service::keys::seed_store::SecretStore::set(&secrets, b"bundle")
        .await
        .unwrap();
    // The backup holds a suspension of `a` that this node's action list does not.
    let foreign = vtc_service::acl::Suspension {
        action_id: "elsewhere".into(),
        lands_at: u64::MAX,
        requester: "did:key:zElsewhere".into(),
    };
    let marker = format!("suspended:{}", a.did);
    let ks = fix.vtc.state.acl_ks.clone();
    ks.insert(marker.clone(), &foreign).await.unwrap();
    let backup = export_backup(&fix.vtc.state, &secrets, PW, false)
        .await
        .unwrap();
    ks.remove(marker).await.unwrap();
    cool_off(&mut fix, &a, &b).await;

    import_backup(&fix.vtc.state, &secrets, &backup, PW, true)
        .await
        .unwrap();
    assert!(entry(&fix, &b.did).await.unwrap().is_suspended());
    assert!(!entry(&fix, &a.did).await.unwrap().is_suspended());
}
