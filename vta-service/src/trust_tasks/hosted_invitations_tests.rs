//! Invitations to, and registrations for, events hosted by a person through their own handlers
//! (VTI-PEV-010 – 031): contacts only, recorded before sending, the notification's revisions,
//! invitees by invitation alone, capacity and the waitlist, the roster and access details.

use super::*;
use crate::operations::persona::test_fixture as personas;
use crate::test_support::admin_claims_for_context;
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_tasks as uris;

const CTX: &str = "friends";
const OTHER: &str = "work";
const GRACE: &str = "did:key:z6MkGraceHopperPairwiseGraceHopperPairwise00";
const ALAN: &str = "did:key:z6MkAlanTuringPairwiseAlanTuringPairwise0000";
const ADA: &str = "did:key:z6MkAdaLovelacePairwiseAdaLovelacePairwise00";
const STRANGER: &str = "did:key:z6MkStrangerStrangerStrangerStranger00000000";

struct Fixture {
    state: AppState,
    _dir: tempfile::TempDir,
    host: String,
    auth: AuthClaims,
}

async fn fixture() -> Fixture {
    let (state, dir) = crate::test_support::build_signing_test_app_state().await;
    for (id, name) in [(CTX, "Friends"), (OTHER, "Work")] {
        crate::contexts::create_context(&state.contexts_ks, id, name)
            .await
            .expect("create context");
    }
    let host = personas::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.key_engine,
        &state.audit_sink,
        CTX,
        "dinner-host",
    )
    .await
    .did;
    // The host's contacts (VTI-PEV-010).
    let store =
        vta_persona::PersonaStore::new(state.persona_ks.clone(), state.persona_correlation_key);
    for who in [GRACE, ALAN, ADA] {
        store
            .file_contact(
                CTX,
                who,
                &host,
                vta_persona::contact::ContactDocument {
                    publisher: Some(who.to_string()),
                    card_version: None,
                    claims: Vec::new(),
                },
                Vec::new(),
                None,
            )
            .await
            .expect("file contact");
    }
    Fixture {
        state,
        _dir: dir,
        host,
        auth: admin_claims_for_context(CTX),
    }
}

fn task(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().unwrap();
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("JSON")
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b = body(out);
    assert!(out.status.is_success(), "expected success, got {b:#}");
    b["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)["payload"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn start_in(days: i64) -> String {
    crate::clock::utc_layout(crate::clock::in_days(days), "%Y-%m-%dT19:00:00")
}

/// A published event, with `registration` settings, `roster`, and the access details.
async fn published(f: &Fixture, registration: Value, roster: &str) -> String {
    let out = crate::trust_tasks::hosted_events::handle_create(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_CREATE_0_1,
            json!({
                "contextId": CTX,
                "host": f.host,
                "title": "Friday dinner",
                "when": { "start": start_in(3), "timeZone": "Europe/London", "duration": "PT3H" },
                "registration": registration,
                "roster": roster,
                "access": { "notes": "Ring the top bell." },
            }),
        ),
    )
    .await;
    let id = ok(&out)["event"]["eventId"].as_str().unwrap().to_string();
    ok(&crate::trust_tasks::hosted_events::handle_publish(
        &f.state,
        &f.auth,
        task(uris::TASK_VTA_EVENTS_PUBLISH_0_1, json!({ "eventId": id })),
    )
    .await);
    id
}

async fn invite(f: &Fixture, id: &str, who: &[&str]) -> TrustTaskOutcome {
    handle_invitations_send(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_INVITATIONS_SEND_0_1,
            json!({ "eventId": id, "invitees": who }),
        ),
    )
    .await
}

fn call<'a>(f: &'a Fixture, sender: &'a str) -> InviteeCall<'a> {
    InviteeCall {
        context_id: CTX,
        host: &f.host,
        sender,
    }
}

async fn register(f: &Fixture, who: &str, payload: Value) -> TrustTaskOutcome {
    handle_invitee_register(
        &f.state,
        &call(f, who),
        task(uris::TASK_VTA_EVENTS_INVITEE_REGISTER_0_1, payload),
    )
    .await
}

async fn show(f: &Fixture, who: &str, id: &str) -> TrustTaskOutcome {
    handle_invitee_show(
        &f.state,
        &call(f, who),
        task(
            uris::TASK_VTA_EVENTS_INVITEE_SHOW_0_1,
            json!({ "eventId": id }),
        ),
    )
    .await
}

async fn withdraw(f: &Fixture, who: &str, id: &str) -> TrustTaskOutcome {
    handle_invitee_withdraw(
        &f.state,
        &call(f, who),
        task(
            uris::TASK_VTA_EVENTS_INVITEE_WITHDRAW_0_1,
            json!({ "eventId": id }),
        ),
    )
    .await
}

async fn access(f: &Fixture, who: &str, id: &str) -> TrustTaskOutcome {
    handle_invitee_access_show(
        &f.state,
        &call(f, who),
        task(
            uris::TASK_VTA_EVENTS_INVITEE_ACCESS_SHOW_0_1,
            json!({ "eventId": id }),
        ),
    )
    .await
}

async fn decide(f: &Fixture, id: &str, reg: &str, decision: &str) -> TrustTaskOutcome {
    handle_registrations_decide(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_REGISTRATIONS_DECIDE_0_1,
            json!({ "eventId": id, "registrationId": reg, "decision": decision }),
        ),
    )
    .await
}

async fn event_of(f: &Fixture, id: &str) -> HostedEvent {
    ev::get(&f.state.calendar_ks, id).await.unwrap().unwrap()
}

#[tokio::test]
async fn vti_pev_010_only_contacts_of_the_host_are_invited_and_nobody_otherwise() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open" }), "visible").await;
    let out = invite(&f, &id, &[GRACE, STRANGER]).await;
    assert_eq!(code(&out), "vta/events/invitations/send:notContact");
    assert_eq!(
        body(&out)["payload"]["details"]["invitees"],
        json!([STRANGER])
    );
    let e = event_of(&f, &id).await;
    assert!(
        hi::invitations(&f.state.calendar_ks, &e)
            .await
            .unwrap()
            .is_empty(),
        "nobody invited when one is not a contact"
    );
}

#[tokio::test]
async fn vti_pev_011_an_invitation_is_recorded_before_sending_and_a_repeat_sends_nothing_new() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open" }), "visible").await;
    let first = ok(&invite(&f, &id, &[GRACE]).await);
    let inv = first["invitations"][0].clone();
    assert_eq!(inv["invitee"], GRACE);
    assert_eq!(inv["status"], "active");
    let e = event_of(&f, &id).await;
    let held = hi::invitation_for(&f.state.calendar_ks, &e, GRACE)
        .await
        .unwrap()
        .unwrap();
    // The invitee advertises no transport the host shares, so nothing was accepted by a first
    // hop: the revision stays unsent for the sweeper, never marked sent on a failure (R1.1).
    assert_eq!((held.notice.revision, held.notice.sent_revision), (1, 0));
    let again = ok(&invite(&f, &id, &[GRACE]).await);
    assert_eq!(again["invitations"][0]["invitationId"], inv["invitationId"]);

    // `show` now answers the invitation and the counts.
    let shown = ok(&crate::trust_tasks::hosted_events::handle_show(
        &f.state,
        &f.auth,
        task(uris::TASK_VTA_EVENTS_SHOW_0_1, json!({ "eventId": id })),
    )
    .await);
    assert_eq!(shown["invitations"].as_array().unwrap().len(), 1);
    assert_eq!(shown["event"]["invitationCount"], 1);
}

/// VTI-NTF-003, VTI-NTF-064, VTI-NTF-068: the host as holder, the invitee as audience, the
/// period — nothing else of the event.
#[tokio::test]
async fn vti_pev_011_the_notification_carries_the_reference_alone() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open" }), "visible").await;
    ok(&invite(&f, &id, &[GRACE]).await);
    let e = event_of(&f, &id).await;
    let inv = hi::invitation_for(&f.state.calendar_ks, &e, GRACE)
        .await
        .unwrap()
        .unwrap();
    let p = hi::notify_payload(&e, &inv);
    serde_json::from_value::<vti_specs::notifications::notify::v0_1::Payload>(p.clone())
        .expect("conforms to notifications/notify/0.1");
    let n = &p["notification"];
    assert_eq!(n["subject"]["heldBy"], f.host.as_str());
    assert_eq!(n["subject"]["openWith"], hi::INVITEE_OPEN_WITH);
    assert_eq!(n["audience"], GRACE);
    let text = p.to_string();
    assert!(!text.contains("Friday dinner") && !text.contains("top bell"));
}

#[tokio::test]
async fn vti_pev_012_revoking_withdraws_and_cancelling_withdraws_the_rest() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open" }), "visible").await;
    let sent = ok(&invite(&f, &id, &[GRACE, ALAN]).await);
    let grace = sent["invitations"][0]["invitationId"]
        .as_str()
        .unwrap()
        .to_string();
    let out = ok(&handle_invitations_revoke(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_INVITATIONS_REVOKE_0_1,
            json!({ "eventId": id, "invitationId": grace }),
        ),
    )
    .await);
    assert_eq!(out["invitation"]["status"], "revoked");
    hi::settled(&f.state, &id).await;
    let e = event_of(&f, &id).await;
    let g = hi::invitation_for(&f.state.calendar_ks, &e, GRACE)
        .await
        .unwrap()
        .unwrap();
    assert!(g.notice.withdrawn);
    // A revoked invitee is told the event does not exist (VTI-PEV-020).
    assert_eq!(
        code(&show(&f, GRACE, &id).await),
        "vta/events/invitee/show:notFound"
    );
    ok(&crate::trust_tasks::hosted_events::handle_cancel(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_CANCEL_0_1,
            json!({ "eventId": id, "reason": "Snowed in." }),
        ),
    )
    .await);
    hi::settled(&f.state, &id).await;
    let e = event_of(&f, &id).await;
    let a = hi::invitation_for(&f.state.calendar_ks, &e, ALAN)
        .await
        .unwrap()
        .unwrap();
    assert!(
        a.notice.withdrawn,
        "cancellation withdraws every notification"
    );
}

#[tokio::test]
async fn vti_pev_010_the_declared_refusals_of_sending_and_revoking() {
    let f = fixture().await;
    // A draft: not published.
    let draft = ok(&crate::trust_tasks::hosted_events::handle_create(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_CREATE_0_1,
            json!({
                "contextId": CTX, "host": f.host, "title": "Later",
                "when": { "start": start_in(3), "timeZone": "Europe/London", "duration": "PT1H" },
                "registration": { "mode": "open" }, "roster": "hidden",
            }),
        ),
    )
    .await)["event"]["eventId"]
        .as_str()
        .unwrap()
        .to_string();
    let out = invite(&f, &draft, &[GRACE]).await;
    assert_eq!(code(&out), "vta/events/invitations/send:notPublished");
    // Ended.
    let id = published(&f, json!({ "mode": "open" }), "hidden").await;
    let mut e = event_of(&f, &id).await;
    e.when =
        json!({ "start": "2020-01-01T19:00:00", "timeZone": "Europe/London", "duration": "PT1H" });
    ev::put(&f.state.calendar_ks, &e).await.unwrap();
    let out = invite(&f, &id, &[GRACE]).await;
    assert_eq!(code(&out), "vta/events/invitations/send:eventEnded");
    // No standing where it is held.
    let stranger = admin_claims_for_context(OTHER);
    let out = handle_invitations_send(
        &f.state,
        &stranger,
        task(
            uris::TASK_VTA_EVENTS_INVITATIONS_SEND_0_1,
            json!({ "eventId": id, "invitees": [GRACE] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/events/invitations/send:notFound");
    let out = handle_invitations_revoke(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_INVITATIONS_REVOKE_0_1,
            json!({ "eventId": id, "invitationId": "inv_NoSuchInvitation000" }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/events/invitations/revoke:notFound");
    let out = handle_registrations_list(
        &f.state,
        &stranger,
        task(
            uris::TASK_VTA_EVENTS_REGISTRATIONS_LIST_0_1,
            json!({ "eventId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/events/registrations/list:notFound");
    let out = handle_registrations_decide(
        &f.state,
        &stranger,
        task(
            uris::TASK_VTA_EVENTS_REGISTRATIONS_DECIDE_0_1,
            json!({ "eventId": id, "registrationId": "reg_NoSuchRegistration0", "decision": "accept" }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/events/registrations/decide:notFound");
}

#[tokio::test]
async fn vti_pev_020_only_an_invitee_in_force_is_answered() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open" }), "visible").await;
    ok(&invite(&f, &id, &[GRACE]).await);
    // Not invited, or another host's event: exactly as for no event at all.
    assert_eq!(
        code(&show(&f, ALAN, &id).await),
        "vta/events/invitee/show:notFound"
    );
    let other_host = InviteeCall {
        context_id: CTX,
        host: "did:key:z6MkSomeOtherHostSomeOtherHostSomeOtherHost000",
        sender: GRACE,
    };
    let out = handle_invitee_show(
        &f.state,
        &other_host,
        task(
            uris::TASK_VTA_EVENTS_INVITEE_SHOW_0_1,
            json!({ "eventId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/events/invitee/show:notFound");
    let out = register(&f, ALAN, json!({ "eventId": id, "status": "going" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:notFound");
    let out = access(&f, ALAN, &id).await;
    assert_eq!(code(&out), "vta/events/invitee/access/show:notFound");
    let out = withdraw(&f, ALAN, &id).await;
    assert_eq!(code(&out), "vta/events/invitee/withdraw:notFound");

    // The invitee sees the event without access details, counts or anyone else.
    let shown = ok(&show(&f, GRACE, &id).await);
    assert!(shown["event"].get("access").is_none());
    assert!(shown["event"].get("invitationCount").is_none());
    assert!(shown.get("roster").is_none(), "not registered: no roster");
}

#[tokio::test]
async fn vti_pev_022_registering_answers_a_receipt_and_capacity_and_the_waitlist_hold() {
    let f = fixture().await;
    let id = published(
        &f,
        json!({ "mode": "open", "capacity": 2, "waitlist": true, "plusOnes": 1 }),
        "visible",
    )
    .await;
    ok(&invite(&f, &id, &[GRACE, ALAN, ADA]).await);
    let out = register(
        &f,
        GRACE,
        json!({ "eventId": id, "status": "going", "guests": 2 }),
    )
    .await;
    assert_eq!(code(&out), "vta/events/invitee/register:tooManyGuests");
    let g = ok(&register(
        &f,
        GRACE,
        json!({ "eventId": id, "status": "going", "guests": 1, "displayName": "Grace" }),
    )
    .await);
    assert_eq!(g["registration"]["status"], "going");
    assert_eq!(g["wasCreated"], true);
    assert_eq!(g["event"]["eventId"], id.as_str());
    // The same again changes nothing.
    let again = ok(&register(
        &f,
        GRACE,
        json!({ "eventId": id, "status": "going", "guests": 1, "displayName": "Grace" }),
    )
    .await);
    assert_eq!(again["wasCreated"], false);
    assert_eq!(
        again["registration"]["registrationId"],
        g["registration"]["registrationId"]
    );
    // Full: Alan waits.
    let a = ok(&register(&f, ALAN, json!({ "eventId": id, "status": "going" })).await);
    assert_eq!(a["registration"]["status"], "waitlisted");
    assert_eq!(a["registration"]["waitlistPosition"], 1);
    // Grace withdraws: Alan is promoted in order (VTI-EVT-033).
    let w = ok(&withdraw(&f, GRACE, &id).await);
    assert_eq!(w["registration"]["status"], "withdrawn");
    let out = withdraw(&f, GRACE, &id).await;
    assert_eq!(code(&out), "vta/events/invitee/withdraw:notRegistered");
    let shown = ok(&show(&f, ALAN, &id).await);
    assert_eq!(shown["registration"]["status"], "going");
}

#[tokio::test]
async fn vti_evt_031_a_full_event_without_a_waitlist_refuses() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open", "capacity": 1 }), "hidden").await;
    ok(&invite(&f, &id, &[GRACE, ALAN]).await);
    ok(&register(&f, GRACE, json!({ "eventId": id, "status": "going" })).await);
    let out = register(&f, ALAN, json!({ "eventId": id, "status": "going" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:full");
}

#[tokio::test]
async fn vti_evt_032_approval_waits_for_the_host_who_decides() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "approval", "capacity": 1 }), "hidden").await;
    ok(&invite(&f, &id, &[GRACE, ALAN, ADA]).await);
    let out = register(&f, GRACE, json!({ "eventId": id, "status": "maybe" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:maybeNotAccepted");
    let g = ok(&register(&f, GRACE, json!({ "eventId": id, "status": "going" })).await);
    assert_eq!(g["registration"]["status"], "pending");
    let reg = g["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    let d = ok(&decide(&f, &id, &reg, "accept").await);
    assert_eq!(d["registration"]["status"], "going");
    let out = decide(&f, &id, &reg, "accept").await;
    assert_eq!(code(&out), "vta/events/registrations/decide:notPending");
    // Full, no waitlist: accepting Alan is refused.
    let a = ok(&register(&f, ALAN, json!({ "eventId": id, "status": "going" })).await);
    let areg = a["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    let out = decide(&f, &id, &areg, "accept").await;
    assert_eq!(code(&out), "vta/events/registrations/decide:full");
    // Declined: the registrant cannot re-open it.
    ok(&decide(&f, &id, &areg, "decline").await);
    let out = register(&f, ALAN, json!({ "eventId": id, "status": "going" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:hostDecided");
    // The principal lists them, answers included.
    let list = ok(&handle_registrations_list(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_REGISTRATIONS_LIST_0_1,
            json!({ "eventId": id }),
        ),
    )
    .await);
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
    // Cancelled: no more decisions.
    let d = ok(&register(&f, ADA, json!({ "eventId": id, "status": "going" })).await);
    let dreg = d["registration"]["registrationId"]
        .as_str()
        .unwrap()
        .to_string();
    ok(&crate::trust_tasks::hosted_events::handle_cancel(
        &f.state,
        &f.auth,
        task(
            uris::TASK_VTA_EVENTS_CANCEL_0_1,
            json!({ "eventId": id, "reason": "Snowed in." }),
        ),
    )
    .await);
    let out = decide(&f, &id, &dreg, "accept").await;
    assert_eq!(code(&out), "vta/events/registrations/decide:eventCancelled");
    let out = register(&f, ADA, json!({ "eventId": id, "status": "going" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:eventCancelled");
    let out = access(&f, ADA, &id).await;
    assert_eq!(code(&out), "vta/events/invitee/access/show:eventCancelled");
    // A withdrawal is still accepted from the registrant (VTI-PEV-023).
    ok(&withdraw(&f, ADA, &id).await);
}

#[tokio::test]
async fn vti_evt_034_answers_and_the_code_of_conduct_are_checked_first() {
    let f = fixture().await;
    let coc = "a".repeat(64);
    let id = published(
        &f,
        json!({
            "mode": "open",
            "questions": [{ "questionId": "dietary", "label": "Anything you don't eat?", "kind": "text", "required": true }],
            "codeOfConduct": { "url": "https://example.org/coc", "sha256": coc },
        }),
        "hidden",
    )
    .await;
    ok(&invite(&f, &id, &[GRACE]).await);
    let out = register(&f, GRACE, json!({ "eventId": id, "status": "going" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:answersInvalid");
    let out = register(
        &f,
        GRACE,
        json!({ "eventId": id, "status": "going", "answers": { "dietary": "No shellfish" } }),
    )
    .await;
    assert_eq!(
        code(&out),
        "vta/events/invitee/register:codeOfConductRequired"
    );
    ok(&register(
        &f,
        GRACE,
        json!({ "eventId": id, "status": "going", "answers": { "dietary": "No shellfish" }, "codeOfConductAcknowledged": coc }),
    )
    .await);
}

#[tokio::test]
async fn vti_evt_031_a_closed_event_or_a_closed_window_takes_no_registration() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "closed" }), "hidden").await;
    ok(&invite(&f, &id, &[GRACE]).await);
    let out = register(&f, GRACE, json!({ "eventId": id, "status": "going" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:notOpen");
    let later = crate::clock::rfc3339_secs(crate::clock::now() + crate::clock::days(1));
    let id = published(&f, json!({ "mode": "open", "opensAt": later }), "hidden").await;
    ok(&invite(&f, &id, &[GRACE]).await);
    let out = register(&f, GRACE, json!({ "eventId": id, "status": "going" })).await;
    assert_eq!(code(&out), "vta/events/invitee/register:windowClosed");
}

#[tokio::test]
async fn vti_pev_024_access_and_the_roster_go_only_where_they_may() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open" }), "visible").await;
    ok(&invite(&f, &id, &[GRACE, ALAN]).await);
    let out = access(&f, GRACE, &id).await;
    assert_eq!(code(&out), "vta/events/invitee/access/show:notGoing");
    ok(&register(
        &f,
        GRACE,
        json!({ "eventId": id, "status": "going", "displayName": "Grace" }),
    )
    .await);
    ok(&register(&f, ALAN, json!({ "eventId": id, "status": "maybe" })).await);
    let a = ok(&access(&f, GRACE, &id).await);
    assert_eq!(a["access"]["notes"], "Ring the top bell.");
    // Under `visible`, the others by display name or none — never an identifier.
    let shown = ok(&show(&f, ALAN, &id).await);
    assert_eq!(
        shown["roster"],
        json!([{ "status": "going", "guests": 0, "displayName": "Grace" }])
    );
    assert!(!shown["roster"].to_string().contains(GRACE));
    // Not yet released.
    let mut e = event_of(&f, &id).await;
    let later = crate::clock::rfc3339_secs(crate::clock::now() + crate::clock::days(1));
    e.access = Some(json!({ "notes": "Ring the top bell.", "revealAt": later }));
    ev::put(&f.state.calendar_ks, &e).await.unwrap();
    let out = access(&f, GRACE, &id).await;
    assert_eq!(code(&out), "vta/events/invitee/access/show:notYetReleased");
}

#[tokio::test]
async fn vti_pev_031_mine_lists_the_signers_registrations_at_this_host_alone() {
    let f = fixture().await;
    let id = published(&f, json!({ "mode": "open" }), "hidden").await;
    ok(&invite(&f, &id, &[GRACE]).await);
    let mine = |who: &'static str, p: Value| {
        let f = &f;
        async move {
            handle_invitee_mine_list(
                &f.state,
                &call(f, who),
                task(uris::TASK_VTA_EVENTS_INVITEE_MINE_LIST_0_1, p),
            )
            .await
        }
    };
    assert_eq!(ok(&mine(GRACE, json!({})).await), json!({ "items": [] }));
    ok(&register(&f, GRACE, json!({ "eventId": id, "status": "going" })).await);
    let items = ok(&mine(GRACE, json!({})).await);
    assert_eq!(items["items"][0]["event"]["eventId"], id.as_str());
    let out = mine(STRANGER, json!({})).await;
    assert_eq!(code(&out), "vta/events/invitee/mine/list:notFound");
    let out = mine(
        GRACE,
        json!({ "from": "2026-01-02T00:00:00Z", "to": "2026-01-01T00:00:00Z" }),
    )
    .await;
    assert_eq!(code(&out), "vta/events/invitee/mine/list:rangeInvalid");
}

// ─── telling the invitees ────────────────────────────────────────────────

use super::super::told_invitees::{Answers, Invitees, in_time};

/// The fixture, an event of it, and one contact the host can reach.
async fn event_and_invitee() -> (Fixture, String, Invitees) {
    let mut f = fixture().await;
    let invitees = Invitees::known_to(&mut f.state, 1).await;
    vta_persona::PersonaStore::new(f.state.persona_ks.clone(), f.state.persona_correlation_key)
        .file_contact(
            CTX,
            &invitees.dids[0],
            &f.host,
            vta_persona::contact::ContactDocument {
                publisher: Some(invitees.dids[0].clone()),
                card_version: None,
                claims: Vec::new(),
            },
            Vec::new(),
            None,
        )
        .await
        .unwrap();
    let id = published(&f, json!({ "mode": "open" }), "visible").await;
    (f, id, invitees)
}

/// Invite `who` without waiting for them; the invitation's identifier.
async fn invited_in_time(f: &Fixture, id: &str, who: &str) -> String {
    let out = ok(&in_time(invite(f, id, &[who])).await);
    let id = out["invitations"][0]["invitationId"].as_str().unwrap();
    id.to_string()
}

async fn revoke(f: &Fixture, id: &str, invitation: &str) {
    let doc = task(
        uris::TASK_VTA_EVENTS_INVITATIONS_REVOKE_0_1,
        json!({ "eventId": id, "invitationId": invitation }),
    );
    ok(&in_time(handle_invitations_revoke(&f.state, &f.auth, doc)).await);
}

/// Inviting, revoking and inviting again are answered while the invitee has yet to answer the
/// first notification; the withdrawal of that one is sent all the same.
#[tokio::test]
async fn an_invitation_revoked_and_made_again_while_it_is_being_sent_is_withdrawn() {
    let (f, id, invitees) = event_and_invitee().await;
    let who = invitees.dids[0].clone();
    invitees.answer(Answers::NotYet);
    let invitation = invited_in_time(&f, &id, &who).await;
    invitees.told_of(1).await;
    revoke(&f, &id, &invitation).await;
    assert_eq!(invited_in_time(&f, &id, &who).await, invitation);

    invitees.answer(Answers::Accepted);
    invitees.told_of(3).await;
    hi::settled(&f.state, &id).await;
    let told = invitees.told();
    let revisions: Vec<_> = told.iter().map(|t| (t.2, t.3.as_str())).collect();
    assert_eq!(
        revisions,
        [(1, "available"), (2, "withdrawn"), (1, "available")]
    );
    assert_eq!(told[0].1, told[1].1, "the first is withdrawn");
    assert_ne!(told[0].1, told[2].1, "a fresh one");
    let e = event_of(&f, &id).await;
    let held = hi::invitation_for(&f.state.calendar_ks, &e, &who).await;
    let held = held.unwrap().unwrap();
    assert_eq!((held.owed.len(), held.notice.sent_revision), (0, 1));
}

/// Revoked while the first notification is on its way: withdrawn once that is sent.
#[tokio::test]
async fn an_invitation_revoked_while_it_is_being_sent_is_withdrawn() {
    let (f, id, invitees) = event_and_invitee().await;
    invitees.answer(Answers::NotYet);
    let invitation = invited_in_time(&f, &id, &invitees.dids[0]).await;
    invitees.told_of(1).await;
    revoke(&f, &id, &invitation).await;
    invitees.answer(Answers::Accepted);
    invitees.told_of(2).await;
    hi::settled(&f.state, &id).await;
    let told = invitees.revisions();
    assert_eq!(told, [(1, "available".into()), (2, "withdrawn".into())]);
}

/// Publishing, changing and cancelling an event wait for no invitee.
#[tokio::test]
async fn an_event_is_changed_and_cancelled_while_an_invitee_does_not_answer() {
    use crate::trust_tasks::hosted_events::{handle_cancel, handle_update};
    let (f, id, invitees) = event_and_invitee().await;
    invitees.answer(Answers::NotYet);
    invited_in_time(&f, &id, &invitees.dids[0]).await;
    invitees.told_of(1).await;
    let moved = task(
        uris::TASK_VTA_EVENTS_UPDATE_0_1,
        json!({ "eventId": id, "when": {
            "start": start_in(4), "timeZone": "Europe/London", "duration": "PT3H" } }),
    );
    ok(&in_time(handle_update(&f.state, &f.auth, moved)).await);
    let cancel = task(uris::TASK_VTA_EVENTS_CANCEL_0_1, json!({ "eventId": id }));
    ok(&in_time(handle_cancel(&f.state, &f.auth, cancel)).await);
    invitees.answer(Answers::Accepted);
    invitees.told_of(2).await;
    hi::settled(&f.state, &id).await;
    let told = invitees.told();
    assert_eq!(told.last().unwrap().3, "withdrawn");
    assert!(told.iter().all(|t| t.1 == told[0].1));
}

/// The withdrawals kept for an invitee who cannot be told are bounded: they are not invited
/// again until one is sent, and nothing owed is dropped.
#[tokio::test]
async fn an_invitee_owed_too_many_withdrawals_is_not_invited_again() {
    let (f, id, invitees) = event_and_invitee().await;
    let who = invitees.dids[0].clone();
    invitees.answer(Answers::Refused);
    for _ in 0..=hi::MAX_OWED {
        let invitation = invited_in_time(&f, &id, &who).await;
        revoke(&f, &id, &invitation).await;
        hi::settled(&f.state, &id).await;
    }
    let owed = async || {
        let e = event_of(&f, &id).await;
        let held = hi::invitation_for(&f.state.calendar_ks, &e, &who).await;
        held.unwrap().unwrap().owed.len()
    };
    assert_eq!(owed().await, hi::MAX_OWED);
    // One of several: nobody is invited.
    let out = in_time(invite(&f, &id, &[GRACE, &who])).await;
    assert!(!out.status.is_success(), "{:#}", body(&out));
    assert_eq!(owed().await, hi::MAX_OWED);
    let e = event_of(&f, &id).await;
    let grace = hi::invitation_for(&f.state.calendar_ks, &e, GRACE).await;
    assert!(grace.unwrap().is_none());

    invitees.answer(Answers::Accepted);
    hi::settled(&f.state, &id).await;
    assert_eq!(owed().await, 0);
    invited_in_time(&f, &id, &who).await;
}
