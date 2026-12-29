//! C9's acceptance tests (docs/05-design-notes/hcp-tasks.md): persistent
//! grants. The suite's `hcp/grants/elect` 0.1 ("The election", rules 1–6),
//! `hcp/grants/request` 0.2 (`election`, rule 7) and `hcp/grants/renew` 0.1
//! ("When a grant can be renewed"). Every refusal test asserts the wire code
//! and the typed error.

use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{EventOutcome, HcpEventKind};
use crate::model::{ConsentEvidence, ElectionOutcome, HoldKey, HoldState};
use crate::provider::{
    ConsentAsk, ConsentDecision, ConsentStatus, GrantRequest, GrantRequestOutcome, HcpProvider,
    IssuedGrant,
};
use crate::request::{TASK_CONSENT_MODALITY, THREAD_ID_NOT_KEY_SAFE, shown_client_name};
use crate::tests::{
    ADMIN, AGENT, Harness, OTHER, admin_origin, agent_origin, assert_permission_denied,
    request_payload,
};
use crate::wire::{grants_elect, grants_renew, grants_request, grants_revoke};
use crate::{AccessToken, VtaHcp};

const DIGEST: &str = "digest-persistent";

fn elect_uri() -> &'static str {
    <grants_elect::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn renew_uri() -> &'static str {
    <grants_renew::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn persistent_payload() -> grants_request::Payload {
    let mut p = serde_json::to_value(request_payload()).unwrap();
    p["grantType"] = json!("persistent");
    serde_json::from_value(p).unwrap()
}

fn key(thread: &str) -> HoldKey {
    HoldKey {
        thread_id: thread.to_owned(),
        issuer: Vid::new(AGENT),
    }
}

fn evidence(at: SystemTime) -> ConsentEvidence {
    ConsentEvidence {
        modality: TASK_CONSENT_MODALITY.to_owned(),
        acr: None,
        decided_at: at,
    }
}

async fn submit_as(
    h: &Harness,
    origin: &RequestOrigin,
    payload: &grants_request::Payload,
    consent: ConsentStatus,
    now: SystemTime,
) -> Result<GrantRequestOutcome, HcpError> {
    VtaHcp
        .request_grant(
            &h.ctx(origin, now),
            GrantRequest {
                payload,
                payload_digest: DIGEST,
                consent,
            },
        )
        .await
}

async fn submit(
    h: &Harness,
    thread: &str,
    consent: ConsentStatus,
    now: SystemTime,
) -> Result<GrantRequestOutcome, HcpError> {
    submit_as(
        h,
        &agent_origin(thread),
        &persistent_payload(),
        consent,
        now,
    )
    .await
}

fn held(out: GrantRequestOutcome) -> Option<ConsentAsk> {
    match out {
        GrantRequestOutcome::Held { ask, .. } => ask,
        other => panic!("held, got {other:?}"),
    }
}

fn issued(out: GrantRequestOutcome) -> IssuedGrant {
    match out {
        GrantRequestOutcome::Issued(g) => *g,
        other => panic!("issued, got {other:?}"),
    }
}

async fn approve(h: &Harness, thread: &str, at: SystemTime) {
    VtaHcp
        .record_decision(
            &h.ctx(&agent_origin(thread), at),
            &key(thread),
            ConsentDecision::Approved {
                evidence: evidence(at),
                confirmed_name: shown_client_name(&key(thread)),
            },
        )
        .await
        .unwrap();
}

/// Hold a persistent-asking request on `thread` at `now` and approve it 20 s
/// later; returns its `electBy`.
async fn approved(h: &Harness, thread: &str, now: SystemTime) -> SystemTime {
    let ask = held(
        submit(h, thread, ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    )
    .expect("asked");
    approve(h, thread, now + Duration::from_secs(20)).await;
    ask.elect_by.expect("electBy for a persistent request")
}

async fn elect(
    h: &Harness,
    thread: &str,
    grant_type: &str,
    modality: Option<&str>,
    now: SystemTime,
) -> Result<crate::provider::ElectedGrant, HcpError> {
    let admin = admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let mut p = json!({ "requestThreadId": thread, "grantType": grant_type });
    if let Some(m) = modality {
        p["modality"] = json!(m);
    }
    let payload: grants_elect::Payload = serde_json::from_value(p).unwrap();
    VtaHcp.elect_grant(&h.ctx(&admin, now), &by, &payload).await
}

async fn renew_as(
    h: &Harness,
    origin: &RequestOrigin,
    grant_id: &str,
    now: SystemTime,
) -> Result<grants_renew::Response, HcpError> {
    let payload: grants_renew::Payload =
        serde_json::from_value(json!({ "grantId": grant_id })).unwrap();
    VtaHcp.renew_grant(&h.ctx(origin, now), &payload).await
}

/// The issued `grant.issued` row's audit `data` as `hcp/audit/read` shows it.
async fn issued_events(h: &Harness) -> Vec<crate::events::HcpEvent> {
    h.index()
        .await
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::GrantIssued && r.event.outcome == EventOutcome::Success
        })
        .map(|r| r.event)
        .collect()
}

fn wire_code(err: &HcpError, uri: &str) -> String {
    err.refusal(uri).trust_task_code().to_string()
}

fn grant_json(g: &IssuedGrant) -> Value {
    serde_json::to_value(&g.grant).unwrap()
}

// ---- the election ---------------------------------------------------------

/// Rule 2: `electBy` is fixed when the request is put to the person, after
/// the latest approval (the hold's expiry) plus the election window, and the
/// person is told persistence will be asked separately — never pre-selected.
#[tokio::test]
async fn hcp_6_1_4_elect_rule_2_elect_by_is_told_with_the_request() {
    let h = Harness::new();
    let now = crate::clock::now();
    let ask = held(
        submit(&h, "t-ask", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    )
    .unwrap();
    let elect_by = ask.elect_by.expect("electBy");
    assert_eq!(elect_by, ask.expires_at + h.policy.election_window);
    let term = ask
        .effects
        .iter()
        .find(|e| e["kind"] == "hcpGrantTerm")
        .unwrap();
    assert_eq!(term["detail"]["persistence"], "temporary");
    assert_eq!(term["detail"]["persistenceOffered"], true);
    assert!(term["detail"]["electBy"].is_string());

    // A request that did not ask for persistence carries none.
    let plain = held(
        submit_as(
            &h,
            &agent_origin("t-plain"),
            &request_payload(),
            ConsentStatus::NotRaised,
            now,
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(plain.elect_by, None);
}

/// Rule 2 and request 0.2 rule 7: an approval of a persistent-asking request
/// issues nothing; resubmissions are held until the election.
#[tokio::test]
async fn hcp_6_1_4_an_approved_persistent_request_awaits_the_election() {
    let h = Harness::new();
    let now = crate::clock::now();
    approved(&h, "t-await", now).await;
    let hold = h.stores.hold(&key("t-await")).await.unwrap().unwrap();
    assert!(matches!(hold.state, HoldState::AwaitingElection { .. }));
    held(
        submit(
            &h,
            "t-await",
            ConsentStatus::Approved(evidence(now + Duration::from_secs(20))),
            now + Duration::from_secs(30),
        )
        .await
        .unwrap(),
    );
    assert!(issued_events(&h).await.is_empty());
}

/// Rule 4: the person elects persistence: the grant is issued once,
/// persistent, with no expiry, recording the elected type and the modality;
/// the client's resubmission collects it with `election: persistent` and a
/// token that lasts 24 hours (HCP 13.4).
#[tokio::test]
async fn hcp_6_1_4_an_election_of_persistence_issues_a_persistent_grant() {
    let h = Harness::new();
    let now = crate::clock::now();
    approved(&h, "t-p", now).await;
    let at = now + Duration::from_secs(40);
    let elected = elect(&h, "t-p", "persistent", Some("voice"), at)
        .await
        .unwrap();
    assert!(elected.persistent);
    assert_eq!(elected.expires_at, None);
    let response = serde_json::to_value(elected.clone().into_response().unwrap()).unwrap();
    assert_eq!(response["grantType"], "persistent");
    assert_eq!(response["expiresAt"], Value::Null);

    let events = issued_events(&h).await;
    assert_eq!(events.len(), 1);
    let election = events[0].election.as_ref().unwrap();
    assert_eq!(election.outcome, ElectionOutcome::Persistent);
    assert_eq!(election.modality.as_deref(), Some("voice"));

    let got = issued(
        submit(
            &h,
            "t-p",
            ConsentStatus::Expired,
            at + Duration::from_secs(5),
        )
        .await
        .unwrap(),
    );
    assert_eq!(got.election, Some(ElectionOutcome::Persistent));
    let g = grant_json(&got);
    assert_eq!(g["grantType"], "persistent");
    assert_eq!(g["expiresAt"], Value::Null);
    assert_eq!(g["grantId"], elected.grant_id.as_str());
    let token_life = got
        .token_expires_at
        .duration_since(at + Duration::from_secs(5))
        .unwrap();
    assert!(token_life <= Duration::from_hours(24) && token_life > Duration::from_hours(23));
    let response = serde_json::to_value(got.into_response().unwrap()).unwrap();
    assert_eq!(response["election"], "persistent");
    assert_eq!(issued_events(&h).await.len(), 1, "one grant.issued");
}

/// Rule 4: a declined election issues the temporary grant at once, and
/// absent `modality` the approval's is recorded.
#[tokio::test]
async fn hcp_6_1_4_a_declined_election_issues_a_temporary_grant_now() {
    let h = Harness::new();
    let now = crate::clock::now();
    approved(&h, "t-d", now).await;
    let elected = elect(&h, "t-d", "temporary", None, now + Duration::from_secs(40))
        .await
        .unwrap();
    assert!(!elected.persistent);
    assert!(elected.expires_at.is_some());
    let events = issued_events(&h).await;
    let election = events[0].election.as_ref().unwrap();
    assert_eq!(election.outcome, ElectionOutcome::Declined);
    assert_eq!(election.modality.as_deref(), Some(TASK_CONSENT_MODALITY));
    let got = issued(
        submit(
            &h,
            "t-d",
            ConsentStatus::Expired,
            now + Duration::from_secs(45),
        )
        .await
        .unwrap(),
    );
    assert_eq!(got.election, Some(ElectionOutcome::Declined));
    assert_eq!(grant_json(&got)["grantType"], "temporary");
}

/// Rule 5 (Keyring's point 2): no election by `electBy`: the grant is issued
/// temporary, the agent's answer and `grant.issued` say no election arrived,
/// and a late election is refused `electionClosed` naming the grant.
#[tokio::test]
async fn hcp_6_1_4_no_election_by_elect_by_issues_temporary_and_a_late_one_is_closed() {
    let h = Harness::new();
    let now = crate::clock::now();
    let elect_by = approved(&h, "t-none", now).await;
    let got = issued(
        submit(
            &h,
            "t-none",
            ConsentStatus::Expired,
            elect_by + Duration::from_secs(1),
        )
        .await
        .unwrap(),
    );
    assert_eq!(got.election, Some(ElectionOutcome::None));
    assert_eq!(grant_json(&got)["grantType"], "temporary");
    let grant_id = grant_json(&got)["grantId"].as_str().unwrap().to_owned();
    assert_eq!(
        issued_events(&h).await[0]
            .election
            .as_ref()
            .unwrap()
            .outcome,
        ElectionOutcome::None
    );

    let err = elect(
        &h,
        "t-none",
        "persistent",
        None,
        elect_by + Duration::from_secs(2),
    )
    .await
    .unwrap_err();
    assert!(matches!(&err, HcpError::ElectionClosed { grant_id: g } if g.as_str() == grant_id));
    assert!(wire_code(&err, elect_uri()).ends_with("electionClosed"));
    let details = err.refusal_details().unwrap();
    assert_eq!(details["grantId"], grant_id.as_str());
    assert_eq!(details["grantType"], "temporary");
}

/// Rule 5: an election that arrives after `electBy`, before any resubmission,
/// issues the grant temporary and is refused `electionClosed`.
#[tokio::test]
async fn hcp_6_1_4_a_late_election_issues_temporary_and_is_refused() {
    let h = Harness::new();
    let now = crate::clock::now();
    let elect_by = approved(&h, "t-late", now).await;
    let err = elect(&h, "t-late", "persistent", None, elect_by)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::ElectionClosed { .. }));
    let events = issued_events(&h).await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].election.as_ref().unwrap().outcome,
        ElectionOutcome::None
    );
}

/// Rule 6: a second election is `alreadyElected`, whatever it asks, and the
/// grant stays as issued.
#[tokio::test]
async fn hcp_6_1_4_a_second_election_is_already_elected() {
    let h = Harness::new();
    let now = crate::clock::now();
    approved(&h, "t-twice", now).await;
    let first = elect(
        &h,
        "t-twice",
        "persistent",
        None,
        now + Duration::from_secs(30),
    )
    .await
    .unwrap();
    let err = elect(
        &h,
        "t-twice",
        "temporary",
        None,
        now + Duration::from_secs(31),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        &err,
        HcpError::AlreadyElected { grant_id, persistent: true } if *grant_id == first.grant_id
    ));
    assert!(wire_code(&err, elect_uri()).ends_with("alreadyElected"));
    assert_eq!(err.refusal_details().unwrap()["grantType"], "persistent");
    assert_eq!(issued_events(&h).await.len(), 1);
}

/// `notAwaiting`, one answer whatever the cause: no such thread, a request
/// not yet approved, one that asked for no persistence.
#[tokio::test]
async fn hcp_6_1_4_an_election_for_no_awaiting_request_is_not_awaiting() {
    let h = Harness::new();
    let now = crate::clock::now();
    let unknown = elect(&h, "t-nobody", "persistent", None, now)
        .await
        .unwrap_err();
    assert!(matches!(unknown, HcpError::ElectNotAwaiting));
    assert!(wire_code(&unknown, elect_uri()).ends_with("notAwaiting"));

    held(
        submit(&h, "t-pending", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    assert!(matches!(
        elect(&h, "t-pending", "persistent", None, now).await,
        Err(HcpError::ElectNotAwaiting)
    ));

    held(
        submit_as(
            &h,
            &agent_origin("t-temp"),
            &request_payload(),
            ConsentStatus::NotRaised,
            now,
        )
        .await
        .unwrap(),
    );
    approve(&h, "t-temp", now + Duration::from_secs(10)).await;
    assert!(matches!(
        elect(
            &h,
            "t-temp",
            "persistent",
            None,
            now + Duration::from_secs(11)
        )
        .await,
        Err(HcpError::ElectNotAwaiting)
    ));
}

/// The hold of a persistent-asking request is remembered until its
/// `electBy` has passed, plus the collect and resubmission windows.
#[tokio::test]
async fn hcp_10_an_awaiting_hold_is_remembered_past_its_elect_by() {
    let h = Harness::new();
    let now = crate::clock::now();
    let elect_by = approved(&h, "t-mem", now).await;
    let hold = h.stores.hold(&key("t-mem")).await.unwrap().unwrap();
    assert!(crate::request::remembered_until(&h.policy, &hold) > elect_by);
}

// ---- renewal --------------------------------------------------------------

async fn persistent_grant(h: &Harness, thread: &str, now: SystemTime) -> IssuedGrant {
    approved(h, thread, now).await;
    elect(h, thread, "persistent", None, now + Duration::from_secs(30))
        .await
        .unwrap();
    issued(
        submit(
            h,
            thread,
            ConsentStatus::Expired,
            now + Duration::from_secs(31),
        )
        .await
        .unwrap(),
    )
}

async fn temporary_grant(h: &Harness, thread: &str, now: SystemTime) -> IssuedGrant {
    held(
        submit_as(
            h,
            &agent_origin(thread),
            &request_payload(),
            ConsentStatus::NotRaised,
            now,
        )
        .await
        .unwrap(),
    );
    approve(h, thread, now + Duration::from_secs(10)).await;
    issued(
        submit_as(
            h,
            &agent_origin(thread),
            &request_payload(),
            ConsentStatus::Approved(evidence(now + Duration::from_secs(10))),
            now + Duration::from_secs(15),
        )
        .await
        .unwrap(),
    )
}

fn id_of(g: &IssuedGrant) -> String {
    grant_json(g)["grantId"].as_str().unwrap().to_owned()
}

fn instant(v: &Value) -> SystemTime {
    crate::clock::parse(v.as_str().unwrap()).unwrap()
}

/// HCP 13.4: a temporary grant renews to a token ending with the grant, and
/// `renewableUntil` is its `expiresAt`; the new token works.
#[tokio::test]
async fn hcp_13_4_a_temporary_grant_renews_until_it_expires() {
    let h = Harness::new();
    let now = crate::clock::now();
    let g = temporary_grant(&h, "t-rt", now).await;
    let expires = instant(&grant_json(&g)["expiresAt"]);
    let r = serde_json::to_value(
        renew_as(
            &h,
            &agent_origin("t-rt"),
            &id_of(&g),
            now + Duration::from_mins(5),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(instant(&r["tokenExpiresAt"]), expires);
    assert_eq!(instant(&r["renewableUntil"]), expires);
    let token = AccessToken::presented(r["accessToken"].as_str().unwrap());
    assert!(
        h.stores.token(&token.hash()).await.unwrap().is_some(),
        "the renewed token is stored by its hash"
    );

    let err = renew_as(&h, &agent_origin("t-rt"), &id_of(&g), expires)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::GrantExpired));
    assert!(wire_code(&err, renew_uri()).ends_with("grantExpired"));
}

/// HCP 13.4: a persistent grant renews to a 24-hour token; `renewableUntil`
/// moves with each renewal; past the horizon unused it is `renewalLapsed`
/// and stays active.
#[tokio::test]
async fn hcp_13_4_a_persistent_grant_renews_within_its_horizon_then_lapses() {
    let h = Harness::new();
    let now = crate::clock::now();
    let g = persistent_grant(&h, "t-rp", now).await;
    let horizon = h.policy.renewal_horizon();
    let at = now + Duration::from_hours(240);
    let r = serde_json::to_value(
        renew_as(&h, &agent_origin("t-rp"), &id_of(&g), at)
            .await
            .unwrap(),
    )
    .unwrap();
    let at_s = crate::request::whole_seconds(at);
    assert_eq!(
        instant(&r["tokenExpiresAt"]),
        at_s + Duration::from_hours(24)
    );
    assert_eq!(instant(&r["renewableUntil"]), at_s + horizon);

    // Renewed at day 10, so day 35 is within the moved horizon.
    renew_as(
        &h,
        &agent_origin("t-rp"),
        &id_of(&g),
        now + Duration::from_hours(840),
    )
    .await
    .unwrap();
    let err = renew_as(
        &h,
        &agent_origin("t-rp"),
        &id_of(&g),
        now + Duration::from_hours(840) + horizon,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HcpError::RenewalLapsed));
    assert!(wire_code(&err, renew_uri()).ends_with("renewalLapsed"));
}

/// Authorization: an unknown grant and another client's grant get the one
/// `permissionDenied`; only the grant's own client learns why it cannot renew.
#[tokio::test]
async fn hcp_question_73_renewal_is_only_the_grants_own_clients() {
    let h = Harness::new();
    let now = crate::clock::now();
    let g = temporary_grant(&h, "t-own", now).await;
    let other = RequestOrigin::new(
        Vid::new(OTHER),
        Some(Vid::new(OTHER)),
        Transport::Tsp,
        "urn:uuid:00000000-0000-4000-8000-0000000000bb",
        None,
    );
    let foreign = renew_as(&h, &other, &id_of(&g), now).await.unwrap_err();
    assert!(matches!(
        foreign,
        HcpError::NotPermitted(NotPermittedCause::UnknownGrant)
    ));
    assert_permission_denied(&foreign);
    let unknown = renew_as(
        &h,
        &agent_origin("t-own"),
        "urn:uuid:9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        now,
    )
    .await
    .unwrap_err();
    assert_eq!(format!("{foreign:?}"), format!("{unknown:?}"));
}

/// "When a grant can be renewed", 1: a revoked grant is `grantRevoked`.
#[tokio::test]
async fn hcp_6_2_2_a_revoked_grant_does_not_renew() {
    let h = Harness::new();
    let now = crate::clock::now();
    let g = persistent_grant(&h, "t-rev", now).await;
    let admin = admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let p: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": id_of(&g) })).unwrap();
    VtaHcp
        .revoke_grant(&h.ctx(&admin, now + Duration::from_mins(1)), &by, &p)
        .await
        .unwrap();
    let err = renew_as(
        &h,
        &agent_origin("t-rev"),
        &id_of(&g),
        now + Duration::from_mins(2),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HcpError::GrantRevoked));
    assert!(wire_code(&err, renew_uri()).ends_with("grantRevoked"));
}

/// An election names its request by `requestThreadId`, which keys the hold it
/// reads (`hold:<threadId>\0`): NUL or another control character in it is
/// `malformedRequest`, before any hold is read.
#[tokio::test]
async fn hcp_grants_elect_a_control_character_in_the_request_thread_id_is_malformed() {
    let h = Harness::new();
    for thread in ["t-elect\0", "t-elect\u{1}x"] {
        let err = elect(&h, thread, "persistent", None, crate::clock::now())
            .await
            .unwrap_err();
        assert!(
            matches!(err, HcpError::Malformed(m) if m == THREAD_ID_NOT_KEY_SAFE),
            "{thread:?}: {err:?}"
        );
    }
}
