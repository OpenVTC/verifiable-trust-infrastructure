//! The A3 acceptance tests (docs/05-design-notes/hcp-tasks.md): the hold of
//! `hcp/grants/request`, the person's decision, and the grant it gives. Every
//! refusal test asserts the wire code, the typed error and the audit row.

use std::sync::Arc;

use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use trust_tasks_rs::StandardCode;

use crate::ctx::{RequestOrigin, Transport, Vid};
use crate::error::{HcpError, NotPermittedCause, RefusalCode};
use crate::events::{EventOutcome, HcpEventKind, IndexRow};
use crate::model::{ConsentEvidence, GrantId, HoldEnd, HoldKey, HoldState};
use crate::policy::ConfiguredPurpose;
use crate::provider::{
    ConsentAsk, ConsentDecision, ConsentStatus, GrantRequest, GrantRequestOutcome, HcpProvider,
    IssuedGrant,
};
use crate::request::{
    EFFECT_KINDS, TASK_CONSENT_MODALITY, THREAD_ID_NOT_KEY_SAFE, shown_client_name,
};
use crate::tests::{
    AGENT, DeadSink, Harness, OTHER, PURPOSE, agent_origin, assert_permission_denied,
    request_payload,
};
use crate::wire::grants_request;
use crate::{AccessToken, VtaHcp};

const DIGEST: &str = "digest-held";

fn request_uri() -> &'static str {
    <grants_request::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn origin_as(vid: &str, thread: &str) -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(vid),
        Some(Vid::new(vid)),
        Transport::Tsp,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        Some(thread.to_owned()),
    )
}

async fn submit_with(
    h: &Harness,
    origin: &RequestOrigin,
    payload: &grants_request::Payload,
    digest: &str,
    consent: ConsentStatus,
    now: SystemTime,
) -> Result<GrantRequestOutcome, HcpError> {
    VtaHcp
        .request_grant(
            &h.ctx(origin, now),
            GrantRequest {
                payload,
                payload_digest: digest,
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
    submit_with(
        h,
        &agent_origin(thread),
        &request_payload(),
        DIGEST,
        consent,
        now,
    )
    .await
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

fn held(out: GrantRequestOutcome) -> (u32, Option<ConsentAsk>) {
    match out {
        GrantRequestOutcome::Held {
            retry_after, ask, ..
        } => (retry_after.get(), ask),
        other => panic!("held, got {other:?}"),
    }
}

fn issued(out: GrantRequestOutcome) -> IssuedGrant {
    match out {
        GrantRequestOutcome::Issued(g) => *g,
        other => panic!("issued, got {other:?}"),
    }
}

/// The person approves `thread` at `at`: the decision registers the client.
async fn approve(h: &Harness, thread: &str, at: SystemTime) {
    let origin = agent_origin(thread);
    VtaHcp
        .record_decision(
            &h.ctx(&origin, at),
            &key(thread),
            ConsentDecision::Approved {
                evidence: evidence(at),
                confirmed_name: shown_client_name(&key(thread)),
            },
        )
        .await
        .unwrap();
}

/// Hold, approve and collect a grant on `thread`, starting at `now`.
async fn granted(h: &Harness, thread: &str, now: SystemTime) -> IssuedGrant {
    held(
        submit(h, thread, ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    approve(h, thread, now + Duration::from_secs(20)).await;
    issued(
        submit(
            h,
            thread,
            ConsentStatus::Approved(evidence(now + Duration::from_secs(20))),
            now + Duration::from_secs(25),
        )
        .await
        .unwrap(),
    )
}

/// The last denied `grant.issued` row.
async fn denied_row(h: &Harness) -> IndexRow {
    h.index()
        .await
        .into_iter()
        .rev()
        .find(|r| {
            r.event.kind == HcpEventKind::GrantIssued && r.event.outcome == EventOutcome::Denied
        })
        .expect("a denied grant.issued row")
}

async fn issued_rows(h: &Harness) -> usize {
    h.index()
        .await
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::GrantIssued && r.event.outcome == EventOutcome::Success
        })
        .count()
}

/// A refusal of `hcp/grants/request`: `permissionDenied` with the one message,
/// the typed cause, and its audit row.
async fn assert_denied(h: &Harness, err: &HcpError, cause: NotPermittedCause) {
    assert!(
        matches!(err, HcpError::NotPermitted(c) if *c == cause),
        "{err:?}"
    );
    assert_permission_denied(err);
    assert_eq!(
        err.refusal(request_uri()).code(),
        RefusalCode::Standard(StandardCode::PermissionDenied)
    );
    let row = denied_row(h).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some(format!("NotPermitted({cause:?})").as_str())
    );
}

fn kind(e: &Value) -> &str {
    e["kind"].as_str().unwrap()
}

// ---- the hold -----------------------------------------------------------------

/// The suite's "Holding while the person decides", rules 1 and 5: a first
/// submission is held — `retryAfter` in whole seconds, never an error — and
/// the person is asked once, bound to the held thread (`parentThreadId`) and
/// timing out with the 300-second hold.
#[tokio::test]
async fn hcp_grants_request_rule_1_a_first_submission_is_held_and_put_to_the_person() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (retry_after, ask) = held(
        submit(&h, "t-hold", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    assert_eq!(retry_after, 5);
    let ask = ask.expect("a newly held request is put to the person");
    assert_eq!(ask.parent_thread_id, "t-hold");
    assert_eq!(ask.hold, key("t-hold"));
    let lifetime = ask.expires_at.duration_since(now).unwrap().as_secs();
    assert!((299..=300).contains(&lifetime), "{lifetime}");
    let hold = h.stores.hold(&key("t-hold")).await.unwrap().unwrap();
    assert_eq!(hold.state, HoldState::Pending);
    assert_eq!(hold.payload_digest, DIGEST);
    assert!(h.stores.grants().await.unwrap().is_empty());
    assert!(h.stores.client(&Vid::new(AGENT)).await.unwrap().is_none());
}

/// hcp.md §5.1: the HCP 6.1.6 items as effects of exactly the six published
/// kinds, in order, each with a `summary`; `hcpUseUntil` says 3600 seconds,
/// `hcpGrantTerm` temporary, and a purpose the VTA describes is shown with the
/// VTA's description.
#[tokio::test]
async fn hcp_5_1_the_ask_carries_the_six_effect_kinds_each_with_a_summary() {
    let mut h = Harness::new();
    h.policy.purposes = vec![ConfiguredPurpose {
        code: PURPOSE.into(),
        description: "Carry out a task you asked for".into(),
    }];
    let (_, ask) = held(
        submit(
            &h,
            "t-effects",
            ConsentStatus::NotRaised,
            crate::clock::now(),
        )
        .await
        .unwrap(),
    );
    let effects = ask.unwrap().effects;
    let kinds: Vec<&str> = effects.iter().map(kind).collect();
    assert_eq!(
        kinds,
        vec![
            "hcpClient",
            "hcpCategory",
            "hcpPurpose",
            "hcpUseUntil",
            "hcpGrantTerm",
            "hcpDirectives"
        ]
    );
    for e in &effects {
        assert!(EFFECT_KINDS.contains(&kind(e)));
        let s = e["summary"].as_str().unwrap();
        assert!(!s.is_empty() && s.chars().count() <= 500, "{e}");
        // Each validates as a task-consent `Effect`.
        let _: vti_common::task_consent::effects::Effect =
            serde_json::from_value(e.clone()).unwrap();
    }
    assert_eq!(effects[0]["detail"]["clientId"], AGENT);
    assert_eq!(
        effects[0]["detail"]["name"],
        shown_client_name(&key("t-effects"))
    );
    assert_eq!(effects[1]["detail"]["category"], "preferences");
    assert_eq!(effects[1]["detail"]["actions"], json!(["read", "write"]));
    assert_eq!(effects[2]["detail"]["purpose"], PURPOSE);
    assert_eq!(
        effects[2]["detail"]["description"],
        "Carry out a task you asked for"
    );
    assert_eq!(effects[3]["detail"]["maxUseSeconds"], 3600);
    assert_eq!(effects[4]["detail"]["persistence"], "temporary");
    assert!(effects[4]["detail"]["expiresAt"].is_string());
    assert_eq!(effects[5]["detail"]["followsDirectives"], false);
}

/// With no Client Operator configured, the person is shown the request's own
/// `requestingParty`, marked as the agent's unverified statement, and the
/// operator recorded stays the VTA's placeholder, never the request's party.
#[tokio::test]
async fn hcp_3_2_8_unconfigured_operator_shows_the_stated_requesting_party_unverified() {
    let h = Harness::new();
    assert!(h.policy.client_operator.is_none());
    let mut payload = serde_json::to_value(request_payload()).unwrap();
    payload["requestingParty"] =
        json!({ "id": "https://acme.example", "name": "Acme Travel", "type": "organization" });
    let payload: grants_request::Payload = serde_json::from_value(payload).unwrap();
    let (_, ask) = held(
        submit_with(
            &h,
            &agent_origin("t-party"),
            &payload,
            DIGEST,
            ConsentStatus::NotRaised,
            crate::clock::now(),
        )
        .await
        .unwrap(),
    );
    let client = &ask.unwrap().effects[0];
    let text = client["summary"].as_str().unwrap();
    assert!(text.contains("Acme Travel"), "{text}");
    assert!(text.contains("not verified"), "{text}");
    assert!(
        !text.contains(crate::request::UNCONFIGURED_OPERATOR_NAME),
        "{text}"
    );
    assert_eq!(client["detail"]["requestingParty"]["name"], "Acme Travel");
    assert_eq!(client["detail"]["requestingPartyVerified"], false);
    assert_eq!(
        client["detail"]["operator"]["name"],
        crate::request::UNCONFIGURED_OPERATOR_NAME
    );
    assert_eq!(client["detail"]["operator"]["id"], AGENT);

    // Without a requesting party, the placeholder text stays.
    let (_, ask) = held(
        submit(
            &h,
            "t-no-party",
            ConsentStatus::NotRaised,
            crate::clock::now(),
        )
        .await
        .unwrap(),
    );
    let client = &ask.unwrap().effects[0];
    let text = client["summary"].as_str().unwrap();
    assert!(
        text.contains(crate::request::UNCONFIGURED_OPERATOR_NAME),
        "{text}"
    );
    assert!(client["detail"].get("requestingParty").is_none());
}

/// HCP 6.1.5.2: a detail naming no purpose is put to the person as a choice,
/// and granted the first configured purpose.
#[tokio::test]
async fn hcp_6_1_5_2_a_detail_naming_no_purpose_is_a_choice_and_gets_the_default() {
    let h = Harness::new();
    let payload: grants_request::Payload = serde_json::from_value(json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences"],
        }],
    }))
    .unwrap();
    let mut h = h;
    h.policy.purposes = vec![ConfiguredPurpose {
        code: PURPOSE.into(),
        description: "Do the task".into(),
    }];
    let now = crate::clock::now();
    let origin = agent_origin("t-choose");
    let (_, ask) = held(
        submit_with(
            &h,
            &origin,
            &payload,
            "d-choose",
            ConsentStatus::NotRaised,
            now,
        )
        .await
        .unwrap(),
    );
    let effects = ask.unwrap().effects;
    let purpose = effects.iter().find(|e| kind(e) == "hcpPurpose").unwrap();
    assert_eq!(purpose["detail"]["choose"], true);
    assert_eq!(purpose["detail"]["purpose"], PURPOSE);
    approve(&h, "t-choose", now).await;
    let g = issued(
        submit_with(
            &h,
            &agent_origin("t-choose"),
            &payload,
            "d-choose",
            ConsentStatus::Approved(evidence(now)),
            now,
        )
        .await
        .unwrap(),
    );
    let grant = serde_json::to_value(&g.grant).unwrap();
    assert_eq!(grant["access"][0]["purposes"][0]["code"], PURPOSE);
    assert_eq!(
        grant["access"][0]["purposes"][0]["description"],
        "Do the task"
    );
}

/// Rule 2: a resubmission while the person has not decided is held again, and
/// the person is not asked twice.
#[tokio::test]
async fn hcp_grants_request_rule_2_a_pending_resubmission_is_held_without_a_second_ask() {
    let h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-again", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let (_, ask) = held(
        submit(
            &h,
            "t-again",
            ConsentStatus::Pending,
            now + Duration::from_secs(5),
        )
        .await
        .unwrap(),
    );
    assert!(
        ask.is_none(),
        "the person is never asked twice for a thread"
    );
    // A consent the spine could not raise is raised on the next resubmission.
    let (_, ask) = held(
        submit(
            &h,
            "t-again",
            ConsentStatus::NotRaised,
            now + Duration::from_secs(10),
        )
        .await
        .unwrap(),
    );
    assert!(ask.is_some());
}

/// Rule 3: a document on the held thread from another `issuer` is
/// `permissionDenied`, gets no next step or token, and leaves the hold as it
/// was.
#[tokio::test]
async fn hcp_grants_request_rule_3_another_issuer_on_the_thread_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-foreign", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let before = h.stores.hold(&key("t-foreign")).await.unwrap().unwrap();
    let err = submit_with(
        &h,
        &origin_as(OTHER, "t-foreign"),
        &request_payload(),
        DIGEST,
        ConsentStatus::NotRaised,
        now,
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::ForeignIssuerOnThread).await;
    let after = h.stores.hold(&key("t-foreign")).await.unwrap().unwrap();
    assert_eq!(before.state, after.state);
    assert_eq!(before.expires_at, after.expires_at);
    assert_eq!(
        h.stores.holds_on_thread("t-foreign").await.unwrap().len(),
        1
    );
}

/// Rule 4: a resubmission whose payload differs is `malformedRequest`, and the
/// hold is unaffected.
#[tokio::test]
async fn hcp_grants_request_rule_4_a_changed_payload_is_malformed_request() {
    let h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-changed", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let err = submit_with(
        &h,
        &agent_origin("t-changed"),
        &request_payload(),
        "another-digest",
        ConsentStatus::NotRaised,
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HcpError::Malformed(_)), "{err:?}");
    assert_eq!(
        err.refusal(request_uri()).code(),
        RefusalCode::Standard(StandardCode::MalformedRequest)
    );
    assert!(
        denied_row(&h)
            .await
            .event
            .refusal
            .unwrap()
            .contains("Malformed")
    );
    assert_eq!(
        h.stores
            .hold(&key("t-changed"))
            .await
            .unwrap()
            .unwrap()
            .state,
        HoldState::Pending
    );
}

/// HCP 6.1.5, 6.1.5.1 rule 2: an unsupported `narrowedTo` key or an
/// `onwardSharing` request is `malformedRequest` at once, before the person is
/// asked.
#[tokio::test]
async fn hcp_6_1_5_narrowing_and_onward_sharing_are_refused_before_the_person_is_asked() {
    let h = Harness::new();
    for (thread, extra) in [
        ("t-narrow", json!({ "narrowedTo": { "entries": ["x"] } })),
        (
            "t-onward",
            json!({ "onwardSharing": { "domains": ["x.example"] } }),
        ),
    ] {
        let mut detail = json!({
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences"],
        });
        for (k, v) in extra.as_object().unwrap() {
            detail[k] = v.clone();
        }
        let payload: grants_request::Payload =
            serde_json::from_value(json!({ "access": [detail] })).unwrap();
        let err = submit_with(
            &h,
            &agent_origin(thread),
            &payload,
            thread,
            ConsentStatus::NotRaised,
            crate::clock::now(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.refusal(request_uri()).code(),
            RefusalCode::Standard(StandardCode::MalformedRequest),
            "{thread}"
        );
        assert!(
            denied_row(&h)
                .await
                .event
                .refusal
                .unwrap()
                .contains("Malformed")
        );
        assert!(h.stores.hold(&key(thread)).await.unwrap().is_none());
    }
}

// ---- approval ---------------------------------------------------------------

/// hcp.md §5.2, decision 10, question 52: the approval registers the client,
/// with the name the person was shown, the configured operator and the
/// `issuer` VID as its notice VID; the resubmission then gets a grant and a
/// token both expiring 4 hours later, after one `grant.issued` with the
/// modality.
#[tokio::test]
async fn hcp_question_52_approval_registers_the_client_and_gives_a_four_hour_grant() {
    let h = Harness::new();
    let now = crate::clock::now();
    let g = granted(&h, "t-approve", now).await;
    let reg = h.stores.client(&Vid::new(AGENT)).await.unwrap().unwrap();
    assert_eq!(reg.notice_vid, Vid::new(AGENT));
    assert_eq!(reg.name, shown_client_name(&key("t-approve")));
    assert_eq!(g.grant.client.name.as_str(), reg.name);
    let expires = g.grant.expires_at.unwrap().system_time();
    assert_eq!(g.token_expires_at, expires, "decision 21");
    let collected = now + Duration::from_secs(25);
    let span = expires.duration_since(collected).unwrap().as_secs();
    assert!((4 * 3600 - 1..=4 * 3600).contains(&span), "{span}");
    assert_eq!(issued_rows(&h).await, 1);
    let row = h
        .index()
        .await
        .into_iter()
        .find(|r| r.event.kind == HcpEventKind::GrantIssued)
        .unwrap();
    assert_eq!(row.event.modality.as_deref(), Some(TASK_CONSENT_MODALITY));
    let hold = h.stores.hold(&key("t-approve")).await.unwrap().unwrap();
    assert!(matches!(hold.state, HoldState::Approved { .. }));
    // Only the token's hash is stored.
    assert!(
        h.stores
            .token(&AccessToken::presented(g.token.expose()).hash())
            .await
            .unwrap()
            .is_some()
    );
}

/// The suite's "After approval": within an hour, a resubmission gets the same
/// `grantId`, a newly minted token under it and no second `grant.issued`.
#[tokio::test]
async fn hcp_question_39_a_resubmission_within_the_hour_gets_the_same_grant_and_a_new_token() {
    let h = Harness::new();
    let now = crate::clock::now();
    let first = granted(&h, "t-hour", now).await;
    let again = issued(
        submit(
            &h,
            "t-hour",
            ConsentStatus::Expired,
            now + Duration::from_mins(30),
        )
        .await
        .unwrap(),
    );
    assert_eq!(first.grant.grant_id, again.grant.grant_id);
    assert_ne!(first.token.expose(), again.token.expose());
    assert_eq!(again.token_expires_at, first.token_expires_at);
    assert_eq!(issued_rows(&h).await, 1, "no second grant.issued");
    assert_eq!(h.stores.grants().await.unwrap().len(), 1);
}

/// The suite's "After approval": after the hour, or once the grant is revoked,
/// a resubmission is `permissionDenied` and no token is issued.
#[tokio::test]
async fn hcp_question_39_after_the_hour_or_a_revoke_a_resubmission_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    granted(&h, "t-late", now).await;
    let err = submit(
        &h,
        "t-late",
        ConsentStatus::Expired,
        now + Duration::from_mins(61),
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::ThreadEnded).await;

    let g = granted(&h, "t-revoked", now).await;
    h.stores
        .insert_tombstone(&crate::model::Tombstone {
            grant_id: GrantId::new(g.grant.grant_id.to_string()),
            revoked_at: now,
            revoked_by: Vid::new(crate::tests::ADMIN),
        })
        .await
        .unwrap();
    let err = submit(
        &h,
        "t-revoked",
        ConsentStatus::Expired,
        now + Duration::from_mins(1),
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::ThreadEnded).await;
    let hold = h.stores.hold(&key("t-revoked")).await.unwrap().unwrap();
    assert_eq!(
        hold.state,
        HoldState::Ended {
            end: HoldEnd::Closed
        }
    );
}

/// VTI-AUD-003: no grant is issued when its `grant.issued` row cannot be
/// written, and the hold stays pending.
#[tokio::test]
async fn vti_aud_003_an_approved_hold_issues_nothing_when_its_audit_row_cannot_be_written() {
    let mut h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-dead", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    approve(&h, "t-dead", now).await;
    let live = h.audit.clone();
    h.audit = Arc::new(DeadSink);
    let err = submit(&h, "t-dead", ConsentStatus::Approved(evidence(now)), now)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::AuditUnavailable));
    assert_eq!(
        err.refusal(request_uri()).code(),
        RefusalCode::Standard(StandardCode::Unavailable)
    );
    assert!(h.stores.grants().await.unwrap().is_empty());
    assert_eq!(
        h.stores.hold(&key("t-dead")).await.unwrap().unwrap().state,
        HoldState::Pending
    );
    // The review's M1: the spine puts the approval back, and once the audit
    // trail is back the next resubmission collects it.
    h.audit = live;
    let grant = issued(
        submit(&h, "t-dead", ConsentStatus::Approved(evidence(now)), now)
            .await
            .unwrap(),
    );
    assert_eq!(
        h.stores.hold(&key("t-dead")).await.unwrap().unwrap().state,
        HoldState::Approved {
            grant_id: GrantId::new(grant.grant.grant_id.to_string())
        }
    );
}

// ---- the ends of a hold -------------------------------------------------------

/// SPEC §4.13.3 rule 2, decision 18: a decline answers `permissionDenied`, the
/// thread is never reopened, and nothing is granted or registered.
#[tokio::test]
async fn hcp_decision_18_a_decline_is_permission_denied_and_never_reopened() {
    let h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-decline", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    VtaHcp
        .record_decision(
            &h.ctx(&agent_origin("t-decline"), now),
            &key("t-decline"),
            ConsentDecision::Declined,
        )
        .await
        .unwrap();
    for consent in [
        ConsentStatus::Declined,
        ConsentStatus::NotRaised,
        ConsentStatus::Pending,
    ] {
        let err = submit(&h, "t-decline", consent, now + Duration::from_secs(10))
            .await
            .unwrap_err();
        assert_denied(&h, &err, NotPermittedCause::Declined).await;
    }
    assert!(h.stores.grants().await.unwrap().is_empty());
    assert!(h.stores.client(&Vid::new(AGENT)).await.unwrap().is_none());
}

/// The suite's rule 6, decision 18: a hold not approved within 300 seconds is
/// denied (VTA policy), and the next resubmission gets the same
/// `permissionDenied` as a decline, with the thread never reopened.
#[tokio::test]
async fn hcp_decision_18_a_hold_not_approved_in_300_seconds_is_denied_and_never_reopened() {
    let h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-timeout", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let err = submit(
        &h,
        "t-timeout",
        ConsentStatus::Pending,
        now + Duration::from_secs(301),
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::HoldExpired).await;
    assert_eq!(
        err.refusal(request_uri()).message(),
        HcpError::NotPermitted(NotPermittedCause::Declined)
            .refusal(request_uri())
            .message(),
        "the same message as a decline"
    );
    // A late approval reopens nothing.
    let err = submit(
        &h,
        "t-timeout",
        ConsentStatus::Approved(evidence(now)),
        now + Duration::from_secs(320),
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::HoldExpired).await;
    assert!(h.stores.grants().await.unwrap().is_empty());

    // The spine's reading of a consent no longer pending, while the hold is
    // still live, is another resubmission collecting the approval: held, not
    // ended. Past the hold's 300 seconds it ends the hold the same way.
    held(
        submit(&h, "t-expired", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let (_, ask) = held(
        submit(
            &h,
            "t-expired",
            ConsentStatus::Expired,
            now + Duration::from_secs(30),
        )
        .await
        .unwrap(),
    );
    assert!(ask.is_none(), "the person is not asked again");
    let err = submit(
        &h,
        "t-expired",
        ConsentStatus::Expired,
        now + Duration::from_secs(301),
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::HoldExpired).await;
}

/// The review's L1: of two resubmissions racing on one approval, the one that
/// took it issues the grant; the other, reading the consent as spent while the
/// hold is live, is held — and its next resubmission gets the same grant. The
/// hold is never ended under a grant.
#[tokio::test]
async fn hcp_question_39_a_racing_resubmission_never_ends_a_hold_being_approved() {
    let h = Harness::new();
    let now = crate::clock::now();
    let thread = "t-race";
    held(
        submit(&h, thread, ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    approve(&h, thread, now + Duration::from_secs(10)).await;
    // The loser reads the consent as spent before the winner's grant lands.
    held(
        submit(
            &h,
            thread,
            ConsentStatus::Expired,
            now + Duration::from_secs(11),
        )
        .await
        .unwrap(),
    );
    let won = issued(
        submit(
            &h,
            thread,
            ConsentStatus::Approved(evidence(now + Duration::from_secs(10))),
            now + Duration::from_secs(12),
        )
        .await
        .unwrap(),
    );
    let again = issued(
        submit(
            &h,
            thread,
            ConsentStatus::Expired,
            now + Duration::from_secs(13),
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        again.grant.grant_id.to_string(),
        won.grant.grant_id.to_string()
    );
    assert_eq!(issued_rows(&h).await, 1);
}

/// The review's L3: a thread id that extends another's past a NUL would share
/// its key prefix in `hcp_holds` and block that thread as "another issuer on
/// the thread" (rule 3). It is refused at the boundary (`malformedRequest`,
/// audited), nothing is held, and the other thread stays its owner's.
#[tokio::test]
async fn hcp_grants_request_rule_3_a_nul_in_a_thread_id_does_not_block_another_thread() {
    let h = Harness::new();
    let now = crate::clock::now();
    // An attacker tries to hold "t-qr\0x" first.
    let err = submit_with(
        &h,
        &origin_as(OTHER, "t-qr\0x"),
        &request_payload(),
        DIGEST,
        ConsentStatus::NotRaised,
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, HcpError::Malformed(m) if m == THREAD_ID_NOT_KEY_SAFE));
    assert!(h.stores.holds().await.unwrap().is_empty());
    // The victim's thread "t-qr" is still its own.
    held(
        submit(&h, "t-qr", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
}

/// A `threadId` keys the hold (`hold:<threadId>\0<issuer>`), whose segments
/// are NUL-separated: NUL or any other ASCII control character in it is
/// `malformedRequest`, with a denied `grant.issued` row, and nothing is held.
#[tokio::test]
async fn hcp_grants_request_a_control_character_in_a_thread_id_is_malformed() {
    for thread in ["t-nul\0", "\0", "t-tab\tx", "t-us\u{1f}x", "t-del\u{7f}"] {
        let h = Harness::new();
        let err = submit(&h, thread, ConsentStatus::NotRaised, crate::clock::now())
            .await
            .unwrap_err();
        assert!(
            matches!(err, HcpError::Malformed(m) if m == THREAD_ID_NOT_KEY_SAFE),
            "{thread:?}: {err:?}"
        );
        assert_eq!(
            err.refusal(request_uri()).code(),
            RefusalCode::Standard(StandardCode::MalformedRequest)
        );
        assert!(
            denied_row(&h)
                .await
                .event
                .refusal
                .unwrap()
                .contains("Malformed")
        );
        assert!(h.stores.holds().await.unwrap().is_empty());
    }
}

// ---- forgetting ended threads (hcp.md §5.2, §10) -------------------------------

/// hcp.md §10, the suite's rule 6 and "After approval": a hold, and the
/// `consent:` row naming it, are kept for as long as a resubmission on its
/// thread could be answered with anything but a refusal — the hold's 300
/// seconds, the approval's collection window, then the hour — and forgotten
/// after. Until then an ended thread still answers `permissionDenied`.
#[tokio::test]
async fn hcp_10_an_ended_hold_is_kept_while_a_resubmission_is_answerable_then_swept() {
    let h = Harness::new();
    let now = crate::clock::now();
    // A declined thread, a granted one, and one still pending.
    held(
        submit(&h, "t-declined", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let err = submit(
        &h,
        "t-declined",
        ConsentStatus::Declined,
        now + Duration::from_secs(10),
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::Declined).await;
    granted(&h, "t-granted", now).await;
    held(
        submit(
            &h,
            "t-pending",
            ConsentStatus::NotRaised,
            now + Duration::from_secs(60),
        )
        .await
        .unwrap(),
    );
    for (digest, thread) in [("c-declined", "t-declined"), ("c-granted", "t-granted")] {
        h.stores
            .put_consent_hold(digest, &key(thread))
            .await
            .unwrap();
    }
    // A `consent:` row whose hold is already gone.
    h.stores
        .put_consent_hold("c-orphan", &key("t-never-held"))
        .await
        .unwrap();

    let declined = h.stores.hold(&key("t-declined")).await.unwrap().unwrap();
    let until = crate::request::remembered_until(&h.policy, &declined);
    assert_eq!(
        until.duration_since(declined.expires_at).unwrap(),
        Duration::from_secs(600 + 3600),
        "the collection window and the hour"
    );

    // Just before: only the orphan goes, and the ended thread still refuses.
    let swept =
        crate::request::sweep_ended_holds(&h.stores, &h.policy, until - Duration::from_secs(1))
            .await
            .unwrap();
    assert_eq!(
        swept,
        crate::request::SweptHolds {
            holds: 0,
            consents: 1
        }
    );
    let err = submit(
        &h,
        "t-declined",
        ConsentStatus::NotRaised,
        until - Duration::from_secs(1),
    )
    .await
    .unwrap_err();
    assert_denied(&h, &err, NotPermittedCause::Declined).await;

    // At it: the declined and granted holds (both opened at `now`) go with
    // their consent rows; the later pending one stays.
    let swept = crate::request::sweep_ended_holds(&h.stores, &h.policy, until)
        .await
        .unwrap();
    assert_eq!(
        swept,
        crate::request::SweptHolds {
            holds: 2,
            consents: 2
        }
    );
    assert!(h.stores.hold(&key("t-declined")).await.unwrap().is_none());
    assert!(h.stores.hold(&key("t-granted")).await.unwrap().is_none());
    assert!(h.stores.hold(&key("t-pending")).await.unwrap().is_some());
    assert!(h.stores.consent_holds().await.unwrap().is_empty());
    // The grant itself is untouched: a hold's record is not the grant's.
    assert_eq!(h.stores.grants().await.unwrap().len(), 1);
}

/// The longest a granted thread is answered with a token falls inside
/// [`crate::request::remembered_until`]: an approval at the last second of the
/// hold, collected at the last second of its collection window, keeps
/// answering for the hour after — and the record outlives all of it.
#[tokio::test]
async fn hcp_10_the_latest_collected_grant_is_answered_until_its_hour_ends_inside_the_record() {
    let h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-late", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let hold = h.stores.hold(&key("t-late")).await.unwrap().unwrap();
    let approved_at = hold.expires_at - Duration::from_secs(1);
    approve(&h, "t-late", approved_at).await;
    let collected_at = approved_at + Duration::from_secs(599);
    issued(
        submit(
            &h,
            "t-late",
            ConsentStatus::Approved(evidence(approved_at)),
            collected_at,
        )
        .await
        .unwrap(),
    );
    let last = collected_at + Duration::from_secs(3599);
    issued(
        submit(&h, "t-late", ConsentStatus::NotRaised, last)
            .await
            .unwrap(),
    );
    let until = crate::request::remembered_until(&h.policy, &hold);
    assert!(last < until, "{last:?} < {until:?}");
    let swept = crate::request::sweep_ended_holds(&h.stores, &h.policy, last)
        .await
        .unwrap();
    assert_eq!(swept.holds, 0);
}

/// A Management Client matches each approval to the grant it produced: the
/// consent request's `parentThreadId` is the held request's `threadId`, and
/// `grant.issued` (and so `hcp/audit/read`) carries that thread, so two
/// overlapping approvals for one client are told apart without a time window.
#[tokio::test]
async fn hcp_5_1_each_grant_names_the_request_it_was_approved_from() {
    use crate::ctx::ManagementAuthority;
    use crate::tests::ADMIN;
    use crate::wire::audit_read;

    let h = Harness::new();
    let now = crate::clock::now();
    // Two holds for the same client, open at once, approved in turn.
    let (_, ask_a) = held(
        submit(&h, "t-overlap-a", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let (_, ask_b) = held(
        submit(&h, "t-overlap-b", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    assert_eq!(ask_a.unwrap().parent_thread_id, "t-overlap-a");
    assert_eq!(ask_b.unwrap().parent_thread_id, "t-overlap-b");
    approve(&h, "t-overlap-a", now + Duration::from_secs(5)).await;
    approve(&h, "t-overlap-b", now + Duration::from_secs(5)).await;
    let collected = now + Duration::from_secs(10);
    let a = issued(
        submit(
            &h,
            "t-overlap-a",
            ConsentStatus::Approved(evidence(now + Duration::from_secs(5))),
            collected,
        )
        .await
        .unwrap(),
    );
    let b = issued(
        submit(
            &h,
            "t-overlap-b",
            ConsentStatus::Approved(evidence(now + Duration::from_secs(5))),
            collected,
        )
        .await
        .unwrap(),
    );
    assert_ne!(a.grant.grant_id, b.grant.grant_id);

    // `grant.issued` names its request's thread.
    let thread_of = |id: String, rows: &[IndexRow]| {
        rows.iter()
            .find(|r| {
                r.event.kind == HcpEventKind::GrantIssued
                    && r.event.outcome == EventOutcome::Success
                    && r.event.grant_id.as_ref().map(|g| g.to_string()) == Some(id.clone())
            })
            .and_then(|r| r.event.request_thread_id.clone())
    };
    let rows = h.index().await;
    assert_eq!(
        thread_of(a.grant.grant_id.to_string(), &rows).as_deref(),
        Some("t-overlap-a")
    );
    assert_eq!(
        thread_of(b.grant.grant_id.to_string(), &rows).as_deref(),
        Some("t-overlap-b")
    );

    let origin = RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let by = ManagementAuthority::from_enrolled_admin(&origin, &Vid::new(ADMIN)).unwrap();

    // `hcp/audit/read` renders it in the event's `data`, and still validates.
    let p: audit_read::Payload = serde_json::from_value(json!({})).unwrap();
    let page = VtaHcp
        .read_audit(&h.ctx(&origin, collected), &by, &p)
        .await
        .unwrap();
    let page = serde_json::to_value(&page).unwrap();
    let schema = vti_specs_hcp::schema_index::schema_for(
        <audit_read::Response as trust_tasks_rs::Payload>::TYPE_URI,
    )
    .unwrap();
    trust_tasks_rs::validate::against_schema(schema, &page).unwrap();
    let issued_threads: Vec<(String, String)> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["eventType"] == "grant.issued")
        .map(|e| {
            (
                e["grantId"].as_str().unwrap_or_default().to_owned(),
                e["data"]["requestThreadId"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect();
    assert!(issued_threads.contains(&(a.grant.grant_id.to_string(), "t-overlap-a".into())));
    assert!(issued_threads.contains(&(b.grant.grant_id.to_string(), "t-overlap-b".into())));

    // The issued grant itself names its request (the shared `Grant`'s
    // `requestThreadId`, question 63)...
    let wire = |g: &crate::wire::grants_request::Grant| serde_json::to_value(g).unwrap();
    assert_eq!(wire(&a.grant)["requestThreadId"], "t-overlap-a");
    assert_eq!(wire(&b.grant)["requestThreadId"], "t-overlap-b");

    // ...and so does each grant `hcp/grants/list` returns, schema-valid.
    let lp: crate::wire::grants_list::Payload = serde_json::from_value(json!({})).unwrap();
    let listed = VtaHcp
        .list_grants(&h.ctx(&origin, collected), &by, &lp)
        .await
        .unwrap();
    let listed = serde_json::to_value(&listed).unwrap();
    let list_schema = vti_specs_hcp::schema_index::schema_for(
        <crate::wire::grants_list::Response as trust_tasks_rs::Payload>::TYPE_URI,
    )
    .unwrap();
    trust_tasks_rs::validate::against_schema(list_schema, &listed).unwrap();
    let listed_threads: Vec<(String, String)> = listed["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| {
            (
                g["grantId"].as_str().unwrap_or_default().to_owned(),
                g["requestThreadId"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    assert!(listed_threads.contains(&(a.grant.grant_id.to_string(), "t-overlap-a".into())));
    assert!(listed_threads.contains(&(b.grant.grant_id.to_string(), "t-overlap-b".into())));
}

/// `hcp/grants/fetch-request`: a fetched request's record is written and
/// replaced by compare-and-set (one approval, one push), and goes with its
/// hold: the sweep forgets a record whose hold is gone and keeps a live one.
#[tokio::test]
async fn hcp_question_77_a_fetched_record_goes_with_its_hold() {
    use crate::model::{FetchedDelivery, FetchedRequest};
    let h = Harness::new();
    let now = crate::clock::now();
    held(
        submit(&h, "t-fetched", ConsentStatus::NotRaised, now)
            .await
            .unwrap(),
    );
    let asked_by = Vid::new("did:example:management-client");
    for thread in ["t-fetched", "t-gone"] {
        h.stores
            .put_fetched(&FetchedRequest::new(
                key(thread),
                request_uri(),
                asked_by.clone(),
                now,
            ))
            .await
            .unwrap();
    }
    let live = h.stores.fetched(&key("t-fetched")).await.unwrap().unwrap();
    assert!(live.owed());
    assert!(live.push_thread().is_none());

    // Compare-and-set: the second writer from the same read loses.
    let read = h
        .stores
        .fetched_for_update(&key("t-fetched"))
        .await
        .unwrap()
        .unwrap();
    let mut ended = read.record.clone();
    ended.delivery = FetchedDelivery::Ended;
    assert!(h.stores.replace_fetched(&read, &ended).await.unwrap());
    assert!(!h.stores.replace_fetched(&read, &ended).await.unwrap());
    let row = h.stores.fetched(&key("t-fetched")).await.unwrap().unwrap();
    assert!(!row.owed());

    crate::request::sweep_ended_holds(&h.stores, &h.policy, now)
        .await
        .unwrap();
    assert!(h.stores.fetched(&key("t-gone")).await.unwrap().is_none());
    assert!(h.stores.fetched(&key("t-fetched")).await.unwrap().is_some());
    // A fetched record is never read as a hold.
    assert_eq!(h.stores.holds().await.unwrap().len(), 1);
}
